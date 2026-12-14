// Bounded admission limits use the actual socket peer, never forwarded headers.
use std::{
    collections::HashMap,
    net::IpAddr,
    sync::{Arc, Mutex, Weak},
    time::{Duration, Instant},
};
use tokio::sync::{OwnedSemaphorePermit, Semaphore};

pub fn peer_key(peer: IpAddr) -> IpAddr {
    match peer {
        IpAddr::V6(address) => {
            if let Some(address) = address.to_ipv4_mapped() {
                return IpAddr::V4(address);
            }
            // Rotating addresses within one IPv6 allocation must not bypass limits.
            let mut octets = address.octets();
            octets[8..].fill(0);
            IpAddr::V6(octets.into())
        }
        peer => peer,
    }
}
#[derive(Default)]
pub struct Authentication {
    failures: Mutex<HashMap<IpAddr, (Instant, u32)>>,
}
impl Authentication {
    pub fn allowed(&self, peer: IpAddr) -> bool {
        self.failures.lock().is_ok_and(|failures| {
            failures.get(&peer_key(peer)).is_none_or(|(time, count)| {
                time.elapsed() >= Duration::from_secs(60) || *count < 60
            })
        })
    }
    pub fn failed(&self, peer: IpAddr) {
        if let Ok(mut failures) = self.failures.lock() {
            let peer = peer_key(peer);
            if failures.len() >= 8192 && !failures.contains_key(&peer) {
                failures.retain(|_, (time, _)| time.elapsed() < Duration::from_secs(60));
                if failures.len() >= 8192 {
                    // A saturated map must never deny unrelated users globally.
                    if let Some(oldest) = failures
                        .iter()
                        .min_by_key(|(_, entry)| entry.0)
                        .map(|(key, _)| *key)
                    {
                        failures.remove(&oldest);
                    }
                }
            }
            let entry = failures.entry(peer).or_insert((Instant::now(), 0));
            if entry.0.elapsed() >= Duration::from_secs(60) {
                *entry = (Instant::now(), 0);
            }
            entry.1 = entry.1.saturating_add(1);
        }
    }
}
#[derive(Default)]
pub struct Connections {
    peers: Mutex<HashMap<IpAddr, Weak<Semaphore>>>,
}
impl Connections {
    pub fn acquire(&self, peer: IpAddr, maximum: usize) -> Option<OwnedSemaphorePermit> {
        let peer = peer_key(peer);
        let mut peers = self.peers.lock().ok()?;
        if peers.len() >= 8192 {
            peers.retain(|_, semaphore| semaphore.strong_count() > 0);
        }
        let semaphore = peers.get(&peer).and_then(Weak::upgrade).unwrap_or_else(|| {
            let semaphore = Arc::new(Semaphore::new(maximum));
            peers.insert(peer, Arc::downgrade(&semaphore));
            semaphore
        });
        semaphore.try_acquire_owned().ok()
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn failures_are_peer_scoped_and_a_full_map_does_not_lock_out_everyone() {
        let limits = Authentication::default();
        let attacker = "192.0.2.1".parse().unwrap();
        let user = "192.0.2.2".parse().unwrap();
        for _ in 0..60 {
            limits.failed(attacker);
        }
        assert!(!limits.allowed(attacker));
        assert!(limits.allowed(user));
        for value in 0u32..8193 {
            limits.failed(IpAddr::V4(value.into()));
        }
        assert!(limits.allowed("203.0.113.1".parse().unwrap()));
        assert!(limits.failures.lock().unwrap().len() <= 8192);
    }
    #[test]
    fn connection_slots_are_released_and_ipv6_rotation_shares_a_budget() {
        let limits = Connections::default();
        let first = "2001:db8:1:2::1".parse().unwrap();
        let second = "2001:db8:1:2::2".parse().unwrap();
        let permit = limits.acquire(first, 1).unwrap();
        assert!(limits.acquire(second, 1).is_none());
        assert!(
            limits
                .acquire("2001:db8:1:3::1".parse().unwrap(), 1)
                .is_some()
        );
        drop(permit);
        assert!(limits.acquire(second, 1).is_some());
        assert_eq!(
            peer_key("::ffff:192.0.2.1".parse().unwrap()),
            "192.0.2.1".parse::<IpAddr>().unwrap()
        );
    }
}
/// Respect the VPS/container memory ceiling when admitting large transfers.
pub fn memory_limit() -> usize {
    let physical = std::fs::read_to_string("/proc/meminfo")
        .ok()
        .and_then(|text| {
            text.lines()
                .find(|line| line.starts_with("MemTotal:"))
                .and_then(|line| line.split_whitespace().nth(1))
                .and_then(|value| value.parse::<usize>().ok())
                .and_then(|value| value.checked_mul(1024))
        })
        .unwrap_or(1024 * 1024 * 1024);
    [
        "/sys/fs/cgroup/memory.max",
        "/sys/fs/cgroup/memory/memory.limit_in_bytes",
    ]
    .into_iter()
    .filter_map(|path| {
        std::fs::read_to_string(path)
            .ok()?
            .trim()
            .parse::<usize>()
            .ok()
    })
    .filter(|limit| *limit > 0)
    .fold(physical, usize::min)
}

pub(crate) fn message_size_limit() -> usize {
    memory_limit() / 32
}

pub fn capacities(maximum: usize) -> (usize, usize) {
    let memory = memory_limit();
    let transfers =
        (memory / 4).clamp(64 * 1024 * 1024, 512 * 1024 * 1024) / maximum.saturating_mul(6).max(1);
    (
        transfers.clamp(1, 4),
        (memory / 16).clamp(16 * 1024 * 1024, 128 * 1024 * 1024),
    )
}
