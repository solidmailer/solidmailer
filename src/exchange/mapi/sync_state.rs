//! MS-OXCFXICS 2.2.2: bounded XIDs, predecessor lists and compact ID/CN sets.
//! Ranges stay compressed in memory, including hostile full-48-bit inputs.
use super::wire::{Reader, Writer, malformed};
use anyhow::{Result, ensure};
use std::collections::BTreeMap;
use uuid::Uuid;

const MAX_COUNTER: u64 = (1 << 48) - 1;
const MAX_WIRE: usize = 2 * 1024 * 1024;
const MAX_REPLICAS: usize = 128;
const MAX_RANGES: usize = 131072;

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(super) struct Predecessors(BTreeMap<[u8; 16], Vec<u8>>);
impl Predecessors {
    pub fn decode(bytes: &[u8]) -> Result<Self> {
        ensure!(bytes.len() <= 65535, malformed());
        let mut input = Reader::new(bytes);
        let mut output = Self::default();
        let mut previous = None;
        while input.remaining() != 0 {
            let size = input.byte()? as usize;
            ensure!((17..=24).contains(&size), malformed());
            let guid: [u8; 16] = input.take(16)?.try_into()?;
            ensure!(
                previous.is_none_or(|previous| previous <= guid),
                malformed()
            );
            output.include(guid, input.take(size - 16)?)?;
            previous = Some(guid);
        }
        Ok(output)
    }
    pub fn native(owner: Uuid, counter: i64) -> Result<Self> {
        ensure!(counter > 0 && counter as u64 <= MAX_COUNTER, malformed());
        let mut output = Self::default();
        output.include(owner.to_bytes_le(), &counter.to_be_bytes()[2..])?;
        Ok(output)
    }
    pub fn include(&mut self, guid: [u8; 16], local: &[u8]) -> Result<()> {
        ensure!((1..=8).contains(&local.len()), malformed());
        if let Some(previous) = self.0.get_mut(&guid) {
            // A namespace has a fixed LocalId width; comparing unlike widths
            // would produce a false conflict or overwrite a newer version.
            ensure!(previous.len() == local.len(), malformed());
            if local > previous.as_slice() {
                *previous = local.to_vec();
            }
        } else {
            ensure!(self.0.len() < MAX_REPLICAS, malformed());
            self.0.insert(guid, local.to_vec());
        }
        Ok(())
    }
    pub fn merge(&mut self, other: &Self) -> Result<()> {
        // Validate on a private copy so a rejected namespace cannot partially
        // alter conflict state that the caller might subsequently persist.
        let mut merged = self.clone();
        for (guid, local) in &other.0 {
            merged.include(*guid, local)?;
        }
        *self = merged;
        Ok(())
    }
    pub fn includes(&self, other: &Self) -> Result<bool> {
        let mut includes = true;
        for (guid, local) in &other.0 {
            let Some(current) = self.0.get(guid) else {
                includes = false;
                continue;
            };
            ensure!(current.len() == local.len(), malformed());
            if current < local {
                includes = false;
            }
        }
        Ok(includes)
    }
    pub fn encode(&self) -> Result<Vec<u8>> {
        let mut out = Writer::new(MAX_REPLICAS * 25);
        for (guid, local) in &self.0 {
            out.byte((16 + local.len()) as u8)?;
            out.raw(guid)?;
            out.raw(local)?;
        }
        Ok(out.finish())
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(super) struct Ranges(Vec<(u64, u64)>);
impl Ranges {
    pub fn new(ranges: impl IntoIterator<Item = (u64, u64)>) -> Result<Self> {
        let mut raw = Vec::new();
        for (low, high) in ranges {
            ensure!(
                raw.len() < MAX_RANGES && low <= high && high <= MAX_COUNTER,
                malformed()
            );
            raw.push((low, high));
        }
        raw.sort_unstable();
        let mut output: Vec<(u64, u64)> = Vec::with_capacity(raw.len());
        for (low, high) in raw {
            if let Some(last) = output.last_mut().filter(|last| low <= last.1 + 1) {
                last.1 = last.1.max(high);
            } else {
                output.push((low, high));
            }
        }
        Ok(Self(output))
    }
    pub fn values(values: impl IntoIterator<Item = u64>) -> Result<Self> {
        Self::new(values.into_iter().map(|value| (value, value)))
    }
    pub fn contains(&self, value: u64) -> bool {
        let index = self.0.partition_point(|range| range.0 <= value);
        index != 0 && self.0[index - 1].1 >= value
    }
    pub fn intervals(&self) -> &[(u64, u64)] {
        &self.0
    }
    pub fn union(&self, other: &Self) -> Result<Self> {
        let (mut a, mut b) = (0, 0);
        let mut output = Vec::new();
        while a < self.0.len() || b < other.0.len() {
            let range = if b == other.0.len() || (a < self.0.len() && self.0[a] <= other.0[b]) {
                let range = self.0[a];
                a += 1;
                range
            } else {
                let range = other.0[b];
                b += 1;
                range
            };
            append(&mut output, range)?;
        }
        Ok(Self(output))
    }
    /// Merge all inputs in order before enforcing the output limit. Chaining
    /// pairwise unions can overflow an intermediate set that the third input
    /// would immediately coalesce.
    pub fn union_all(sets: &[&Self]) -> Result<Self> {
        ensure!(sets.len() <= 8, malformed());
        let mut positions = vec![0; sets.len()];
        let mut output = Vec::new();
        loop {
            let next = sets
                .iter()
                .enumerate()
                .filter_map(|(index, set)| set.0.get(positions[index]).map(|range| (index, *range)))
                .min_by_key(|(_, range)| *range);
            let Some((index, range)) = next else {
                break;
            };
            append(&mut output, range)?;
            positions[index] += 1;
        }
        Ok(Self(output))
    }
    pub fn intersection(&self, other: &Self) -> Result<Self> {
        let (mut a, mut b) = (0, 0);
        let mut output = Vec::new();
        while a < self.0.len() && b < other.0.len() {
            let left = self.0[a];
            let right = other.0[b];
            let low = left.0.max(right.0);
            let high = left.1.min(right.1);
            if low <= high {
                append(&mut output, (low, high))?;
            }
            if left.1 <= right.1 {
                a += 1;
            } else {
                b += 1;
            }
        }
        Ok(Self(output))
    }
    pub fn difference(&self, other: &Self) -> Result<Self> {
        let mut output = Vec::new();
        let mut b = 0;
        for &(low, high) in &self.0 {
            let mut cursor = low;
            while b < other.0.len() && other.0[b].1 < cursor {
                b += 1;
            }
            let mut next = b;
            while next < other.0.len() && other.0[next].0 <= high {
                let remove = other.0[next];
                if remove.0 > cursor {
                    append(&mut output, (cursor, remove.0 - 1))?;
                }
                cursor = cursor.max(remove.1 + 1);
                if cursor > high {
                    break;
                }
                next += 1;
            }
            if cursor <= high {
                append(&mut output, (cursor, high))?;
            }
            ensure!(output.len() <= MAX_RANGES, malformed());
            b = next;
        }
        Ok(Self(output))
    }
}
fn append(output: &mut Vec<(u64, u64)>, range: (u64, u64)) -> Result<()> {
    if let Some(last) = output.last_mut().filter(|last| range.0 <= last.1 + 1) {
        last.1 = last.1.max(range.1);
    } else {
        ensure!(output.len() < MAX_RANGES, malformed());
        output.push(range);
    }
    Ok(())
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(super) struct IdSet<K: Ord>(pub BTreeMap<K, Ranges>);
pub(super) type GuidSet = IdSet<[u8; 16]>;
pub(super) type ReplicaSet = IdSet<u16>;

impl<K: Ord> IdSet<K> {
    /// Include capacity retained after range coalescing, not just live entries.
    pub fn storage_bytes(&self) -> usize {
        256 + self.0.len() * 128
            + self
                .0
                .values()
                .map(|ranges| ranges.0.capacity() * std::mem::size_of::<(u64, u64)>())
                .sum::<usize>()
    }
}

fn decode_set<K: Ord + Copy>(
    bytes: &[u8],
    mut key: impl FnMut(&mut Reader<'_>) -> Result<K>,
) -> Result<IdSet<K>> {
    ensure!(bytes.len() <= MAX_WIRE, malformed());
    let mut input = Reader::new(bytes);
    let mut replicas = BTreeMap::new();
    let mut previous = None;
    let mut budget = MAX_RANGES;
    let mut count = 0;
    while input.remaining() != 0 {
        ensure!(count < MAX_REPLICAS, malformed());
        count += 1;
        let replica = key(&mut input)?;
        ensure!(
            previous.is_none_or(|previous| previous < replica),
            malformed()
        );
        let ranges = decode_globset(&mut input, &mut budget)?;
        // Empty sets have no replica membership; remember wire ordering even
        // when canonicalizing an empty GLOBSET away.
        if !ranges.0.is_empty() {
            replicas.insert(replica, ranges);
        }
        previous = Some(replica);
    }
    Ok(IdSet(replicas))
}
fn encode_set<K: Ord>(
    set: &IdSet<K>,
    mut key: impl FnMut(&mut Writer, &K) -> Result<()>,
) -> Result<Vec<u8>> {
    ensure!(set.0.len() <= MAX_REPLICAS, malformed());
    let mut output = Writer::new(MAX_WIRE);
    let mut count = 0;
    for (replica, ranges) in &set.0 {
        count += ranges.0.len();
        ensure!(count <= MAX_RANGES, malformed());
        if ranges.0.is_empty() {
            continue;
        }
        key(&mut output, replica)?;
        for &(low, high) in &ranges.0 {
            if low == high {
                output.byte(6)?;
                output.raw(&low.to_be_bytes()[2..])?;
            } else {
                output.byte(0x52)?;
                output.raw(&low.to_be_bytes()[2..])?;
                output.raw(&high.to_be_bytes()[2..])?;
            }
        }
        output.byte(0)?;
    }
    Ok(output.finish())
}
impl GuidSet {
    pub fn decode(bytes: &[u8]) -> Result<Self> {
        decode_set(bytes, |input| Ok(input.take(16)?.try_into()?))
    }
    pub fn encode(&self) -> Result<Vec<u8>> {
        encode_set(self, |out, guid| out.raw(guid))
    }
    pub fn one(owner: Uuid, ranges: Ranges) -> Self {
        Self(if ranges.0.is_empty() {
            BTreeMap::new()
        } else {
            BTreeMap::from([(owner.to_bytes_le(), ranges)])
        })
    }
}
impl ReplicaSet {
    pub fn decode(bytes: &[u8]) -> Result<Self> {
        decode_set(bytes, |input| input.u16())
    }
    pub fn encode(&self) -> Result<Vec<u8>> {
        encode_set(self, |out, replica| out.u16(*replica))
    }
}
fn decode_globset(input: &mut Reader<'_>, budget: &mut usize) -> Result<Ranges> {
    let mut prefix = Vec::<u8>::with_capacity(6);
    let mut stack = Vec::with_capacity(6);
    let mut ranges = Vec::new();
    let mut add = |low, high| -> Result<()> {
        ensure!(*budget != 0 && low <= high, malformed());
        *budget -= 1;
        ranges.push((low, high));
        Ok(())
    };
    loop {
        match input.byte()? {
            0 => {
                ensure!(prefix.is_empty(), malformed());
                break;
            }
            size @ 1..=6 => {
                let previous = prefix.len();
                ensure!(previous + size as usize <= 6, malformed());
                prefix.extend_from_slice(input.take(size as usize)?);
                if prefix.len() == 6 {
                    let value = globcnt(&prefix, &[])?;
                    add(value, value)?;
                    // A singleton's last Push pops itself automatically.
                    prefix.truncate(previous);
                } else {
                    stack.push(previous);
                }
            }
            0x50 => {
                prefix.truncate(stack.pop().ok_or_else(malformed)?);
            }
            0x42 => {
                ensure!(prefix.len() == 5, malformed());
                let start = input.byte()?;
                let mask = input.byte()?;
                let value = globcnt(&prefix, &[start])?;
                add(value, value)?;
                for bit in 0..8 {
                    if mask & (1 << bit) != 0 {
                        let low = u16::from(start) + bit + 1;
                        ensure!(low <= 255, malformed());
                        let value = globcnt(&prefix, &[low as u8])?;
                        add(value, value)?;
                    }
                }
            }
            0x52 => {
                let width = 6 - prefix.len();
                let low = globcnt(&prefix, input.take(width)?)?;
                let high = globcnt(&prefix, input.take(width)?)?;
                add(low, high)?;
            }
            _ => return Err(malformed()),
        }
    }
    Ranges::new(ranges)
}
fn globcnt(prefix: &[u8], suffix: &[u8]) -> Result<u64> {
    ensure!(prefix.len() + suffix.len() == 6, malformed());
    let mut bytes = [0; 8];
    bytes[2..2 + prefix.len()].copy_from_slice(prefix);
    bytes[2 + prefix.len()..].copy_from_slice(suffix);
    Ok(u64::from_be_bytes(bytes))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn a_full_history_can_coalesce_with_all_other_inputs_before_limiting() {
        let full = Ranges::values((0..MAX_RANGES as u64).map(|id| 2 * id)).unwrap();
        let last = 2 * MAX_RANGES as u64 + 2;
        let addition = Ranges::new([(last, last)]).unwrap();
        assert!(full.union(&addition).is_err());
        let coverage = Ranges::new([(0, last)]).unwrap();
        assert_eq!(
            Ranges::union_all(&[&full, &addition, &coverage])
                .unwrap()
                .intervals(),
            &[(0, last)]
        );
    }
    #[test]
    fn limits_include_empty_replicas_and_bitmask_expansion_and_union_is_linear() {
        let mut empty_replicas = Vec::new();
        for id in 1..=MAX_REPLICAS as u16 {
            empty_replicas.extend_from_slice(&id.to_le_bytes());
            empty_replicas.push(0);
        }
        assert!(ReplicaSet::decode(&empty_replicas).unwrap().0.is_empty());
        empty_replicas.extend_from_slice(&((MAX_REPLICAS + 1) as u16).to_le_bytes());
        empty_replicas.push(0);
        assert!(ReplicaSet::decode(&empty_replicas).is_err());
        let mut amplified = vec![1, 0, 5, 0, 0, 0, 0, 0];
        for _ in 0..=MAX_RANGES / 9 {
            amplified.extend_from_slice(&[0x42, 1, 0xff]);
        }
        amplified.extend_from_slice(&[0x50, 0]);
        assert!(ReplicaSet::decode(&amplified).is_err());
        assert!(GuidSet::decode(&vec![0; MAX_WIRE + 1]).is_err());
        let full = Ranges::values((0..MAX_RANGES as u64).map(|value| value * 2)).unwrap();
        assert_eq!(full.union(&full).unwrap(), full);
    }
    #[test]
    fn documented_bitmask_and_nested_push_commands_decode_without_expansion() {
        // MS-OXCFXICS3.1.5.4.3.1.3: StartingValue1 + maskEB =>1,2,3,5,7,8,9.
        let raw = [1, 0, 5, 0, 0, 0, 0, 0, 0x42, 1, 0xeb, 0x50, 0];
        let set = ReplicaSet::decode(&raw).unwrap();
        assert_eq!(set.0[&1].intervals(), &[(1, 3), (5, 5), (7, 9)]);
        let nested = [1, 0, 2, 0, 0, 3, 0, 0, 0, 1, 10, 1, 11, 0x50, 0x50, 0];
        assert_eq!(
            ReplicaSet::decode(&nested).unwrap().0[&1].intervals(),
            &[(10, 11)]
        );
        assert_eq!(ReplicaSet::decode(&set.encode().unwrap()).unwrap(), set);
    }
    #[test]
    fn huge_ranges_support_set_algebra_without_materializing_their_members() {
        let all = Ranges::new([(0, MAX_COUNTER)]).unwrap();
        let remove = Ranges::new([(1, 10), (100, 200), (MAX_COUNTER, MAX_COUNTER)]).unwrap();
        let difference = all.difference(&remove).unwrap();
        assert_eq!(
            difference.intervals(),
            &[(0, 0), (11, 99), (201, MAX_COUNTER - 1)]
        );
        assert_eq!(difference.union(&remove).unwrap(), all);
        assert_eq!(all.intersection(&remove).unwrap(), remove);
        assert!(difference.contains(MAX_COUNTER - 1));
        assert!(!difference.contains(MAX_COUNTER));
        let set = GuidSet::one(Uuid::nil(), all);
        let encoded = set.encode().unwrap();
        assert_eq!(encoded.len(), 30);
        assert_eq!(GuidSet::decode(&encoded).unwrap(), set);
    }
    #[test]
    fn malformed_stacks_ranges_masks_replicas_and_sized_xids_fail() {
        for glob in [
            vec![0x50, 0],
            vec![1, 0, 0],
            vec![0x42, 1, 0, 0],
            vec![5, 0, 0, 0, 0, 0, 0x42, 255, 1, 0x50, 0],
            vec![0x52, 0, 0, 0, 0, 0, 2, 0, 0, 0, 0, 0, 1, 0],
            vec![6, 0, 0],
        ] {
            let mut raw = vec![1, 0];
            raw.extend(glob);
            assert!(ReplicaSet::decode(&raw).is_err());
        }
        assert!(ReplicaSet::decode(&[2, 0, 0, 1, 0, 0]).is_err());
        assert!(ReplicaSet::decode(&[1, 0, 0, 1, 0, 0]).is_err());
        for raw in [vec![16], vec![25], vec![22, 0]] {
            assert!(Predecessors::decode(&raw).is_err());
        }
    }
    #[test]
    fn predecessor_merge_orders_wire_guids_and_preserves_replica_versions() {
        let a = Uuid::parse_str("00000001-0000-0000-0000-000000000000").unwrap();
        let b = Uuid::parse_str("00000100-0000-0000-0000-000000000000").unwrap();
        let mut before = Predecessors::native(a, 255).unwrap();
        let newer = Predecessors::native(a, 256).unwrap();
        assert!(newer.includes(&before).unwrap());
        assert!(!before.includes(&newer).unwrap());
        before.merge(&newer).unwrap();
        before.merge(&Predecessors::native(b, 5).unwrap()).unwrap();
        let encoded = before.encode().unwrap();
        assert_eq!(&encoded[1..17], &b.to_bytes_le());
        assert_eq!(Predecessors::decode(&encoded).unwrap(), before);
        let mut incompatible = Predecessors::default();
        incompatible.include(a.to_bytes_le(), &[1]).unwrap();
        let saved = before.clone();
        assert!(before.merge(&incompatible).is_err());
        assert_eq!(before, saved);
    }
    proptest::proptest! {
        #[test]
        fn range_algebra_matches_small_explicit_sets(a in proptest::collection::vec(0u64..256, 0..200), b in proptest::collection::vec(0u64..256, 0..200)) {
            let left = Ranges::values(a.clone()).unwrap(); let right = Ranges::values(b.clone()).unwrap();
            let union = left.union(&right).unwrap(); let difference = left.difference(&right).unwrap(); let intersection = left.intersection(&right).unwrap();
            for value in 0..256 {
                proptest::prop_assert_eq!(union.contains(value), a.contains(&value) || b.contains(&value));
                proptest::prop_assert_eq!(difference.contains(value), a.contains(&value) && !b.contains(&value));
                proptest::prop_assert_eq!(intersection.contains(value), a.contains(&value) && b.contains(&value));
            }
            let set = GuidSet::one(Uuid::from_u128(123), left);
            proptest::prop_assert_eq!(GuidSet::decode(&set.encode().unwrap()).unwrap(), set);
        }
        #[test]
        fn arbitrary_bounded_states_never_panic(bytes in proptest::collection::vec(proptest::num::u8::ANY, 0..4096)) {
            let _ = GuidSet::decode(&bytes); let _ = ReplicaSet::decode(&bytes); let _ = Predecessors::decode(&bytes);
        }
    }
}
