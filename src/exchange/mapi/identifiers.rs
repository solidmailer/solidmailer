//! MS-OXCDATA 2.2.1 / 2.2.4: replica, global counter and EntryID layouts.
use super::wire::{Reader, Writer, malformed};
use anyhow::{Result, ensure};
use uuid::Uuid;

/// Store entry providers identify the mailbox; nested GIDs identify its current
/// replica. Keeping these separate is essential after restoring an older dump.
#[derive(Clone, Copy)]
pub(super) struct Identity {
    pub mailbox: Uuid,
    pub replica: Uuid,
}
impl From<&crate::model::User> for Identity {
    fn from(user: &crate::model::User) -> Self {
        Self {
            mailbox: user.id,
            replica: user.sync_id,
        }
    }
}

pub(super) fn short(counter: i64) -> Result<u64> {
    ensure!(counter > 0 && counter < 1i64 << 48, malformed());
    let mut bytes = [0u8; 8];
    bytes[..2].copy_from_slice(&1u16.to_le_bytes());
    bytes[2..].copy_from_slice(&counter.to_be_bytes()[2..]);
    Ok(u64::from_le_bytes(bytes))
}
pub(super) fn counter(id: u64) -> Result<i64> {
    let bytes = id.to_le_bytes();
    ensure!(bytes[..2] == 1u16.to_le_bytes(), malformed());
    let mut value = [0u8; 8];
    value[2..].copy_from_slice(&bytes[2..]);
    let counter = i64::from_be_bytes(value);
    ensure!(counter > 0, malformed());
    Ok(counter)
}
pub(super) fn long_term(owner: Uuid, id: u64) -> Result<Vec<u8>> {
    counter(id)?;
    let mut out = Writer::new(24);
    out.guid(owner)?;
    out.raw(&id.to_le_bytes()[2..])?;
    out.u16(0)?;
    Ok(out.finish())
}
pub(super) fn from_long_term(owner: Uuid, bytes: &[u8]) -> Result<u64> {
    let mut input = Reader::new(bytes);
    ensure!(input.guid()? == owner, malformed());
    let mut id = [0u8; 8];
    id[..2].copy_from_slice(&1u16.to_le_bytes());
    id[2..].copy_from_slice(input.take(6)?);
    ensure!(input.u16()? == 0, malformed());
    input.finish()?;
    let id = u64::from_le_bytes(id);
    counter(id)?;
    Ok(id)
}
pub(super) fn folder_entry(identity: Identity, folder: u64) -> Result<Vec<u8>> {
    let mut out = Writer::new(46);
    out.u32(0)?;
    out.guid(identity.mailbox)?;
    out.u16(1)?;
    out.raw(&long_term(identity.replica, folder)?)?;
    Ok(out.finish())
}
pub(super) fn folder_from_entry(identity: Identity, bytes: &[u8]) -> Result<u64> {
    let mut input = Reader::new(bytes);
    ensure!(
        input.u32()? == 0 && input.guid()? == identity.mailbox && input.u16()? == 1,
        malformed()
    );
    let folder = from_long_term(identity.replica, input.take(24)?)?;
    input.finish()?;
    Ok(folder)
}
pub(super) fn message_entry(identity: Identity, folder: u64, message: u64) -> Result<Vec<u8>> {
    let mut out = Writer::new(70);
    out.u32(0)?;
    out.guid(identity.mailbox)?;
    out.u16(7)?;
    out.raw(&long_term(identity.replica, folder)?)?;
    out.raw(&long_term(identity.replica, message)?)?;
    Ok(out.finish())
}
pub(super) fn store_entry(owner: Uuid, hostname: &str) -> Result<Vec<u8>> {
    let mut out = Writer::new(4096);
    out.u32(0)?;
    out.raw(&[
        0x38, 0xa1, 0xbb, 0x10, 0x05, 0xe5, 0x10, 0x1a, 0xa1, 0xbb, 0x08, 0x00, 0x2b, 0x2a, 0x56,
        0xc2,
    ])?;
    out.byte(0)?;
    out.byte(0)?;
    out.raw(b"EMSMDB.DLL\0\0\0\0")?;
    out.u32(0)?;
    out.raw(&[
        0x1b, 0x55, 0xfa, 0x20, 0xaa, 0x66, 0x11, 0xcd, 0x9b, 0xc8, 0x00, 0xaa, 0x00, 0x2f, 0xc4,
        0x5a,
    ])?;
    out.u32(12)?;
    out.ascii(hostname)?;
    out.ascii(&crate::exchange::discovery::legacy_dn(owner))?;
    Ok(out.finish())
}
pub(super) fn address_entry(owner: Uuid) -> Result<Vec<u8>> {
    directory_entry(&crate::exchange::discovery::legacy_dn(owner), 0)
}
pub(super) fn directory_entry(dn: &str, display: u32) -> Result<Vec<u8>> {
    let mut out = Writer::new(4096);
    out.u32(0)?;
    out.raw(&[
        0xdc, 0xa7, 0x40, 0xc8, 0xc0, 0x42, 0x10, 0x1a, 0xb4, 0xb9, 0x08, 0x00, 0x2b, 0x2f, 0xe1,
        0x82,
    ])?;
    out.u32(1)?;
    out.u32(display)?;
    out.ascii(dn)?;
    Ok(out.finish())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn replica_counters_and_entryids_follow_documented_byte_order() {
        // The global counter is six big-endian bytes inside a little-endian
        // ROP integer; shifting the counter by 16 would reverse these bytes.
        let id = short(0x7827).unwrap();
        assert_eq!(id.to_le_bytes(), [1, 0, 0, 0, 0, 0, 0x78, 0x27]);
        assert_eq!(counter(id).unwrap(), 0x7827);
        assert!(counter(id ^ 1).is_err());
        assert!(short(1i64 << 48).is_err());
        let owner = Uuid::new_v4();
        let bytes = long_term(owner, id).unwrap();
        assert_eq!(bytes.len(), 24);
        assert_eq!(from_long_term(owner, &bytes).unwrap(), id);
        assert!(from_long_term(Uuid::new_v4(), &bytes).is_err());
        assert_eq!(
            folder_entry(
                Identity {
                    mailbox: owner,
                    replica: owner
                },
                id
            )
            .unwrap()
            .len(),
            46
        );
        assert_eq!(
            message_entry(
                Identity {
                    mailbox: owner,
                    replica: owner
                },
                id,
                short(123).unwrap()
            )
            .unwrap()
            .len(),
            70
        );
    }

    #[test]
    fn recovering_a_replica_preserves_the_provider_and_invalidates_old_long_term_ids() {
        let before = Identity {
            mailbox: Uuid::new_v4(),
            replica: Uuid::new_v4(),
        };
        let after = Identity {
            replica: Uuid::new_v4(),
            ..before
        };
        let id = short(92).unwrap();
        let old = folder_entry(before, id).unwrap();
        let recovered = folder_entry(after, id).unwrap();
        assert_eq!(&old[..22], &recovered[..22]);
        assert_ne!(&old[22..38], &recovered[22..38]);
        assert!(folder_from_entry(after, &old).is_err());
        assert_eq!(folder_from_entry(after, &recovered).unwrap(), id);
        assert!(from_long_term(after.replica, &long_term(before.replica, id).unwrap()).is_err());
    }
}
