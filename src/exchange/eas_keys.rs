//! Compact HMAC-authenticated ActiveSync keys. The signed context binds the
//! account, collection, device and scope/filter options without server-side
//! per-key snapshots. The journal separately enforces retained-history floors.
use super::{
    journal::{Cursor, Scope},
    soap::fail,
};
use crate::credentials::Key;
use anyhow::{Result, ensure};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use subtle::ConstantTimeEq;
use uuid::Uuid;

pub(super) struct Context<'a> {
    pub owner: Uuid,
    pub namespace: Uuid,
    pub collection: Uuid,
    pub scope: Scope,
    pub device: &'a str,
    pub filter: u8,
}
impl Context<'_> {
    fn signature(&self, key: &Key, bytes: &[u8]) -> [u8; 12] {
        key.sync_tag(&[
            self.owner.as_bytes(),
            self.namespace.as_bytes(),
            self.collection.as_bytes(),
            self.device.as_bytes(),
            &[self.scope as u8, self.filter],
            bytes,
        ])
    }
    pub fn encode(&self, key: &Key, cursor: &Cursor) -> Result<String> {
        self.encode_at(key, cursor, chrono::Utc::now().timestamp())
    }
    fn encode_at(&self, key: &Key, cursor: &Cursor, now: i64) -> Result<String> {
        let expiration: u32 = (now + 30 * 86400).try_into()?;
        let mut bytes = vec![1];
        bytes.extend(cursor.compact());
        bytes.extend(expiration.to_be_bytes());
        let tag = self.signature(key, &bytes);
        bytes.extend(tag);
        Ok(URL_SAFE_NO_PAD.encode(bytes))
    }
    pub fn decode(&self, key: &Key, value: &str) -> Result<Cursor> {
        ensure!(value.len() <= 64, fail("ErrorInvalidSyncStateData"));
        let bytes = URL_SAFE_NO_PAD
            .decode(value)
            .map_err(|_| fail("ErrorInvalidSyncStateData"))?;
        ensure!(
            bytes.len() == 44 && bytes[0] == 1 && URL_SAFE_NO_PAD.encode(&bytes) == value,
            fail("ErrorInvalidSyncStateData")
        );
        let tag = self.signature(key, &bytes[..32]);
        ensure!(
            bool::from(tag.ct_eq(&bytes[32..])),
            fail("ErrorInvalidSyncStateData")
        );
        let expires = u32::from_be_bytes(bytes[28..32].try_into().unwrap());
        ensure!(
            i64::from(expires) >= chrono::Utc::now().timestamp(),
            fail("ErrorInvalidSyncStateData")
        );
        Cursor::from_compact(
            self.owner,
            self.namespace,
            self.collection,
            self.scope,
            &bytes[1..28],
        )
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn tokens_bind_to_the_device_and_filter_and_expire() {
        let directory = tempfile::tempdir().unwrap();
        let key = Key::open(directory.path()).unwrap();
        let owner = Uuid::new_v4();
        let collection = Uuid::new_v4();
        let cursor = Cursor::new(owner, owner, collection, Scope::Mail, 42);
        let context = Context {
            owner,
            namespace: owner,
            collection,
            scope: Scope::Mail,
            device: "device-one",
            filter: 0,
        };
        let token = context.encode(&key, &cursor).unwrap();
        assert!(token.len() <= 64);
        assert_eq!(
            context.decode(&key, &token).unwrap().compact(),
            cursor.compact()
        );
        assert!(
            Context {
                device: "device-two",
                ..context
            }
            .decode(&key, &token)
            .is_err()
        );
        assert!(
            Context {
                filter: 1,
                ..context
            }
            .decode(&key, &token)
            .is_err()
        );
        assert!(
            Context {
                owner: Uuid::new_v4(),
                ..context
            }
            .decode(&key, &token)
            .is_err()
        );
        assert!(
            context
                .decode(&key, &context.encode_at(&key, &cursor, 1).unwrap())
                .is_err()
        );
        let mut bytes = URL_SAFE_NO_PAD.decode(&token).unwrap();
        bytes[20] ^= 1;
        assert!(
            context
                .decode(&key, &URL_SAFE_NO_PAD.encode(bytes))
                .is_err()
        );
    }
}
