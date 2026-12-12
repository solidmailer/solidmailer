use super::soap::fail;
use anyhow::{Result, ensure};
use base64::{Engine, engine::general_purpose::STANDARD};
use sqlx::{Postgres, Transaction};
use uuid::Uuid;

pub(super) fn change_key(namespace: Uuid, sequence: i64) -> String {
    let mut bytes = namespace.as_bytes().to_vec();
    bytes.extend_from_slice(&sequence.to_be_bytes());
    STANDARD.encode(bytes)
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Kind {
    Folder = 1,
    Message = 2,
    DavFolder = 3,
    DavItem = 4,
    Root = 5,
    Associated = 6,
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn identifiers_bind_to_the_account_and_require_canonical_encoding() {
        let owner = Uuid::new_v4();
        let public = Uuid::new_v4();
        let value = Id {
            kind: Kind::Message,
            public,
        }
        .encode(owner);
        assert_eq!(Id::parse(owner, &value).unwrap().public, public);
        assert!(Id::parse(Uuid::new_v4(), &value).is_err());
        assert!(Id::parse(owner, &format!(" {value}")).is_err());
        assert!(Id::parse(owner, &value[..value.len() - 1]).is_err());
        let view = MessageView {
            public,
            folder: Uuid::new_v4(),
        };
        let encoded = view.encode(owner);
        assert_eq!(
            MessageView::parse(owner, &encoded).unwrap().unwrap().folder,
            view.folder
        );
        assert!(MessageView::parse(Uuid::new_v4(), &encoded).is_err());
        assert!(MessageView::parse(owner, &(encoded.clone() + "=")).is_err());
        assert!(
            Id::parse(owner, &encoded).is_err(),
            "ActiveSync identifiers keep their compact collection-scoped format"
        );
        assert_ne!(
            encoded,
            MessageView {
                folder: Uuid::new_v4(),
                ..view
            }
            .encode(owner)
        );
        assert!(MessageView::parse(owner, &value).unwrap().is_none());
    }
}
impl Kind {
    pub fn name(self) -> &'static str {
        match self {
            Self::Folder => "folder",
            Self::Message => "message",
            Self::DavFolder => "dav_folder",
            Self::DavItem => "dav_item",
            Self::Root => "root",
            Self::Associated => "associated",
        }
    }
}
#[derive(Clone, Copy)]
pub(super) struct Id {
    pub kind: Kind,
    pub public: Uuid,
}

/// EWS addresses a message instance in one folder. ActiveSync has a separate
/// CollectionId and retains the compact Id format instead.
#[derive(Clone, Copy)]
pub(super) struct MessageView {
    pub public: Uuid,
    pub folder: Uuid,
}
impl MessageView {
    pub fn encode(self, owner: Uuid) -> String {
        let mut bytes = b"SMV1".to_vec();
        bytes.extend_from_slice(owner.as_bytes());
        bytes.extend_from_slice(self.public.as_bytes());
        bytes.extend_from_slice(self.folder.as_bytes());
        STANDARD.encode(bytes)
    }
    /// Old unscoped development identifiers may resolve only if unambiguous.
    pub fn parse(owner: Uuid, value: &str) -> Result<Option<Self>> {
        ensure!(value.len() <= 256, fail("ErrorInvalidIdMalformed"));
        let bytes = STANDARD
            .decode(value)
            .map_err(|_| fail("ErrorInvalidIdMalformed"))?;
        ensure!(
            STANDARD.encode(&bytes) == value,
            fail("ErrorInvalidIdMalformed")
        );
        if bytes.len() == 37 && bytes.starts_with(b"SME1") {
            return Ok(None);
        }
        ensure!(
            bytes.len() == 52 && bytes.starts_with(b"SMV1"),
            fail("ErrorInvalidIdMalformed")
        );
        ensure!(&bytes[4..20] == owner.as_bytes(), fail("ErrorItemNotFound"));
        Ok(Some(Self {
            public: Uuid::from_slice(&bytes[20..36])?,
            folder: Uuid::from_slice(&bytes[36..52])?,
        }))
    }
}
impl Id {
    pub fn encode(self, owner: Uuid) -> String {
        let mut bytes = b"SME1".to_vec();
        bytes.extend_from_slice(owner.as_bytes());
        bytes.push(self.kind as u8);
        bytes.extend_from_slice(self.public.as_bytes());
        STANDARD.encode(bytes)
    }
    pub fn parse(owner: Uuid, value: &str) -> Result<Self> {
        ensure!(value.len() <= 256, fail("ErrorInvalidIdMalformed"));
        let bytes = STANDARD
            .decode(value)
            .map_err(|_| fail("ErrorInvalidIdMalformed"))?;
        ensure!(
            bytes.len() == 37 && &bytes[..4] == b"SME1" && STANDARD.encode(&bytes) == value,
            fail("ErrorInvalidIdMalformed")
        );
        ensure!(&bytes[4..20] == owner.as_bytes(), fail("ErrorItemNotFound"));
        let kind = match bytes[20] {
            1 => Kind::Folder,
            2 => Kind::Message,
            3 => Kind::DavFolder,
            4 => Kind::DavItem,
            5 => Kind::Root,
            6 => Kind::Associated,
            _ => return Err(fail("ErrorInvalidIdMalformed")),
        };
        Ok(Self {
            kind,
            public: Uuid::from_slice(&bytes[21..])?,
        })
    }
    pub async fn source(self, tx: &mut Transaction<'_, Postgres>, owner: Uuid) -> Result<Uuid> {
        let row:Option<(Uuid,bool)>=sqlx::query_as("SELECT source_id,deleted FROM exchange_objects WHERE owner_id=$1 AND kind=$2 AND public_id=$3").bind(owner).bind(self.kind.name()).bind(self.public).fetch_optional(&mut **tx).await?;
        match row {
            Some((_, true)) => Err(fail("ErrorItemNotFound")),
            Some((id, false)) => Ok(id),
            None => Ok(self.public),
        }
    }
    pub async fn for_source(
        tx: &mut Transaction<'_, Postgres>,
        owner: Uuid,
        kind: Kind,
        source: Uuid,
    ) -> Result<Self> {
        let public:Option<Uuid>=sqlx::query_scalar("SELECT public_id FROM exchange_objects WHERE owner_id=$1 AND kind=$2 AND source_id=$3 AND NOT deleted").bind(owner).bind(kind.name()).bind(source).fetch_optional(&mut **tx).await?;
        Ok(Self {
            kind,
            public: public.unwrap_or(source),
        })
    }
}
