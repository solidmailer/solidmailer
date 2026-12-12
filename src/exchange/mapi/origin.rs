//! Imported change keys remain foreign until a direct server edit. The PCL
//! retains both imported history and subsequent native versions.
use super::{
    identifiers,
    properties::{Input, Value},
    rop::Failure,
    sync_state::Predecessors,
};
use crate::model::User;
use anyhow::{Result, ensure};
use base64::{Engine, engine::general_purpose::STANDARD};
use chrono::{DateTime, Datelike, TimeZone, Utc};
use serde_json::{Value as Json, json};
use std::sync::Arc;
use uuid::Uuid;

pub(super) struct Import {
    pub header: Header,
    pub base: Option<super::editors::Saved>,
    pub flags: u8,
    pub collector: Arc<super::sync::collector::Collector>,
    pub _memory: super::sync_memory::Charge,
}

pub(super) struct Header {
    pub mid: u64,
    pub key: Vec<u8>,
    pub predecessors: Predecessors,
    pub modified: DateTime<Utc>,
}
pub(super) enum Relation {
    Supersedes,
    Ignore,
    Conflict,
}
impl Header {
    pub fn parse(user: &User, values: &[(u32, Input)]) -> Result<Self> {
        Self::parse_input(user, values).map_err(|_| Failure(0x80070057).into())
    }
    fn parse_input(user: &User, values: &[(u32, Input)]) -> Result<Self> {
        ensure!(values.len() == 4, Failure(0x80070057));
        ensure!(
            values
                .iter()
                .map(|(tag, _)| *tag)
                .eq([0x65e00102, 0x30080040, 0x65e20102, 0x65e30102]),
            Failure(0x80070057)
        );
        let binary = |index: usize| -> Result<&[u8]> {
            match &values[index].1 {
                Input::Value(Value::Binary(bytes)) => Ok(bytes),
                _ => Err(Failure(0x80070057).into()),
            }
        };
        let source = binary(0)?;
        ensure!(
            source.len() == 22 && source[..16] == user.sync_id.to_bytes_le(),
            Failure(0x80070057)
        );
        let mut counter = [0u8; 8];
        counter[2..].copy_from_slice(&source[16..]);
        let mid = identifiers::short(i64::from_be_bytes(counter))?;
        let Input::Value(Value::Time(ticks)) = &values[1].1 else {
            return Err(Failure(0x80070057).into());
        };
        let modified = Utc
            .timestamp_opt(
                (ticks / 10000000) as i64 - 11644473600,
                ((ticks % 10000000) * 100) as u32,
            )
            .single()
            .ok_or(Failure(0x80070057))?;
        ensure!(modified.year() <= 9999, Failure(0x80070057));
        let key = binary(2)?.to_vec();
        ensure!((17..=24).contains(&key.len()), Failure(0x80070057));
        if key.len() != 22 {
            ensure!(key[..16] != user.sync_id.to_bytes_le(), Failure(0x80070057));
        }
        let mut predecessors = Predecessors::decode(binary(3)?)?;
        predecessors.include(key[..16].try_into()?, &key[16..])?;
        Ok(Self {
            mid,
            key,
            predecessors,
            modified,
        })
    }
    pub fn compare(&self, current: &Predecessors) -> Result<Relation> {
        if current.includes(&self.predecessors)? {
            Ok(Relation::Ignore)
        } else if self.predecessors.includes(current)? {
            Ok(Relation::Supersedes)
        } else {
            Ok(Relation::Conflict)
        }
    }
    pub fn stored(&self, replica: Uuid, counter: i64) -> Result<Json> {
        Ok(
            json!({"replica":replica,"counter":counter,"key":STANDARD.encode(&self.key),"pcl":STANDARD.encode(self.predecessors.encode()?)}),
        )
    }
}
pub(super) fn current(
    replica: Uuid,
    counter: i64,
    stored: Option<&Json>,
) -> Result<(Vec<u8>, Predecessors)> {
    let native = identifiers::long_term(replica, identifiers::short(counter)?)?[..22].to_vec();
    let mut predecessors = Predecessors::native(replica, counter)?;
    if let Some(stored) = stored.filter(|value| !value.is_null()) {
        // A new server namespace changes native identifiers, while imported
        // foreign versions and predecessor history remain durable mail data.
        let origin: Uuid =
            serde_json::from_value(stored.get("replica").cloned().ok_or(Failure(0x8004011b))?)?;
        let decode = |field: &str, maximum: usize| -> Result<Vec<u8>> {
            let value = stored[field].as_str().ok_or(Failure(0x8004011b))?;
            ensure!(value.len() <= maximum, Failure(0x8004011b));
            Ok(STANDARD.decode(value)?)
        };
        let key = decode("key", 32)?;
        ensure!((17..=24).contains(&key.len()), Failure(0x8004011b));
        let mut imported = Predecessors::decode(&decode("pcl", 65536)?)?;
        imported.include(key[..16].try_into()?, &key[16..])?;
        if stored["counter"].as_i64() == Some(counter) && (key.len() != 22 || origin == replica) {
            return Ok((key, imported));
        }
        imported.merge(&predecessors)?;
        predecessors = imported;
    }
    Ok((native, predecessors))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn foreign_history_survives_server_namespace_rotation_and_subsequent_native_edits() {
        let before = Uuid::new_v4();
        let after = Uuid::new_v4();
        let client = Uuid::new_v4();
        let mut key = client.to_bytes_le().to_vec();
        key.extend_from_slice(&5u64.to_be_bytes());
        let mut history = Predecessors::native(before, 10).unwrap();
        history.include(client.to_bytes_le(), &key[16..]).unwrap();
        let stored = json!({"replica":before,"counter":11,"key":STANDARD.encode(&key),"pcl":STANDARD.encode(history.encode().unwrap())});
        let (retained, unchanged) = current(after, 11, Some(&stored)).unwrap();
        assert_eq!(retained, key);
        assert_eq!(unchanged, history);
        let (native, changed) = current(after, 12, Some(&stored)).unwrap();
        assert_eq!(
            native,
            identifiers::long_term(after, identifiers::short(12).unwrap()).unwrap()[..22]
        );
        assert!(changed.includes(&history).unwrap());
        assert!(
            changed
                .includes(&Predecessors::native(after, 12).unwrap())
                .unwrap()
        );
    }
}
