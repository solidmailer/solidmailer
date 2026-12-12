//! Bounded mailbox restriction encoding (16-bit child counts, MS-OXCDATA).
//! Unsupported properties fail configuration instead of silently widening scope.
use super::super::{
    properties::{self, Input, Properties, Value},
    rop::Failure,
    wire::Reader,
};
use anyhow::{Result, ensure};
#[derive(Clone)]
pub(super) enum Restriction {
    All,
    List(bool, Vec<Self>),
    Not(Box<Self>),
    Compare(u8, u32, u64),
    Bits(bool, u32),
    Exists(u32),
}
impl Restriction {
    pub fn parse(bytes: &[u8]) -> Result<Self> {
        Self::parse_input(bytes).map_err(|error| {
            if error.is::<Failure>() {
                error
            } else {
                Failure(0x80070057).into()
            }
        })
    }
    fn parse_input(bytes: &[u8]) -> Result<Self> {
        if bytes.is_empty() {
            return Ok(Self::All);
        }
        let mut reader = Reader::new(bytes);
        let mut nodes = 0;
        let value = Self::read(&mut reader, 0, &mut nodes)?;
        reader.finish().map_err(|_| Failure(0x80070057))?;
        Ok(value)
    }
    fn read(input: &mut Reader<'_>, depth: usize, nodes: &mut usize) -> Result<Self> {
        *nodes += 1;
        ensure!(depth <= 16 && *nodes <= 256, Failure(0x80040305));
        Ok(match input.byte()? {
            kind @ (0 | 1) => {
                let count = input.u16()? as usize;
                ensure!(
                    count <= 256usize.saturating_sub(*nodes),
                    Failure(0x80040305)
                );
                Self::List(
                    kind == 0,
                    (0..count)
                        .map(|_| Self::read(input, depth + 1, nodes))
                        .collect::<Result<_>>()?,
                )
            }
            2 => Self::Not(Box::new(Self::read(input, depth + 1, nodes)?)),
            4 => {
                let relation = input.byte()?;
                ensure!(relation <= 5, Failure(0x80040102));
                let tag = input.u32()?;
                supported(tag)?;
                ensure!(input.u32()? == tag, Failure(0x80070057));
                let value = match properties::input(input, tag as u16)? {
                    Input::Value(value) => number(&value).ok_or(Failure(0x80070057))?,
                    _ => return Err(Failure(0x80070057).into()),
                };
                Self::Compare(relation, tag, value)
            }
            8 => {
                let tag = input.u32()?;
                supported(tag)?;
                Self::Exists(tag)
            }
            6 => {
                let relation = input.byte()?;
                let tag = input.u32()?;
                let mask = input.u32()?;
                ensure!(
                    relation <= 1 && tag == 0x0e070003 && mask & !0x18 == 0,
                    Failure(0x80040102)
                );
                Self::Bits(relation != 0, mask)
            }
            _ => return Err(Failure(0x80040102).into()),
        })
    }
    pub fn matches(&self, props: &Properties) -> bool {
        match self {
            Self::All => true,
            Self::List(and, items) => {
                if *and {
                    items.iter().all(|item| item.matches(props))
                } else {
                    items.iter().any(|item| item.matches(props))
                }
            }
            Self::Not(item) => !item.matches(props),
            Self::Exists(tag) => props.value(*tag, true).is_some(),
            Self::Bits(nonzero, mask) => props
                .value(0x0e070003, true)
                .and_then(|(_, value)| number(value))
                .is_some_and(|value| ((value & u64::from(*mask)) != 0) == *nonzero),
            Self::Compare(relation, tag, value) => props
                .value(*tag, true)
                .and_then(|(_, value)| number(value))
                .is_some_and(|actual| match relation {
                    0 => actual < *value,
                    1 => actual <= *value,
                    2 => actual > *value,
                    3 => actual >= *value,
                    4 => actual == *value,
                    5 => actual != *value,
                    _ => false,
                }),
        }
    }
}
fn supported(tag: u32) -> Result<()> {
    // These are content-versioned fields. Read-state-dependent restrictions
    // need separate scope transition tracking before they can be advertised.
    ensure!(
        matches!(
            tag,
            0x0e060040 | 0x30080040 | 0x0e080003 | 0x0e080014 | 0x67aa000b
        ),
        Failure(0x80040102)
    );
    Ok(())
}
fn number(value: &Value) -> Option<u64> {
    match value {
        Value::Int(value) => Some(u64::from(*value)),
        Value::Long(value) | Value::Time(value) => Some(*value),
        Value::Bool(value) => Some(u64::from(*value)),
        _ => None,
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn mailbox_restrictions_use_short_counts_and_reject_untracked_or_malformed_scope() {
        let mut bytes = vec![0, 2, 0, 4, 3];
        bytes.extend_from_slice(&0x0e060040u32.to_le_bytes());
        bytes.extend_from_slice(&0x0e060040u32.to_le_bytes());
        bytes.extend_from_slice(&10u64.to_le_bytes());
        bytes.extend_from_slice(&[2, 4, 4]);
        bytes.extend_from_slice(&0x67aa000bu32.to_le_bytes());
        bytes.extend_from_slice(&0x67aa000bu32.to_le_bytes());
        bytes.push(1);
        let restriction = Restriction::parse(&bytes).unwrap();
        let mut props = Properties::default();
        props.put(0x0e06, Value::Time(10));
        props.put(0x67aa, Value::Bool(false));
        assert!(restriction.matches(&props));
        props.put(0x0e06, Value::Time(9));
        assert!(!restriction.matches(&props));
        props.put(0x0e06, Value::Time(11));
        props.put(0x67aa, Value::Bool(true));
        assert!(!restriction.matches(&props));
        bytes.push(0);
        assert_eq!(
            Restriction::parse(&bytes)
                .err()
                .unwrap()
                .downcast_ref::<Failure>()
                .unwrap()
                .0,
            0x80070057
        );
        let unsupported = [8, 0x0b, 0, 0x69, 0x0e];
        assert_eq!(
            Restriction::parse(&unsupported)
                .err()
                .unwrap()
                .downcast_ref::<Failure>()
                .unwrap()
                .0,
            0x80040102
        );
        let mut deep = vec![2; 18];
        deep.extend_from_slice(&[8, 0x0b, 0, 0xaa, 0x67]);
        assert_eq!(
            Restriction::parse(&deep)
                .err()
                .unwrap()
                .downcast_ref::<Failure>()
                .unwrap()
                .0,
            0x80040305
        );
    }
}
