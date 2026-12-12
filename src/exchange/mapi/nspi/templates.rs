//! MS-OXOABKT: native details/search dialogs and SMTP address creation.
//! The binary contains bounded, static controls and address-format instructions.
use super::{Error, Props, Value, Writer, identifiers, put};
use anyhow::{Result, ensure};

pub(super) const SMTP_DN: &str = "/o=solidMailer/ou=Servers/cn=Configuration/cn=Addressing/cn=SMTP";

pub(super) fn creation() -> Result<Props> {
    let mut props = Props::new();
    for (id, value) in [(0x3001, "Internet email (SMTP)"), (0x3002, "SMTP")] {
        put(&mut props, id, Value::Text(value.into()));
    }
    put(&mut props, 0x3900, Value::Int(0));
    put(&mut props, 0x3005, Value::Int(0));
    put(&mut props, 0x3609, Value::Bool(true));
    // Static template MIDs occupy the reserved space below user IDs (>=256).
    put(
        &mut props,
        0x0ff6,
        Value::Binary(16u32.to_le_bytes().to_vec()),
    );
    put(
        &mut props,
        0x0fff,
        Value::Binary(identifiers::directory_entry(SMTP_DN, 0x102)?),
    );
    Ok(props)
}

pub(super) struct Request {
    pub display: u32,
    pub dn: Option<String>,
    pub locale: u32,
}
enum Dialog {
    Details,
    Search,
    Smtp,
}
impl Request {
    pub(super) fn properties(&self, flags: u32, codepage: u32) -> Result<Props> {
        ensure!(matches!(codepage, 0 | 1252 | 65001), Error(0x8004011e));
        let dialog = if let Some(dn) = &self.dn {
            // A supplied DN selects the template independently of type/LCID.
            ensure!(dn.eq_ignore_ascii_case(SMTP_DN), Error(0x8004011f));
            Dialog::Smtp
        } else {
            ensure!(matches!(self.locale, 0 | 1033), Error(0x8004011f));
            match self.display {
                0 | 6 => Dialog::Details,
                0x200 => Dialog::Search,
                0x102 => Dialog::Smtp,
                _ => return Err(Error(0x8004011f).into()),
            }
        };
        let mut props = Props::new();
        if flags & 1 != 0 {
            put(&mut props, 1, Value::Binary(dialog.controls()?));
        }
        if flags & 4 != 0 {
            let words: &[u32] = match dialog {
                Dialog::Search => &[1, 0],   // Halt; a search does not create an address.
                _ => &[3, 2, 0x3003001e, 0], // Emit EmailAddress, Halt.
            };
            let bytes = words.iter().flat_map(|v| v.to_le_bytes()).collect();
            put(&mut props, 4, Value::Binary(bytes));
        }
        if flags & 0x10 != 0 {
            put(
                &mut props,
                0x3002,
                Value::Text(
                    if matches!(dialog, Dialog::Smtp) {
                        "SMTP"
                    } else {
                        "EX"
                    }
                    .into(),
                ),
            );
        }
        Ok(props)
    }
}
impl Dialog {
    fn controls(&self) -> Result<Vec<u8>> {
        let (caption, fields) = match self {
            Self::Details => (
                "General",
                [
                    ("&Name:", 0x3001001f, 0x20, 255),
                    ("&Email:", 0x39fe001f, 0x20, 254),
                ],
            ),
            Self::Search => (
                "Find people",
                [
                    ("&Name or email:", 0x360c001f, 0x22, 255),
                    ("&Email:", 0x39fe001f, 0x22, 254),
                ],
            ),
            Self::Smtp => (
                "Internet email",
                [
                    ("&Name:", 0x3001001f, 0x26, 255),
                    ("&Email:", 0x3003001e, 6, 254),
                ],
            ),
        };
        // TRowSet(Type, cRows), then five 36-byte TRow records, then strings.
        let mut rows = vec![[0, 400, 0, 110, 8, 0, 0, 0, 0]];
        let mut strings = vec![caption];
        for (index, (label, property, flags, size)) in fields.iter().enumerate() {
            let y = 24 + index as u32 * 32;
            rows.push([12, 96, y, 20, 0, 0, 0, 0, 0]);
            strings.push(label);
            rows.push([112, 276, y, 20, 1, *flags, *property, *size, 0]);
            strings.push("*");
        }
        let mut offset = 8 + rows.len() as u32 * 36;
        let mut out = Writer::new(4096);
        out.u32(1)?;
        out.u32(rows.len() as u32)?;
        for (mut row, text) in rows.into_iter().zip(&strings) {
            row[8] = offset;
            offset += text.len() as u32 + 1;
            for value in row {
                out.u32(value)?;
            }
        }
        for text in strings {
            out.ascii(text)?;
        }
        Ok(out.finish())
    }
}
