pub mod imap;
pub mod pop3;
pub mod smtp;

use crate::net::{Wire, sasl_plain};
use anyhow::Result;
use base64::{Engine, engine::general_purpose::STANDARD};

enum Sasl {
    Credentials(String, String),
    Cancelled,
    Invalid,
    Unsupported,
}

// The caller checks transport security and the protocol's authentication state.
// Do not consume a password line after a cancelled username exchange.
async fn authenticate(
    wire: &mut Wire,
    mechanism: &str,
    initial: Option<&str>,
    challenge: &str,
) -> Result<Sasl> {
    let login = mechanism.eq_ignore_ascii_case("LOGIN");
    if !login && !mechanism.eq_ignore_ascii_case("PLAIN") {
        return Ok(Sasl::Unsupported);
    }
    let first = match initial {
        Some(s) => s.to_owned(),
        None => {
            let prompt = if login { "VXNlcm5hbWU6" } else { "" };
            wire.write(format!("{challenge} {prompt}\r\n")).await?;
            wire.text_line(4096).await?
        }
    };
    if first == "*" {
        return Ok(Sasl::Cancelled);
    }
    if !login {
        return Ok(match sasl_plain(&first) {
            Ok((name, secret)) => Sasl::Credentials(name, secret),
            Err(_) => Sasl::Invalid,
        });
    }
    let Some(name) = decode_login(&first, 254) else {
        return Ok(Sasl::Invalid);
    };
    wire.write(format!("{challenge} UGFzc3dvcmQ6\r\n")).await?;
    let encoded = wire.text_line(4096).await?;
    if encoded == "*" {
        return Ok(Sasl::Cancelled);
    }
    Ok(match decode_login(&encoded, 1024) {
        Some(password) => Sasl::Credentials(name, password),
        None => Sasl::Invalid,
    })
}
fn decode_login(encoded: &str, limit: usize) -> Option<String> {
    if encoded.len() > 4096 {
        return None;
    }
    let text = String::from_utf8(STANDARD.decode(encoded).ok()?).ok()?;
    (!text.is_empty() && text.len() <= limit && !text.contains('\0')).then_some(text)
}
