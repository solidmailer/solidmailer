//! Normalize the public DNS representation without loading or rewriting private keys.
use aws_lc_rs::{
    encoding::{AsDer, PublicKeyX509Der},
    rsa::PublicKey,
};
use base64::{Engine, engine::general_purpose::STANDARD};

/// Accept either canonical RSA encoding. Round-trip the DER to reject extra
/// bytes and non-RSA wrappers even if a decoder reads just the first object.
pub(crate) fn parse(text: &str) -> Option<(String, bool)> {
    if text.is_empty() || text.len() > 4096 {
        return None;
    }
    let bytes = STANDARD
        .decode(text.replace([' ', '\t', '\r', '\n'], ""))
        .ok()?;
    let key = PublicKey::from_der(&bytes).ok()?;
    let spki: PublicKeyX509Der<'_> = key.as_der().ok()?;
    let legacy = bytes.as_slice() == key.as_ref();
    if !legacy && bytes.as_slice() != spki.as_ref() {
        return None;
    }
    Some((STANDARD.encode(spki.as_ref()), legacy))
}

/// Old installations and restored backups can contain PKCS#1 public keys.
/// Leave unreadable records visible for diagnosis. They cannot pass a check.
pub(crate) fn export(value: &str) -> String {
    parse(value).map_or_else(|| value.to_owned(), |(spki, _)| spki)
}

pub(crate) fn export_field(value: &mut serde_json::Value) {
    if let Some(key) = value.as_str() {
        *value = serde_json::Value::String(export(key));
    }
}
