//! Small, deterministic policy checks on decoded MIME parts and DAV files.
//! Archive extraction and document parsing stay in the local scanner process.
use super::Policy;
use memchr::memmem;

pub(crate) fn mail(raw: &[u8], p: &Policy) -> Option<&'static str> {
    let Ok(message) = crate::mail::parsed(raw) else {
        return Some("Invalid mail structure");
    };
    for part in message.parts() {
        if part.is_multipart() {
            continue;
        }
        let mime = part
            .content_type()
            .map(|t| format!("{}/{}", t.ctype(), t.subtype().unwrap_or("")));
        if part.attachment_name().is_none()
            && !part.is_attachment()
            && mime.as_deref().is_none_or(|m| m.starts_with("text/"))
        {
            continue;
        }
        let data = part.decoded();
        if let Some(reason) = file(
            part.attachment_name().unwrap_or(""),
            mime.as_deref().unwrap_or(""),
            &data,
            p,
        ) {
            return Some(reason);
        }
    }
    None
}

pub(super) fn file(name: &str, mime: &str, data: &[u8], p: &Policy) -> Option<&'static str> {
    let name = name.trim_end_matches([' ', '.', '\t']);
    let suffix = name
        .rsplit_once('.')
        .map(|(_, e)| e.to_ascii_lowercase())
        .unwrap_or_default();
    let ext = suffix.as_str();
    let mime = mime
        .split(';')
        .next()
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();
    let magic = if data.starts_with(b"%PDF-") {
        "pdf"
    } else if data.starts_with(b"\x89PNG\r\n\x1a\n") {
        "png"
    } else if data.starts_with(b"\xff\xd8\xff") {
        "jpg"
    } else if data.starts_with(b"GIF87a") || data.starts_with(b"GIF89a") {
        "gif"
    } else if data.starts_with(b"PK\x03\x04") || data.starts_with(b"PK\x05\x06") {
        "zip"
    } else if data.starts_with(b"MZ") && data.len() >= 64 || data.starts_with(b"\x7fELF") {
        "exe"
    } else if data.starts_with(b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1") {
        "ole"
    } else {
        ""
    };
    if p.extensions.contains(&suffix) || p.mime_types.contains(&mime) {
        return Some("Blocked attachment type");
    }
    if p.active_pdf
        && (magic == "pdf" || mime == "application/pdf" || ext == "pdf")
        && [
            b"/JavaScript".as_slice(),
            b"/JS",
            b"/Launch",
            b"/OpenAction",
            b"/EmbeddedFile",
        ]
        .iter()
        .any(|needle| memmem::find(data, needle).is_some())
    {
        return Some("Active PDF content");
    }
    if p.dangerous
        && (magic == "exe"
            || matches!(
                ext,
                "exe"
                    | "com"
                    | "scr"
                    | "msi"
                    | "msp"
                    | "bat"
                    | "cmd"
                    | "ps1"
                    | "vbs"
                    | "vbe"
                    | "js"
                    | "jse"
                    | "wsf"
                    | "wsh"
                    | "hta"
                    | "lnk"
                    | "pif"
                    | "cpl"
                    | "jar"
                    | "reg"
                    | "dll"
                    | "iso"
                    | "img"
                    | "chm"
                    | "sh"
            ))
    {
        return Some("Dangerous file type");
    }
    if p.encrypted
        && ((magic == "zip" && data.get(6).is_some_and(|b| b & 1 != 0))
            || (magic == "pdf" && memmem::find(data, b"/Encrypt ").is_some())
            || (magic == "ole"
                && memmem::find(data, b"E\0n\0c\0r\0y\0p\0t\0e\0d\0P\0a\0c\0k\0a\0g\0e\0")
                    .is_some()))
    {
        return Some("Encrypted attachment");
    }
    if p.macros
        && (matches!(
            ext,
            "docm" | "xlsm" | "pptm" | "dotm" | "xlam" | "xltm" | "ppam" | "potm" | "ppsm"
        ) || (magic == "zip" && memmem::find(data, b"vbaProject.bin").is_some())
            || (magic == "ole" && memmem::find(data, b"V\0B\0A\0\0\0").is_some()))
    {
        return Some("Office macros");
    }
    if p.mismatch && !magic.is_empty() {
        let named = match ext {
            "pdf" | "gif" | "png" | "zip" | "jpg" | "exe" => ext,
            "jpeg" | "jpe" => "jpg",
            "docx" | "xlsx" | "pptx" | "odt" | "ods" | "odp" if magic != "ole" => "zip",
            "txt" | "csv" | "html" | "htm" => "text",
            _ => "",
        };
        let declared = match mime.as_str() {
            "application/pdf" => "pdf",
            "image/png" => "png",
            "image/jpeg" => "jpg",
            "image/gif" => "gif",
            "application/zip" | "application/x-zip-compressed" => "zip",
            "text/plain" | "text/csv" | "text/html" => "text",
            _ => "",
        };
        if (!named.is_empty() && named != magic) || (!declared.is_empty() && declared != magic) {
            return Some("Attachment type mismatch");
        }
    }
    None
}

// Decode MIME once for all recipients, including large mailing lists.
#[derive(Default)]
pub(crate) struct Evidence {
    types: std::collections::BTreeSet<String>,
    extensions: std::collections::BTreeSet<String>,
    encrypted: bool,
    macros: bool,
    pdf: bool,
}
impl Evidence {
    pub fn collect(&mut self, raw: &[u8], base: &Policy) -> anyhow::Result<()> {
        let message = crate::mail::parsed(raw).map_err(crate::core::invalid)?;
        let mut probe = base.clone();
        probe.dangerous = false;
        probe.mismatch = false;
        probe.extensions.clear();
        probe.mime_types.clear();
        for part in message.parts() {
            if part.is_multipart() {
                continue;
            }
            let mime = part
                .content_type()
                .map(|t| {
                    format!("{}/{}", t.ctype(), t.subtype().unwrap_or("")).to_ascii_lowercase()
                })
                .unwrap_or_default();
            if part.attachment_name().is_none()
                && !part.is_attachment()
                && (mime.starts_with("text/") || mime.is_empty())
            {
                continue;
            }
            let name = part.attachment_name().unwrap_or("");
            if let Some((_, ext)) = name.trim_end_matches([' ', '.', '\t']).rsplit_once('.') {
                self.extensions.insert(ext.to_ascii_lowercase());
            }
            let bytes = part.decoded();
            probe.encrypted = true;
            probe.macros = false;
            probe.active_pdf = false;
            self.encrypted |= file(name, &mime, &bytes, &probe).is_some();
            probe.encrypted = false;
            probe.macros = true;
            self.macros |= file(name, &mime, &bytes, &probe).is_some();
            probe.macros = false;
            probe.active_pdf = true;
            self.pdf |= file(name, &mime, &bytes, &probe).is_some();
            self.types.insert(mime);
        }
        Ok(())
    }
    pub fn blocked(&self, p: &Policy) -> Option<&'static str> {
        if p.encrypted && self.encrypted {
            Some("Encrypted attachment")
        } else if p.macros && self.macros {
            Some("Office macros")
        } else if p.active_pdf && self.pdf {
            Some("Active PDF content")
        } else if p.mime_types.iter().any(|m| self.types.contains(m))
            || p.extensions.iter().any(|e| self.extensions.contains(e))
        {
            Some("Blocked attachment type")
        } else {
            None
        }
    }
}
