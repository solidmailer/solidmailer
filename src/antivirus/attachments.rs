//! Small, deterministic policy checks on decoded MIME parts and DAV files.
//! Archive extraction and document parsing stay in the local scanner process.
use super::Policy;
use memchr::memmem;

pub(super) fn mail(raw: &[u8], p: &Policy) -> Option<&'static str> {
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
