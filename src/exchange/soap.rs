use crate::{
    core::CoreError,
    xml::{self, Node},
};
use anyhow::{Result, ensure};
pub(super) const S: &str = "http://schemas.xmlsoap.org/soap/envelope/";
pub(super) const M: &str = "http://schemas.microsoft.com/exchange/services/2006/messages";
pub(super) const T: &str = "http://schemas.microsoft.com/exchange/services/2006/types";
#[derive(Debug, thiserror::Error)]
#[error("{0}")]
pub(super) struct Fault(pub &'static str);
pub(super) fn fail(code: &'static str) -> anyhow::Error {
    Fault(code).into()
}
pub(super) fn code(error: &anyhow::Error) -> &'static str {
    if let Some(error) = error.downcast_ref::<Fault>() {
        return error.0;
    }
    if let Some(error) = error.downcast_ref::<crate::jmap::types::Fault>() {
        return match error.kind {
            "notFound" | "blobNotFound" => "ErrorItemNotFound",
            "overQuota" => "ErrorQuotaExceeded",
            "tooLarge" | "requestTooLarge" => "ErrorMessageSizeExceeded",
            _ => "ErrorInvalidPropertySet",
        };
    }
    match crate::core::classify_error(error) {
        Some(CoreError::NotFound) => "ErrorItemNotFound",
        Some(CoreError::Forbidden) => "ErrorAccessDenied",
        Some(CoreError::Quota) => "ErrorQuotaExceeded",
        Some(CoreError::Conflict) => "ErrorIrresolvableConflict",
        Some(CoreError::Invalid(_)) => "ErrorInvalidRequest",
        Some(CoreError::RateLimited) => "ErrorServerBusy",
        _ => {
            tracing::error!(error=%error,"Exchange operation failed");
            "ErrorInternalServerError"
        }
    }
}
pub(super) fn required<'a>(node: &'a Node, ns: &str, name: &str) -> Result<&'a Node> {
    node.child(ns, name)
        .ok_or_else(|| fail("ErrorInvalidRequest"))
}
pub(super) fn attr<'a>(node: &'a Node, name: &str) -> Result<&'a str> {
    node.attr(name).ok_or_else(|| fail("ErrorInvalidRequest"))
}
pub(super) fn boolean(value: &str) -> Result<bool> {
    match value {
        "true" | "1" => Ok(true),
        "false" | "0" => Ok(false),
        _ => Err(fail("ErrorInvalidRequest")),
    }
}
/// Count before appending, including XML escaping. A hostile body cannot allocate
/// an unbounded sixfold escaped copy before the response budget is checked.
pub(super) struct Out {
    value: String,
    maximum: usize,
}
impl Out {
    pub fn new(maximum: usize) -> Self {
        Self {
            value: String::new(),
            maximum,
        }
    }
    pub fn raw(&mut self, value: &str) -> Result<()> {
        ensure!(
            self.value
                .len()
                .checked_add(value.len())
                .is_some_and(|n| n <= self.maximum),
            fail("ErrorResponseTooLarge")
        );
        self.value.push_str(value);
        Ok(())
    }
    pub fn text(&mut self, value: &str) -> Result<()> {
        for character in value.chars() {
            match character {
                '&' => self.raw("&amp;")?,
                '<' => self.raw("&lt;")?,
                '>' => self.raw("&gt;")?,
                '"' => self.raw("&quot;")?,
                '\'' => self.raw("&apos;")?,
                c => {
                    let mut buffer = [0; 4];
                    self.raw(
                        if matches!(c, '\t' | '\n' | '\r')
                            || matches!(c as u32,0x20..=0xd7ff|0xe000..=0xfffd|0x10000..=0x10ffff)
                        {
                            c.encode_utf8(&mut buffer)
                        } else {
                            "\u{fffd}"
                        },
                    )?;
                }
            }
        }
        Ok(())
    }
    pub fn element(&mut self, name: &str, value: &str) -> Result<()> {
        self.raw("<")?;
        self.raw(name)?;
        self.raw(">")?;
        self.text(value)?;
        self.raw("</")?;
        self.raw(name)?;
        self.raw(">")
    }
    pub fn finish(self) -> String {
        self.value
    }
    pub fn remaining(&self) -> usize {
        self.maximum - self.value.len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn xml_budget_is_checked_during_escape_expansion() {
        let mut out = Out::new(40);
        assert!(out.text(&"&".repeat(10000)).is_err());
        assert!(out.finish().len() <= 40);
        let mut out = Out::new(100);
        out.element("t:Body", "<&\"'\u{0}>").unwrap();
        assert_eq!(
            out.finish(),
            "<t:Body>&lt;&amp;&quot;&apos;\u{fffd}&gt;</t:Body>"
        );
    }
}
pub(super) fn error_message(operation: &str, error: &anyhow::Error) -> String {
    format!(
        "<m:{operation}ResponseMessage ResponseClass=\"Error\"><m:MessageText>The operation could not be completed.</m:MessageText><m:ResponseCode>{}</m:ResponseCode></m:{operation}ResponseMessage>",
        code(error)
    )
}
pub(super) fn envelope(operation: &str, messages: &str) -> String {
    format!(
        "<?xml version=\"1.0\" encoding=\"utf-8\"?><s:Envelope xmlns:s=\"{S}\" xmlns:m=\"{M}\" xmlns:t=\"{T}\"><s:Header><t:ServerVersionInfo MajorVersion=\"15\" MinorVersion=\"2\" MajorBuildNumber=\"0\" MinorBuildNumber=\"1\" Version=\"V2018_01_08\"/></s:Header><s:Body><m:{operation}Response><m:ResponseMessages>{messages}</m:ResponseMessages></m:{operation}Response></s:Body></s:Envelope>"
    )
}
pub(super) fn soap_fault(error: &anyhow::Error) -> String {
    format!(
        "<s:Envelope xmlns:s=\"{S}\" xmlns:m=\"{M}\"><s:Body><s:Fault><faultcode>s:Client</faultcode><faultstring>{}</faultstring></s:Fault></s:Body></s:Envelope>",
        xml::escape(code(error))
    )
}
