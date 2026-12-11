use super::{
    props::{CAL, CARD},
    titlecase::SIMPLE_TITLECASE,
};
use crate::xml::Node;
use anyhow::{Result, bail, ensure};
use unicode_normalization::UnicodeNormalization;

#[derive(Clone, Copy)]
pub enum Collation {
    Ascii,
    Unicode,
    Octet,
}
impl Collation {
    pub fn parse(value: &str) -> Result<Self> {
        match value {
            "i;ascii-casemap" => Ok(Self::Ascii),
            "i;unicode-casemap" | "default" => Ok(Self::Unicode),
            "i;octet" => Ok(Self::Octet),
            _ => bail!("unsupported collation"),
        }
    }
    pub fn prepare(self, value: &str) -> String {
        match self {
            Self::Ascii => value.to_ascii_uppercase(),
            Self::Octet => value.to_string(),
            Self::Unicode => {
                // RFC 5051 uses UnicodeData simple titlecase, followed by NFKD. Full
                // uppercase or Unicode case-folding changes the algorithm's results.
                let title = value
                    .chars()
                    .map(|character| {
                        SIMPLE_TITLECASE
                            .binary_search_by_key(&(character as u32), |entry| entry.0)
                            .ok()
                            .and_then(|index| char::from_u32(SIMPLE_TITLECASE[index].1))
                            .unwrap_or(character)
                    })
                    .collect::<String>();
                title.nfkd().collect()
            }
        }
    }
}

pub struct TextMatch {
    collation: Collation,
    needle: String,
    kind: String,
    negate: bool,
}
impl TextMatch {
    pub fn parse(node: &Node) -> Result<Self> {
        ensure!(
            matches!(node.namespace.as_str(), CAL | CARD) && node.name == "text-match",
            "expected text-match"
        );
        let default = if node.namespace == CARD {
            "i;unicode-casemap"
        } else {
            "i;ascii-casemap"
        };
        let collation = Collation::parse(node.attr("collation").unwrap_or(default))?;
        let kind = node.attr("match-type").unwrap_or("contains");
        ensure!(
            matches!(kind, "contains" | "equals" | "starts-with" | "ends-with"),
            "unsupported text match type"
        );
        let negate = node.attr("negate-condition").unwrap_or("no");
        ensure!(
            matches!(negate, "yes" | "no"),
            "invalid text match negation"
        );
        let needle = node.text();
        ensure!(
            needle.len() <= 4096 && node.children().next().is_none(),
            "text match limit exceeded"
        );
        Ok(Self {
            collation,
            needle: collation.prepare(&needle),
            kind: kind.to_string(),
            negate: negate == "yes",
        })
    }
    pub fn matches(&self, value: &str) -> bool {
        let value = self.collation.prepare(value);
        let matches = match self.kind.as_str() {
            "equals" => value == self.needle,
            "starts-with" => value.starts_with(&self.needle),
            "ends-with" => value.ends_with(&self.needle),
            _ => value.contains(&self.needle),
        };
        matches != self.negate
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn unicode_comparator_uses_the_rfc_titlecase_then_decomposition_order() {
        assert_eq!(unicode_normalization::UNICODE_VERSION, (18, 0, 0));
        assert_eq!(
            Collation::Unicode.prepare("münchen"),
            Collation::Unicode.prepare("MU\u{308}NCHEN")
        );
        assert_eq!(Collation::Unicode.prepare("\u{1c4}"), "Dz\u{30c}");
        assert_eq!(
            Collation::Unicode.prepare("\u{1c4}"),
            Collation::Unicode.prepare("\u{1c6}")
        );
        assert_ne!(Collation::Ascii.prepare("é"), Collation::Ascii.prepare("É"));
        assert_ne!(Collation::Octet.prepare("a"), Collation::Octet.prepare("A"));
    }
    #[test]
    fn card_queries_default_to_unicode_and_obey_match_type_and_negation() {
        let node=crate::xml::parse(br#"<a:text-match xmlns:a="urn:ietf:params:xml:ns:carddav" match-type="starts-with">MUNCHEN</a:text-match>"#).unwrap();
        let query = TextMatch::parse(&node).unwrap();
        assert!(query.matches("munchen Office"));
        assert!(!query.matches("Old Munchen"));
        let node=crate::xml::parse(br#"<c:text-match xmlns:c="urn:ietf:params:xml:ns:caldav" negate-condition="yes">meeting</c:text-match>"#).unwrap();
        assert!(TextMatch::parse(&node).unwrap().matches("Appointment"));
        assert!(!TextMatch::parse(&node).unwrap().matches("Meeting tomorrow"));
    }
}
