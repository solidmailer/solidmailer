//! Transform attachment nodes without flattening the untouched MIME tree.
use super::rop::Failure;
use anyhow::{Result, ensure};
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet};

pub(super) const EMPTY_BODY: &str = "smapi_empty";
pub(super) struct Changed {
    pub body: Value,
    /// Attachment numbers in the serialized MIME traversal order. Retarget
    /// open objects after saving without renumbering an already open table.
    pub order: Vec<u32>,
    pub empty_body: bool,
}

fn rewrite(
    node: &Value,
    originals: &BTreeMap<String, u32>,
    replacements: &BTreeMap<u32, Option<Value>>,
    order: &mut Vec<u32>,
    visited: &mut BTreeSet<u32>,
    depth: usize,
    count: &mut usize,
) -> Result<Option<Value>> {
    *count += 1;
    ensure!(depth <= 32 && *count <= 4096, Failure(0x80040305));
    ensure!(node.is_object(), Failure(0x8004011b));
    if let Some(number) = node
        .get("blobId")
        .and_then(Value::as_str)
        .and_then(|id| originals.get(id))
    {
        ensure!(visited.insert(*number), Failure(0x8004011b));
        let value = match replacements.get(number) {
            Some(None) => return Ok(None),
            Some(Some(value)) => value,
            None => node,
        };
        ensure!(
            value.is_object()
                && !value
                    .get("type")
                    .and_then(Value::as_str)
                    .is_some_and(|typ| typ.starts_with("multipart/")),
            Failure(0x8004011b)
        );
        order.push(*number);
        return Ok(Some(value.clone()));
    }
    let mut result = node.clone();
    if let Some(children) = node.get("subParts").filter(|value| !value.is_null()) {
        let children = children.as_array().ok_or(Failure(0x8004011b))?;
        let mut next = Vec::new();
        for child in children {
            if let Some(child) = rewrite(
                child,
                originals,
                replacements,
                order,
                visited,
                depth + 1,
                count,
            )? {
                next.push(child);
            }
        }
        if next.is_empty() {
            return Ok(None);
        }
        result["subParts"] = next.into();
    }
    Ok(Some(result))
}

pub(super) fn structure(
    root: &Value,
    originals: &BTreeMap<String, u32>,
    replacements: &BTreeMap<u32, Option<Value>>,
    added: &[(u32, Value)],
) -> Result<Changed> {
    let numbers = originals.values().copied().collect::<BTreeSet<_>>();
    ensure!(numbers.len() == originals.len(), Failure(0x8004011b));
    ensure!(
        replacements.keys().all(|number| numbers.contains(number)),
        Failure(0x8004010f)
    );
    let mut unique = numbers;
    for (number, value) in added {
        ensure!(unique.insert(*number), Failure(0x8004011b));
        ensure!(
            value.is_object()
                && !value
                    .get("type")
                    .and_then(Value::as_str)
                    .is_some_and(|typ| typ.starts_with("multipart/")),
            Failure(0x8004011b)
        );
    }
    let mut order = Vec::new();
    let mut visited = BTreeSet::new();
    let body = rewrite(
        root,
        originals,
        replacements,
        &mut order,
        &mut visited,
        0,
        &mut 0,
    )?;
    ensure!(visited.len() == originals.len(), Failure(0x80040109));
    let empty_body = body.is_none();
    let mut body = body.unwrap_or_else(|| json!({"type":"text/plain","partId":EMPTY_BODY}));
    if !added.is_empty() {
        if body["type"] != "multipart/mixed" || !body["subParts"].is_array() {
            body = json!({"type":"multipart/mixed","subParts":[body]});
        }
        let children = body["subParts"]
            .as_array_mut()
            .expect("constructed multipart");
        for (number, value) in added {
            children.push(value.clone());
            order.push(*number);
        }
    }
    Ok(Changed {
        body,
        order,
        empty_body,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn file_edits_keep_untouched_related_bodies_charsets_and_embedded_messages() {
        let html = json!({"type":"text/html","charset":"windows-1252","blobId":"body","header:X-Custom":" preserved"});
        let embedded = json!({"type":"message/rfc822","name":"forward.eml","blobId":"embedded","disposition":"attachment"});
        let root = json!({"type":"multipart/mixed","header:X-Container":" kept","subParts":[
            {"type":"multipart/related","subParts":[html,{"type":"image/png","blobId":"image","cid":"image@example.test","disposition":"inline"}]},
            {"type":"application/octet-stream","name":"old.bin","blobId":"binary","disposition":"attachment"}, embedded
        ]});
        let original = BTreeMap::from([
            ("image".into(), 7),
            ("binary".into(), 42),
            ("embedded".into(), 90),
        ]);
        let replacement = json!({"type":"application/octet-stream","name":"new café.bin","blobId":"new-data","disposition":"attachment"});
        let added = json!({"type":"application/pdf","name":"new.pdf","blobId":"added","disposition":"attachment"});
        let changed = structure(
            &root,
            &original,
            &BTreeMap::from([(7, None), (42, Some(replacement.clone()))]),
            &[(133, added.clone())],
        )
        .unwrap();
        assert_eq!(changed.order, [42, 90, 133]);
        assert!(!changed.empty_body);
        assert_eq!(changed.body["header:X-Container"], " kept");
        assert_eq!(
            changed.body["subParts"][0],
            json!({"type":"multipart/related","subParts":[html]})
        );
        assert_eq!(changed.body["subParts"][1], replacement);
        assert_eq!(changed.body["subParts"][2], embedded);
        assert_eq!(changed.body["subParts"][3], added);
        assert_eq!(
            root["subParts"][0]["subParts"].as_array().unwrap().len(),
            2,
            "planning mutated the original message"
        );
    }
    #[test]
    fn deleting_the_only_attachment_yields_a_valid_empty_body_and_stale_identity_is_rejected() {
        let root = json!({"type":"application/octet-stream","blobId":"one","name":"one.bin","disposition":"attachment"});
        let original = BTreeMap::from([("one".into(), 7)]);
        let changed = structure(&root, &original, &BTreeMap::from([(7, None)]), &[]).unwrap();
        assert_eq!(
            changed.body,
            json!({"type":"text/plain","partId":EMPTY_BODY})
        );
        assert!(changed.empty_body && changed.order.is_empty());
        let stale = BTreeMap::from([("changed-content".into(), 7)]);
        assert!(structure(&root, &stale, &BTreeMap::new(), &[]).is_err());
        assert!(structure(&root, &original, &BTreeMap::from([(8, None)]), &[]).is_err());
        assert!(structure(&root, &original, &BTreeMap::new(), &[(7, root.clone())]).is_err());
    }
}
