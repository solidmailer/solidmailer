use super::{
    ids::{Id, Kind, MessageView},
    soap::{self, Out, T, fail},
};
use crate::{
    core::{self, App},
    jmap,
    model::User,
    xml::Node,
};
use anyhow::{Result, ensure};
use base64::{Engine, engine::general_purpose::STANDARD};
use serde_json::{Value, json};
use sqlx::{Postgres, Transaction};
use uuid::Uuid;

pub(super) async fn source(
    tx: &mut Transaction<'_, Postgres>,
    owner: Uuid,
    node: &Node,
) -> Result<(MessageView, Uuid)> {
    ensure!(node.is(T, "ItemId"), fail("ErrorInvalidIdMalformed"));
    let value = soap::attr(node, "Id")?;
    let view = MessageView::parse(owner, value)?;
    let id = if let Some(view) = view {
        Id {
            kind: Kind::Message,
            public: view.public,
        }
    } else {
        Id::parse(owner, value)?
    };
    ensure!(id.kind == Kind::Message, fail("ErrorInvalidIdMalformed"));
    let source = id.source(tx, owner).await?;
    let exists: bool =
        sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM messages WHERE id=$1 AND owner_id=$2)")
            .bind(source)
            .bind(owner)
            .fetch_one(&mut **tx)
            .await?;
    ensure!(exists, fail("ErrorItemNotFound"));
    let boxes: Vec<Uuid> = sqlx::query_scalar("SELECT mailbox_id FROM mailbox_messages WHERE owner_id=$1 AND message_id=$2 ORDER BY mailbox_id")
        .bind(owner).bind(source).fetch_all(&mut **tx).await?;
    let view = if let Some(view) = view {
        ensure!(boxes.contains(&view.folder), fail("ErrorItemNotFound"));
        view
    } else {
        ensure!(boxes.len() == 1, fail("ErrorInvalidIdMalformed"));
        MessageView {
            public: id.public,
            folder: boxes[0],
        }
    };
    Ok((view, source))
}
pub(super) async fn sequence(
    tx: &mut Transaction<'_, Postgres>,
    owner: Uuid,
    id: Uuid,
) -> Result<i64> {
    Ok(
        sqlx::query_scalar("SELECT change_seq FROM messages WHERE owner_id=$1 AND id=$2")
            .bind(owner)
            .bind(id)
            .fetch_optional(&mut **tx)
            .await?
            .ok_or_else(|| fail("ErrorItemNotFound"))?,
    )
}
pub(super) async fn check(
    tx: &mut Transaction<'_, Postgres>,
    owner: Uuid,
    id: Uuid,
    node: &Node,
    required: bool,
) -> Result<()> {
    if let Some(key) = node.attr("ChangeKey") {
        ensure!(
            key == super::ids::change_key(
                crate::db::sync_identity(tx, owner).await?,
                sequence(tx, owner, id).await?
            ),
            fail("ErrorIrresolvableConflict")
        );
    } else {
        ensure!(!required, fail("ErrorChangeKeyRequired"));
    }
    Ok(())
}
pub(super) fn id_only(shape: Option<&Node>) -> bool {
    shape
        .and_then(|node| node.child(T, "BaseShape"))
        .is_some_and(|node| node.text() == "IdOnly")
}
fn requested(shape: Option<&Node>, field: &str, default: bool) -> bool {
    if !id_only(shape) && default {
        return true;
    }
    shape
        .and_then(|node| node.child(T, "AdditionalProperties"))
        .is_some_and(|node| {
            node.children()
                .any(|node| node.is(T, "FieldURI") && node.attr("FieldURI") == Some(field))
        })
}
fn addresses(out: &mut Out, name: &str, values: &Value, single: bool) -> Result<()> {
    let Some(values) = values.as_array() else {
        return Ok(());
    };
    if values.is_empty() {
        return Ok(());
    }
    out.raw(&format!("<t:{name}>"))?;
    for value in values.iter().take(if single { 1 } else { 1000 }) {
        out.raw("<t:Mailbox>")?;
        if let Some(name) = value["name"].as_str() {
            out.element("t:Name", name)?;
        }
        out.element(
            "t:EmailAddress",
            value["email"].as_str().unwrap_or_default(),
        )?;
        out.element("t:RoutingType", "SMTP")?;
        out.raw("</t:Mailbox>")?;
    }
    out.raw(&format!("</t:{name}>"))
}
pub(super) async fn render(
    app: &App,
    tx: &mut Transaction<'_, Postgres>,
    owner: Uuid,
    source: Uuid,
    shape: Option<&Node>,
    summary: bool,
    out: &mut Out,
) -> Result<()> {
    let folder: Uuid = sqlx::query_scalar("SELECT mailbox_id FROM mailbox_messages WHERE owner_id=$1 AND message_id=$2 ORDER BY mailbox_id LIMIT 1")
        .bind(owner).bind(source).fetch_optional(&mut **tx).await?.ok_or_else(|| fail("ErrorItemNotFound"))?;
    render_at(app, tx, owner, source, folder, shape, summary, out).await
}
pub(super) async fn render_at(
    app: &App,
    tx: &mut Transaction<'_, Postgres>,
    owner: Uuid,
    source: Uuid,
    folder: Uuid,
    shape: Option<&Node>,
    summary: bool,
    out: &mut Out,
) -> Result<()> {
    let exists: bool = sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM mailbox_messages WHERE owner_id=$1 AND mailbox_id=$2 AND message_id=$3)")
        .bind(owner).bind(folder).bind(source).fetch_one(&mut **tx).await?;
    ensure!(exists, fail("ErrorItemNotFound"));
    let id = Id::for_source(tx, owner, Kind::Message, source).await?;
    let view = MessageView {
        public: id.public,
        folder,
    };
    let seq = sequence(tx, owner, source).await?;
    let only = id_only(shape);
    out.raw(&format!(
        "<t:Message><t:ItemId Id=\"{}\" ChangeKey=\"{}\"/>",
        view.encode(owner),
        super::ids::change_key(crate::db::sync_identity(tx, owner).await?, seq)
    ))?;
    if only
        && shape
            .and_then(|node| node.child(T, "AdditionalProperties"))
            .is_none()
    {
        return out.raw("</t:Message>");
    }
    let mime = requested(shape, "item:MimeContent", false);
    let body = requested(shape, "item:Body", !summary);
    let mut props = vec![
        "id",
        "blobId",
        "mailboxIds",
        "keywords",
        "size",
        "receivedAt",
        "subject",
        "from",
        "sender",
        "replyTo",
        "to",
        "cc",
        "bcc",
        "messageId",
        "sentAt",
        "hasAttachment",
        "preview",
    ];
    if body {
        props.extend(["textBody", "htmlBody", "bodyValues"]);
    }
    if requested(shape, "item:Attachments", false) {
        props.push("attachments");
    }
    let value = jmap::interop::project(
        app,
        tx,
        owner,
        source,
        &json!({"properties":props,"fetchAllBodyValues":body}),
    )
    .await?
    .ok_or_else(|| fail("ErrorItemNotFound"))?;
    if mime {
        let raw:Vec<u8>=sqlx::query_scalar("SELECT b.raw FROM messages m JOIN blobs b ON b.id=m.blob_id WHERE m.owner_id=$1 AND m.id=$2").bind(owner).bind(source).fetch_one(&mut **tx).await?;
        ensure!(
            raw.len().div_ceil(3) * 4 <= out.remaining(),
            fail("ErrorResponseTooLarge")
        );
        out.raw("<t:MimeContent CharacterSet=\"UTF-8\">")?;
        // Encode fixed chunks divisible by three, keeping memory bounded.
        for chunk in raw.chunks(12288) {
            out.raw(&STANDARD.encode(chunk))?;
        }
        out.raw("</t:MimeContent>")?;
    }
    if requested(shape, "item:ParentFolderId", true) {
        let parent = Id::for_source(tx, owner, Kind::Folder, folder).await?;
        out.raw(&format!(
            "<t:ParentFolderId Id=\"{}\"/>",
            parent.encode(owner)
        ))?;
    }
    for (field, name, property) in [
        ("item:ItemClass", "t:ItemClass", ""),
        ("item:Subject", "t:Subject", "subject"),
        ("item:DateTimeReceived", "t:DateTimeReceived", "receivedAt"),
        ("item:Size", "t:Size", "size"),
        ("item:DateTimeSent", "t:DateTimeSent", "sentAt"),
        ("item:HasAttachments", "t:HasAttachments", "hasAttachment"),
        (
            "message:InternetMessageId",
            "t:InternetMessageId",
            "messageId",
        ),
        ("item:Preview", "t:Preview", "preview"),
    ] {
        if requested(shape, field, field != "item:Preview") {
            let data = &value[property];
            if property.is_empty() {
                out.element(name, "IPM.Note")?;
            } else if property == "messageId" {
                if let Some(value) = data
                    .as_array()
                    .and_then(|values| values.first())
                    .and_then(Value::as_str)
                {
                    out.element(name, &format!("<{value}>"))?;
                }
            } else if !data.is_null() {
                out.element(
                    name,
                    &data
                        .as_str()
                        .map(str::to_string)
                        .unwrap_or_else(|| data.to_string()),
                )?;
            }
        }
    }
    if body {
        let preference = shape
            .and_then(|node| node.child(T, "BodyType"))
            .map(Node::text)
            .unwrap_or_else(|| "Best".into());
        let html = preference != "Text"
            && value["htmlBody"]
                .as_array()
                .is_some_and(|values| !values.is_empty());
        let parts = value[if html { "htmlBody" } else { "textBody" }].as_array();
        out.raw(if html {
            "<t:Body BodyType=\"HTML\">"
        } else {
            "<t:Body BodyType=\"Text\">"
        })?;
        if let Some(parts) = parts {
            for part in parts {
                if let Some(id) = part["partId"].as_str() {
                    if let Some(text) = value["bodyValues"][id]["value"].as_str() {
                        out.text(text)?;
                    }
                }
            }
        }
        out.raw("</t:Body>")?;
    }
    for (field, name, property, single) in [
        ("message:Sender", "Sender", "sender", true),
        ("message:ToRecipients", "ToRecipients", "to", false),
        ("message:CcRecipients", "CcRecipients", "cc", false),
        ("message:BccRecipients", "BccRecipients", "bcc", false),
        ("message:From", "From", "from", true),
        ("message:ReplyTo", "ReplyTo", "replyTo", false),
    ] {
        if requested(shape, field, true) {
            let values = if property == "sender" && value[property].is_null() {
                &value["from"]
            } else {
                &value[property]
            };
            addresses(out, name, values, single)?;
        }
    }
    for (field, name, keyword, inverted) in [
        ("message:IsRead", "t:IsRead", "$seen", false),
        (
            "message:IsResponseRequested",
            "t:IsResponseRequested",
            "",
            false,
        ),
        ("item:IsDraft", "t:IsDraft", "$draft", false),
        ("item:IsSubmitted", "t:IsSubmitted", "$draft", true),
    ] {
        if requested(shape, field, true) {
            out.element(
                name,
                if (value["keywords"][keyword] == true) ^ inverted {
                    "true"
                } else {
                    "false"
                },
            )?;
        }
    }
    if requested(shape, "item:Flag", true) {
        out.raw("<t:Flag>")?;
        out.element(
            "t:FlagStatus",
            if value["keywords"]["$flagged"] == true {
                "Flagged"
            } else if value["keywords"]["$completed"] == true {
                "Complete"
            } else {
                "NotFlagged"
            },
        )?;
        if value["keywords"]["$flagged"] == true || value["keywords"]["$completed"] == true {
            super::flags::ews(tx, owner, source, out).await?;
        }
        out.raw("</t:Flag>")?;
    }
    if requested(shape, "item:Attachments", false) {
        if let Some(attachments) = value["attachments"].as_array() {
            out.raw("<t:Attachments>")?;
            for part in attachments {
                let blob = part["blobId"]
                    .as_str()
                    .ok_or_else(|| fail("ErrorInvalidAttachmentId"))?;
                out.raw("<t:FileAttachment><t:AttachmentId Id=\"")?;
                out.text(&attachment_id(owner, id, blob))?;
                out.raw("\"/>")?;
                out.element("t:Name", part["name"].as_str().unwrap_or("attachment"))?;
                out.element(
                    "t:ContentType",
                    part["type"].as_str().unwrap_or("application/octet-stream"),
                )?;
                out.element("t:Size", &part["size"].to_string())?;
                if let Some(cid) = part["cid"].as_str() {
                    out.element("t:ContentId", cid)?;
                }
                out.element(
                    "t:IsInline",
                    if part["disposition"] == "inline" {
                        "true"
                    } else {
                        "false"
                    },
                )?;
                out.raw("</t:FileAttachment>")?;
            }
            out.raw("</t:Attachments>")?;
        }
    }
    out.raw("</t:Message>")
}
pub(super) fn attachment_id(owner: Uuid, item: Id, blob: &str) -> String {
    STANDARD.encode(format!("SMA1:{}:{blob}", item.encode(owner)))
}
pub(super) fn recipients(node: &Node) -> Result<Value> {
    let mut addresses = Vec::new();
    for mailbox in node.children() {
        ensure!(mailbox.is(T, "Mailbox"), fail("ErrorInvalidRecipients"));
        let email =
            crate::config::transport_email(&soap::required(mailbox, T, "EmailAddress")?.text())
                .map_err(core::invalid)?;
        if let Some(typ) = mailbox.child(T, "RoutingType") {
            ensure!(typ.text() == "SMTP", fail("ErrorInvalidRoutingType"));
        }
        addresses.push(json!({"email":email,"name":mailbox.child(T,"Name").map(Node::text)}));
        ensure!(addresses.len() <= 100, fail("ErrorRecipientLimitExceeded"));
    }
    Ok(json!(addresses))
}
pub(super) fn composition(user: &User, node: &Node) -> Result<Value> {
    ensure!(
        node.is(T, "Message"),
        fail("ErrorInvalidItemForOperationCreateItem")
    );
    let mut value = json!({"from":[{"email":user.email,"name":user.display_name}],"subject":""});
    for child in node.children() {
        ensure!(child.namespace == T, fail("ErrorInvalidRequest"));
        match child.name.as_str() {
            "Subject" => value["subject"] = child.text().into(),
            "Body" => {
                let typ = soap::attr(child, "BodyType")?;
                ensure!(
                    matches!(typ, "Text" | "HTML"),
                    fail("ErrorInvalidPropertySet")
                );
                value[if typ == "HTML" {
                    "htmlBody"
                } else {
                    "textBody"
                }] =
                    json!([{"partId":"body","type":if typ=="HTML"{"text/html"}else{"text/plain"}}]);
                value["bodyValues"] = json!({"body":{"value":child.text()}});
            }
            "ToRecipients" | "CcRecipients" | "BccRecipients" | "ReplyTo" | "From" | "Sender" => {
                let name = match child.name.as_str() {
                    "ToRecipients" => "to",
                    "CcRecipients" => "cc",
                    "BccRecipients" => "bcc",
                    "ReplyTo" => "replyTo",
                    "From" => "from",
                    _ => "sender",
                };
                value[name] = recipients(child)?;
            }
            "MimeContent" => {} // decoded separately; mixing typed MIME fields is rejected there
            "IsRead" | "IsDraft" | "IsResponseRequested" => {
                soap::boolean(&child.text())?;
            }
            "ItemClass" => ensure!(
                child.text() == "IPM.Note",
                fail("ErrorInvalidItemForOperationCreateItem")
            ),
            _ => return Err(fail("ErrorInvalidPropertySet")),
        }
    }
    Ok(value)
}
pub(super) async fn raw(
    app: &App,
    tx: &mut Transaction<'_, Postgres>,
    user: &User,
    node: &Node,
) -> Result<Vec<u8>> {
    ensure!(
        node.is(T, "Message"),
        fail("ErrorInvalidItemForOperationCreateItem")
    );
    if let Some(mime) = node.child(T, "MimeContent") {
        ensure!(
            node.children().all(|node| matches!(
                node.name.as_str(),
                "MimeContent" | "IsRead" | "IsDraft" | "ItemClass"
            )),
            fail("ErrorInvalidPropertySet")
        );
        let encoded = mime.text();
        let count = encoded
            .bytes()
            .filter(|byte| !byte.is_ascii_whitespace())
            .count();
        ensure!(
            count <= app.config.max_message_bytes.div_ceil(3) * 4,
            fail("ErrorMessageSizeExceeded")
        );
        let mut compact = Vec::with_capacity(count);
        compact.extend(encoded.bytes().filter(|byte| !byte.is_ascii_whitespace()));
        let bytes = STANDARD
            .decode(compact)
            .map_err(|_| fail("ErrorInvalidMimeContent"))?;
        ensure!(
            bytes.len() <= app.config.max_message_bytes,
            fail("ErrorMessageSizeExceeded")
        );
        return crate::mail::canonicalize(bytes).map_err(|_| fail("ErrorInvalidMimeContent"));
    }
    jmap::interop::compose(app, tx, user, &composition(user, node)?)
        .await
        .map_err(|error| {
            if error.downcast_ref::<jmap::types::Fault>().is_some() {
                fail("ErrorInvalidPropertySet")
            } else {
                error
            }
        })
}
