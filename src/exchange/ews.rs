use super::{
    auth::Actor,
    folders,
    ids::{Id, Kind},
    items, send,
    soap::{self, M, Out, S, T, fail},
};
use crate::{
    core::{self, App},
    http::HttpState,
    jmap,
    model::User,
    xml::{self, Node},
};
use anyhow::{Result, ensure};
use axum::{
    body::Bytes,
    extract::State,
    http::{StatusCode, header},
    response::{IntoResponse, Response},
};
use sqlx::{Postgres, Transaction};
use std::collections::BTreeSet;
use uuid::Uuid;

pub(super) async fn handle(State(state): State<HttpState>, actor: Actor, body: Bytes) -> Response {
    let outcome = async {
        let _slot = state
            .app
            .transfer_slots
            .try_acquire()
            .map_err(|_| fail("ErrorServerBusy"))?;
        let bytes = body
            .len()
            .saturating_mul(3)
            .max(8 * 1024 * 1024)
            .min(state.app.memory_capacity);
        let xml_budget = body
            .len()
            .saturating_mul(2)
            .clamp(8 * 1024 * 1024, 64 * 1024 * 1024);
        let _memory = state
            .app
            .jmap_json_bytes
            .clone()
            .try_acquire_many_owned(u32::try_from(bytes).map_err(|_| fail("ErrorRequestTooBig"))?)
            .map_err(|_| fail("ErrorServerBusy"))?;
        let permit = state.app.cpu_permit()?;
        let node = tokio::task::spawn_blocking(move || {
            let _permit = permit;
            xml::parse_with_budget(&body, xml_budget)
        })
        .await?
        .map_err(|_| fail("ErrorInvalidRequest"))?;
        ensure!(node.is(S, "Envelope"), fail("ErrorInvalidRequest"));
        validate_scalars(&node, state.app.config.max_message_bytes)?;
        ensure!(
            node.children()
                .all(|node| node.is(S, "Header") || node.is(S, "Body"))
                && node.children().filter(|node| node.is(S, "Body")).count() == 1
                && node.children().filter(|node| node.is(S, "Header")).count() <= 1,
            fail("ErrorInvalidRequest")
        );
        if let Some(header) = node.child(S, "Header") {
            for entry in header.children() {
                ensure!(
                    !matches!(
                        entry.name.as_str(),
                        "ExchangeImpersonation"
                            | "SerializedSecurityContext"
                            | "ProxySecurityContext"
                    ),
                    fail("ErrorAccessDenied")
                );
                let understood = entry.namespace == T
                    && matches!(
                        entry.name.as_str(),
                        "RequestServerVersion"
                            | "TimeZoneContext"
                            | "MailboxCulture"
                            | "DateTimePrecision"
                    );
                ensure!(
                    understood
                        || !entry.attributes.iter().any(|attr| attr.namespace == S
                            && attr.name == "mustUnderstand"
                            && matches!(attr.value.as_str(), "true" | "1")),
                    fail("ErrorInvalidRequest")
                );
            }
        }
        let body = soap::required(&node, S, "Body")?;
        let mut children = body.children();
        let operation = children.next().ok_or_else(|| fail("ErrorInvalidRequest"))?;
        ensure!(
            children.next().is_none() && operation.namespace == M,
            fail("ErrorInvalidRequest")
        );
        let name = operation.name.as_str();
        ensure!(
            matches!(
                name,
                "GetFolder"
                    | "FindFolder"
                    | "CreateFolder"
                    | "UpdateFolder"
                    | "DeleteFolder"
                    | "MoveFolder"
                    | "GetItem"
                    | "FindItem"
                    | "CreateItem"
                    | "UpdateItem"
                    | "DeleteItem"
                    | "MoveItem"
                    | "CopyItem"
                    | "SendItem"
                    | "GetAttachment"
                    | "SyncFolderItems"
                    | "SyncFolderHierarchy"
            ),
            fail("ErrorInvalidRequest")
        );
        let maximum = state
            .app
            .config
            .max_message_bytes
            .saturating_mul(6)
            .saturating_add(1024 * 1024)
            .min(96 * 1024 * 1024);
        let mut output = Out::new(maximum);
        match dispatch(&state.app, &actor.user, operation, &mut output).await {
            Ok(()) => {}
            Err(error) => {
                output = Out::new(maximum);
                output.raw(&soap::error_message(name, &error))?;
            }
        }
        Ok::<_, anyhow::Error>(soap::envelope(name, &output.finish()))
    }
    .await;
    match outcome {
        Ok(body) => ([(header::CONTENT_TYPE, "text/xml; charset=utf-8")], body).into_response(),
        Err(error) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            [(header::CONTENT_TYPE, "text/xml; charset=utf-8")],
            soap::soap_fault(&error),
        )
            .into_response(),
    }
}
fn validate_scalars(node: &Node, maximum: usize) -> Result<()> {
    let limit = if node.namespace == T {
        match node.name.as_str() {
            "MimeContent" => Some(maximum.div_ceil(3) * 4 + 1024 * 1024),
            "Body" => Some(maximum),
            "Subject" => Some(256 * 1024),
            "EmailAddress" => Some(320),
            "DisplayName" | "Name" => Some(4096),
            "IsRead" | "IsDraft" | "IsResponseRequested" | "FlagStatus" | "ItemClass" => Some(128),
            _ => None,
        }
    } else if node.namespace == M
        && matches!(node.name.as_str(), "SyncState" | "MaxChangesReturned")
    {
        Some(128)
    } else {
        None
    };
    if let Some(limit) = limit {
        ensure!(
            node.children().next().is_none(),
            fail("ErrorInvalidRequest")
        );
        let mut length = 0usize;
        for content in &node.content {
            if let xml::Content::Text(text) = content {
                length = length.saturating_add(text.len());
                ensure!(length <= limit, fail("ErrorMessageSizeExceeded"));
            }
        }
    }
    for child in node.children() {
        validate_scalars(child, maximum)?;
    }
    Ok(())
}
fn one(node: &Node) -> Result<&Node> {
    let mut children = node.children();
    let value = children.next().ok_or_else(|| fail("ErrorInvalidRequest"))?;
    ensure!(children.next().is_none(), fail("ErrorInvalidRequest"));
    Ok(value)
}
fn success(out: &mut Out, name: &str) -> Result<()> {
    out.raw(&format!("<m:{name}ResponseMessage ResponseClass=\"Success\"><m:ResponseCode>NoError</m:ResponseCode>"))
}
fn end(out: &mut Out, name: &str) -> Result<()> {
    out.raw(&format!("</m:{name}ResponseMessage>"))
}
async fn snapshot(app: &App) -> Result<Transaction<'_, Postgres>> {
    let mut tx = app.pool.begin().await?;
    sqlx::query("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ")
        .execute(&mut *tx)
        .await?;
    Ok(tx)
}
async fn dispatch(app: &App, user: &User, op: &Node, out: &mut Out) -> Result<()> {
    let name = op.name.as_str();
    if matches!(name, "SyncFolderItems" | "SyncFolderHierarchy") {
        return super::synchronize::execute(app, user, op, out).await;
    }
    if matches!(name, "FindFolder" | "FindItem") {
        return find(app, user, op, out).await;
    }
    let field = match name {
        "GetFolder" | "DeleteFolder" | "MoveFolder" => "FolderIds",
        "CreateFolder" => "Folders",
        "UpdateFolder" => "FolderChanges",
        "CreateItem" => "Items",
        "UpdateItem" => "ItemChanges",
        "GetAttachment" => "AttachmentIds",
        _ => "ItemIds",
    };
    let inputs = soap::required(op, M, field)?.children().collect::<Vec<_>>();
    ensure!(
        !inputs.is_empty() && inputs.len() <= 64,
        fail("ErrorBatchProcessingStopped")
    );
    for (index, input) in inputs.iter().enumerate() {
        let mut item = Out::new(out.remaining().saturating_sub((inputs.len() - index) * 512));
        let mut tx = if matches!(name, "GetFolder" | "GetItem" | "GetAttachment") {
            snapshot(app).await?
        } else {
            app.pool.begin().await?
        };
        let result = single(app, &mut tx, user, op, input, &mut item).await;
        match result {
            Ok(notices) => {
                tx.commit().await?;
                out.raw(&item.finish())?;
                for (owner, seq) in notices {
                    app.notify(owner, seq, "Email");
                }
            }
            Err(error) => {
                tx.rollback().await?;
                out.raw(&soap::error_message(name, &error))?;
            }
        }
    }
    Ok(())
}
async fn single(
    app: &App,
    tx: &mut Transaction<'_, Postgres>,
    user: &User,
    op: &Node,
    input: &Node,
    out: &mut Out,
) -> Result<Vec<(Uuid, i64)>> {
    let owner = user.id;
    let name = op.name.as_str();
    let mut notices = Vec::new();
    success(out, name)?;
    match name {
        "GetFolder" => {
            let folder = folders::resolve(tx, owner, input).await?;
            let all = folders::list(tx, owner).await?;
            out.raw("<m:Folders>")?;
            folder.render(owner, &all, out, items::id_only(op.child(M, "FolderShape")))?;
            out.raw("</m:Folders>")?;
        }
        "GetItem" => {
            let (view, source) = items::source(tx, owner, input).await?;
            out.raw("<m:Items>")?;
            items::render_at(
                app,
                tx,
                owner,
                source,
                view.folder,
                op.child(M, "ItemShape"),
                false,
                out,
            )
            .await?;
            out.raw("</m:Items>")?;
        }
        "CreateFolder" | "UpdateFolder" | "MoveFolder" | "DeleteFolder" => {
            core::lock_owner(tx, owner).await?;
            folder_write(tx, owner, op, input, out).await?;
            let seq: i64 = sqlx::query_scalar("SELECT change_seq FROM users WHERE id=$1")
                .bind(owner)
                .fetch_one(&mut **tx)
                .await?;
            notices.push((owner, seq));
        }
        "CreateItem" => {
            let raw = items::raw(app, tx, user, input).await?;
            match op.attr("MessageDisposition").unwrap_or("SaveOnly") {
                "SaveOnly" => {
                    core::lock_owner(tx, owner).await?;
                    let folder = if let Some(parent) = op.child(M, "SavedItemFolderId") {
                        folders::resolve(tx, owner, one(parent)?).await?
                    } else {
                        folders::list(tx, owner)
                            .await?
                            .into_iter()
                            .find(|folder| folder.role.as_deref() == Some("drafts"))
                            .ok_or_else(|| fail("ErrorFolderNotFound"))?
                    };
                    ensure!(
                        folder.id.kind == Kind::Folder,
                        fail("ErrorInvalidFolderType")
                    );
                    let mut flags = vec!["\\Draft".into()];
                    if input
                        .child(T, "IsRead")
                        .map(|node| soap::boolean(&node.text()))
                        .transpose()?
                        .unwrap_or(true)
                    {
                        flags.push("\\Seen".into());
                    }
                    let source = jmap::interop::insert(
                        app,
                        tx,
                        owner,
                        raw,
                        &BTreeSet::from([folder.source]),
                        &flags,
                        None,
                    )
                    .await?;
                    out.raw("<m:Items>")?;
                    items::render(app, tx, owner, source, Some(&id_shape()), false, out).await?;
                    out.raw("</m:Items>")?;
                }
                "SendOnly" | "SendAndSaveCopy" => {
                    let parent = op.child(M, "SavedItemFolderId").map(one).transpose()?;
                    let save = (op.attr("MessageDisposition") == Some("SendAndSaveCopy"))
                        .then_some(parent);
                    notices.extend(send::message(app, tx, user, raw, None, save).await?);
                }
                _ => return Err(fail("ErrorInvalidRequest")),
            }
        }
        "SendItem" => {
            let (_, source) = items::source(tx, owner, input).await?;
            let raw:Vec<u8>=sqlx::query_scalar("SELECT b.raw FROM messages m JOIN blobs b ON b.id=m.blob_id WHERE m.owner_id=$1 AND m.id=$2").bind(owner).bind(source).fetch_one(&mut **tx).await?;
            let save = soap::boolean(op.attr("SaveItemToFolder").unwrap_or("true"))?
                .then_some(op.child(M, "SavedItemFolderId").map(one).transpose()?);
            notices.extend(send::message(app, tx, user, raw, Some(input), save).await?);
        }
        "DeleteItem" | "MoveItem" | "CopyItem" | "UpdateItem" => {
            core::lock_owner(tx, owner).await?;
            item_write(app, tx, user, op, input, out).await?;
        }
        "GetAttachment" => attachment(app, tx, owner, input, out).await?,
        _ => return Err(fail("ErrorInvalidRequest")),
    }
    if !matches!(name, "GetFolder" | "GetItem" | "GetAttachment") {
        let seq: i64 = sqlx::query_scalar("SELECT change_seq FROM users WHERE id=$1")
            .bind(owner)
            .fetch_one(&mut **tx)
            .await?;
        notices.push((owner, seq));
    }
    end(out, name)?;
    Ok(notices)
}
fn id_shape() -> Node {
    Node {
        namespace: M.into(),
        name: "ItemShape".into(),
        attributes: vec![],
        content: vec![xml::Content::Element(Node {
            namespace: T.into(),
            name: "BaseShape".into(),
            attributes: vec![],
            content: vec![xml::Content::Text("IdOnly".into())],
        })],
    }
}
async fn folder_write(
    tx: &mut Transaction<'_, Postgres>,
    owner: Uuid,
    op: &Node,
    input: &Node,
    out: &mut Out,
) -> Result<()> {
    let name = op.name.as_str();
    let source = if name == "CreateFolder" {
        ensure!(input.is(T, "Folder"), fail("ErrorInvalidFolderType"));
        ensure!(
            input.children().all(|node| node.is(T, "DisplayName")
                || (node.is(T, "FolderClass") && node.text() == "IPF.Note")),
            fail("ErrorInvalidPropertySet")
        );
        let parent =
            folders::resolve(tx, owner, one(soap::required(op, M, "ParentFolderId")?)?).await?;
        let path = parent.child_name(&soap::required(input, T, "DisplayName")?.text())?;
        crate::mailbox_store::create(tx, owner, &path).await?.0
    } else {
        let node = if name == "UpdateFolder" {
            soap::required(input, T, "FolderId")?
        } else {
            input
        };
        let folder = folders::resolve(tx, owner, node).await?;
        ensure!(
            folder.id.kind == Kind::Folder,
            fail("ErrorInvalidFolderType")
        );
        folder.check(node, name == "UpdateFolder")?;
        let source = folder.source;
        if name == "DeleteFolder" {
            ensure!(
                folder.role.is_none(),
                fail("ErrorDeleteDistinguishedFolder")
            );
            let trash = if op.attr("DeleteType") == Some("MoveToDeletedItems") {
                Some(
                    folders::list(tx, owner)
                        .await?
                        .into_iter()
                        .find(|folder| folder.role.as_deref() == Some("trash"))
                        .ok_or_else(|| fail("ErrorFolderNotFound"))?,
                )
            } else {
                ensure!(
                    op.attr("DeleteType") == Some("HardDelete"),
                    fail("ErrorInvalidRequest")
                );
                None
            };
            if let Some(trash) = trash {
                crate::mailbox_store::rename(
                    tx,
                    owner,
                    source,
                    &trash.child_name(folder.path.rsplit('/').next().unwrap())?,
                )
                .await?;
                return Ok(());
            }
            folders::remove_mail(tx, owner, &folder).await?;
            return Ok(());
        }
        let path = if name == "MoveFolder" {
            let parent =
                folders::resolve(tx, owner, one(soap::required(op, M, "ToFolderId")?)?).await?;
            parent.child_name(folder.path.rsplit('/').next().unwrap())?
        } else {
            let updates = soap::required(input, T, "Updates")?;
            let update = one(updates)?;
            ensure!(
                update.is(T, "SetFolderField")
                    && soap::required(update, T, "FieldURI")?.attr("FieldURI")
                        == Some("folder:DisplayName"),
                fail("ErrorInvalidPropertySet")
            );
            let new =
                soap::required(soap::required(update, T, "Folder")?, T, "DisplayName")?.text();
            let all = folders::list(tx, owner).await?;
            let parent = folder
                .path
                .rsplit_once('/')
                .and_then(|(path, _)| all.iter().find(|folder| folder.path == path))
                .cloned()
                .unwrap_or_else(|| folders::root(owner));
            parent.child_name(&new)?
        };
        crate::mailbox_store::rename(tx, owner, source, &path).await?;
        source
    };
    let all = folders::list(tx, owner).await?;
    let folder = all
        .iter()
        .find(|folder| folder.source == source)
        .ok_or_else(|| fail("ErrorFolderNotFound"))?;
    out.raw("<m:Folders>")?;
    folder.render(owner, &all, out, true)?;
    out.raw("</m:Folders>")
}
// Read projections include both MIME positions and owned blob identifiers.
// Reuse the blobs when composing, including the complete multipart tree, so
// editing headers does not flatten alternatives or transcode attachments.
pub(super) fn composition_part(part: &mut serde_json::Value) {
    let Some(part) = part.as_object_mut() else {
        return;
    };
    if part.get("blobId").is_some_and(|id| id.is_string()) {
        part.remove("partId");
    } else {
        part.remove("blobId");
        if part.get("partId").is_some_and(serde_json::Value::is_null) {
            part.remove("partId");
        }
        part.remove("charset");
        part.remove("size");
    }
    if let Some(children) = part
        .get_mut("subParts")
        .and_then(serde_json::Value::as_array_mut)
    {
        for child in children {
            composition_part(child);
        }
    }
}
async fn item_write(
    app: &App,
    tx: &mut Transaction<'_, Postgres>,
    user: &User,
    op: &Node,
    input: &Node,
    out: &mut Out,
) -> Result<()> {
    let owner = user.id;
    let name = op.name.as_str();
    let node = if name == "UpdateItem" {
        soap::required(input, T, "ItemId")?
    } else {
        input
    };
    let (id, source) = items::source(tx, owner, node).await?;
    items::check(
        tx,
        owner,
        source,
        node,
        name == "UpdateItem" && op.attr("ConflictResolution") != Some("AlwaysOverwrite"),
    )
    .await?;
    if name == "DeleteItem" && op.attr("DeleteType") != Some("MoveToDeletedItems") {
        ensure!(
            op.attr("DeleteType") == Some("HardDelete"),
            fail("ErrorInvalidRequest")
        );
        core::unlink_tx(tx, owner, id.folder, &[source]).await?;
        return Ok(());
    }
    let properties = [
        "mailboxIds",
        "keywords",
        "receivedAt",
        "threadId",
        "from",
        "sender",
        "replyTo",
        "to",
        "cc",
        "bcc",
        "messageId",
        "inReplyTo",
        "references",
        "subject",
        "sentAt",
        "bodyStructure",
        "attachments",
    ];
    let mut value = jmap::interop::project(
        app,
        tx,
        owner,
        source,
        &serde_json::json!({"properties":properties}),
    )
    .await?
    .ok_or_else(|| fail("ErrorItemNotFound"))?;
    let mut returned = source;
    let mut returned_folder = id.folder;
    if name == "UpdateItem" {
        ensure!(
            op.attr("MessageDisposition")
                .is_none_or(|value| value == "SaveOnly"),
            fail("ErrorInvalidRequest")
        );
        let updates = soap::required(input, T, "Updates")?
            .children()
            .collect::<Vec<_>>();
        ensure!(
            !updates.is_empty() && updates.len() <= 64,
            fail("ErrorInvalidRequest")
        );
        let mut content = false;
        for update in updates {
            ensure!(
                update.namespace == T
                    && matches!(update.name.as_str(), "SetItemField" | "DeleteItemField"),
                fail("ErrorInvalidPropertySet")
            );
            let field = soap::attr(soap::required(update, T, "FieldURI")?, "FieldURI")?;
            let delete = update.name == "DeleteItemField";
            let message = if delete {
                None
            } else {
                Some(soap::required(update, T, "Message")?)
            };
            match field {
                "message:IsRead" => {
                    let read = if let Some(message) = message {
                        soap::boolean(&soap::required(message, T, "IsRead")?.text())?
                    } else {
                        false
                    };
                    if read {
                        value["keywords"]["$seen"] = true.into();
                    } else {
                        value["keywords"].as_object_mut().unwrap().remove("$seen");
                    }
                }
                "item:Flag" => {
                    super::flags::from_ews(
                        tx,
                        owner,
                        source,
                        message.and_then(|message| message.child(T, "Flag")),
                    )
                    .await?;
                    let flagged = if let Some(message) = message {
                        let flag =
                            soap::required(soap::required(message, T, "Flag")?, T, "FlagStatus")?
                                .text();
                        ensure!(
                            matches!(flag.as_str(), "Flagged" | "Complete" | "NotFlagged"),
                            fail("ErrorInvalidPropertySet")
                        );
                        flag == "Flagged"
                    } else {
                        false
                    };
                    if flagged {
                        value["keywords"]["$flagged"] = true.into();
                    } else {
                        value["keywords"]
                            .as_object_mut()
                            .unwrap()
                            .remove("$flagged");
                    }
                    let complete = message
                        .and_then(|message| message.child(T, "Flag"))
                        .and_then(|flag| flag.child(T, "FlagStatus"))
                        .is_some_and(|flag| flag.text() == "Complete");
                    if complete {
                        value["keywords"]["$completed"] = true.into();
                    } else {
                        value["keywords"]
                            .as_object_mut()
                            .unwrap()
                            .remove("$completed");
                    }
                }
                "item:Subject"
                | "item:Body"
                | "message:ToRecipients"
                | "message:CcRecipients"
                | "message:BccRecipients"
                | "message:From"
                | "message:ReplyTo" => {
                    ensure!(
                        value["keywords"]["$draft"] == true,
                        fail("ErrorInvalidPropertySet")
                    );
                    content = true;
                    let property = match field {
                        "item:Subject" => "subject",
                        "item:Body" => "body",
                        "message:ToRecipients" => "to",
                        "message:CcRecipients" => "cc",
                        "message:BccRecipients" => "bcc",
                        "message:From" => "from",
                        _ => "replyTo",
                    };
                    if property == "body" {
                        value.as_object_mut().unwrap().remove("bodyStructure");
                    }
                    if let Some(message) = message {
                        let updated = items::composition(user, message)?;
                        if property == "body" {
                            value.as_object_mut().unwrap().remove("textBody");
                            value.as_object_mut().unwrap().remove("htmlBody");
                            for key in ["bodyValues", "textBody", "htmlBody"] {
                                if let Some(value_new) = updated.get(key) {
                                    value[key] = value_new.clone();
                                }
                            }
                        } else {
                            value[property] = updated[property].clone();
                        }
                    } else if property == "body" {
                        value.as_object_mut().unwrap().remove("textBody");
                        value.as_object_mut().unwrap().remove("htmlBody");
                        value["bodyValues"] = serde_json::json!({});
                    } else {
                        value[property] = if property == "subject" {
                            "".into()
                        } else {
                            serde_json::json!([])
                        };
                    }
                }
                _ => return Err(fail("ErrorInvalidPropertySet")),
            }
        }
        if content {
            let instance_ids: Vec<(Uuid, i64)> = sqlx::query_as("SELECT mailbox_id,mapi_id FROM mailbox_messages WHERE owner_id=$1 AND message_id=$2")
                .bind(owner).bind(source).fetch_all(&mut **tx).await?;
            let boxes = value["mailboxIds"]
                .as_object()
                .unwrap()
                .keys()
                .map(|value| Uuid::parse_str(value))
                .collect::<std::result::Result<BTreeSet<_>, _>>()?;
            let flags = keywords(&value["keywords"])?;
            let received = value["receivedAt"]
                .as_str()
                .and_then(|value| chrono::DateTime::parse_from_rfc3339(value).ok())
                .map(|value| value.with_timezone(&chrono::Utc));
            let thread = Uuid::parse_str(value["threadId"].as_str().unwrap())?;
            value.as_object_mut().unwrap().remove("threadId");
            if value.get("bodyStructure").is_some() {
                value.as_object_mut().unwrap().remove("attachments");
                composition_part(&mut value["bodyStructure"]);
            } else {
                for property in ["textBody", "htmlBody", "attachments"] {
                    if let Some(parts) = value[property].as_array_mut() {
                        for part in parts {
                            composition_part(part);
                        }
                    }
                }
            }
            let raw = jmap::interop::compose(app, tx, user, &value).await?;
            // MIME blobs are immutable for IMAP/JMAP. Replace the native Email
            // while retaining the Exchange object's public identity.
            jmap::interop::remove(tx, owner, source).await?;
            returned = jmap::interop::insert(app, tx, owner, raw, &boxes, &flags, received).await?;
            // MAPI sees a stable message instance, while IMAP gets a new UID
            // for the replacement immutable MIME. Old memberships are gone.
            for (mailbox, instance) in instance_ids {
                sqlx::query("UPDATE mailbox_messages SET mapi_id=$1 WHERE owner_id=$2 AND mailbox_id=$3 AND message_id=$4")
                    .bind(instance).bind(owner).bind(mailbox).bind(returned).execute(&mut **tx).await?;
            }
            let inserted_thread: Uuid =
                sqlx::query_scalar("SELECT thread_id FROM messages WHERE owner_id=$1 AND id=$2")
                    .bind(owner)
                    .bind(returned)
                    .fetch_one(&mut **tx)
                    .await?;
            let new_thread: Uuid = sqlx::query_scalar(
                "UPDATE messages SET thread_id=$1 WHERE owner_id=$2 AND id=$3 RETURNING $1::uuid",
            )
            .bind(thread)
            .bind(owner)
            .bind(returned)
            .fetch_one(&mut **tx)
            .await?;
            core::thread_changed(tx, owner, new_thread).await?;
            if inserted_thread != new_thread {
                core::thread_changed(tx, owner, inserted_thread).await?;
            }
            let seq = items::sequence(tx, owner, returned).await?;
            sqlx::query("INSERT INTO exchange_objects(owner_id,kind,source_id,public_id,change_seq) VALUES($1,'message',$2,$3,$4) ON CONFLICT(owner_id,kind,public_id) DO UPDATE SET source_id=EXCLUDED.source_id,deleted=false,change_seq=EXCLUDED.change_seq,modified_at=now()").bind(owner).bind(returned).bind(id.public).bind(seq).execute(&mut **tx).await?;
            sqlx::query("UPDATE exchange_events SET public_id=$1 WHERE owner_id=$2 AND kind='message' AND source_id=$3").bind(id.public).bind(owner).bind(returned).execute(&mut **tx).await?;
        } else {
            jmap::interop::labels(
                app,
                tx,
                owner,
                source,
                &serde_json::json!({"keywords":value["keywords"]}),
            )
            .await?;
        }
    } else {
        let folder = if name == "DeleteItem" {
            folders::list(tx, owner)
                .await?
                .into_iter()
                .find(|folder| folder.role.as_deref() == Some("trash"))
                .ok_or_else(|| fail("ErrorFolderNotFound"))?
        } else {
            folders::resolve(tx, owner, one(soap::required(op, M, "ToFolderId")?)?).await?
        };
        ensure!(
            folder.id.kind == Kind::Folder,
            fail("ErrorInvalidFolderType")
        );
        returned_folder = folder.source;
        if name == "CopyItem" {
            let raw:Vec<u8>=sqlx::query_scalar("SELECT b.raw FROM messages m JOIN blobs b ON b.id=m.blob_id WHERE m.owner_id=$1 AND m.id=$2").bind(owner).bind(source).fetch_one(&mut **tx).await?;
            let date = value["receivedAt"]
                .as_str()
                .and_then(|value| chrono::DateTime::parse_from_rfc3339(value).ok())
                .map(|value| value.with_timezone(&chrono::Utc));
            returned = jmap::interop::insert(
                app,
                tx,
                owner,
                raw,
                &BTreeSet::from([folder.source]),
                &keywords(&value["keywords"])?,
                date,
            )
            .await?;
        } else {
            let mut memberships = value["mailboxIds"].clone();
            let memberships = memberships
                .as_object_mut()
                .ok_or_else(|| fail("ErrorInvalidItemForOperation"))?;
            memberships.remove(&id.folder.to_string());
            memberships.insert(folder.source.to_string(), true.into());
            jmap::interop::labels(
                app,
                tx,
                owner,
                source,
                &serde_json::json!({"mailboxIds":memberships}),
            )
            .await?;
        }
    }
    if name != "DeleteItem" {
        out.raw("<m:Items>")?;
        items::render_at(
            app,
            tx,
            owner,
            returned,
            returned_folder,
            Some(&id_shape()),
            false,
            out,
        )
        .await?;
        out.raw("</m:Items>")?;
    }
    Ok(())
}
fn keywords(value: &serde_json::Value) -> Result<Vec<String>> {
    let values = value
        .as_object()
        .ok_or_else(|| fail("ErrorInvalidPropertySet"))?;
    let mut result = Vec::new();
    for key in values.keys() {
        result.push(
            match key.as_str() {
                "$seen" => "\\Seen",
                "$draft" => "\\Draft",
                "$flagged" => "\\Flagged",
                "$answered" => "\\Answered",
                value => value,
            }
            .to_string(),
        );
    }
    Ok(result)
}
async fn attachment(
    app: &App,
    tx: &mut Transaction<'_, Postgres>,
    owner: Uuid,
    input: &Node,
    out: &mut Out,
) -> Result<()> {
    use base64::{Engine, engine::general_purpose::STANDARD};
    ensure!(
        input.is(T, "AttachmentId"),
        fail("ErrorInvalidAttachmentId")
    );
    let encoded = soap::attr(input, "Id")?;
    ensure!(encoded.len() <= 1024, fail("ErrorInvalidAttachmentId"));
    let bytes = STANDARD
        .decode(encoded)
        .map_err(|_| fail("ErrorInvalidAttachmentId"))?;
    ensure!(
        STANDARD.encode(&bytes) == encoded,
        fail("ErrorInvalidAttachmentId")
    );
    let value = std::str::from_utf8(&bytes).map_err(|_| fail("ErrorInvalidAttachmentId"))?;
    let (item, blob) = value
        .strip_prefix("SMA1:")
        .and_then(|value| value.split_once(':'))
        .ok_or_else(|| fail("ErrorInvalidAttachmentId"))?;
    let id = Id::parse(owner, item)?;
    ensure!(id.kind == Kind::Message, fail("ErrorInvalidAttachmentId"));
    let source = id.source(tx, owner).await?;
    let root = jmap::types::BlobId::parse(blob).map_err(|_| fail("ErrorInvalidAttachmentId"))?;
    ensure!(!root.path.is_empty(), fail("ErrorInvalidAttachmentId"));
    let permitted: bool = sqlx::query_scalar(
        "SELECT EXISTS(SELECT 1 FROM messages WHERE owner_id=$1 AND id=$2 AND blob_id=$3)",
    )
    .bind(owner)
    .bind(source)
    .bind(root.root)
    .fetch_one(&mut **tx)
    .await?;
    ensure!(permitted, fail("ErrorInvalidAttachmentId"));
    let bytes = jmap::interop::attachment(app, tx, owner, blob).await?;
    out.raw("<m:Attachments><t:FileAttachment><t:AttachmentId Id=\"")?;
    out.text(encoded)?;
    out.raw("\"/><t:Content>")?;
    for chunk in bytes.chunks(12288) {
        out.raw(&STANDARD.encode(chunk))?;
    }
    out.raw("</t:Content></t:FileAttachment></m:Attachments>")
}
fn page(op: &Node, field: &str) -> Result<(usize, usize, bool)> {
    let Some(page) = op.child(M, field) else {
        return Ok((0, 100, false));
    };
    ensure!(
        page.attr("BasePoint")
            .is_none_or(|value| matches!(value, "Beginning" | "End")),
        fail("ErrorInvalidRequest")
    );
    let offset = page
        .attr("Offset")
        .unwrap_or("0")
        .parse::<usize>()
        .map_err(|_| fail("ErrorInvalidRequest"))?;
    let maximum = page
        .attr("MaxEntriesReturned")
        .unwrap_or("100")
        .parse::<usize>()
        .map_err(|_| fail("ErrorInvalidRequest"))?;
    ensure!(offset <= 100000 && maximum > 0, fail("ErrorInvalidRequest"));
    Ok((
        offset,
        maximum.min(100),
        page.attr("BasePoint") == Some("End"),
    ))
}
async fn find(app: &App, user: &User, op: &Node, out: &mut Out) -> Result<()> {
    let owner = user.id;
    let mut tx = snapshot(app).await?;
    let parents = soap::required(op, M, "ParentFolderIds")?
        .children()
        .collect::<Vec<_>>();
    ensure!(parents.len() == 1, fail("ErrorInvalidRequest"));
    let parent = folders::resolve(&mut tx, owner, parents[0]).await?;
    success(out, &op.name)?;
    if op.name == "FindFolder" {
        ensure!(
            op.child(M, "Restriction").is_none(),
            fail("ErrorUnsupportedPathForQuery")
        );
        let all = folders::list(&mut tx, owner).await?;
        let deep = op.attr("Traversal") == Some("Deep");
        ensure!(
            op.attr("Traversal")
                .is_none_or(|value| matches!(value, "Deep" | "Shallow")),
            fail("ErrorInvalidRequest")
        );
        let selected = all
            .iter()
            .filter(|folder| {
                folder.source != parent.source
                    && if parent.path.is_empty() {
                        deep || folder.id.kind == Kind::DavFolder || !folder.path.contains('/')
                    } else if parent.id.kind != Kind::Folder || folder.id.kind != Kind::Folder {
                        false
                    } else if deep {
                        folder.path.starts_with(&format!("{}/", parent.path))
                    } else {
                        folder
                            .path
                            .rsplit_once('/')
                            .is_some_and(|(path, _)| path == parent.path)
                    }
            })
            .collect::<Vec<_>>();
        let (offset, max, reverse) = page(op, "IndexedPageFolderView")?;
        let total = selected.len();
        let selected = if reverse {
            selected.into_iter().rev().collect::<Vec<_>>()
        } else {
            selected
        };
        out.raw(&format!("<m:RootFolder IndexedPagingOffset=\"{}\" TotalItemsInView=\"{total}\" IncludesLastItemInRange=\"{}\"><t:Folders>",offset.saturating_add(max).min(total),offset.saturating_add(max)>=total))?;
        for folder in selected.into_iter().skip(offset).take(max) {
            folder.render(owner, &all, out, items::id_only(op.child(M, "FolderShape")))?;
        }
        out.raw("</t:Folders></m:RootFolder>")?;
    } else {
        ensure!(
            parent.id.kind == Kind::Folder,
            fail("ErrorInvalidFolderType")
        );
        ensure!(
            op.attr("Traversal").is_none_or(|value| value == "Shallow"),
            fail("ErrorInvalidRequest")
        );
        let (offset, max, reverse) = page(op, "IndexedPageItemView")?;
        let mut count = item_query("SELECT count(*)", owner, parent.source, op)?;
        let total: i64 = count.build_query_scalar().fetch_one(&mut *tx).await?;
        ensure!(total <= 100000, fail("ErrorExceededFindCountLimit"));
        let (order, descending) = sort(op)?;
        let descending = descending ^ reverse;
        let mut sorted = item_query("SELECT m.id", owner, parent.source, op)?;
        sorted
            .push(" ORDER BY ")
            .push(order)
            .push(if descending { " DESC" } else { " ASC" })
            .push(",m.id ")
            .push(if descending { "DESC" } else { "ASC" })
            .push(" LIMIT ")
            .push_bind(max as i64)
            .push(" OFFSET ")
            .push_bind(offset as i64);
        let page: Vec<Uuid> = sorted.build_query_scalar().fetch_all(&mut *tx).await?;
        let total = total as usize;
        out.raw(&format!("<m:RootFolder IndexedPagingOffset=\"{}\" TotalItemsInView=\"{total}\" IncludesLastItemInRange=\"{}\"><t:Items>",offset.saturating_add(page.len()).min(total),offset.saturating_add(page.len())>=total))?;
        for id in page {
            items::render_at(
                app,
                &mut tx,
                owner,
                id,
                parent.source,
                op.child(M, "ItemShape"),
                true,
                out,
            )
            .await?;
        }
        out.raw("</t:Items></m:RootFolder>")?;
    }
    end(out, &op.name)?;
    tx.commit().await?;
    Ok(())
}
fn item_query(
    select: &str,
    owner: Uuid,
    mailbox: Uuid,
    op: &Node,
) -> Result<sqlx::QueryBuilder<Postgres>> {
    let mut query = sqlx::QueryBuilder::new(select);
    query
        .push(" FROM messages m JOIN mailbox_messages mm ON mm.message_id=m.id WHERE m.owner_id=")
        .push_bind(owner)
        .push(" AND mm.mailbox_id=")
        .push_bind(mailbox);
    if let Some(restriction) = op.child(M, "Restriction") {
        query.push(" AND ");
        restriction_sql(&mut query, one(restriction)?, 0, &mut 256)?;
    }
    Ok(query)
}
fn sort(op: &Node) -> Result<(&'static str, bool)> {
    let Some(sort) = op.child(M, "SortOrder") else {
        return Ok(("m.received_at", false));
    };
    let order = one(sort)?;
    ensure!(order.is(T, "FieldOrder"), fail("ErrorInvalidRequest"));
    ensure!(
        order
            .attr("Order")
            .is_none_or(|value| matches!(value, "Ascending" | "Descending")),
        fail("ErrorUnsupportedPathForSortGroup")
    );
    let column = match soap::attr(soap::required(order, T, "FieldURI")?, "FieldURI")? {
        "item:DateTimeReceived" => "m.received_at",
        "item:Subject" => "m.subject",
        "item:Size" => "m.size",
        _ => return Err(fail("ErrorUnsupportedPathForSortGroup")),
    };
    Ok((column, order.attr("Order") == Some("Descending")))
}
fn restriction_sql(
    query: &mut sqlx::QueryBuilder<Postgres>,
    node: &Node,
    depth: usize,
    budget: &mut usize,
) -> Result<()> {
    ensure!(
        depth < 16 && node.namespace == T && *budget > 0,
        fail("ErrorRestrictionTooComplex")
    );
    *budget -= 1;
    query.push("(");
    match node.name.as_str() {
        "And" | "Or" => {
            let children = node.children().collect::<Vec<_>>();
            ensure!(
                !children.is_empty() && children.len() <= 64,
                fail("ErrorRestrictionTooComplex")
            );
            for (index, child) in children.iter().enumerate() {
                if index > 0 {
                    query.push(if node.name == "And" { " AND " } else { " OR " });
                }
                restriction_sql(query, child, depth + 1, budget)?;
            }
        }
        "Not" => {
            query.push("NOT ");
            restriction_sql(query, one(node)?, depth + 1, budget)?;
        }
        "IsEqualTo" | "IsNotEqualTo" => {
            let field = soap::attr(soap::required(node, T, "FieldURI")?, "FieldURI")?;
            let constant = soap::attr(
                soap::required(
                    soap::required(node, T, "FieldURIOrConstant")?,
                    T,
                    "Constant",
                )?,
                "Value",
            )?;
            if field == "message:IsRead" {
                query.push(
                    if soap::boolean(constant)? ^ (node.name == "IsNotEqualTo") {
                        "'\\Seen'=ANY(mm.flags)"
                    } else {
                        "NOT ('\\Seen'=ANY(mm.flags))"
                    },
                );
            } else {
                let column = match field {
                    "item:Subject" => "m.subject",
                    "message:InternetMessageId" => "m.message_id",
                    _ => return Err(fail("ErrorUnsupportedPathForQuery")),
                };
                query
                    .push(column)
                    .push(if node.name == "IsNotEqualTo" {
                        "<>"
                    } else {
                        "="
                    })
                    .push_bind(constant.trim_matches(['<', '>']).to_string());
            }
        }
        "Contains" => {
            let field = soap::attr(soap::required(node, T, "FieldURI")?, "FieldURI")?;
            ensure!(
                field == "item:Subject",
                fail("ErrorUnsupportedPathForQuery")
            );
            let constant = soap::attr(soap::required(node, T, "Constant")?, "Value")?;
            ensure!(constant.len() <= 4096, fail("ErrorRestrictionTooComplex"));
            query
                .push("position(lower(")
                .push_bind(constant.to_string())
                .push(") in lower(m.subject))>0");
        }
        _ => return Err(fail("ErrorUnsupportedPathForQuery")),
    }
    query.push(")");
    Ok(())
}
