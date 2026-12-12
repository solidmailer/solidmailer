use super::{
    eas_keys,
    eas_tags::{air, base, mail},
    folders,
    ids::{Id, Kind},
    journal::{self, Scope},
    wbxml::{Node, Writer},
};
use crate::{
    core::{self, App, CoreError},
    jmap,
    model::User,
};
use anyhow::{Result, ensure};
use axum::body::Bytes;
use serde_json::{Value, json};
use sqlx::{Postgres, Transaction};
use uuid::Uuid;

pub(super) async fn execute(app: &App, user: &User, device: &str, node: &Node) -> Result<Bytes> {
    ensure!(
        node.tag == air::SYNC,
        core::invalid("unexpected ActiveSync root")
    );
    let collections = node
        .required(air::COLLECTIONS)?
        .children()
        .collect::<Vec<_>>();
    ensure!(
        !collections.is_empty() && collections.len() <= 16,
        core::invalid("ActiveSync collection limit exceeded")
    );
    let mut out = Writer::new(32 * 1024 * 1024);
    out.start(air::SYNC)?;
    out.start(air::COLLECTIONS)?;
    for collection in collections {
        ensure!(
            collection.tag == air::COLLECTION,
            core::invalid("unexpected ActiveSync collection")
        );
        let checkpoint = out.checkpoint();
        if let Err(error) = synchronize(app, user, device, collection, &mut out).await {
            out.rewind(checkpoint);
            out.start(air::COLLECTION)?;
            if let Some(id) = collection.child(air::COLLECTION_ID) {
                out.text(air::COLLECTION_ID, &id.text()?)?;
            }
            out.number(
                air::STATUS,
                if error
                    .downcast_ref::<super::soap::Fault>()
                    .is_some_and(|error| error.0 == "ErrorInvalidSyncStateData")
                {
                    3
                } else if matches!(core::classify_error(&error), Some(CoreError::NotFound)) {
                    8
                } else {
                    6
                },
            )?;
            out.end()?;
        }
    }
    out.end()?;
    out.end()?;
    out.finish()
}
pub(super) async fn resolve(
    tx: &mut Transaction<'_, Postgres>,
    owner: Uuid,
    value: &str,
) -> Result<folders::Folder> {
    let id = Id::parse(owner, value)?;
    ensure!(
        matches!(id.kind, Kind::Folder | Kind::DavFolder),
        CoreError::NotFound
    );
    let source = id.source(tx, owner).await?;
    folders::list(tx, owner)
        .await?
        .into_iter()
        .find(|folder| folder.source == source && folder.id.kind == id.kind)
        .ok_or_else(|| CoreError::NotFound.into())
}
fn flag(node: &Node) -> Result<bool> {
    let value = node.text()?;
    match value.as_ref() {
        "" | "1" => Ok(true),
        "0" => Ok(false),
        _ => Err(core::invalid("invalid ActiveSync boolean")),
    }
}
async fn synchronize(
    app: &App,
    user: &User,
    device: &str,
    node: &Node,
    out: &mut Writer,
) -> Result<()> {
    let folder_id = node.required(air::COLLECTION_ID)?.text()?;
    let key = node.required(air::KEY)?.text()?;
    let mut tx = app.pool.begin().await?;
    core::lock_owner(&mut tx, user.id).await?;
    let folder = resolve(&mut tx, user.id, &folder_id).await?;
    ensure!(
        folder.id.kind == Kind::Folder,
        core::invalid("ActiveSync class is not implemented yet")
    );
    if let Some(class) = node.child(air::CLASS) {
        ensure!(
            class.text()? == "Email",
            core::invalid("ActiveSync class mismatch")
        );
    }
    let options = node.child(air::OPTIONS);
    let filter = options
        .and_then(|node| node.child(air::FILTER))
        .map(Node::number)
        .transpose()?
        .unwrap_or(0);
    ensure!(
        filter == 0,
        core::invalid("this ActiveSync filter is not implemented yet")
    );
    let context = eas_keys::Context {
        owner: user.id,
        namespace: user.sync_id,
        collection: folder.source,
        scope: Scope::Mail,
        device,
        filter: filter as u8,
    };
    out.start(air::COLLECTION)?;
    out.text(air::COLLECTION_ID, &folder_id)?;
    if key == "0" {
        ensure!(
            node.child(air::COMMANDS).is_none(),
            core::invalid("initial Sync cannot contain mutations")
        );
        let cursor = journal::begin(&mut tx, user.id, folder.source, Scope::Mail).await?;
        out.text(air::KEY, &context.encode(&app.credential_key, &cursor)?)?;
        out.number(air::STATUS, 1)?;
        out.end()?;
        record(&mut tx, user.id, device, folder.source, &cursor).await?;
        tx.commit().await?;
        return Ok(());
    }
    let cursor = context.decode(&app.credential_key, &key)?;
    journal::page(
        &mut tx,
        user.id,
        folder.source,
        Scope::Mail,
        Some(&cursor.encode()),
        1,
    )
    .await?;
    let mut responses = Vec::new();
    if let Some(commands) = node.child(air::COMMANDS) {
        let commands = commands.children().collect::<Vec<_>>();
        ensure!(
            commands.len() <= 512,
            core::invalid("ActiveSync command limit exceeded")
        );
        for command in commands {
            use sqlx::Acquire;
            let mut item = tx.begin().await?;
            let id = command.required(air::SERVER_ID)?.text()?.into_owned();
            match mutate(app, &mut item, user.id, &folder, &id, command, node).await {
                Ok(()) => {
                    item.commit().await?;
                    responses.push((command.tag, id, 1));
                }
                Err(error) => {
                    item.rollback().await?;
                    responses.push((
                        command.tag,
                        id,
                        if matches!(core::classify_error(&error), Some(CoreError::NotFound)) {
                            8
                        } else {
                            6
                        },
                    ));
                }
            }
        }
    }
    let maximum = node
        .child(air::WINDOW)
        .map(Node::number)
        .transpose()?
        .unwrap_or(100)
        .clamp(1, 512) as usize;
    let mut cursor = cursor;
    let mut commands = Writer::new(24 * 1024 * 1024);
    commands.start(air::COMMANDS)?;
    let mut more = false;
    if node
        .child(air::GET_CHANGES)
        .map(flag)
        .transpose()?
        .unwrap_or(true)
    {
        // Advance only after an entire object fits the encoded response.
        for index in 0..maximum {
            let page = journal::page(
                &mut tx,
                user.id,
                folder.source,
                Scope::Mail,
                Some(&cursor.encode()),
                1,
            )
            .await?;
            let before = commands.checkpoint();
            let result=async {
                for delta in &page.changes {
                    let exists:bool=sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM messages m JOIN mailbox_messages mm ON mm.message_id=m.id WHERE m.owner_id=$1 AND m.id=$2 AND mm.mailbox_id=$3)").bind(user.id).bind(delta.source).bind(folder.source).fetch_one(&mut *tx).await?;
                    let operation=if !exists||delta.operation=="Delete"{air::DELETE}else if delta.operation=="Create"{air::ADD}else{air::CHANGE};
                    commands.start(operation)?;commands.text(air::SERVER_ID,&Id{kind:Kind::Message,public:delta.public}.encode(user.id))?;
                    if operation!=air::DELETE {commands.start(air::DATA)?;render(app,&mut tx,user.id,delta.source,options,&mut commands).await?;commands.end()?;}commands.end()?;
                }Ok::<_,anyhow::Error>(())
            }.await;
            if let Err(error) = result {
                commands.rewind(before);
                if index == 0 {
                    return Err(error);
                }
                more = true;
                break;
            }
            cursor = page.cursor;
            more = page.more;
            if !more {
                break;
            }
        }
    }
    commands.end()?;
    out.text(air::KEY, &context.encode(&app.credential_key, &cursor)?)?;
    out.number(air::STATUS, 1)?;
    if more {
        out.text(air::MORE, "")?;
    }
    if !responses.is_empty() {
        out.start(air::RESPONSES)?;
        for (tag, id, status) in responses {
            out.start(tag)?;
            out.text(air::SERVER_ID, &id)?;
            out.number(air::STATUS, status)?;
            out.end()?;
        }
        out.end()?;
    }
    let command_node = super::wbxml::decode(commands.finish()?, 24 * 1024 * 1024)?;
    out.node(&command_node)?;
    out.end()?;
    record(&mut tx, user.id, device, folder.source, &cursor).await?;
    let sequence: i64 = sqlx::query_scalar("SELECT change_seq FROM users WHERE id=$1")
        .bind(user.id)
        .fetch_one(&mut *tx)
        .await?;
    tx.commit().await?;
    if node.child(air::COMMANDS).is_some() {
        app.notify(user.id, sequence, "Email");
    }
    Ok(())
}
async fn record(
    tx: &mut Transaction<'_, Postgres>,
    owner: Uuid,
    device: &str,
    collection: Uuid,
    cursor: &journal::Cursor,
) -> Result<()> {
    let exists:bool=sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM exchange_device_collections WHERE owner_id=$1 AND device_id=$2 AND collection_id=$3)").bind(owner).bind(device).bind(collection).fetch_one(&mut **tx).await?;
    if !exists {
        let count: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM exchange_device_collections WHERE owner_id=$1",
        )
        .bind(owner)
        .fetch_one(&mut **tx)
        .await?;
        ensure!(count < 32000, CoreError::Quota);
    }
    sqlx::query("INSERT INTO exchange_device_collections(owner_id,device_id,collection_id,change_seq,initial) VALUES($1,$2,$3,$4,$5) ON CONFLICT(owner_id,device_id,collection_id) DO UPDATE SET change_seq=EXCLUDED.change_seq,initial=EXCLUDED.initial,seen_at=now()").bind(owner).bind(device).bind(collection).bind(cursor.sequence()).bind(cursor.is_initial()).execute(&mut **tx).await?;
    Ok(())
}
async fn mutate(
    app: &App,
    tx: &mut Transaction<'_, Postgres>,
    owner: Uuid,
    folder: &folders::Folder,
    value: &str,
    node: &Node,
    collection: &Node,
) -> Result<()> {
    let id = Id::parse(owner, value)?;
    ensure!(id.kind == Kind::Message, CoreError::NotFound);
    let source = id.source(tx, owner).await?;
    let exists:bool=sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM messages m JOIN mailbox_messages mm ON mm.message_id=m.id WHERE m.owner_id=$1 AND m.id=$2 AND mm.mailbox_id=$3)").bind(owner).bind(source).bind(folder.source).fetch_one(&mut **tx).await?;
    ensure!(exists, CoreError::NotFound);
    if node.tag == air::DELETE {
        let moves = collection
            .child(air::DELETES_AS_MOVES)
            .map(flag)
            .transpose()?
            .unwrap_or(true);
        if moves && folder.role.as_deref() != Some("trash") {
            let trash = folders::list(tx, owner)
                .await?
                .into_iter()
                .find(|folder| folder.role.as_deref() == Some("trash"))
                .ok_or(CoreError::NotFound)?;
            let mut boxes = jmap::interop::project(
                app,
                tx,
                owner,
                source,
                &json!({"properties":["mailboxIds"]}),
            )
            .await?
            .ok_or(CoreError::NotFound)?["mailboxIds"]
                .clone();
            boxes
                .as_object_mut()
                .unwrap()
                .remove(&folder.source.to_string());
            boxes[trash.source.to_string()] = true.into();
            jmap::interop::labels(app, tx, owner, source, &json!({"mailboxIds":boxes})).await?;
        } else {
            core::unlink_tx(tx, owner, folder.source, &[source]).await?;
        }
        return Ok(());
    }
    ensure!(
        node.tag == air::CHANGE,
        core::invalid("unsupported ActiveSync mail mutation")
    );
    let data = node.required(air::DATA)?;
    let value = jmap::interop::project(app, tx, owner, source, &json!({"properties":["keywords"]}))
        .await?
        .ok_or(CoreError::NotFound)?;
    let mut keywords = value["keywords"].clone();
    for child in data.children() {
        if child.tag == mail::READ {
            if flag(child)? {
                keywords["$seen"] = true.into();
            } else {
                keywords.as_object_mut().unwrap().remove("$seen");
            }
        } else if child.tag == mail::FLAG {
            let previous = if keywords["$flagged"] == true {
                2
            } else if keywords["$completed"] == true {
                1
            } else {
                0
            };
            let status = super::flags::from_eas(tx, owner, source, child, previous).await?;
            for name in ["$flagged", "$completed"] {
                keywords.as_object_mut().unwrap().remove(name);
            }
            if status == 2 {
                keywords["$flagged"] = true.into();
            } else if status == 1 {
                keywords["$completed"] = true.into();
            }
        } else {
            return Err(core::invalid("unsupported ActiveSync mail property"));
        }
    }
    jmap::interop::labels(app, tx, owner, source, &json!({"keywords":keywords})).await
}
fn addresses(value: &Value) -> String {
    value
        .as_array()
        .map(|values| {
            values
                .iter()
                .filter_map(|value| {
                    value["email"].as_str().map(|email| {
                        let name = value["name"]
                            .as_str()
                            .unwrap_or("")
                            .chars()
                            .filter(|character| !character.is_control())
                            .collect::<String>()
                            .replace('\\', "\\\\")
                            .replace('"', "\\\"");
                        if name.is_empty() {
                            email.to_string()
                        } else {
                            format!("\"{name}\" <{email}>")
                        }
                    })
                })
                .collect::<Vec<_>>()
                .join(", ")
        })
        .unwrap_or_default()
}
pub(super) async fn render(
    app: &App,
    tx: &mut Transaction<'_, Postgres>,
    owner: Uuid,
    source: Uuid,
    options: Option<&Node>,
    out: &mut Writer,
) -> Result<()> {
    let preference = options.and_then(|node| node.child(base::PREFERENCE));
    let typ = preference
        .and_then(|node| node.child(base::TYPE))
        .map(Node::number)
        .transpose()?
        .unwrap_or(1);
    ensure!(
        matches!(typ, 1 | 2 | 4),
        core::invalid("unsupported ActiveSync body type")
    );
    let limit = (preference
        .and_then(|node| node.child(base::TRUNCATION))
        .map(Node::number)
        .transpose()?
        .unwrap_or(65536) as usize)
        .min(app.config.max_message_bytes);
    let all_or_none = preference
        .and_then(|node| node.child(base::ALL_OR_NONE))
        .map(flag)
        .transpose()?
        .unwrap_or(false);
    let value=jmap::interop::project(app,tx,owner,source,&json!({"properties":["blobId","subject","from","to","cc","replyTo","receivedAt","size","keywords","preview","attachments","textBody","htmlBody","bodyValues"],"fetchAllBodyValues":true,"maxBodyValueBytes":limit.max(1)})).await?.ok_or(CoreError::NotFound)?;
    out.text(mail::CLASS, "IPM.Note")?;
    out.text(mail::SUBJECT, value["subject"].as_str().unwrap_or_default())?;
    out.number(mail::IMPORTANCE, 1)?;
    out.text(
        mail::RECEIVED,
        value["receivedAt"].as_str().unwrap_or_default(),
    )?;
    for (tag, property) in [
        (mail::FROM, "from"),
        (mail::TO, "to"),
        (mail::CC, "cc"),
        (mail::REPLY_TO, "replyTo"),
    ] {
        out.text(tag, &addresses(&value[property]))?;
    }
    out.number(mail::READ, u8::from(value["keywords"]["$seen"] == true))?;
    super::flags::eas(
        tx,
        owner,
        source,
        if value["keywords"]["$flagged"] == true {
            2
        } else if value["keywords"]["$completed"] == true {
            1
        } else {
            0
        },
        out,
    )
    .await?;
    if let Some(attachments) = value["attachments"]
        .as_array()
        .filter(|values| !values.is_empty())
    {
        out.start(base::ATTACHMENTS)?;
        let public = Id::for_source(tx, owner, Kind::Message, source).await?;
        for part in attachments {
            out.start(base::ATTACHMENT)?;
            out.text(base::NAME, part["name"].as_str().unwrap_or("attachment"))?;
            out.text(
                base::FILE,
                &super::items::attachment_id(
                    owner,
                    public,
                    part["blobId"].as_str().ok_or(CoreError::NotFound)?,
                ),
            )?;
            out.number(base::METHOD, 1)?;
            out.number(base::SIZE, part["size"].as_u64().unwrap_or(0))?;
            if let Some(cid) = part["cid"].as_str() {
                out.text(base::CONTENT_ID, cid)?;
            }
            out.number(base::INLINE, u8::from(part["disposition"] == "inline"))?;
            out.end()?;
        }
        out.end()?;
    }
    out.start(base::BODY)?;
    if typ == 4 {
        let raw:Vec<u8>=sqlx::query_scalar("SELECT b.raw FROM messages m JOIN blobs b ON b.id=m.blob_id WHERE m.owner_id=$1 AND m.id=$2").bind(owner).bind(source).fetch_one(&mut **tx).await?;
        out.number(base::TYPE, 4)?;
        out.number(base::SIZE, raw.len())?;
        out.number(base::TRUNCATED, u8::from(raw.len() > limit))?;
        let length = if all_or_none && raw.len() > limit {
            0
        } else {
            raw.len().min(limit)
        };
        out.opaque(base::DATA, &raw[..length])?;
    } else {
        let html = typ == 2
            && value["htmlBody"]
                .as_array()
                .is_some_and(|values| !values.is_empty());
        let part = value[if html { "htmlBody" } else { "textBody" }]
            .as_array()
            .and_then(|parts| parts.first());
        let body = part
            .and_then(|part| part["partId"].as_str())
            .and_then(|id| value["bodyValues"][id]["value"].as_str())
            .unwrap_or_default();
        let truncated = part
            .and_then(|part| part["partId"].as_str())
            .is_some_and(|id| value["bodyValues"][id]["isTruncated"] == true)
            || body.len() > limit;
        let mut end = body.len().min(limit);
        while !body.is_char_boundary(end) {
            end -= 1;
        }
        if all_or_none && truncated {
            end = 0;
        }
        let body = if typ == 2 && !html {
            format!("<pre>{}</pre>", crate::xml::escape(&body[..end]))
        } else {
            body[..end].to_string()
        };
        out.number(base::TYPE, typ)?;
        out.number(
            base::SIZE,
            part.and_then(|part| part["size"].as_u64())
                .unwrap_or(body.len() as u64),
        )?;
        out.number(base::TRUNCATED, u8::from(truncated))?;
        out.text(base::DATA, &body)?;
    }
    out.end()?;
    out.text(base::PREVIEW, value["preview"].as_str().unwrap_or_default())?;
    Ok(())
}
