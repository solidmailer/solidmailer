//! ActiveSync folder and membership operations reuse native mailbox storage.
use super::{
    eas_keys, eas_sync,
    eas_tags::{air, folder},
    folders,
    ids::{Id, Kind},
    journal::{self, Scope},
    wbxml::{Node, Tag, Writer},
};
use crate::{
    core::{self, App, CoreError},
    jmap, mailbox_store,
    model::User,
};
use anyhow::{Result, ensure};
use axum::body::Bytes;
use serde_json::json;
use sqlx::{Postgres, Transaction};
use uuid::Uuid;

fn invalid_key(error: &anyhow::Error) -> bool {
    error
        .downcast_ref::<super::soap::Fault>()
        .is_some_and(|fault| fault.0 == "ErrorInvalidSyncStateData")
}

pub(super) async fn folder(
    app: &App,
    user: &User,
    device: &str,
    command: &str,
    node: &Node,
) -> Result<Bytes> {
    let tag = match command {
        "FolderCreate" => folder::CREATE,
        "FolderUpdate" => folder::RENAME,
        _ => folder::REMOVE,
    };
    ensure!(node.tag == tag, core::invalid("unexpected ActiveSync root"));
    let mut out = Writer::new(4096);
    out.start(tag)?;
    let mut tx = app.pool.begin().await?;
    core::lock_owner(&mut tx, user.id).await?;
    let context = eas_keys::Context {
        owner: user.id,
        namespace: user.sync_id,
        collection: Uuid::nil(),
        scope: Scope::Hierarchy,
        device,
        filter: 0,
    };
    let result = async {
        let key = node.required(folder::KEY)?.text()?;
        let cursor = context.decode(&app.credential_key, &key)?;
        // Validate history bounds. Keep this cursor in the reply: unrelated
        // pending hierarchy changes must still be delivered by FolderSync.
        journal::page(
            &mut tx,
            user.id,
            Uuid::nil(),
            Scope::Hierarchy,
            Some(&cursor.encode()),
            1,
        )
        .await?;
        let current = if command == "FolderCreate" {
            None
        } else {
            Some(eas_sync::resolve(&mut tx, user.id, &node.required(folder::ID)?.text()?).await?)
        };
        if let Some(current) = &current {
            ensure!(
                current.id.kind == Kind::Folder && current.role.is_none(),
                CoreError::Forbidden
            );
        }
        let id = if command == "FolderDelete" {
            folders::remove_mail(&mut tx, user.id, current.as_ref().unwrap()).await?;
            None
        } else {
            if command == "FolderCreate" {
                ensure!(
                    node.required(folder::TYPE)?.number()? == 12,
                    core::invalid("unsupported folder class")
                );
            }
            let parent = node.required(folder::PARENT)?.text()?;
            let parent = if parent == "0" {
                folders::root(user.id)
            } else {
                eas_sync::resolve(&mut tx, user.id, &parent).await?
            };
            let path = parent.child_name(&node.required(folder::NAME)?.text()?)?;
            let source = if let Some(current) = current {
                mailbox_store::rename(&mut tx, user.id, current.source, &path).await?;
                current.source
            } else {
                mailbox_store::create(&mut tx, user.id, &path).await?.0
            };
            Some(Id::for_source(&mut tx, user.id, Kind::Folder, source).await?)
        };
        Ok::<_, anyhow::Error>((id, cursor))
    }
    .await;
    match result {
        Ok((id, cursor)) => {
            out.number(folder::STATUS, 1)?;
            out.text(folder::KEY, &context.encode(&app.credential_key, &cursor)?)?;
            if command == "FolderCreate" {
                out.text(folder::ID, &id.unwrap().encode(user.id))?;
            }
            let seq: i64 = sqlx::query_scalar("SELECT change_seq FROM users WHERE id=$1")
                .bind(user.id)
                .fetch_one(&mut *tx)
                .await?;
            tx.commit().await?;
            app.notify(user.id, seq, "Mailbox");
        }
        Err(error) => {
            tx.rollback().await?;
            let status = if invalid_key(&error) {
                9
            } else {
                match core::classify_error(&error) {
                    Some(CoreError::Conflict) => 2,
                    Some(CoreError::Forbidden) => 3,
                    Some(CoreError::NotFound) => {
                        if command == "FolderCreate" {
                            5
                        } else {
                            4
                        }
                    }
                    _ => 10,
                }
            };
            out.number(folder::STATUS, status)?;
        }
    }
    out.end()?;
    out.finish()
}

pub(super) async fn moves(app: &App, user: &User, node: &Node) -> Result<Bytes> {
    ensure!(
        node.tag == Tag(5, 5),
        core::invalid("unexpected ActiveSync root")
    );
    let moves = node.children().collect::<Vec<_>>();
    ensure!(
        !moves.is_empty() && moves.len() <= 512,
        core::invalid("ActiveSync move limit exceeded")
    );
    let mut out = Writer::new(1024 * 1024);
    out.start(Tag(5, 5))?;
    for movement in moves {
        ensure!(
            movement.tag == Tag(5, 6),
            core::invalid("unexpected ActiveSync Move element")
        );
        let value = movement.required(Tag(5, 7))?.text()?;
        let mut tx = app.pool.begin().await?;
        core::lock_owner(&mut tx, user.id).await?;
        let result = move_one(app, &mut tx, user.id, &value, movement).await;
        out.start(Tag(5, 10))?;
        out.text(Tag(5, 7), &value)?;
        match result {
            Ok(id) => {
                out.number(Tag(5, 11), 3)?;
                out.text(Tag(5, 12), &id.encode(user.id))?;
                let seq: i64 = sqlx::query_scalar("SELECT change_seq FROM users WHERE id=$1")
                    .bind(user.id)
                    .fetch_one(&mut *tx)
                    .await?;
                tx.commit().await?;
                app.notify(user.id, seq, "Email");
            }
            Err(error) => {
                tx.rollback().await?;
                out.number(
                    Tag(5, 11),
                    error
                        .downcast_ref::<MoveFailure>()
                        .map_or(5, |error| error.0),
                )?;
            }
        }
        out.end()?;
    }
    out.end()?;
    out.finish()
}
#[derive(Debug, thiserror::Error)]
#[error("ActiveSync move failed")]
struct MoveFailure(u8);

async fn move_one(
    app: &App,
    tx: &mut Transaction<'_, Postgres>,
    owner: Uuid,
    value: &str,
    node: &Node,
) -> Result<Id> {
    let from = eas_sync::resolve(tx, owner, &node.required(Tag(5, 8))?.text()?)
        .await
        .map_err(|_| MoveFailure(1))?;
    let to = eas_sync::resolve(tx, owner, &node.required(Tag(5, 9))?.text()?)
        .await
        .map_err(|_| MoveFailure(2))?;
    ensure!(from.id.kind == Kind::Folder, MoveFailure(1));
    ensure!(to.id.kind == Kind::Folder, MoveFailure(2));
    ensure!(from.source != to.source, MoveFailure(4));
    let id = Id::parse(owner, value).map_err(|_| MoveFailure(1))?;
    ensure!(id.kind == Kind::Message, MoveFailure(1));
    let source = id.source(tx, owner).await.map_err(|_| MoveFailure(1))?;
    let mut boxes = jmap::interop::project(
        app,
        tx,
        owner,
        source,
        &json!({"properties":["mailboxIds"]}),
    )
    .await?
    .ok_or(MoveFailure(1))?["mailboxIds"]
        .clone();
    let boxes = boxes.as_object_mut().ok_or(MoveFailure(1))?;
    ensure!(
        boxes.remove(&from.source.to_string()).is_some(),
        MoveFailure(1)
    );
    boxes.insert(to.source.to_string(), json!(true));
    jmap::interop::labels(app, tx, owner, source, &json!({"mailboxIds":boxes})).await?;
    Ok(id)
}

pub(super) async fn estimate(app: &App, user: &User, device: &str, node: &Node) -> Result<Bytes> {
    ensure!(
        node.tag == Tag(6, 5),
        core::invalid("unexpected ActiveSync root")
    );
    let collections = node.required(Tag(6, 7))?.children().collect::<Vec<_>>();
    ensure!(
        !collections.is_empty() && collections.len() <= 16,
        core::invalid("ActiveSync collection limit exceeded")
    );
    let mut tx = app.pool.begin().await?;
    sqlx::query("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ READ ONLY")
        .execute(&mut *tx)
        .await?;
    let mut out = Writer::new(65536);
    out.start(Tag(6, 5))?;
    for node in collections {
        ensure!(
            node.tag == Tag(6, 8),
            core::invalid("unexpected ActiveSync collection")
        );
        let value = node.required(Tag(6, 10))?.text()?;
        let result = async {
            let folder = eas_sync::resolve(&mut tx, user.id, &value).await?;
            ensure!(
                folder.id.kind == Kind::Folder,
                core::invalid("unsupported estimate class")
            );
            let filter = node
                .child(air::OPTIONS)
                .and_then(|node| node.child(air::FILTER))
                .map(Node::number)
                .transpose()?
                .unwrap_or(0);
            ensure!(filter == 0, core::invalid("unsupported estimate filter"));
            let cursor = (eas_keys::Context {
                owner: user.id,
                namespace: user.sync_id,
                collection: folder.source,
                scope: Scope::Mail,
                device,
                filter: 0,
            })
            .decode(&app.credential_key, &node.required(air::KEY)?.text()?)?;
            journal::estimate_mail(&mut tx, &cursor).await
        }
        .await;
        out.start(Tag(6, 13))?;
        out.number(
            Tag(6, 14),
            match &result {
                Ok(_) => 1,
                Err(error) if invalid_key(error) => 4,
                _ => 2,
            },
        )?;
        if let Ok(count) = result {
            out.start(Tag(6, 8))?;
            out.text(Tag(6, 10), &value)?;
            out.number(Tag(6, 12), count)?;
            out.end()?;
        }
        out.end()?;
    }
    out.end()?;
    let bytes = out.finish()?;
    tx.commit().await?;
    Ok(bytes)
}
