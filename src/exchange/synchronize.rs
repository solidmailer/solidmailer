use super::{
    folders,
    ids::{Id, Kind, MessageView},
    items,
    journal::{self, Scope},
    soap::{self, M, Out, T, fail},
};
use crate::{core::App, model::User, xml::Node};
use anyhow::{Result, ensure};
use std::collections::HashSet;
use uuid::Uuid;

pub(super) async fn execute(app: &App, user: &User, op: &Node, out: &mut Out) -> Result<()> {
    let owner = user.id;
    let hierarchy = op.name == "SyncFolderHierarchy";
    let mut tx = app.pool.begin().await?;
    sqlx::query("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ READ ONLY")
        .execute(&mut *tx)
        .await?;
    let folder = if let Some(node) = op.child(M, "SyncFolderId") {
        let mut children = node.children();
        let node = children.next().ok_or_else(|| fail("ErrorInvalidRequest"))?;
        ensure!(children.next().is_none(), fail("ErrorInvalidRequest"));
        folders::resolve(&mut tx, owner, node).await?
    } else {
        folders::root(owner)
    };
    let (scope, collection) = if hierarchy {
        ensure!(folder.id.kind == Kind::Root, fail("ErrorInvalidSyncFolder"));
        (Scope::Hierarchy, Uuid::nil())
    } else {
        ensure!(
            folder.id.kind == Kind::Folder,
            fail("ErrorInvalidSyncFolder")
        );
        (Scope::Mail, folder.source)
    };
    if let Some(scope) = op.child(M, "SyncScope") {
        ensure!(scope.text() == "NormalItems", fail("ErrorInvalidRequest"));
    }
    let maximum = op
        .child(M, "MaxChangesReturned")
        .map(Node::text)
        .map(|value| {
            value
                .parse::<usize>()
                .map_err(|_| fail("ErrorInvalidRequest"))
        })
        .transpose()?
        .unwrap_or(512)
        .min(512);
    let state = op.child(M, "SyncState").map(Node::text);
    let page = journal::page(&mut tx, owner, collection, scope, state.as_deref(), maximum).await?;
    let ignore = op
        .child(M, "Ignore")
        .map(|node| node.children().collect::<Vec<_>>())
        .unwrap_or_default();
    ensure!(ignore.len() <= 256, fail("ErrorInvalidRequest"));
    let ignored = ignore
        .into_iter()
        .map(|node| {
            ensure!(node.is(T, "ItemId"), fail("ErrorInvalidRequest"));
            if !hierarchy {
                if let Some(view) = MessageView::parse(owner, soap::attr(node, "Id")?)? {
                    ensure!(view.folder == collection, fail("ErrorInvalidIdMalformed"));
                    return Ok((Kind::Message as u8, view.public));
                }
            }
            Id::parse(owner, soap::attr(node, "Id")?).map(|id| (id.kind as u8, id.public))
        })
        .collect::<Result<HashSet<_>>>()?;
    let all = if hierarchy {
        folders::list(&mut tx, owner).await?
    } else {
        Vec::new()
    };
    out.raw(&format!(
        "<m:{}ResponseMessage ResponseClass=\"Success\"><m:ResponseCode>NoError</m:ResponseCode>",
        op.name
    ))?;
    out.element("m:SyncState", &page.cursor.encode())?;
    out.element(
        if hierarchy {
            "m:IncludesLastFolderInRange"
        } else {
            "m:IncludesLastItemInRange"
        },
        if page.more { "false" } else { "true" },
    )?;
    out.raw("<m:Changes>")?;
    for delta in page.changes {
        if ignored.contains(&(delta.kind as u8, delta.public)) {
            continue;
        }
        let mut operation = delta.operation;
        let exists = if hierarchy {
            all.iter()
                .any(|folder| folder.source == delta.source && folder.id.kind == delta.kind)
        } else {
            sqlx::query_scalar::<_,bool>("SELECT EXISTS(SELECT 1 FROM messages m JOIN mailbox_messages mm ON mm.message_id=m.id WHERE m.owner_id=$1 AND m.id=$2 AND mm.mailbox_id=$3)").bind(owner).bind(delta.source).bind(collection).fetch_one(&mut *tx).await?
        };
        if !exists {
            operation = "Delete";
        }
        out.raw(&format!("<t:{operation}>"))?;
        if operation == "Delete" {
            out.raw(&format!(
                "<t:{} Id=\"{}\"/>",
                if hierarchy { "FolderId" } else { "ItemId" },
                if hierarchy {
                    Id {
                        kind: delta.kind,
                        public: delta.public,
                    }
                    .encode(owner)
                } else {
                    MessageView {
                        public: delta.public,
                        folder: collection,
                    }
                    .encode(owner)
                }
            ))?;
        } else if hierarchy {
            let folder = all
                .iter()
                .find(|folder| folder.source == delta.source && folder.id.kind == delta.kind)
                .ok_or_else(|| fail("ErrorFolderNotFound"))?;
            folder.render(owner, &all, out, items::id_only(op.child(M, "FolderShape")))?;
        } else {
            items::render_at(
                app,
                &mut tx,
                owner,
                delta.source,
                collection,
                op.child(M, "ItemShape"),
                true,
                out,
            )
            .await?;
        }
        out.raw(&format!("</t:{operation}>"))?;
    }
    out.raw(&format!("</m:Changes></m:{}ResponseMessage>", op.name))?;
    tx.commit().await?;
    Ok(())
}
