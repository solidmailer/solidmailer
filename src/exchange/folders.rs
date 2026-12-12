use super::{
    ids::{Id, Kind},
    soap::{self, Out, T, fail},
};
use crate::{core, xml::Node};
use anyhow::{Result, ensure};
use sqlx::{Postgres, Transaction};
use uuid::Uuid;

#[derive(Clone)]
pub(super) struct Folder {
    pub id: Id,
    pub source: Uuid,
    pub path: String,
    pub role: Option<String>,
    pub total: i64,
    pub unread: i64,
    pub seq: i64,
    namespace: Uuid,
}
pub(super) fn root(owner: Uuid) -> Folder {
    Folder {
        id: Id {
            kind: Kind::Root,
            public: owner,
        },
        source: owner,
        path: String::new(),
        role: None,
        total: 0,
        unread: 0,
        seq: 0,
        namespace: owner,
    }
}
pub(super) async fn list(tx: &mut Transaction<'_, Postgres>, owner: Uuid) -> Result<Vec<Folder>> {
    let namespace = crate::db::sync_identity(tx, owner).await?;
    let rows:Vec<(Uuid,String,Option<String>,i64,i64,i64)>=sqlx::query_as("SELECT m.id,m.name,m.role,count(mm.uid)::bigint,count(mm.uid) FILTER(WHERE NOT ('\\Seen'=ANY(mm.flags)))::bigint,m.change_seq FROM mailboxes m LEFT JOIN mailbox_messages mm ON mm.mailbox_id=m.id WHERE m.owner_id=$1 GROUP BY m.id ORDER BY m.name LIMIT 1001").bind(owner).fetch_all(&mut **tx).await?;
    ensure!(rows.len() <= 1000, fail("ErrorExceededFolderCountLimit"));
    let mut result = Vec::new();
    for (source, path, role, total, unread, seq) in rows {
        result.push(Folder {
            id: Id::for_source(tx, owner, Kind::Folder, source).await?,
            source,
            path,
            role,
            total,
            unread,
            seq,
            namespace,
        });
    }
    let rows:Vec<(Uuid,String,String,i64,i64)>=sqlx::query_as("SELECT n.id,n.path,n.content_type,count(c.id)::bigint,n.change_seq FROM dav_nodes n LEFT JOIN dav_nodes c ON c.owner_id=n.owner_id AND c.exchange_parent_id=n.id AND NOT c.collection WHERE n.owner_id=$1 AND n.collection AND n.content_type IN('text/calendar','text/vcard') GROUP BY n.id ORDER BY n.path LIMIT 10001").bind(owner).fetch_all(&mut **tx).await?;
    ensure!(rows.len() <= 10000, fail("ErrorExceededFolderCountLimit"));
    for (source, path, typ, total, seq) in rows {
        result.push(Folder {
            id: Id::for_source(tx, owner, Kind::DavFolder, source).await?,
            source,
            path,
            role: Some(
                if typ == "text/calendar" {
                    "calendar"
                } else {
                    "contacts"
                }
                .into(),
            ),
            total,
            unread: 0,
            seq,
            namespace,
        });
    }
    Ok(result)
}

/// Delete this mail folder subtree while retaining memberships in other labels.
/// Callers hold the account fence, and default folders are always protected.
pub(super) async fn remove_mail(
    tx: &mut Transaction<'_, Postgres>,
    owner: Uuid,
    selected: &Folder,
) -> Result<()> {
    ensure!(
        selected.id.kind == Kind::Folder && selected.role.is_none(),
        fail("ErrorDeleteDistinguishedFolder")
    );
    let prefix = format!("{}/", selected.path);
    let mut selected = list(tx, owner)
        .await?
        .into_iter()
        .filter(|folder| {
            folder.id.kind == Kind::Folder
                && (folder.source == selected.source || folder.path.starts_with(&prefix))
        })
        .collect::<Vec<_>>();
    ensure!(
        selected.iter().all(|folder| folder.role.is_none()),
        fail("ErrorDeleteDistinguishedFolder")
    );
    selected.sort_by_key(|folder| std::cmp::Reverse(folder.path.len()));
    for folder in selected {
        let ids: Vec<Uuid> = sqlx::query_scalar("SELECT message_id FROM mailbox_messages WHERE owner_id=$1 AND mailbox_id=$2 LIMIT 100001")
            .bind(owner).bind(folder.source).fetch_all(&mut **tx).await?;
        ensure!(ids.len() <= 100000, fail("ErrorExceededFindCountLimit"));
        core::unlink_tx(tx, owner, folder.source, &ids).await?;
        sqlx::query("DELETE FROM mailboxes WHERE id=$1 AND owner_id=$2")
            .bind(folder.source)
            .bind(owner)
            .execute(&mut **tx)
            .await?;
        core::change(
            tx,
            owner,
            "Mailbox",
            &folder.source.to_string(),
            "destroyed",
        )
        .await?;
    }
    Ok(())
}
pub(super) async fn resolve(
    tx: &mut Transaction<'_, Postgres>,
    owner: Uuid,
    node: &Node,
) -> Result<Folder> {
    ensure!(node.namespace == T, fail("ErrorInvalidIdMalformed"));
    if node.name == "DistinguishedFolderId" {
        if let Some(mailbox) = node.child(T, "Mailbox") {
            let email = soap::required(mailbox, T, "EmailAddress")?.text();
            let permitted:bool=sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM users u WHERE u.id=$1 AND (u.email=lower($2) OR EXISTS(SELECT 1 FROM aliases a WHERE a.owner_id=u.id AND a.address=lower($2))))").bind(owner).bind(email).fetch_one(&mut **tx).await?;
            ensure!(permitted, fail("ErrorAccessDenied"));
        }
        let name = soap::attr(node, "Id")?;
        if matches!(name, "msgfolderroot" | "root") {
            return Ok(root(owner));
        }
        if matches!(name, "calendar" | "contacts") {
            let path = if name == "calendar" {
                "calendars/default"
            } else {
                "addressbooks/default"
            };
            return list(tx, owner)
                .await?
                .into_iter()
                .find(|folder| folder.id.kind == Kind::DavFolder && folder.path == path)
                .ok_or_else(|| fail("ErrorFolderNotFound"));
        }
        let role = match name {
            "inbox" => "inbox",
            "drafts" => "drafts",
            "sentitems" => "sent",
            "deleteditems" => "trash",
            "junkemail" => "junk",
            "archive" => "archive",
            _ => return Err(fail("ErrorFolderNotFound")),
        };
        return list(tx, owner)
            .await?
            .into_iter()
            .find(|folder| folder.role.as_deref() == Some(role))
            .ok_or_else(|| fail("ErrorFolderNotFound"));
    }
    ensure!(node.name == "FolderId", fail("ErrorInvalidIdMalformed"));
    let id = Id::parse(owner, soap::attr(node, "Id")?)?;
    if id.kind == Kind::Root {
        ensure!(id.public == owner, fail("ErrorFolderNotFound"));
        return Ok(root(owner));
    }
    let source = id.source(tx, owner).await?;
    if id.kind == Kind::DavFolder {
        return list(tx, owner)
            .await?
            .into_iter()
            .find(|folder| folder.id.kind == Kind::DavFolder && folder.source == source)
            .ok_or_else(|| fail("ErrorFolderNotFound"));
    }
    ensure!(id.kind == Kind::Folder, fail("ErrorFolderNotFound"));
    list(tx, owner)
        .await?
        .into_iter()
        .find(|folder| folder.source == source)
        .ok_or_else(|| fail("ErrorFolderNotFound"))
}
impl Folder {
    pub fn change_key(&self) -> String {
        super::ids::change_key(self.namespace, self.seq)
    }
    pub fn check(&self, node: &Node, required: bool) -> Result<()> {
        if let Some(value) = node.attr("ChangeKey") {
            ensure!(
                value == self.change_key(),
                fail("ErrorIrresolvableConflict")
            );
        } else {
            ensure!(!required, fail("ErrorChangeKeyRequired"));
        }
        Ok(())
    }
    pub fn child_name(&self, name: &str) -> Result<String> {
        ensure!(
            matches!(self.id.kind, Kind::Folder | Kind::Root),
            fail("ErrorInvalidFolderType")
        );
        ensure!(
            !name.is_empty() && !name.contains('/') && name.len() <= 255,
            fail("ErrorInvalidNameForNameResolution")
        );
        let path = if self.path.is_empty() {
            name.into()
        } else {
            format!("{}/{name}", self.path)
        };
        crate::config::mailbox_path(&path).map_err(core::invalid)
    }
    pub fn render(&self, owner: Uuid, all: &[Folder], out: &mut Out, id_only: bool) -> Result<()> {
        let typ = match self.role.as_deref() {
            Some("calendar") => "CalendarFolder",
            Some("contacts") => "ContactsFolder",
            _ => "Folder",
        };
        out.raw(&format!(
            "<t:{typ}><t:FolderId Id=\"{}\" ChangeKey=\"{}\"/>",
            self.id.encode(owner),
            self.change_key()
        ))?;
        if !id_only {
            let parent = self
                .path
                .rsplit_once('/')
                .and_then(|(path, _)| all.iter().find(|folder| folder.path == path))
                .map(|folder| folder.id)
                .unwrap_or(root(owner).id);
            if self.id.kind != Kind::Root {
                out.raw(&format!(
                    "<t:ParentFolderId Id=\"{}\"/>",
                    parent.encode(owner)
                ))?;
            }
            out.element(
                "t:FolderClass",
                match self.role.as_deref() {
                    Some("calendar") => "IPF.Appointment",
                    Some("contacts") => "IPF.Contact",
                    _ => "IPF.Note",
                },
            )?;
            out.element(
                "t:DisplayName",
                self.path
                    .rsplit('/')
                    .next()
                    .filter(|name| !name.is_empty())
                    .unwrap_or("Top of Information Store"),
            )?;
            out.element("t:TotalCount", &self.total.to_string())?;
            out.element(
                "t:ChildFolderCount",
                &all.iter()
                    .filter(|folder| {
                        if folder.id.kind == Kind::DavFolder {
                            return self.id.kind == Kind::Root;
                        }
                        folder
                            .path
                            .rsplit_once('/')
                            .map_or(self.path.is_empty(), |(parent, _)| parent == self.path)
                    })
                    .count()
                    .to_string(),
            )?;
            if typ == "Folder" {
                out.element("t:UnreadCount", &self.unread.to_string())?;
            }
        }
        out.raw(&format!("</t:{typ}>"))
    }
}
