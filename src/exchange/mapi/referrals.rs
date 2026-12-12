//! Authenticated referral operations do not create or require an NSPI context.
//! Returned authorities come only from the configured server identity.
use super::{
    editors::SavingConnection,
    session::Fault,
    wire::{Reader, Writer},
};
use crate::{core::App, exchange::discovery, model::User};
use anyhow::Result;
use sqlx::Acquire;

pub(super) fn supports(kind: &str) -> bool {
    matches!(kind, "GetAddressBookUrl" | "GetMailboxUrl")
}
pub(super) struct Request {
    book: bool,
    dn: String,
}
pub(super) fn prepare(kind: &str, body: &[u8]) -> Result<Request> {
    let parse = || -> Result<Request> {
        let mut input = Reader::new(body);
        input.u32()?; // Reserved flags are ignored.
        let dn = input.unicode(1024)?;
        super::transport::auxiliary(&mut input)?;
        input.finish()?;
        Ok(Request {
            book: kind == "GetAddressBookUrl",
            dn,
        })
    };
    parse().map_err(|_| Fault(12).into())
}
impl Request {
    pub(super) async fn execute(self, app: &App, user: &User) -> Result<Vec<u8>> {
        let mut connection = SavingConnection {
            connection: Some(app.pool.acquire().await?),
            complete: false,
        };
        let mut tx = connection
            .connection
            .as_mut()
            .expect("referral connection")
            .begin()
            .await?;
        sqlx::query("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ READ ONLY")
            .execute(&mut *tx)
            .await?;
        let hostname: String = sqlx::query_scalar("SELECT hostname FROM settings WHERE singleton")
            .fetch_one(&mut *tx)
            .await?;
        tx.commit().await?;
        connection.complete = true;
        let known = if self.book {
            self.dn.is_empty() || self.dn.eq_ignore_ascii_case(&discovery::legacy_dn(user.id))
        } else {
            let server = discovery::server_dn(user.id, &user.email)?;
            let physical = format!("{}{hostname}", discovery::SERVER_DN_PREFIX);
            [&server, &physical].iter().any(|dn| {
                self.dn.eq_ignore_ascii_case(dn)
                    || self
                        .dn
                        .eq_ignore_ascii_case(&format!("{dn}/cn=Microsoft Private MDB"))
            })
        };
        let mut out = Writer::new(4096);
        out.u32(0)?;
        out.u32(if known { 0 } else { 0x8004010f })?;
        out.unicode(&if known {
            discovery::mapi_url(&app.config, &hostname, user.id, &user.email, self.book)?
        } else {
            String::new()
        })?;
        out.u32(0)?;
        Ok(out.finish())
    }
}
