//! Sieve local filing and scheduled vacation replies. Forwarding is managed
//! separately so no script can enable an unverified external destination.
use crate::{
    auth, config,
    core::{self, App, CoreError},
    directory::{self, Scope},
    mail,
    model::User,
};
use anyhow::{Result, ensure};
use chrono::{DateTime, Utc};
use mailrs_sieve_core::{self as sieve, Action, Argument, Command, Envelope, Token};
use serde::{Deserialize, Serialize};
use sqlx::{Postgres, Transaction};
use std::collections::BTreeMap;
use uuid::Uuid;

#[derive(Clone, Serialize, Deserialize, sqlx::FromRow)]
#[serde(default, deny_unknown_fields)]
pub struct Rules {
    pub sieve: String,
    pub vacation: String,
    pub subject: String,
    pub starts_at: Option<DateTime<Utc>>,
    pub ends_at: Option<DateTime<Utc>>,
    pub days: i32,
}
impl Default for Rules {
    fn default() -> Self {
        Self {
            sieve: String::new(),
            vacation: String::new(),
            subject: "Out of office".into(),
            days: 7,
            starts_at: None,
            ends_at: None,
        }
    }
}
type Tx<'a> = Transaction<'a, Postgres>;
impl App {
    pub async fn rules(&self, actor: &User, owner: Uuid) -> Result<Rules> {
        let mut tx = self.pool.begin().await?;
        Scope::load(&mut tx, actor, false)
            .await?
            .account(&mut tx, owner)
            .await?;
        let rules = load(&mut tx, owner).await?.unwrap_or_default();
        tx.commit().await?;
        Ok(rules)
    }
    pub async fn personal_rules(&self, user: &User) -> Result<Rules> {
        let mut tx = self.pool.begin().await?;
        let rules = load(&mut tx, user.id).await?.unwrap_or_default();
        tx.commit().await?;
        Ok(rules)
    }
    pub async fn set_rules(&self, actor: &User, owner: Uuid, rules: Rules) -> Result<()> {
        self.require_operator(actor).await?;
        self.store_rules(actor, Some(owner), rules).await
    }
    pub async fn set_personal_rules(&self, user: &User, rules: Rules) -> Result<()> {
        self.store_rules(user, None, rules).await
    }
    async fn store_rules(&self, actor: &User, target: Option<Uuid>, rules: Rules) -> Result<()> {
        ensure!(
            rules.sieve.len() <= 16384
                && rules.vacation.len() <= 8192
                && rules.subject.len() <= 160
                && !rules.subject.chars().any(char::is_control)
                && !rules.vacation.contains('\0')
                && !rules.sieve.contains('\0')
                && (rules.vacation.trim().is_empty() || !rules.subject.trim().is_empty())
                && (1..=30).contains(&rules.days)
                && !matches!((rules.starts_at,rules.ends_at),(Some(a),Some(b)) if a>=b),
            CoreError::Invalid("Check reply dates, size and repeat interval".into())
        );
        validate(&rules.sieve)?;
        let mut tx = self.pool.begin().await?;
        let owner = target.unwrap_or(actor.id);
        let email = if target.is_none() {
            core::lock_owner(&mut tx, owner).await?;
            actor.email.clone()
        } else {
            Scope::load(&mut tx, actor, true)
                .await?
                .account(&mut tx, owner)
                .await?
        };
        sqlx::query("INSERT INTO mail_rules(owner_id,sieve,vacation,subject,starts_at,ends_at,days) VALUES($1,$2,$3,$4,$5,$6,$7) ON CONFLICT(owner_id) DO UPDATE SET sieve=$2,vacation=$3,subject=$4,starts_at=$5,ends_at=$6,days=$7")
            .bind(owner).bind(rules.sieve).bind(rules.vacation).bind(rules.subject).bind(rules.starts_at).bind(rules.ends_at).bind(rules.days).execute(&mut *tx).await?;
        directory::audit(&mut tx, actor, "mail.rules.updated", &email).await?;
        tx.commit().await?;
        Ok(())
    }
}
pub(crate) async fn load(tx: &mut Tx<'_>, owner: Uuid) -> Result<Option<Rules>> {
    Ok(sqlx::query_as("SELECT * FROM mail_rules WHERE owner_id=$1")
        .bind(owner)
        .fetch_optional(&mut **tx)
        .await?)
}

fn strings(a: &Argument) -> bool {
    matches!(a, Argument::String(_))
        || matches!(a,Argument::StringList(v) if !v.is_empty() && v.len()<=32)
}
fn valid_test(t: &sieve::Test) -> bool {
    let count = match t.name.as_str() {
        "true" | "false" | "not" | "allof" | "anyof" => 0,
        "exists" | "hasflag" => 1,
        "address" | "header" | "envelope" => 2,
        "size" => {
            return matches!(t.args.as_slice(), [Argument::Number(_)])
                && t.tags.len() == 1
                && matches!(t.tags[0].as_str(), "over" | "under");
        }
        _ => return false,
    };
    t.args.len() == count
        && t.args.iter().all(strings)
        && t.children.iter().all(valid_test)
        && t.tags.iter().all(|tag| match tag.as_str() {
            "is" | "matches" | "contains" => count == 2 || t.name == "hasflag",
            "localpart" | "domain" | "all" | "detail" | "user" => {
                matches!(t.name.as_str(), "envelope" | "address")
            }
            _ => false,
        })
}
fn commands(cmds: &[Command], nested: bool) -> Result<()> {
    let mut branch = false;
    for cmd in cmds {
        let condition = matches!(cmd.name.as_str(), "if" | "elsif" | "else");
        // The evaluator tracks one conditional branch chain. Avoid accepting
        // nested chains with ambiguous else/elsif state.
        ensure!(
            !condition || !nested,
            CoreError::Invalid("Combine nested Sieve tests with allof or anyof".into())
        );
        let valid = match (cmd.name.as_str(), cmd.args.as_slice()) {
            ("require", [list]) => !nested && strings(list),
            ("if" | "elsif", [Argument::Test(t)]) => valid_test(t) && (cmd.name == "if" || branch),
            ("else", []) => branch,
            ("keep" | "discard" | "stop", []) => true,
            ("fileinto", [Argument::String(path)]) => config::mailbox_path(path).is_ok(),
            ("setflag" | "removeflag" | "addflag", [a]) => strings(a),
            _ => false,
        };
        ensure!(
            valid && (condition || cmd.block.is_empty()),
            CoreError::Invalid(format!(
                "Invalid or unsupported Sieve command or arguments: {}",
                cmd.name
            ))
        );
        branch = matches!(cmd.name.as_str(), "if" | "elsif");
        commands(&cmd.block, true)?;
    }
    Ok(())
}
fn validate(script: &str) -> Result<()> {
    let tokens = sieve::tokenize(script).map_err(core::invalid)?;
    let mut nesting = Vec::new();
    let mut tests = 0;
    for token in &tokens {
        match token {
            Token::LBrace => nesting.push(Token::RBrace),
            Token::LParen => nesting.push(Token::RParen),
            Token::LBracket => nesting.push(Token::RBracket),
            Token::RBrace | Token::RParen | Token::RBracket => ensure!(
                nesting.pop().as_ref() == Some(token),
                CoreError::Invalid("Unmatched Sieve delimiter".into())
            ),
            Token::Identifier(_) => tests += 1,
            _ => (),
        }
        ensure!(
            nesting.len() <= 12 && tests <= 96,
            CoreError::Invalid("Sieve nesting or instruction limit exceeded".into())
        );
    }
    ensure!(
        nesting.is_empty() && tokens.len() <= 1024,
        CoreError::Invalid("Check Sieve block and script limits".into())
    );
    let tree = sieve::parse_script(script).map_err(core::invalid)?;
    sieve::validate(&tree).map_err(core::invalid)?;
    commands(&tree, false)?;
    Ok(())
}

pub(crate) fn filing(
    script: &str,
    raw: &[u8],
    from: &str,
    to: &[String],
) -> Result<BTreeMap<String, Vec<String>>> {
    let envelope = Envelope {
        from: Some(from.to_owned()),
        to: to.to_vec(),
        auth: None,
    };
    let actions = sieve::eval_script_with_envelope(script, raw, &envelope)?;
    let mut folders = BTreeMap::new();
    for action in actions {
        let (name, flags) = match action {
            Action::Keep { flags } => ("INBOX".to_string(), flags),
            Action::FileInto { mailbox, flags } => (config::mailbox_path(&mailbox)?, flags),
            Action::Discard => continue,
            _ => anyhow::bail!("unsupported Sieve action"),
        };
        folders.insert(name, mail::normalize_flags(&flags)?);
        ensure!(folders.len() <= 8, "too many Sieve copies");
    }
    Ok(folders)
}
pub(crate) fn eligible(rules: &Rules, parsed: &mail::Metadata, from: &str, to: &[String]) -> bool {
    let now = Utc::now();
    if rules.vacation.trim().is_empty()
        || rules.starts_at.is_some_and(|t| t > now)
        || rules.ends_at.is_some_and(|t| t <= now)
        || from.is_empty()
        || to.iter().any(|a| a.eq_ignore_ascii_case(from))
    {
        return false;
    }
    let headers = &parsed.search_fields["headers"];
    if [
        "list-id",
        "list-unsubscribe",
        "list-post",
        "precedence",
        "x-auto-response-suppress",
        "x-solidmailer-forwarded",
        "return-receipt-to",
    ]
    .iter()
    .any(|k| headers.get(k).is_some())
        || headers
            .get("auto-submitted")
            .is_some_and(|v| v.as_array().is_none_or(|a| a.len() != 1 || a[0] != "no"))
    {
        return false;
    }
    if !parsed.from.eq_ignore_ascii_case(from)
        || matches!(
            from.split('@')
                .next()
                .unwrap_or("")
                .to_ascii_lowercase()
                .as_str(),
            "mailer-daemon" | "postmaster" | "noreply" | "no-reply"
        )
    {
        return false;
    }
    ["to", "cc"].iter().any(|h| {
        parsed.headers[h].as_array().is_some_and(|list| {
            list.iter().any(|a| {
                a["email"]
                    .as_str()
                    .is_some_and(|addr| to.iter().any(|b| b.eq_ignore_ascii_case(addr)))
            })
        })
    })
}
pub(crate) async fn reserve(tx: &mut Tx<'_>, owner: Uuid, from: &str, days: i32) -> Result<bool> {
    let hash = auth::digest(&from.to_ascii_lowercase());
    Ok(sqlx::query("INSERT INTO vacation_history(owner_id,sender_hash) SELECT $1,$2 WHERE (SELECT count(*) FROM vacation_history WHERE owner_id=$1 AND replied_at>now()-interval '1 day')<100 ON CONFLICT(owner_id,sender_hash) DO UPDATE SET replied_at=now() WHERE vacation_history.replied_at<=now()-make_interval(days=>$3)").bind(owner).bind(hash).bind(days).execute(&mut **tx).await?.rows_affected()==1)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn sieve_validation_and_filing() {
        let script = r#"require ["fileinto","envelope","subaddress","imap4flags"];
if envelope :detail "to" "news" { addflag "\\Flagged"; fileinto "News"; stop; }
if header :contains "Subject" "spam" { discard; }"#;
        validate(script).unwrap();
        let data = b"Subject: spam\r\n\r\nbody\r\n";
        let result = filing(
            script,
            data,
            "x@other.test",
            &["alice+news@example.test".into()],
        )
        .unwrap();
        assert_eq!(result["News"], vec!["\\Flagged"]);
        assert!(
            filing(script, data, "x@other.test", &[])
                .unwrap()
                .is_empty()
        );
        for bad in [
            "if true {",
            "bad;",
            "fileinto \"Spam\";",
            "if false {redirect \"a@example.com\";}",
            "if test {keep;}",
            "}",
        ] {
            assert!(validate(bad).is_err(), "{bad}");
        }
    }
}
