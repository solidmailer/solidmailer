use super::*;
use crate::{
    db,
    teams::{self, Grant},
};
use uuid::Uuid;

pub(super) fn rights(g: &Grant) -> Value {
    json!({"mayReadItems":true,"mayAddItems":g.has('i'),"mayRemoveItems":g.has('i')||g.has('e'),
        "maySetSeen":g.has('s'),"maySetKeywords":g.has('w'),"mayCreateChild":g.has('k'),
        "mayRename":g.has('k'),"mayDelete":g.has('x')&&g.has('e'),"maySubmit":g.has('p'),"mayAdmin":g.has('a')})
}
pub(super) async fn account_access(
    app: &App,
    user: &User,
    account: &str,
    api: bool,
) -> Result<Grant> {
    let id = Uuid::parse_str(account).map_err(|_| fail("accountNotFound"))?;
    ensure!(!api || id == user.id, fail("accountNotFound"));
    app.grant(user, id)
        .await
        .map_err(|_| fail("accountNotFound"))
}
fn nonempty(v: &Value) -> bool {
    v.as_object().is_some_and(|m| !m.is_empty()) || v.as_array().is_some_and(|a| !a.is_empty())
}
fn check(g: &Grant, name: &str, a: &Value) -> Result<()> {
    match name {
        "Mailbox/get"
        | "Mailbox/query"
        | "Mailbox/changes"
        | "Mailbox/queryChanges"
        | "Email/get"
        | "Email/query"
        | "Email/changes"
        | "Email/queryChanges"
        | "Email/parse"
        | "Thread/get"
        | "Thread/changes"
        | "SearchSnippet/get" => {}
        "Identity/get"
        | "Identity/changes"
        | "EmailSubmission/get"
        | "EmailSubmission/query"
        | "EmailSubmission/changes" => g.require('p')?,
        "Email/import" => g.require('i')?,
        "Email/set" => {
            if nonempty(&a["destroy"]) {
                g.require('e')?;
            }
            if nonempty(&a["create"]) {
                ensure!(g.has('p') || g.has('i'), CoreError::Forbidden);
            }
            for change in a["update"].as_object().into_iter().flat_map(|m| m.values()) {
                for key in object(change)?.keys() {
                    match key.split('/').next() {
                        Some("mailboxIds") => g.require('i')?,
                        Some("keywords") => g.require('w')?,
                        _ => return Err(fail("forbidden")),
                    }
                }
            }
        }
        "Mailbox/set" => {
            g.require('k')?;
            if nonempty(&a["destroy"]) {
                g.require('x')?;
                g.require('e')?;
            }
        }
        "EmailSubmission/set" => {
            g.require('p')?;
            ensure!(
                !nonempty(&a["destroy"]) && !nonempty(&a["update"]),
                CoreError::Forbidden
            );
            if nonempty(&a["onSuccessDestroyEmail"]) {
                g.require('e')?;
            }
            if nonempty(&a["onSuccessUpdateEmail"]) {
                check(g, "Email/set", &json!({"update":a["onSuccessUpdateEmail"]}))?;
            }
        }
        _ => return Err(fail("forbidden")),
    }
    Ok(())
}

pub(super) async fn run(
    app: &App,
    user: &User,
    api: bool,
    name: &str,
    a: &Value,
    context: &mut Context,
) -> Result<Value> {
    let Some(account) = a["accountId"]
        .as_str()
        .filter(|v| *v != user.id.to_string() && name != "Core/echo")
    else {
        return dispatch(app, user, name, a, context).await;
    };
    let grant = account_access(app, user, account, api).await?;
    check(&grant, name, a)?;
    let owner = db::user(&app.pool, grant.owner)
        .await?
        .ok_or_else(|| fail("accountNotFound"))?;
    teams::ACCESS
        .scope(grant, dispatch(app, &owner, name, a, context))
        .await
}

#[test]
fn readonly_does_not_allow_mutations_or_followups() {
    let mut g = Grant {
        owner: Uuid::new_v4(),
        member: Uuid::new_v4(),
        email: String::new(),
        rights: "lr".into(),
    };
    assert!(check(&g, "Email/get", &json!({})).is_ok());
    for name in [
        "Email/set",
        "Mailbox/set",
        "EmailSubmission/set",
        "Identity/set",
        "Email/import",
    ] {
        assert!(check(&g, name, &json!({"destroy":["abc"]})).is_err());
    }
    g.rights.push('p');
    assert!(
        check(
            &g,
            "EmailSubmission/set",
            &json!({"onSuccessDestroyEmail":["#mail"]})
        )
        .is_err()
    );
    assert!(
        check(
            &g,
            "EmailSubmission/set",
            &json!({"onSuccessUpdateEmail":{"#mail":{"mailboxIds/abc":true}}})
        )
        .is_err()
    );
}
