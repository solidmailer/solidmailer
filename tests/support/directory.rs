use super::{Fixture, User, http_request};
use serde_json::json;
use solidmailer::{
    directory::{AliasOptions, DomainOptions},
    filters::Rules,
    forwarding::{Route, Verification},
    http::{HttpState, router},
    management::UserUpdate,
};

async fn add(f: &Fixture, a: &User, email: &str) -> User {
    f.app
        .create_user(
            a,
            email,
            "Test user",
            "correct test user password".into(),
            "user",
            10485760,
        )
        .await
        .unwrap()
}
fn update(active: bool) -> UserUpdate {
    UserUpdate {
        display_name: "Test account".into(),
        role: "user".into(),
        active,
        quota_bytes: 10485760,
    }
}
async fn count(f: &Fixture, u: &User, folder: &str) -> i64 {
    f.app.mailbox_named(u.id, folder).await.unwrap().total
}
async fn deliver(f: &Fixture, to: &str, headers: &str) {
    f.app.deliver("sender@outside.test",&[to.into()],format!("From: sender@outside.test\r\nTo: {to}\r\nSubject: Invoice\r\n{headers}\r\nHello\r\n").into_bytes(),None).await.unwrap();
}
fn route(address: &str, to: &str, standalone: bool) -> Route {
    Route {
        address: address.into(),
        standalone,
        keep_copy: false,
        destinations: to.split(',').map(String::from).collect(),
    }
}

#[tokio::test]
#[ignore = "isolated PostgreSQL"]
async fn scoped_directory_lifecycle() {
    let f = Fixture::new().await;
    f.admin().await;
    let a = f.operator().await;
    f.app.add_domain(&a, "other.test").await.unwrap();
    let manager = add(&f, &a, "manager@example.test").await;
    let other = add(&f, &a, "other@other.test").await;
    f.app
        .set_delegate(&a, "example.test", manager.id, true)
        .await
        .unwrap();
    let u = add(&f, &manager, "test@example.test").await;
    let router = router(HttpState {
        app: f.app.clone(),
        tls: solidmailer::tls::TlsManager::open(&f.app.config)
            .await
            .unwrap(),
    });
    let token = f
        .app
        .console_login(
            &manager.email,
            "correct test user password".into(),
            "",
            [127, 0, 0, 1].into(),
        )
        .await
        .unwrap()
        .unwrap()
        .1;
    let (_, _, users) = http_request(
        &router,
        "GET",
        "/api/admin/users",
        Some(&token),
        None,
        json!(null),
        true,
    )
    .await;
    assert_eq!(users.as_array().unwrap().len(), 3);
    assert!(!users.to_string().contains("other.test"));
    assert_eq!(f.app.domains(&manager).await.unwrap().len(), 1);
    assert!(
        f.app
            .add_alias(&manager, "cross@other.test", u.id)
            .await
            .is_err()
    );
    assert!(
        f.app
            .set_delegate(&manager, "example.test", u.id, true)
            .await
            .is_err()
    );
    assert!(
        f.app
            .update_user(
                &manager,
                u.id,
                UserUpdate {
                    role: "admin".into(),
                    ..update(true)
                }
            )
            .await
            .is_err()
    );
    f.app
        .set_personal_rules(
            &manager,
            Rules {
                subject: "Personal".into(),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    assert_eq!(
        f.app.personal_rules(&manager).await.unwrap().subject,
        "Personal"
    );
    for id in [other.id, a.id, manager.id] {
        assert!(f.app.rules(&manager, id).await.is_err());
        assert!(
            f.app
                .update_user(&manager, id, update(false))
                .await
                .is_err()
        );
        assert!(
            f.app
                .set_rules(&manager, id, Rules::default())
                .await
                .is_err()
        );
        assert!(
            f.app
                .rename_account(&manager, id, "new@example.test", false)
                .await
                .is_err()
        );
    }
    assert!(
        f.app
            .set_password(&manager, a.id, "a test admin password".into())
            .await
            .is_err()
    );
    assert!(
        f.app
            .delete_account(&manager, u.id, &u.email)
            .await
            .is_err()
    );
    deliver(&f, &u.email, "").await;
    assert!(
        f.app
            .directory(&manager)
            .await
            .unwrap()
            .iter()
            .any(|row| row["email"] == u.email && row["used_bytes"].as_i64().unwrap() > 0)
    );
    f.app
        .rename_account(&manager, u.id, "sales@example.test", true)
        .await
        .unwrap();
    deliver(&f, &u.email, "").await;
    assert_eq!(count(&f, &u, "INBOX").await, 2);
    f.app
        .update_user(&manager, u.id, update(false))
        .await
        .unwrap();
    assert!(
        f.app
            .delete_account(&manager, u.id, &u.email)
            .await
            .is_err()
    );
    f.app
        .delete_account(&manager, u.id, "sales@example.test")
        .await
        .unwrap();
    assert!(f.app.resolve_recipient(&u.email).await.unwrap().is_none());
    f.app
        .set_delegate(&a, "example.test", manager.id, false)
        .await
        .unwrap();
    assert_eq!(
        http_request(
            &router,
            "GET",
            "/api/admin/users",
            Some(&token),
            None,
            json!(null),
            true
        )
        .await
        .0,
        403
    );
    f.close().await;
}

#[tokio::test]
#[ignore = "isolated PostgreSQL"]
async fn alias_flags_plus_catchall_and_sieve() {
    let f = Fixture::new().await;
    let mailbox = f.admin().await;
    let a = f.operator().await;
    let u = add(&f, &a, "test@example.test").await;
    let app = &f.app;
    let alias = "billing@example.test";
    app.add_alias(&a, alias, u.id).await.unwrap();
    let target = |receive, send_as, owner_id| {
        Some(AliasOptions {
            owner_id,
            receive,
            send_as,
            expires_at: None,
        })
    };
    app.write_alias(&a, alias, target(true, false, u.id), false)
        .await
        .unwrap();
    assert!(!app.can_send_as(&u, alias).await.unwrap());
    app.domain_options(
        &a,
        "example.test",
        DomainOptions {
            catch_all: Some(mailbox.id),
            plus_addressing: true,
        },
    )
    .await
    .unwrap();
    assert_eq!(
        app.resolve_recipient("missing@example.test").await.unwrap(),
        Some(mailbox.id)
    );
    assert_eq!(
        app.resolve_recipient("billing+tag@example.test")
            .await
            .unwrap(),
        Some(u.id)
    );
    app.create_mailbox(u.id, "Invoices").await.unwrap();
    app.set_rules(
        &a,
        u.id,
        Rules {
            sieve: r#"require ["fileinto","envelope","subaddress","imap4flags"];
if allof(envelope :detail "to" "tag", header :contains "Subject" "invoice") {
 addflag "\\Flagged"; fileinto "Invoices"; stop;
}
if exists "X-Drop" {discard;}"#
                .into(),
            ..Default::default()
        },
    )
    .await
    .unwrap();
    deliver(&f, "billing+tag@example.test", "").await;
    deliver(&f, alias, "X-Drop: yes\r\n").await;
    assert_eq!(count(&f, &u, "INBOX").await, 0);
    assert_eq!(count(&f, &u, "Invoices").await, 1);
    app.write_alias(&a, alias, target(false, true, u.id), false)
        .await
        .unwrap();
    assert_eq!(app.resolve_recipient(alias).await.unwrap(), None);
    assert!(app.can_send_as(&u, alias).await.unwrap());
    app.default_sender(&u, u.id, alias).await.unwrap();
    assert_eq!(app.profile(&u).await.unwrap()["default_sender"], alias);
    app.write_alias(
        &a,
        alias,
        Some(AliasOptions {
            owner_id: u.id,
            receive: true,
            send_as: true,
            expires_at: Some(chrono::Utc::now() - chrono::Duration::seconds(1)),
        }),
        false,
    )
    .await
    .unwrap();
    assert!(!app.can_send_as(&u, alias).await.unwrap());
    assert!(app.profile(&u).await.unwrap()["default_sender"].is_null());
    assert!(app.resolve_recipient(alias).await.unwrap().is_none());
    app.write_alias(&a, alias, target(true, true, mailbox.id), false)
        .await
        .unwrap();
    assert_eq!(
        app.resolve_recipient(alias).await.unwrap(),
        Some(mailbox.id)
    );
    app.update_user(&a, u.id, update(false)).await.unwrap();
    assert!(
        app.resolve_recipient("test+tag@example.test")
            .await
            .unwrap()
            .is_none()
    );
    app.domain_options(
        &a,
        "example.test",
        DomainOptions {
            catch_all: None,
            plus_addressing: false,
        },
    )
    .await
    .unwrap();
    assert!(
        app.resolve_recipient("billing+t@example.test")
            .await
            .unwrap()
            .is_none()
    );
    f.close().await;
}

#[tokio::test]
#[ignore = "isolated PostgreSQL"]
async fn forwarding_local_external_and_vacation() {
    let f = Fixture::new().await;
    let mailbox = f.admin().await;
    let a = f.operator().await;
    let u = add(&f, &a, "test@example.test").await;
    let app = &f.app;
    let alias = "redirect@example.test";
    let dest = "Target@outside.test";
    app.set_forwarder(&a, route(alias, &u.email, true))
        .await
        .unwrap();
    assert!(app.add_alias(&a, alias, u.id).await.is_err());
    app.test_forwarder(&a, alias).await.unwrap();
    assert!(app.test_forwarder(&a, alias).await.is_err());
    assert_eq!(count(&f, &u, "INBOX").await, 1);
    app.set_forwarder(&a, route(&u.email, &mailbox.email, false))
        .await
        .unwrap();
    assert!(
        app.set_forwarder(&a, route(&mailbox.email, &u.email, false))
            .await
            .is_err()
    );
    deliver(&f, &u.email, "").await;
    assert_eq!(count(&f, &u, "INBOX").await, 1);
    assert_eq!(count(&f, &mailbox, "INBOX").await, 1);
    app.set_forwarder(&a, route(&u.email, dest, false))
        .await
        .unwrap();
    let raw: Vec<u8> = sqlx::query_scalar(
        "SELECT raw FROM blobs b JOIN queue q ON b.id=q.blob_id WHERE q.automation='verify'",
    )
    .fetch_one(&app.pool)
    .await
    .unwrap();
    let parsed = solidmailer::mail::parsed(&raw).unwrap();
    let body = parsed.text_bodies().next().unwrap();
    let code = body
        .lines()
        .find(|line| line.len() == 32 && line.chars().all(|c| c.is_ascii_hexdigit()))
        .unwrap();
    assert!(
        !serde_json::to_string(&app.forwarders(&a).await.unwrap())
            .unwrap()
            .contains(code)
    );
    deliver(&f, &u.email, "").await;
    assert_eq!(count(&f, &u, "INBOX").await, 2);
    app.verify_forwarder(
        &a,
        Verification {
            address: u.email.clone(),
            destination: dest.into(),
            code: code.into(),
        },
    )
    .await
    .unwrap();
    deliver(&f, &u.email, "").await;
    assert_eq!(count(&f, &u, "INBOX").await, 2);
    let (to,reverse,forwarded):(String,String,Vec<u8>)=sqlx::query_as("SELECT q.recipient,q.envelope_from,b.raw FROM queue q JOIN blobs b ON q.blob_id=b.id WHERE q.automation='forward'").fetch_one(&app.pool).await.unwrap();
    assert_eq!(to, dest);
    assert_eq!(app.resolve_recipient(&reverse).await.unwrap(), Some(u.id));
    assert!(String::from_utf8_lossy(&forwarded).starts_with("X-solidMailer-Forwarded: "));
    app.set_forwarder(
        &a,
        Route {
            destinations: vec![],
            ..route(&u.email, dest, false)
        },
    )
    .await
    .unwrap();
    app.set_rules(
        &a,
        u.id,
        Rules {
            vacation: "Away this week".into(),
            ..Default::default()
        },
    )
    .await
    .unwrap();
    deliver(&f, &u.email, "Auto-Submitted: auto-replied\r\n").await;
    deliver(&f, &u.email, "List-ID: automated\r\n").await;
    assert_eq!(
        sqlx::query_scalar::<_, i64>("SELECT count(*) FROM vacation_history")
            .fetch_one(&app.pool)
            .await
            .unwrap(),
        0
    );
    for _ in 0..2 {
        deliver(&f, &u.email, "").await;
    }
    let replies:Vec<Vec<u8>>=sqlx::query_scalar("SELECT raw FROM queue q JOIN blobs b ON q.blob_id=b.id WHERE q.automation='vacation' AND envelope_from=''").fetch_all(&app.pool).await.unwrap();
    assert_eq!(replies.len(), 1);
    assert!(String::from_utf8_lossy(&replies[0]).contains("Auto-Submitted: auto-replied"));
    f.close().await;
}
