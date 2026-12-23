use super::{Fixture, http_request};
use serde_json::json;
use solidmailer::{
    http::{HttpState, router},
    management::IdentityUpdate,
    model::Setup,
};
use std::net::IpAddr;
use uuid::Uuid;

const PEER: IpAddr = IpAddr::V4(std::net::Ipv4Addr::LOCALHOST);

fn minimal() -> Setup {
    Setup {
        hostname: "mx.infra.test".into(),
        timezone: "Europe/Berlin".into(),
        tls_mode: "later".into(),
        domain: String::new(),
        mailbox_name: String::new(),
        mailbox_email: String::new(),
        mailbox_password: String::new(),
        ..Fixture::setup()
    }
}
fn claim(f: &Fixture) -> String {
    std::fs::read_to_string(f.app.config.data_dir.join("bootstrap-token"))
        .unwrap()
        .trim()
        .to_owned()
}
#[tokio::test]
#[ignore = "requires isolated PostgreSQL"]
async fn domainless_setup_alerts_and_service_routing() {
    let f = Fixture::new().await;
    let app = &f.app;
    let token = claim(&f);
    for input in [
        Setup {
            tls_mode: "automatic".into(),
            ..minimal()
        },
        Setup {
            admin_username: "admin@infra.test".into(),
            ..minimal()
        },
        Setup {
            timezone: "invalid".into(),
            ..minimal()
        },
        Setup {
            mailbox_email: "admin@infra.test".into(),
            ..minimal()
        },
        Setup {
            recovery_email: "recovery@example.test".into(),
            ..Fixture::setup()
        },
    ] {
        assert!(app.complete_setup(&token, input).await.is_err());
        assert!(!app.settings().await.unwrap().configured);
    }
    let a = app
        .complete_setup(
            &token,
            Setup {
                notification_email: "ops@outside.test".into(),
                ..minimal()
            },
        )
        .await
        .unwrap();
    let settings = app.settings().await.unwrap();
    assert_eq!(settings.primary_domain, "");
    assert_eq!(settings.timezone, "Europe/Berlin");
    assert_eq!(settings.tls_status, "deferred");
    assert!(app.users(&a).await.unwrap().is_empty());
    assert!(app.domains(&a).await.unwrap().is_empty());
    assert!(
        app.authenticate("operator", &minimal().password)
            .await
            .unwrap()
            .is_none()
    );
    let session = f.console_token().await;
    assert!(app.session(&session).await.unwrap().is_none());
    app.test_alert(&a).await.unwrap();
    assert!(app.test_alert(&a).await.is_err());
    sqlx::query("UPDATE settings SET tls_status='error'")
        .execute(&app.pool)
        .await
        .unwrap();
    app.server_alerts().await.unwrap();
    app.server_alerts().await.unwrap();
    let raw:Vec<Vec<u8>>=sqlx::query_scalar("SELECT b.raw FROM queue q JOIN blobs b ON q.blob_id=b.id WHERE q.owner_id IS NULL AND q.automation='server' AND q.recipient='ops@outside.test'").fetch_all(&app.pool).await.unwrap();
    let subjects: Vec<_> = raw
        .iter()
        .map(|message| {
            mail_parser::MessageParser::default()
                .parse(message)
                .unwrap()
                .subject()
                .unwrap()
                .to_string()
        })
        .collect();
    for category in ["Test notification", "Certificate error"] {
        assert_eq!(subjects.iter().filter(|s| s.contains(category)).count(), 1);
    }
    app.add_domain(&a, "tenant.test").await.unwrap();
    assert_eq!(app.settings().await.unwrap().primary_domain, "tenant.test");
    assert!(!app.domains(&a).await.unwrap()[0].service_addresses);
    let mailbox = app
        .create_user(
            &a,
            "postmaster@tenant.test",
            "Contact",
            "long mailbox password".into(),
            "user",
            1048576,
        )
        .await
        .unwrap();
    assert_eq!(
        app.resolve_recipient("abuse@tenant.test").await.unwrap(),
        Some(mailbox.id)
    );
    assert!(app.domains(&a).await.unwrap()[0].service_addresses);
    assert!(
        app.remove_domain(&a, "tenant.test", "tenant.test")
            .await
            .is_err()
    );
    app.update_identity(
        &a,
        IdentityUpdate {
            hostname: "mx.infra.test".into(),
            notification_email: mailbox.email.clone(),
            timezone: "UTC".into(),
            tls_mode: "automatic".into(),
            accept_acme_terms: true,
        },
    )
    .await
    .unwrap();
    assert_eq!(app.settings().await.unwrap().tls_status, "pending");
    app.test_alert(&a).await.unwrap();
    assert_eq!(
        app.mailbox_named(mailbox.id, "INBOX").await.unwrap().total,
        1
    );
    assert!(app.console_session(&session).await.unwrap().is_some());
    f.close().await;
}

pub(super) fn code(key: &str, offset: i64) -> String {
    use ring::hmac;
    let seed = data_encoding::BASE32_NOPAD.decode(key.as_bytes()).unwrap();
    let key = hmac::Key::new(hmac::HMAC_SHA1_FOR_LEGACY_USE_ONLY, &seed);
    let counter = chrono::Utc::now().timestamp() / 30 + offset;
    let mac = hmac::sign(&key, &counter.to_be_bytes());
    let i = (mac.as_ref()[19] & 15) as usize;
    let n = u32::from_be_bytes(mac.as_ref()[i..i + 4].try_into().unwrap());
    format!("{:06}", (n & 0x7fff_ffff) % 1_000_000)
}

#[tokio::test]
#[ignore = "requires isolated PostgreSQL"]
async fn optional_authenticator_binds_enrollment_rejects_reuse_and_supports_local_recovery() {
    let f = Fixture::new().await;
    let app = &f.app;
    let a = app.complete_setup(&claim(&f), minimal()).await.unwrap();
    let s = f.console_token().await;
    let other = f.console_token().await;
    assert!(
        app.start_factor(&a, &s, "wrong".into(), PEER)
            .await
            .is_err()
    );
    let result = app
        .start_factor(&a, &s, minimal().password, PEER)
        .await
        .unwrap();
    assert!(
        result["qr"]
            .as_str()
            .unwrap()
            .starts_with("data:image/svg+xml;base64,")
    );
    let key = result["secret"].as_str().unwrap();
    assert!(
        app.finish_factor(&a, &other, &code(key, 0), PEER)
            .await
            .is_err()
    );
    assert!(app.finish_factor(&a, &s, "00000", PEER).await.is_err());
    let first = code(key, 0);
    app.finish_factor(&a, &s, &first, PEER).await.unwrap();
    assert!(app.console_session(&other).await.unwrap().is_none());
    assert_eq!(app.console_profile(&a).await.unwrap()["two_factor"], true);
    assert!(
        app.console_login("operator", minimal().password, "", PEER)
            .await
            .unwrap()
            .is_none()
    );
    assert!(
        app.console_login("operator", minimal().password, &first, PEER)
            .await
            .is_err()
    );
    let next = code(key, 1);
    let (left, right) = tokio::join!(
        app.console_login("operator", minimal().password, &next, PEER),
        app.console_login("operator", minimal().password, &next, PEER)
    );
    assert_ne!(left.is_ok(), right.is_ok());
    assert!(
        app.disable_factor(&a, &s, minimal().password, &next, PEER)
            .await
            .is_err()
    );
    assert!(
        app.start_factor(&a, &s, minimal().password, PEER)
            .await
            .is_err()
    );
    app.recover_admin_locally("operator", "replacement local password".into())
        .await
        .unwrap();
    assert!(app.console_session(&s).await.unwrap().is_none());
    assert!(
        app.console_login("operator", minimal().password, "", PEER)
            .await
            .is_err()
    );
    assert!(
        app.console_login("operator", "replacement local password".into(), "", PEER)
            .await
            .unwrap()
            .is_some()
    );
    f.close().await;
}

async fn queued_code(f: &Fixture) -> String {
    let raw:Vec<u8>=sqlx::query_scalar("SELECT b.raw FROM queue q JOIN blobs b ON b.id=q.blob_id WHERE q.recipient='contact@outside.test' ORDER BY q.created_at DESC LIMIT 1").fetch_one(&f.app.pool).await.unwrap();
    let parsed = mail_parser::MessageParser::default().parse(&raw).unwrap();
    parsed
        .body_text(0)
        .unwrap()
        .lines()
        .map(str::trim)
        .find(|line| line.len() == 32 && line.chars().all(|c| c.is_ascii_hexdigit()))
        .unwrap()
        .to_owned()
}

#[tokio::test]
#[ignore = "requires isolated PostgreSQL"]
async fn verified_external_recovery_is_one_use_and_keeps_two_factor() {
    let f = Fixture::new().await;
    let app = &f.app;
    let a = app
        .complete_setup(
            &claim(&f),
            Setup {
                recovery_email: "contact@outside.test".into(),
                ..minimal()
            },
        )
        .await
        .unwrap();
    let session = f.console_token().await;
    let routes = router(HttpState {
        app: app.clone(),
        tls: solidmailer::tls::TlsManager::open(&app.config)
            .await
            .unwrap(),
    });
    assert!(app.add_domain(&a, "outside.test").await.is_err());
    app.verify_recovery(&a, "", PEER).await.unwrap();
    let verify = queued_code(&f).await;
    assert!(
        app.reset_console_password(
            "operator",
            &verify,
            "not a valid recovery password".into(),
            PEER
        )
        .await
        .is_err()
    );
    app.verify_recovery(&a, &verify, PEER).await.unwrap();
    let result = app
        .start_factor(&a, &session, minimal().password, PEER)
        .await
        .unwrap();
    app.finish_factor(
        &a,
        &session,
        &code(result["secret"].as_str().unwrap(), 0),
        PEER,
    )
    .await
    .unwrap();
    for name in ["unknown", "operator"] {
        let response = http_request(
            &routes,
            "POST",
            "/api/admin/recovery",
            None,
            None,
            json!({"username":name}),
            true,
        )
        .await;
        assert_eq!(response.0, 204);
    }
    tokio::time::timeout(std::time::Duration::from_secs(8), async {
        while sqlx::query_scalar::<_, i64>("SELECT count(*) FROM queue")
            .fetch_one(&app.pool)
            .await
            .unwrap()
            < 2
        {
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        }
    })
    .await
    .unwrap();
    let reset = queued_code(&f).await;
    assert_ne!(reset, verify);
    let password = "a new verified password";
    app.reset_console_password("operator", &reset, password.into(), PEER)
        .await
        .unwrap();
    assert!(
        app.reset_console_password("operator", &reset, password.into(), PEER)
            .await
            .is_err()
    );
    assert!(app.console_session(&session).await.unwrap().is_none());
    assert!(
        app.console_login("operator", password.into(), "", PEER)
            .await
            .unwrap()
            .is_none()
    );
    f.close().await;
}

#[tokio::test]
#[ignore = "requires isolated PostgreSQL"]
async fn delegated_mail_credentials_never_issue_console_sessions() {
    let f = Fixture::new().await;
    let app = &f.app;
    let mailbox = f.admin().await;
    let actor = f.operator().await;
    let login = || app.console_login(&mailbox.email, Fixture::setup().mailbox_password, "", PEER);
    assert!(login().await.is_err());
    app.set_delegate(&actor, "example.test", mailbox.id, true)
        .await
        .unwrap();
    let (_, generated) = app
        .create_app_password(mailbox.id, "Mail client")
        .await
        .unwrap();
    assert!(
        app.console_login(&mailbox.email, generated, "", PEER)
            .await
            .is_err()
    );
    let mail = app.create_session(mailbox.id).await.unwrap();
    assert!(app.console_session(&mail).await.unwrap().is_none());
    let (delegate, session) = login().await.unwrap().unwrap();
    assert!(app.session(&session).await.unwrap().is_none());
    assert!(app.administrators(&delegate).await.is_err());
    assert!(app.set_admin_active(&actor, actor.id, false).await.is_err());
    let enrollment = app
        .start_factor(&delegate, &session, Fixture::setup().mailbox_password, PEER)
        .await
        .unwrap();
    let secret = enrollment["secret"].as_str().unwrap();
    app.finish_factor(&delegate, &session, &code(secret, 0), PEER)
        .await
        .unwrap();
    assert!(login().await.unwrap().is_none());
    app.disable_factor(
        &delegate,
        &session,
        Fixture::setup().mailbox_password,
        &code(secret, 1),
        PEER,
    )
    .await
    .unwrap();
    let (_, session) = login().await.unwrap().unwrap();
    app.set_delegate(&actor, "example.test", mailbox.id, false)
        .await
        .unwrap();
    assert!(app.console_session(&session).await.unwrap().is_none());
    assert!(app.session(&mail).await.unwrap().is_some());
    assert!(
        app.add_domain_with_target(&actor, "unused.test", Some(Uuid::new_v4()))
            .await
            .is_err()
    );
    f.close().await;
}

#[tokio::test]
#[ignore = "requires isolated PostgreSQL"]
async fn local_administrator_cli_works_without_a_domain() {
    use tokio::{io::AsyncWriteExt, process::Command};
    let f = Fixture::new().await;
    let app = &f.app;
    app.complete_setup(&claim(&f), minimal()).await.unwrap();
    let config = f._directory.path().join("cli.toml");
    std::fs::write(&config, toml::to_string(&app.config).unwrap()).unwrap();
    let run = |args: &[&str]| {
        let mut command = Command::new(env!("CARGO_BIN_EXE_solidmailer"));
        command
            .env_remove("SOLIDMAILER_DATABASE_URL")
            .arg("--config")
            .arg(&config)
            .arg("admin")
            .args(args)
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .kill_on_drop(true);
        command
    };
    let session = f.console_token().await;
    let denied = run(&["disable", "operator"]).output().await.unwrap();
    assert!(!denied.status.success());
    for args in [
        ["add", "spare", "--password-stdin"],
        ["recover", "operator", "--password-stdin"],
    ] {
        let mut child = run(&args).spawn().unwrap();
        child
            .stdin
            .take()
            .unwrap()
            .write_all(b"a new CLI administrator password\n")
            .await
            .unwrap();
        let result = child.wait_with_output().await.unwrap();
        assert!(
            result.status.success(),
            "{}",
            String::from_utf8_lossy(&result.stderr)
        );
        assert!(!String::from_utf8_lossy(&result.stdout).contains("new CLI administrator"));
    }
    assert!(app.console_session(&session).await.unwrap().is_none());
    for args in [
        ["disable", "operator"],
        ["enable", "operator"],
        ["reset-factor", "operator"],
    ] {
        let result = run(&args).output().await.unwrap();
        assert!(
            result.status.success(),
            "{}",
            String::from_utf8_lossy(&result.stderr)
        );
    }
    let result = run(&["list"]).output().await.unwrap();
    assert!(result.status.success());
    let admins: Vec<serde_json::Value> = serde_json::from_slice(&result.stdout).unwrap();
    assert_eq!(admins.len(), 2);
    assert!(
        admins
            .iter()
            .all(|admin| admin["active"] == true && admin.get("password_hash").is_none())
    );
    f.close().await;
}

#[tokio::test]
#[ignore = "requires isolated PostgreSQL"]
async fn profile_address_changes_and_password_updates_invalidate_old_access() {
    let f = Fixture::new().await;
    let app = &f.app;
    let actor = app
        .complete_setup(
            &claim(&f),
            Setup {
                recovery_email: "contact@outside.test".into(),
                ..minimal()
            },
        )
        .await
        .unwrap();
    let session = f.console_token().await;
    let other = f.console_token().await;
    let routes = router(HttpState {
        app: app.clone(),
        tls: solidmailer::tls::TlsManager::open(&app.config)
            .await
            .unwrap(),
    });
    app.verify_recovery(&actor, "", PEER).await.unwrap();
    let old_code = queued_code(&f).await;
    let form = |current: &str, new: &str| json!({"display_name":"Operator","recovery_email":"other@outside.test","current_password":current,"password":new});
    let edit = |body| {
        http_request(
            &routes,
            "PUT",
            "/api/admin/me",
            Some(&session),
            None,
            body,
            true,
        )
    };
    assert_eq!(edit(form("incorrect", "")).await.0, 400);
    assert_eq!(edit(form(&minimal().password, "")).await.0, 204);
    assert!(app.verify_recovery(&actor, &old_code, PEER).await.is_err());
    let (status, headers, _) = edit(form(&minimal().password, "a replacement password")).await;
    assert_eq!(status, 204);
    assert!(
        headers["set-cookie"]
            .to_str()
            .unwrap()
            .contains("Max-Age=0")
    );
    for token in [&session, &other] {
        assert!(app.console_session(token).await.unwrap().is_none());
    }
    let (admin, _) = app
        .console_login("operator", "a replacement password".into(), "", PEER)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(admin.display_name, "Operator");
    assert_eq!(
        app.console_profile(&admin).await.unwrap()["recovery_verified"],
        false
    );
    f.close().await;
}

#[tokio::test]
#[ignore = "uses an isolated PostgreSQL server"]
async fn mailbox_totp_revocation_and_app_password() {
    use solidmailer::tls::TlsManager;
    let f = Fixture::new().await;
    let a = f.admin().await;
    let op = f.operator().await;
    let app = &f.app;
    let auth = app.create_session(a.id).await.unwrap();
    let old = app.create_session(a.id).await.unwrap();
    let router = router(HttpState {
        app: app.clone(),
        tls: TlsManager::open(&app.config).await.unwrap(),
    });
    let pass = "correct admin test password";
    let origin = Some("https://mail.example.test");
    let (status, _, start) = http_request(
        &router,
        "POST",
        "/api/mail/factor/start",
        Some(&auth),
        origin,
        json!({"password":pass}),
        true,
    )
    .await;
    assert_eq!(status, 200, "{start:?}");
    let secret = start["secret"].as_str().unwrap();
    let otp = code(secret, 0);
    assert_eq!(
        http_request(
            &router,
            "POST",
            "/api/mail/factor/finish",
            Some(&auth),
            origin,
            json!({"code":otp}),
            true
        )
        .await
        .0,
        200
    );
    assert!(app.session(&old).await.unwrap().is_none());
    assert!(app.session(&auth).await.unwrap().is_some());
    assert!(app.authenticate(&a.email, pass).await.unwrap().is_none());
    let (_, application) = app.create_app_password(a.id, "Calendar").await.unwrap();
    assert!(
        app.authenticate(&a.email, &application)
            .await
            .unwrap()
            .is_some()
    );
    let login = |c: String| json!({"email":a.email,"password":pass,"code":c});
    let (_, headers, challenge) = http_request(
        &router,
        "POST",
        "/api/login",
        None,
        origin,
        login(String::new()),
        true,
    )
    .await;
    assert_eq!(challenge["challenge"], "totp");
    assert!(!headers.contains_key("set-cookie"));
    assert_eq!(
        http_request(
            &router,
            "POST",
            "/api/login",
            None,
            origin,
            login(otp),
            true
        )
        .await
        .0,
        401
    );
    let (status, headers, _) = http_request(
        &router,
        "POST",
        "/api/login",
        None,
        origin,
        login(code(secret, 1)),
        true,
    )
    .await;
    assert_eq!(status, 200);
    assert!(headers.contains_key("set-cookie"));
    let devices = app.devices(&a, &auth).await.unwrap();
    let id = devices["history"][0]["id"]
        .as_str()
        .unwrap()
        .parse()
        .unwrap();
    app.revoke_device(&a, id).await.unwrap();
    assert_eq!(
        app.devices(&a, &auth).await.unwrap()["active"]
            .as_array()
            .unwrap()
            .len(),
        1
    );
    app.reset_mail_factor(&op, &a.email).await.unwrap();
    assert!(app.authenticate(&a.email, pass).await.unwrap().is_some());
    f.close().await;
}
