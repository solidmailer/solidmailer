use super::Fixture;
use axum::{Router, http::HeaderMap};
use base64::{Engine, engine::general_purpose::STANDARD};
use serde_json::{Value, json};
use solidmailer::{
    http::{HttpState, Transport},
    tls::TlsManager,
};
use tower::ServiceExt;

struct Reply {
    status: u16,
    headers: HeaderMap,
    body: Value,
}

async fn request(
    router: &Router,
    method: &str,
    path: &str,
    authorization: Option<&str>,
    cookie: Option<&str>,
    body: Value,
    secure: bool,
) -> Reply {
    request_host(
        router,
        method,
        ("mail.example.test", path),
        authorization,
        cookie,
        body,
        secure,
    )
    .await
}

async fn request_host(
    router: &Router,
    method: &str,
    (host, path): (&str, &str),
    authorization: Option<&str>,
    cookie: Option<&str>,
    body: Value,
    secure: bool,
) -> Reply {
    let scheme = if secure { "https" } else { "http" };
    let mut request = axum::http::Request::builder()
        .method(method)
        .uri(path)
        .header("host", host)
        .header("origin", format!("{scheme}://{host}"))
        .header("content-type", "application/json");
    if let Some(value) = authorization {
        request = request.header("authorization", value);
    }
    if let Some(value) = cookie {
        request = request.header("cookie", value);
    }
    let mut request = request
        .body(axum::body::Body::from(body.to_string()))
        .unwrap();
    request.extensions_mut().insert(Transport {
        peer: "127.0.0.1:12345".parse().unwrap(),
        secure,
        channel_binding: None,
    });
    let response = router.clone().oneshot(request).await.unwrap();
    let status = response.status().as_u16();
    let headers = response.headers().clone();
    let bytes = axum::body::to_bytes(response.into_body(), 1024 * 1024)
        .await
        .unwrap();
    Reply {
        status,
        headers,
        body: serde_json::from_slice(&bytes).unwrap_or(Value::Null),
    }
}

fn cookie(reply: &Reply) -> String {
    let value = reply.headers["set-cookie"].to_str().unwrap();
    for attribute in [
        "Path=/",
        "HttpOnly",
        "Secure",
        "SameSite=Strict",
        "Max-Age=43200",
    ] {
        assert!(value.contains(attribute));
    }
    value.split(';').next().unwrap().to_owned()
}

fn basic(username: &str, password: &str) -> String {
    format!(
        "Basic {}",
        STANDARD.encode(format!("{username}:{password}"))
    )
}

#[tokio::test]
#[ignore = "requires isolated PostgreSQL; executed by the integration test job"]
async fn browser_management_gate_keeps_account_and_native_authentication_independent() {
    let fixture = Fixture::new().await;
    fixture.admin().await;
    let admin = fixture.operator().await;
    let alice = fixture
        .app
        .create_user(
            &admin,
            "alice@example.test",
            "Alice",
            "correct alice test password".into(),
            "user",
            1048576,
        )
        .await
        .unwrap();
    let administrator = format!("Bearer {}", fixture.console_token().await);
    let ordinary = format!(
        "Bearer {}",
        fixture.app.create_session(alice.id).await.unwrap()
    );
    let native = basic("admin@example.test", "correct admin test password");
    let gate = basic("operator", "correct outer gate password");
    let router = solidmailer::http::router(HttpState {
        app: fixture.app.clone(),
        tls: TlsManager::open(&fixture.app.config).await.unwrap(),
    });
    let response = request(&router, "GET", "/api/me", None, None, json!(null), true).await;
    assert_eq!(response.status, 401);
    assert_eq!(
        response.headers["www-authenticate"],
        "Bearer realm=\"solidMailer\""
    );
    for path in ["/.well-known/jmap", "/dav/"] {
        let response = request(&router, "GET", path, None, None, json!(null), true).await;
        assert_eq!(response.status, 401);
        assert!(
            response.headers["www-authenticate"]
                .to_str()
                .unwrap()
                .starts_with("Basic ")
        );
    }
    let response = request(
        &router,
        "GET",
        "/api/admin/management-access",
        Some(&administrator),
        None,
        json!(null),
        true,
    )
    .await;
    assert_eq!(response.status, 200);
    assert_eq!(response.body, json!({"enabled":false,"username":""}));
    assert_eq!(
        request(&router, "GET", "/admin/", None, None, json!(null), true)
            .await
            .status,
        200
    );
    let response = request(&router, "GET", "/admin", None, None, json!(null), true).await;
    assert_eq!(response.status, 308);
    assert_eq!(response.headers["location"], "/admin/");
    assert!(!response.headers.contains_key("www-authenticate"));
    for (input, actor, expected) in [
        (
            json!({"enabled":true,"username":"operator","password":"short"}),
            &administrator,
            400,
        ),
        (
            json!({"enabled":true,"username":"mail@example.test","password":"correct outer gate password"}),
            &administrator,
            400,
        ),
        (
            json!({"enabled":true,"username":"operator","password":"correct outer gate password"}),
            &ordinary,
            403,
        ),
    ] {
        assert_eq!(
            request(
                &router,
                "PUT",
                "/api/admin/management-access",
                Some(actor),
                None,
                input,
                true
            )
            .await
            .status,
            expected
        );
    }
    let input =
        json!({"enabled":true,"username":"operator","password":"correct outer gate password"});
    assert_eq!(
        request(
            &router,
            "PUT",
            "/api/admin/management-access",
            Some(&administrator),
            None,
            input.clone(),
            false
        )
        .await
        .status,
        403
    );
    let enabled = request(
        &router,
        "PUT",
        "/api/admin/management-access",
        Some(&administrator),
        None,
        input,
        true,
    )
    .await;
    assert_eq!(enabled.status, 200);
    assert_eq!(enabled.body, json!({"enabled":true,"username":"operator"}));
    let active = cookie(&enabled);
    let hash: String =
        sqlx::query_scalar("SELECT password_hash FROM browser_access WHERE portal='management'")
            .fetch_one(&fixture.app.pool)
            .await
            .unwrap();
    assert!(hash.starts_with("$argon2"));
    assert!(solidmailer::auth::verify_password("correct outer gate password".into(), hash).await);
    let stored: String = sqlx::query_scalar("SELECT token_hash FROM browser_access_sessions")
        .fetch_one(&fixture.app.pool)
        .await
        .unwrap();
    assert_ne!(stored, active.split_once('=').unwrap().1);
    let response = request(&router, "GET", "/admin/", None, None, json!(null), true).await;
    assert_eq!(response.status, 401);
    assert!(
        response.headers["www-authenticate"]
            .to_str()
            .unwrap()
            .contains("solidMailer Management")
    );
    assert_eq!(
        request(
            &router,
            "GET",
            "/admin/",
            Some(&native),
            None,
            json!(null),
            true
        )
        .await
        .status,
        401
    );
    let response = request(
        &router,
        "GET",
        "/api/admin/users",
        Some(&administrator),
        None,
        json!(null),
        true,
    )
    .await;
    assert_eq!(response.status, 403);
    assert_eq!(response.body["error"], "management_access_required");
    assert!(!response.headers.contains_key("www-authenticate"));
    assert_eq!(
        request(
            &router,
            "GET",
            "/api/admin/users",
            None,
            Some(&active),
            json!(null),
            true
        )
        .await
        .status,
        401
    );
    assert_eq!(
        request(
            &router,
            "GET",
            "/api/admin/users",
            Some(&ordinary),
            Some(&active),
            json!(null),
            true
        )
        .await
        .status,
        403
    );
    assert_eq!(
        request(
            &router,
            "GET",
            "/api/admin/users",
            Some(&administrator),
            Some(&active),
            json!(null),
            true
        )
        .await
        .status,
        200
    );
    assert_eq!(
        request(
            &router,
            "GET",
            "/api/admin/users",
            Some(&native),
            Some(&active),
            json!(null),
            true
        )
        .await
        .status,
        403
    );
    assert_eq!(
        request(
            &router,
            "GET",
            "/api/admin/users",
            Some(&administrator),
            Some(&active),
            json!(null),
            false
        )
        .await
        .status,
        403
    );
    for path in ["/", "/api/me", "/.well-known/jmap"] {
        assert_eq!(
            request(&router, "GET", path, Some(&native), None, json!(null), true)
                .await
                .status,
            200,
            "{path}"
        );
    }
    let unlocked = request(
        &router,
        "GET",
        "/admin/",
        Some(&gate),
        None,
        json!(null),
        true,
    )
    .await;
    assert_eq!(unlocked.status, 200);
    let separate = cookie(&unlocked);
    assert_eq!(
        request(
            &router,
            "GET",
            "/admin/",
            None,
            Some(&separate),
            json!(null),
            true
        )
        .await
        .status,
        200
    );
    let changed = request(
        &router,
        "PUT",
        "/api/admin/management-access",
        Some(&administrator),
        Some(&active),
        json!({"enabled":true,"username":"newoperator"}),
        true,
    )
    .await;
    assert_eq!(changed.status, 200);
    let rotated = cookie(&changed);
    for old in [&active, &separate] {
        assert_eq!(
            request(
                &router,
                "GET",
                "/api/admin/users",
                Some(&administrator),
                Some(old),
                json!(null),
                true
            )
            .await
            .status,
            403
        );
    }
    assert_eq!(
        request(
            &router,
            "GET",
            "/admin/",
            Some(&gate),
            None,
            json!(null),
            true
        )
        .await
        .status,
        401
    );
    let new_gate = basic("newoperator", "correct outer gate password");
    assert_eq!(
        request(
            &router,
            "GET",
            "/admin/",
            Some(&new_gate),
            None,
            json!(null),
            true
        )
        .await
        .status,
        200
    );
    let changed = request(
        &router,
        "PUT",
        "/api/admin/management-access",
        Some(&administrator),
        Some(&rotated),
        json!({"enabled":true,"username":"newoperator","password":"replacement gate password"}),
        true,
    )
    .await;
    assert_eq!(changed.status, 200);
    let replacement = cookie(&changed);
    assert_eq!(
        request(
            &router,
            "GET",
            "/admin/",
            Some(&new_gate),
            None,
            json!(null),
            true
        )
        .await
        .status,
        401
    );
    sqlx::query("UPDATE browser_access_sessions SET expires_at=now()-interval '1 second'")
        .execute(&fixture.app.pool)
        .await
        .unwrap();
    assert_eq!(
        request(
            &router,
            "GET",
            "/api/admin/users",
            Some(&administrator),
            Some(&replacement),
            json!(null),
            true
        )
        .await
        .status,
        403
    );
    let current = basic("newoperator", "replacement gate password");
    let unlocked = request(
        &router,
        "GET",
        "/admin/",
        Some(&current),
        None,
        json!(null),
        true,
    )
    .await;
    let disabled = request(
        &router,
        "PUT",
        "/api/admin/management-access",
        Some(&administrator),
        Some(&cookie(&unlocked)),
        json!({"enabled":false}),
        true,
    )
    .await;
    assert_eq!(disabled.status, 200);
    assert!(
        disabled.headers["set-cookie"]
            .to_str()
            .unwrap()
            .contains("Max-Age=0")
    );
    assert_eq!(
        request(
            &router,
            "GET",
            "/api/admin/users",
            Some(&administrator),
            None,
            json!(null),
            true
        )
        .await
        .status,
        200
    );
    fixture.close().await;
}

#[tokio::test]
#[ignore = "requires isolated PostgreSQL; executed by the integration test job"]
async fn management_gate_limits_password_failures_and_supports_local_recovery() {
    use std::process::Stdio;
    use tokio::io::AsyncWriteExt;
    let fixture = Fixture::new().await;
    fixture.admin().await;
    let config_file = fixture._directory.path().join("server.toml");
    std::fs::write(&config_file, toml::to_string(&fixture.app.config).unwrap()).unwrap();
    let mut child = tokio::process::Command::new(env!("CARGO_BIN_EXE_solidmailer"))
        .arg("--config")
        .arg(&config_file)
        .args([
            "management-access",
            "enable",
            "--username",
            "operator",
            "--password-stdin",
        ])
        .env_remove("SOLIDMAILER_DATABASE_URL")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .spawn()
        .unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(b"correct CLI gate password\n")
        .await
        .unwrap();
    let output = child.wait_with_output().await.unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(
        serde_json::from_slice::<Value>(&output.stdout).unwrap(),
        json!({"enabled":true,"username":"operator"})
    );
    let router = solidmailer::http::router(HttpState {
        app: fixture.app.clone(),
        tls: TlsManager::open(&fixture.app.config).await.unwrap(),
    });
    for _ in 0..60 {
        assert_eq!(
            request(
                &router,
                "GET",
                "/admin/",
                Some("Basic invalid"),
                None,
                json!(null),
                true
            )
            .await
            .status,
            401
        );
    }
    let gate = basic("operator", "correct CLI gate password");
    assert_eq!(
        request(
            &router,
            "GET",
            "/admin/",
            Some(&gate),
            None,
            json!(null),
            true
        )
        .await
        .status,
        429
    );
    // Local recovery requires neither the forgotten gate password nor HTTP access.
    let output = tokio::process::Command::new(env!("CARGO_BIN_EXE_solidmailer"))
        .arg("--config")
        .arg(config_file)
        .args(["management-access", "disable"])
        .env_remove("SOLIDMAILER_DATABASE_URL")
        .output()
        .await
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(
        request(&router, "GET", "/admin/", None, None, json!(null), true)
            .await
            .status,
        200
    );
    let count: i64 = sqlx::query_scalar("SELECT count(*) FROM browser_access_sessions")
        .fetch_one(&fixture.app.pool)
        .await
        .unwrap();
    assert_eq!(count, 0);
    fixture.close().await;
}

#[tokio::test]
#[ignore = "uses an isolated PostgreSQL server and local TLS fixtures"]
async fn standalone_webmail_routing_and_independent_browser_access() {
    const HOST: &str = "webmail.example.test";
    let f = Fixture::new().await;
    f.admin().await;
    let tls = TlsManager::open(&f.app.config).await.unwrap();
    let state = HttpState {
        app: f.app.clone(),
        tls: tls.clone(),
    };
    let acme = solidmailer::server::acme_router(state.clone());
    let router = solidmailer::http::router(state);
    let admin = format!("Bearer {}", f.console_token().await);
    let mailbox = basic("admin@example.test", "correct admin test password");
    let gate = basic("guests", "correct guest test password");
    let protected = json!({"hostname":HOST,"enabled":true,"username":"guests","password":"correct guest test password"});
    for bad in [
        json!({"hostname":"mail.example.test"}),
        json!({"hostname":"127.0.0.1"}),
        json!({"hostname":"webmail.*"}),
        json!({"hostname":"https://webmail.example.test"}),
        json!({"hostname":"","enabled":true}),
        json!({"hostname":HOST,"enabled":true,"username":"guests"}),
    ] {
        assert_eq!(
            request(
                &router,
                "PUT",
                "/api/admin/webmail",
                Some(&admin),
                None,
                bad,
                true
            )
            .await
            .status,
            400
        );
    }
    assert_eq!(
        request(
            &router,
            "PUT",
            "/api/admin/webmail",
            Some(&mailbox),
            None,
            protected.clone(),
            true
        )
        .await
        .status,
        403
    );
    let update = request(
        &router,
        "PUT",
        "/api/admin/webmail",
        Some(&admin),
        None,
        protected.clone(),
        true,
    )
    .await;
    assert_eq!(update.status, 200);
    assert_eq!(
        update.body,
        json!({"hostname":HOST,"enabled":true,"username":"guests"})
    );
    assert!(!update.headers.contains_key("set-cookie"));
    let entry = request_host(
        &router,
        "GET",
        ("WEBMAIL.EXAMPLE.TEST.:8443", "/"),
        None,
        None,
        Value::Null,
        true,
    )
    .await;
    assert_eq!(entry.status, 401);
    assert!(
        entry.headers["www-authenticate"]
            .to_str()
            .unwrap()
            .contains("solidMailer Webmail")
    );
    for alias in ["mail.example.test", "127.0.0.1:8443"] {
        let r = request_host(&router, "GET", (alias, "/"), None, None, Value::Null, true).await;
        assert_eq!(r.status, 307);
        assert_eq!(r.headers["location"], "https://webmail.example.test/");
        assert_eq!(
            request_host(
                &router,
                "GET",
                (alias, "/admin/"),
                None,
                None,
                Value::Null,
                true
            )
            .await
            .status,
            200
        );
        assert_eq!(
            request_host(
                &router,
                "POST",
                (alias, "/api/login"),
                None,
                None,
                json!({}),
                true
            )
            .await
            .status,
            404
        );
    }
    let plain = request_host(&acme, "GET", (HOST, "/"), None, None, Value::Null, false).await;
    assert_eq!(plain.headers["location"], "https://webmail.example.test/");
    for path in [
        "/admin",
        "/admin/",
        "/api/admin/overview",
        "/setup",
        "/api/setup",
        "/dav/",
        "/.well-known/jmap",
    ] {
        assert_eq!(
            request_host(
                &router,
                "GET",
                (HOST, path),
                Some(&admin),
                None,
                Value::Null,
                true
            )
            .await
            .status,
            404,
            "{path}"
        );
    }
    for path in [
        "/app.js",
        "/api/me",
        "/api/login",
        "/jmap",
        "/jmap/upload/test",
        "/jmap/events",
    ] {
        let reply = request_host(&router, "GET", (HOST, path), None, None, Value::Null, true).await;
        assert_eq!(reply.status, 403, "{path}");
        assert_eq!(reply.body["error"], "webmail_access_required");
    }
    let native = request(
        &router,
        "GET",
        "/.well-known/jmap",
        Some(&mailbox),
        None,
        Value::Null,
        true,
    )
    .await;
    assert_eq!(native.status, 200);
    let unlock = request_host(
        &router,
        "GET",
        (HOST, "/"),
        Some(&gate),
        None,
        Value::Null,
        true,
    )
    .await;
    assert_eq!(unlock.status, 200);
    let web_cookie = cookie(&unlock);
    assert!(web_cookie.starts_with("__Host-solidmailer_webmail_access="));
    let login = request_host(
        &router,
        "POST",
        (HOST, "/api/login"),
        Some(&gate),
        Some(&web_cookie),
        json!({"email":"admin@example.test","password":"correct admin test password"}),
        true,
    )
    .await;
    assert_eq!(login.status, 200);
    let pair = format!("{web_cookie}; {}", cookie(&login));
    assert_eq!(
        request_host(
            &router,
            "GET",
            (HOST, "/api/me"),
            Some(&gate),
            Some(&pair),
            Value::Null,
            true
        )
        .await
        .status,
        200
    );
    let admin_gate = request(
        &router,
        "PUT",
        "/api/admin/management-access",
        Some(&admin),
        None,
        json!({"enabled":true,"username":"operators","password":"correct operator test password"}),
        true,
    )
    .await;
    let admin_cookie = cookie(&admin_gate);
    assert_eq!(
        request_host(
            &router,
            "GET",
            (HOST, "/api/me"),
            Some(&gate),
            Some(&pair),
            Value::Null,
            true
        )
        .await
        .status,
        200
    );
    assert_eq!(
        request(
            &router,
            "GET",
            "/api/admin/webmail",
            Some(&admin),
            Some(&web_cookie),
            Value::Null,
            true
        )
        .await
        .status,
        403
    );
    assert_eq!(
        request(
            &router,
            "PUT",
            "/api/admin/webmail",
            Some(&admin),
            Some(&admin_cookie),
            json!({"hostname":HOST,"enabled":true,"username":"guests"}),
            true
        )
        .await
        .status,
        200
    );
    assert_eq!(
        request_host(
            &router,
            "GET",
            (HOST, "/api/me"),
            None,
            Some(&pair),
            Value::Null,
            true
        )
        .await
        .status,
        403
    );
    assert_eq!(
        request_host(
            &router,
            "GET",
            (HOST, "/"),
            Some(&gate),
            None,
            Value::Null,
            true
        )
        .await
        .status,
        200
    );
    assert_eq!(
        request(
            &router,
            "GET",
            "/api/admin/webmail",
            Some(&admin),
            Some(&admin_cookie),
            Value::Null,
            true
        )
        .await
        .status,
        200
    );
    let actor = f.operator().await;
    f.app
        .set_dns_identity(
            &actor,
            solidmailer::dns::Identity {
                ipv4: Some("192.0.2.1".parse().unwrap()),
                ipv6: Some("2001:db8::1".parse().unwrap()),
            },
        )
        .await
        .unwrap();
    let plan = f.app.desired_dns(&actor, "example.test").await.unwrap();
    assert_eq!(
        plan.iter()
            .filter(|r| r.name == HOST && matches!(r.kind.as_str(), "A" | "AAAA"))
            .count(),
        2
    );
    assert!(
        plan.iter()
            .any(|r| r.kind == "MX" && r.content == "mail.example.test")
    );
    for valid in [false, true] {
        let mut names = vec!["mail.example.test".to_owned()];
        if valid {
            names.push(HOST.into());
        }
        let generated = rcgen::generate_simple_self_signed(names).unwrap();
        let reply=request(&router,"POST","/api/admin/tls",Some(&admin),Some(&admin_cookie),
            json!({"certificate":generated.cert.pem(),"private_key":generated.signing_key.serialize_pem()}),true).await;
        assert_eq!(reply.status, if valid { 204 } else { 400 });
    }
    let identity =
        json!({"hostname":HOST,"timezone":"UTC","tls_mode":"later","notification_email":""});
    assert_eq!(
        request(
            &router,
            "PUT",
            "/api/admin/identity",
            Some(&admin),
            Some(&admin_cookie),
            identity,
            true
        )
        .await
        .status,
        400
    );
    f.close().await;
}

#[tokio::test]
#[ignore = "uses an isolated PostgreSQL server and local CLI"]
async fn standalone_webmail_cli_and_obsolete_certificate_order() {
    let f = Fixture::new().await;
    let mut setup = Fixture::setup();
    setup.tls_mode = "automatic".into();
    setup.accept_acme_terms = true;
    let secret = std::fs::read_to_string(f.app.config.data_dir.join("bootstrap-token")).unwrap();
    f.app.complete_setup(secret.trim(), setup).await.unwrap();
    let before = f.app.settings().await.unwrap();
    let file = f._directory.path().join("cli.toml");
    std::fs::write(&file, toml::to_string(&f.app.config).unwrap()).unwrap();
    let run = |args: &[&str]| {
        let mut cmd = tokio::process::Command::new(env!("CARGO_BIN_EXE_solidmailer"));
        cmd.env_remove("SOLIDMAILER_DATABASE_URL")
            .arg("--config")
            .arg(&file)
            .arg("webmail")
            .args(args)
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .kill_on_drop(true);
        cmd
    };
    let mut child = run(&[
        "set",
        "WEBMAIL.example.test.",
        "--username",
        "members",
        "--password-stdin",
    ])
    .spawn()
    .unwrap();
    use tokio::io::AsyncWriteExt;
    child
        .stdin
        .take()
        .unwrap()
        .write_all(b"correct cli webmail test password\n")
        .await
        .unwrap();
    let output = child.wait_with_output().await.unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(!String::from_utf8_lossy(&output.stdout).contains("correct cli webmail"));
    assert!(f.app.webmail_access().await.unwrap().enabled);
    let tls = TlsManager::open(&f.app.config).await.unwrap();
    let mut tx = f.app.pool.begin().await.unwrap();
    assert!(
        !solidmailer::tls::finalize_order(
            &mut tx,
            &tls,
            &before,
            Err(anyhow::anyhow!("obsolete order"))
        )
        .await
        .unwrap()
    );
    tx.commit().await.unwrap();
    let current = f.app.settings().await.unwrap();
    assert_eq!(current.webmail_hostname, "webmail.example.test");
    assert_eq!(current.tls_status, "pending");
    assert!(current.tls_error.is_none());
    assert!(
        run(&["disable-gate"])
            .output()
            .await
            .unwrap()
            .status
            .success()
    );
    assert!(!f.app.webmail_access().await.unwrap().enabled);
    assert_eq!(
        f.app.settings().await.unwrap().webmail_hostname,
        "webmail.example.test"
    );
    assert!(
        run(&["use-server"])
            .output()
            .await
            .unwrap()
            .status
            .success()
    );
    assert_eq!(f.app.settings().await.unwrap().webmail_hostname, "");
    f.close().await;
}

#[tokio::test]
#[ignore = "uses an isolated PostgreSQL server"]
async fn branded_alias_admin_binding_and_sni() {
    use solidmailer::{
        hosts::{ConsoleHost, WebHost},
        tls::Action,
    };
    let f = Fixture::new().await;
    f.admin().await;
    let op = f.operator().await;
    let app = &f.app;
    let tls = TlsManager::open(&app.config).await.unwrap();
    let r = solidmailer::http::router(HttpState {
        app: app.clone(),
        tls: tls.clone(),
    });
    let site = "inbox.example.test";
    app.save_web_host(
        &op,
        WebHost {
            hostname: site.into(),
            domain: Some("example.test".into()),
            title: "North".into(),
            logo: String::new(),
            background: String::new(),
        },
    )
    .await
    .unwrap();
    let get = |host: &'static str, path: &'static str| {
        request_host(&r, "GET", (host, path), None, None, Value::Null, true)
    };
    assert_eq!(get(site, "/api/branding").await.body["title"], "North");
    assert_eq!(get(site, "/admin/").await.status, 404);
    assert_eq!(get(site, "/").await.status, 200);
    let name = "admin.example.test";
    app.set_console_host(
        &op,
        ConsoleHost {
            hostname: name.into(),
            public_https: true,
        },
    )
    .await
    .unwrap();
    assert_eq!(get("mail.example.test", "/admin/").await.status, 404);
    assert_eq!(get(name, "/admin/").await.status, 200);
    app.set_console_host(
        &op,
        ConsoleHost {
            hostname: name.into(),
            public_https: false,
        },
    )
    .await
    .unwrap();
    assert_eq!(get("admin.example.test:8443", "/admin/").await.status, 404);
    assert_eq!(get(site, "/").await.status, 200);
    let pair = rcgen::generate_simple_self_signed(vec![site.to_owned()]).unwrap();
    let cert = pair.cert.der().clone();
    let request = || Action {
        action: "import".into(),
        accept_acme_terms: false,
        certificate: pair.cert.pem(),
        private_key: pair.signing_key.serialize_pem(),
    };
    assert!(
        tls.certificate_action(app, &op, name, request())
            .await
            .is_err()
    );
    tls.certificate_action(app, &op, site, request())
        .await
        .unwrap();
    let mut roots = rustls::RootCertStore::empty();
    roots.add(cert).unwrap();
    let client = rustls::ClientConfig::builder()
        .with_root_certificates(roots)
        .with_no_client_auth();
    let connector = tokio_rustls::TlsConnector::from(std::sync::Arc::new(client));
    let acceptor = tokio_rustls::TlsAcceptor::from(tls.server_config(true).await);
    let (a, b) = tokio::io::duplex(128 * 1024);
    let (server, client) = tokio::join!(
        acceptor.accept(a),
        connector.connect(rustls::pki_types::ServerName::try_from(site).unwrap(), b)
    );
    client.unwrap();
    server.unwrap();
    assert_eq!(
        tls.certificates(app, &op).await.unwrap()["history"][0]["hostname"],
        site
    );
    f.close().await;
}
