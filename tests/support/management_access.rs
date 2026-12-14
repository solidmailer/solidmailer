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
    let mut request = axum::http::Request::builder()
        .method(method)
        .uri(path)
        .header("host", "mail.example.test")
        .header(
            "origin",
            if secure {
                "https://mail.example.test"
            } else {
                "http://mail.example.test"
            },
        )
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
    let admin = fixture.admin().await;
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
    let administrator = format!(
        "Bearer {}",
        fixture.app.create_session(admin.id).await.unwrap()
    );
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
    let hash: String = sqlx::query_scalar("SELECT password_hash FROM management_access")
        .fetch_one(&fixture.app.pool)
        .await
        .unwrap();
    assert!(hash.starts_with("$argon2"));
    assert!(solidmailer::auth::verify_password("correct outer gate password".into(), hash).await);
    let stored: String = sqlx::query_scalar("SELECT token_hash FROM management_access_sessions")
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
        200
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
    sqlx::query("UPDATE management_access_sessions SET expires_at=now()-interval '1 second'")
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
    let count: i64 = sqlx::query_scalar("SELECT count(*) FROM management_access_sessions")
        .fetch_one(&fixture.app.pool)
        .await
        .unwrap();
    assert_eq!(count, 0);
    fixture.close().await;
}
