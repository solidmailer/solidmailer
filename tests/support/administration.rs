use super::{Fixture, http_request};
use serde_json::json;
use solidmailer::http::{HttpState, router};

#[tokio::test]
#[ignore = "requires isolated PostgreSQL; executed by the integration test job"]
async fn administration_routes_require_admin_and_report_actual_protocol_configuration() {
    let fixture = Fixture::new().await;
    fixture.admin().await;
    let admin = fixture.operator().await;
    let alice = fixture
        .app
        .create_user(
            &admin,
            "alice@example.test",
            "Alice",
            "correct alice password".into(),
            "user",
            1048576,
        )
        .await
        .unwrap();
    let administrator = fixture.console_token().await;
    let ordinary = fixture.app.create_session(alice.id).await.unwrap();
    let router = router(HttpState {
        app: fixture.app.clone(),
        tls: solidmailer::tls::TlsManager::open(&fixture.app.config)
            .await
            .unwrap(),
    });
    for path in [
        "/api/admin/protocols",
        "/api/admin/logs",
        "/api/admin/logs/settings",
        "/api/admin/integrations/cloudflare",
        "/api/admin/dns-identity",
    ] {
        assert_eq!(
            http_request(&router, "GET", path, None, None, json!(null), true)
                .await
                .0,
            401,
            "{path}"
        );
        assert_eq!(
            http_request(
                &router,
                "GET",
                path,
                Some(&ordinary),
                None,
                json!(null),
                true
            )
            .await
            .0,
            403,
            "{path}"
        );
        assert_eq!(
            http_request(
                &router,
                "GET",
                path,
                Some(&administrator),
                None,
                json!(null),
                true
            )
            .await
            .0,
            200,
            "{path}"
        );
    }
    let (_, _, info) = http_request(
        &router,
        "GET",
        "/api/admin/protocols",
        Some(&administrator),
        None,
        json!(null),
        true,
    )
    .await;
    assert_eq!(info["hostname"], "mail.example.test");
    assert!(
        info["protocols"]
            .as_array()
            .unwrap()
            .iter()
            .any(|p| p["name"] == "IMAP (TLS)" && p["port"] == 993)
    );
    assert!(
        info["protocols"]
            .as_array()
            .unwrap()
            .iter()
            .any(|p| p["name"] == "CalDAV" && p["ports"] == json!([443, 8443]))
    );
    let (status, _, _) = http_request(
        &router,
        "PUT",
        "/api/admin/dns-identity",
        Some(&administrator),
        None,
        json!({"ipv4":"203.0.113.10","ipv6":null}),
        true,
    )
    .await;
    assert_eq!(status, 200);
    assert_eq!(
        fixture
            .app
            .dns_identity()
            .await
            .unwrap()
            .ipv4
            .unwrap()
            .to_string(),
        "203.0.113.10"
    );
    assert_eq!(
        http_request(
            &router,
            "PUT",
            "/api/admin/dns-identity",
            Some(&ordinary),
            None,
            json!({"ipv4":"203.0.113.11"}),
            true
        )
        .await
        .0,
        403
    );
    assert_eq!(
        http_request(
            &router,
            "PUT",
            "/api/admin/dns-identity",
            Some(&administrator),
            None,
            json!({"ipv4":"127.0.0.1"}),
            true
        )
        .await
        .0,
        400
    );
    assert_eq!(
        http_request(
            &router,
            "POST",
            "/api/admin/domains/example.test/dns-check",
            Some(&ordinary),
            None,
            json!(null),
            true
        )
        .await
        .0,
        403
    );
    let desired = fixture
        .app
        .desired_dns(&admin, "example.test")
        .await
        .unwrap();
    assert_eq!(desired.len(), 14);
    assert!(desired.iter().any(|r| r.kind == "SRV"
        && r.name == "_imaps._tcp.example.test"
        && r.content == "0 1 993 mail.example.test"));
    assert!(
        desired
            .iter()
            .any(|r| r.name == "_ua-auto-config.example.test" && r.content.starts_with("v=UAAC1;"))
    );
    assert!(
        desired
            .iter()
            .any(|r| r.kind == "A" && r.name == "mail.example.test" && r.content == "203.0.113.10")
    );
    assert!(
        fixture
            .app
            .desired_dns(&admin, "unconfigured.test")
            .await
            .is_err()
    );
    assert_eq!(
        http_request(
            &router,
            "GET",
            "/api/admin/domains/example.test/cloudflare",
            Some(&administrator),
            None,
            json!(null),
            true
        )
        .await
        .0,
        400
    );
    let status = fixture.app.cloudflare_status(&admin).await.unwrap();
    assert!(!status.connected);
    sqlx::query(
        "INSERT INTO external_integrations(provider,encrypted_token) VALUES('cloudflare',$1)",
    )
    .bind(b"this must never appear in a status response".as_slice())
    .execute(&fixture.app.pool)
    .await
    .unwrap();
    let (code, _, status) = http_request(
        &router,
        "GET",
        "/api/admin/integrations/cloudflare",
        Some(&administrator),
        None,
        json!(null),
        true,
    )
    .await;
    assert_eq!(code, 200);
    assert_eq!(status["connected"], true);
    assert!(!status.to_string().contains("never appear"));
    assert_eq!(
        http_request(
            &router,
            "DELETE",
            "/api/admin/integrations/cloudflare",
            Some(&ordinary),
            None,
            json!(null),
            true
        )
        .await
        .0,
        403
    );
    fixture.app.disconnect_cloudflare(&admin).await.unwrap();
    assert!(
        !fixture
            .app
            .cloudflare_status(&admin)
            .await
            .unwrap()
            .connected
    );
    fixture.close().await;
}

#[tokio::test]
#[ignore = "requires isolated PostgreSQL; executed by the integration test job"]
async fn log_retention_severity_and_budgets_are_enforced() {
    let fixture = Fixture::new().await;
    fixture.admin().await;
    let admin = fixture.operator().await;
    let mut settings = fixture.app.log_settings(&admin).await.unwrap();
    settings.max_rows = 100;
    fixture
        .app
        .set_log_settings(&admin, settings)
        .await
        .unwrap();
    sqlx::query("INSERT INTO server_events(category,level,message) SELECT 'system',20,'retained '||n FROM generate_series(1,150) n").execute(&fixture.app.pool).await.unwrap();
    sqlx::query("INSERT INTO server_events(category,level,message,created_at) VALUES('system',20,'expired event',now()-interval '400 days')").execute(&fixture.app.pool).await.unwrap();
    assert!(
        !fixture
            .app
            .logs(&admin, Some("system"), None)
            .await
            .unwrap()
            .iter()
            .any(|e| e.message == "expired event")
    );
    let settings = fixture.app.log_settings(&admin).await.unwrap();
    fixture
        .app
        .set_log_settings(&admin, settings)
        .await
        .unwrap();
    let count: i64 = sqlx::query_scalar("SELECT count(*) FROM server_events")
        .fetch_one(&fixture.app.pool)
        .await
        .unwrap();
    assert_eq!(count, 100);
    let rows = fixture
        .app
        .logs(&admin, Some("system"), None)
        .await
        .unwrap();
    assert_eq!(rows.first().unwrap().message, "retained 150");
    let older = fixture
        .app
        .logs(&admin, Some("system"), Some(rows[0].id))
        .await
        .unwrap();
    assert!(older.iter().all(|e| e.id < rows[0].id));
    let mut settings = fixture.app.log_settings(&admin).await.unwrap();
    settings.max_rows = 100000;
    settings.max_bytes = 1048576;
    let policy = settings
        .categories
        .iter_mut()
        .find(|p| p.category == "administration")
        .unwrap();
    policy.enabled = false;
    fixture
        .app
        .set_log_settings(&admin, settings)
        .await
        .unwrap();
    let result = sqlx::query(
        "INSERT INTO audit_log(actor_id,action,target) VALUES($1,'disabled.test','example.test')",
    )
    .bind(admin.id)
    .execute(&fixture.app.pool)
    .await
    .unwrap();
    assert_eq!(result.rows_affected(), 0);
    sqlx::query("INSERT INTO server_events(category,level,message,fields) SELECT 'system',20,repeat('x',1000),jsonb_build_object('context',repeat('y',1800)) FROM generate_series(1,1000)").execute(&fixture.app.pool).await.unwrap();
    let settings = fixture.app.log_settings(&admin).await.unwrap();
    fixture
        .app
        .set_log_settings(&admin, settings)
        .await
        .unwrap();
    let bytes: i64 =
        sqlx::query_scalar("SELECT coalesce(sum(size_bytes),0)::bigint FROM server_events")
            .fetch_one(&fixture.app.pool)
            .await
            .unwrap();
    assert!(bytes <= 1048576 && bytes > 1000);
    let mut settings = fixture.app.log_settings(&admin).await.unwrap();
    settings.categories[0].retention_days = 0;
    assert!(
        fixture
            .app
            .set_log_settings(&admin, settings)
            .await
            .is_err()
    );
    fixture.close().await;
}

#[tokio::test]
#[ignore = "requires isolated PostgreSQL; executed by the integration test job"]
async fn cloudflare_credentials_require_the_matching_key_for_startup_and_backups() {
    use aes_gcm::{
        Aes256Gcm, KeyInit, Nonce,
        aead::{Aead, Payload},
    };
    use std::os::unix::fs::PermissionsExt;
    let fixture = Fixture::new().await;
    fixture.admin().await;
    let path = fixture
        .app
        .config
        .data_dir
        .join("keys/app-credentials-v1.key");
    let original = std::fs::read(&path).unwrap();
    let nonce = [0u8; 12];
    let cipher = Aes256Gcm::new_from_slice(&original).unwrap();
    let bytes = cipher
        .encrypt(
            &Nonce::from(nonce),
            Payload {
                msg: b"opaque-provider-token-for-this-test",
                aad: b"solidmailer.integration.cloudflare.v1",
            },
        )
        .unwrap();
    let stored = [nonce.as_slice(), bytes.as_slice()].concat();
    sqlx::query(
        "INSERT INTO external_integrations(provider,encrypted_token) VALUES('cloudflare',$1)",
    )
    .bind(stored)
    .execute(&fixture.app.pool)
    .await
    .unwrap();
    let reopened = solidmailer::core::App::open(fixture.app.config.clone())
        .await
        .unwrap();
    reopened.pool.close().await;
    std::fs::write(&path, [3u8; 32]).unwrap();
    assert!(
        solidmailer::core::App::open(fixture.app.config.clone())
            .await
            .is_err()
    );
    assert!(
        solidmailer::backup::create(
            &fixture.app.config,
            &fixture._directory.path().join("config.toml"),
            &fixture._directory.path().join("invalid-backup.tar.gz")
        )
        .await
        .is_err()
    );
    std::fs::remove_file(&path).unwrap();
    assert!(
        solidmailer::core::App::open(fixture.app.config.clone())
            .await
            .is_err()
    );
    assert!(
        !path.exists(),
        "a missing provider key was silently regenerated"
    );
    std::fs::write(&path, original).unwrap();
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
    fixture.close().await;
}
