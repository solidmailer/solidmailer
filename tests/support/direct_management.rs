use super::Fixture;
use serde_json::{Value, json};
use std::time::Duration;

#[tokio::test]
#[ignore = "requires isolated PostgreSQL; exercises the installed server entry point"]
async fn ip_management_listener_supports_setup_login_and_certificate_replacement() {
    let fixture = Fixture::new().await;
    let listeners: Vec<_> = (0..3)
        .map(|_| std::net::TcpListener::bind("127.0.0.1:0").unwrap())
        .collect();
    let addresses: Vec<_> = listeners
        .iter()
        .map(|listener| listener.local_addr().unwrap())
        .collect();
    let mut config = fixture.app.config.clone();
    config.http_bind = addresses[0];
    config.https_bind = Some(addresses[1]);
    config.management_https_bind = Some(addresses[2]);
    config.acme_bind = None;
    config.smtp_bind = None;
    config.submission_bind = None;
    config.smtps_bind = None;
    config.imap_bind = None;
    config.imaps_bind = None;
    config.pop3_bind = None;
    config.pop3s_bind = None;
    let config_file = fixture._directory.path().join("server.toml");
    std::fs::write(&config_file, toml::to_string(&config).unwrap()).unwrap();
    drop(listeners);
    let mut server = tokio::process::Command::new(env!("CARGO_BIN_EXE_solidmailer"))
        .arg("--config")
        .arg(&config_file)
        .arg("serve")
        .env_remove("SOLIDMAILER_DATABASE_URL")
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .kill_on_drop(true)
        .spawn()
        .unwrap();
    // IP access starts with the installation's self-signed certificate.
    let client = reqwest::Client::builder()
        .danger_accept_invalid_certs(true)
        .https_only(true)
        .no_proxy()
        .pool_max_idle_per_host(0)
        .timeout(Duration::from_secs(5))
        .build()
        .unwrap();
    let management = format!("https://{}", addresses[2]);
    tokio::time::timeout(Duration::from_secs(30), async {
        loop {
            assert!(
                server.try_wait().unwrap().is_none(),
                "server exited during startup"
            );
            if client
                .get(format!("{management}/healthz"))
                .send()
                .await
                .is_ok_and(|response| response.status().is_success())
            {
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    })
    .await
    .unwrap();
    assert_eq!(
        client
            .get(format!("{management}/setup"))
            .send()
            .await
            .unwrap()
            .status(),
        200
    );
    assert_eq!(
        client
            .get(format!("{management}/api/admin/users"))
            .send()
            .await
            .unwrap()
            .status(),
        401
    );
    let claim = std::fs::read_to_string(config.data_dir.join("bootstrap-token")).unwrap();
    let setup = Fixture::setup();
    let response = client
        .post(format!("{management}/api/setup"))
        .header("Origin", &management)
        .json(&json!({
            "claim_token": claim.trim(), "hostname": setup.hostname, "domain": setup.domain,
            "admin_username": setup.admin_username, "admin_name": setup.admin_name,
            "password": setup.password, "tls_mode": setup.tls_mode,
            "mailbox_email": setup.mailbox_email, "mailbox_password": setup.mailbox_password, "accept_acme_terms": setup.accept_acme_terms
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), 200);
    let cookie = response.headers()["set-cookie"]
        .to_str()
        .unwrap()
        .split(';')
        .next()
        .unwrap()
        .to_string();
    assert!(!config.data_dir.join("bootstrap-token").exists());
    let administrator: Value = response.json().await.unwrap();
    assert_eq!(
        client
            .get(format!("{management}/api/admin/me"))
            .header("Cookie", &cookie)
            .send()
            .await
            .unwrap()
            .json::<Value>()
            .await
            .unwrap()["id"],
        administrator["id"]
    );
    let replacement = rcgen::generate_simple_self_signed(vec!["mail.example.test".into()]).unwrap();
    assert_eq!(
        client
            .post(format!("{management}/api/admin/tls"))
            .header("Origin", &management)
            .header("Cookie", &cookie)
            .json(&json!({
                "certificate": replacement.cert.pem(),
                "private_key": replacement.signing_key.serialize_pem()
            }))
            .send()
            .await
            .unwrap()
            .status(),
        204
    );
    assert_eq!(
        std::fs::read_to_string(config.tls_certificate()).unwrap(),
        replacement.cert.pem()
    );
    assert_eq!(
        client
            .post(format!("{management}/api/admin/logout"))
            .header("Origin", &management)
            .header("Cookie", &cookie)
            .send()
            .await
            .unwrap()
            .status(),
        204
    );
    let response = client
        .post(format!("{management}/api/admin/login"))
        .header("Origin", &management)
        .json(&json!({"username": setup.admin_username, "password": setup.password}))
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), 200);
    let cookie = response.headers()["set-cookie"]
        .to_str()
        .unwrap()
        .split(';')
        .next()
        .unwrap();
    let users: Vec<Value> = client
        .get(format!("{management}/api/admin/users"))
        .header("Cookie", cookie)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_ne!(users[0]["id"], administrator["id"]);
    assert_eq!(users[0]["email"], setup.mailbox_email);
    assert_eq!(
        client
            .get(format!("https://{}/api/status", addresses[1]))
            .send()
            .await
            .unwrap()
            .json::<Value>()
            .await
            .unwrap()["configured"],
        true
    );
    let response = client
        .put(format!("{management}/api/admin/management-access"))
        .header("Origin", &management)
        .header("Cookie", cookie)
        .json(&json!({"enabled":true,"username":"operator","password":"correct listener gate password"}))
        .send().await.unwrap();
    assert_eq!(response.status(), 200);
    let gate_cookie = response.headers()["set-cookie"]
        .to_str()
        .unwrap()
        .split(';')
        .next()
        .unwrap()
        .to_owned();
    for address in &addresses[1..] {
        let base = format!("https://{address}");
        let response = client.get(format!("{base}/admin/")).send().await.unwrap();
        assert_eq!(response.status(), 401);
        assert!(
            response.headers()["www-authenticate"]
                .to_str()
                .unwrap()
                .contains("solidMailer Management")
        );
        assert_eq!(
            client
                .get(format!("{base}/api/admin/users"))
                .header("Cookie", cookie)
                .send()
                .await
                .unwrap()
                .status(),
            403
        );
        assert_eq!(
            client
                .get(format!("{base}/api/admin/users"))
                .header("Cookie", format!("{cookie}; {gate_cookie}"))
                .send()
                .await
                .unwrap()
                .status(),
            200
        );
        assert_eq!(
            client
                .get(format!("{base}/.well-known/jmap"))
                .header("Cookie", cookie)
                .send()
                .await
                .unwrap()
                .status(),
            401
        );
        assert_eq!(
            client
                .get(format!("{base}/.well-known/jmap"))
                .basic_auth(&setup.mailbox_email, Some(&setup.mailbox_password))
                .send()
                .await
                .unwrap()
                .status(),
            200
        );
        assert_eq!(
            client
                .get(format!("{base}/admin/"))
                .basic_auth("operator", Some("correct listener gate password"))
                .send()
                .await
                .unwrap()
                .status(),
            200
        );
    }
    tokio::time::timeout(Duration::from_secs(8), async {
        loop {
            let response = client
                .get(format!("{management}/api/admin/logs?category=system"))
                .header("Cookie", format!("{cookie}; {gate_cookie}"))
                .send()
                .await
                .unwrap();
            assert_eq!(response.status(), 200);
            let events: Vec<Value> = response.json().await.unwrap();
            if events.iter().any(|e| {
                e["message"]
                    .as_str()
                    .is_some_and(|m| m.contains("listener ready"))
            }) {
                assert!(
                    !serde_json::to_string(&events)
                        .unwrap()
                        .contains("correct listener gate password")
                );
                break;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    })
    .await
    .expect("running server did not persist its tracing events");
    server.kill().await.unwrap();
    fixture.close().await;
}
