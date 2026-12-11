use solidmailer::{
    auth,
    config::Config,
    core::App,
    model::{Setup, User},
};
use sqlx::{PgPool, postgres::PgPoolOptions};
use std::sync::Arc;
use uuid::Uuid;

struct Fixture {
    app: Arc<App>,
    database: String,
    maintenance: PgPool,
    _directory: tempfile::TempDir,
}

impl Fixture {
    async fn new() -> Self {
        let url = std::env::var("SOLIDMAILER_TEST_DATABASE_URL")
            .expect("Set SOLIDMAILER_TEST_DATABASE_URL to an isolated PostgreSQL server");
        let maintenance = PgPoolOptions::new()
            .max_connections(2)
            .connect(&url)
            .await
            .unwrap();
        let database = format!("sm_test_{}", Uuid::new_v4().simple());
        // The identifier is a fixed prefix plus a locally generated UUID, never user input.
        sqlx::query(sqlx::AssertSqlSafe(format!("CREATE DATABASE {database}")))
            .execute(&maintenance)
            .await
            .unwrap();
        let mut parsed = url::Url::parse(&url).unwrap();
        parsed.set_path(&format!("/{database}"));
        let directory = tempfile::tempdir().unwrap();
        let config = Config {
            database_url: parsed.to_string(),
            data_dir: directory.path().to_path_buf(),
            database_connections: 4,
            ..Config::default()
        };
        let app = App::open(config).await.unwrap();
        Self {
            app,
            database,
            maintenance,
            _directory: directory,
        }
    }
    fn setup() -> Setup {
        Setup {
            hostname: "mail.example.test".into(),
            domain: "example.test".into(),
            admin_email: "admin@example.test".into(),
            admin_name: "Administrator".into(),
            password: "correct admin test password".into(),
            tls_mode: "manual".into(),
            acme_email: "postmaster@example.test".into(),
            accept_acme_terms: false,
        }
    }
    async fn admin(&self) -> User {
        let secret =
            std::fs::read_to_string(self.app.config.data_dir.join("bootstrap-token")).unwrap();
        self.app
            .complete_setup(secret.trim(), Self::setup())
            .await
            .unwrap()
    }
    async fn close(self) {
        self.app.pool.close().await;
        sqlx::query(sqlx::AssertSqlSafe(format!(
            "DROP DATABASE {} WITH (FORCE)",
            self.database
        )))
        .execute(&self.maintenance)
        .await
        .unwrap();
        self.maintenance.close().await;
    }
}

fn message(from: &str) -> Vec<u8> {
    format!("From: {from}\r\nTo: bob@example.test\r\nSubject: Integration test\r\nMessage-ID: <{}@example.test>\r\n\r\nA durable message.\r\n",Uuid::new_v4()).into_bytes()
}

#[tokio::test]
#[ignore = "requires isolated PostgreSQL; executed by the integration test job"]
async fn setup_claim_is_single_use_and_race_safe() {
    let fixture = Fixture::new().await;
    assert!(
        fixture
            .app
            .complete_setup("wrong", Fixture::setup())
            .await
            .is_err()
    );
    let token =
        std::fs::read_to_string(fixture.app.config.data_dir.join("bootstrap-token")).unwrap();
    let (a, b) = tokio::join!(
        fixture.app.complete_setup(token.trim(), Fixture::setup()),
        fixture.app.complete_setup(token.trim(), Fixture::setup())
    );
    assert_ne!(a.is_ok(), b.is_ok());
    let users: i64 = sqlx::query_scalar("SELECT count(*) FROM users")
        .fetch_one(&fixture.app.pool)
        .await
        .unwrap();
    assert_eq!(users, 1);
    assert!(!fixture.app.config.data_dir.join("bootstrap-token").exists());
    assert!(
        fixture
            .app
            .complete_setup(token.trim(), Fixture::setup())
            .await
            .is_err()
    );
    assert!(
        fixture
            .app
            .authenticate("admin@example.test", "correct admin test password")
            .await
            .unwrap()
            .is_some()
    );
    fixture.close().await;
}

#[tokio::test]
#[ignore = "requires isolated PostgreSQL; executed by the integration test job"]
async fn users_cannot_read_or_modify_each_others_messages() {
    let fixture = Fixture::new().await;
    let admin = fixture.admin().await;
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
    let bob = fixture
        .app
        .create_user(
            &admin,
            "bob@example.test",
            "Bob",
            "correct bob password".into(),
            "user",
            1048576,
        )
        .await
        .unwrap();
    let inbox = fixture.app.mailbox_named(alice.id, "INBOX").await.unwrap();
    let bob_inbox = fixture.app.mailbox_named(bob.id, "INBOX").await.unwrap();
    let (id, uid) = fixture
        .app
        .append(alice.id, inbox.id, message(&alice.email), vec![], None)
        .await
        .unwrap();
    assert_eq!(uid, 1);
    assert!(fixture.app.raw_message(bob.id, id).await.is_err());
    assert!(fixture.app.mailbox(bob.id, inbox.id).await.is_err());
    assert!(
        fixture
            .app
            .flags(bob.id, inbox.id, id, vec!["\\Seen".into()])
            .await
            .is_err()
    );
    assert!(
        fixture
            .app
            .copy_or_move(alice.id, inbox.id, bob_inbox.id, &[id], true)
            .await
            .is_err()
    );
    assert!(fixture.app.destroy_message(bob.id, id).await.is_err());
    assert!(fixture.app.raw_message(alice.id, id).await.is_ok());
    fixture.close().await;
}

#[tokio::test]
#[ignore = "requires isolated PostgreSQL; executed by the integration test job"]
async fn delivery_rejects_relay_and_spoofing_without_partial_writes() {
    let fixture = Fixture::new().await;
    let admin = fixture.admin().await;
    assert!(
        fixture
            .app
            .deliver(
                "outside@example.net",
                &["recipient@example.org".into()],
                message("outside@example.net"),
                None
            )
            .await
            .is_err()
    );
    assert!(
        fixture
            .app
            .deliver(
                &admin.email,
                &["recipient@example.org".into()],
                message("forged@example.org"),
                Some(&admin)
            )
            .await
            .is_err()
    );
    let queued: i64 = sqlx::query_scalar("SELECT count(*) FROM queue")
        .fetch_one(&fixture.app.pool)
        .await
        .unwrap();
    assert_eq!(queued, 0);
    let stored: i64 = sqlx::query_scalar("SELECT count(*) FROM messages")
        .fetch_one(&fixture.app.pool)
        .await
        .unwrap();
    assert_eq!(stored, 0);
    fixture.close().await;
}

#[tokio::test]
#[ignore = "requires isolated PostgreSQL; executed by the integration test job"]
async fn quota_failure_rolls_back_every_recipient_and_blob() {
    let fixture = Fixture::new().await;
    let admin = fixture.admin().await;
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
    let bob = fixture
        .app
        .create_user(
            &admin,
            "bob@example.test",
            "Bob",
            "correct bob password".into(),
            "user",
            32,
        )
        .await
        .unwrap();
    assert!(
        fixture
            .app
            .deliver(
                "outside@example.org",
                &[alice.email, bob.email],
                message("outside@example.org"),
                None
            )
            .await
            .is_err()
    );
    let stored: i64 = sqlx::query_scalar("SELECT count(*) FROM messages")
        .fetch_one(&fixture.app.pool)
        .await
        .unwrap();
    assert_eq!(stored, 0);
    let blobs: i64 = sqlx::query_scalar("SELECT count(*) FROM blobs")
        .fetch_one(&fixture.app.pool)
        .await
        .unwrap();
    assert_eq!(blobs, 0);
    fixture.close().await;
}

#[tokio::test]
#[ignore = "requires isolated PostgreSQL; executed by the integration test job"]
async fn concurrent_appends_allocate_distinct_stable_uids() {
    let fixture = Fixture::new().await;
    let admin = fixture.admin().await;
    let inbox = fixture.app.mailbox_named(admin.id, "INBOX").await.unwrap();
    let mut tasks = tokio::task::JoinSet::new();
    for _ in 0..12 {
        let app = fixture.app.clone();
        let raw = message(&admin.email);
        tasks.spawn(async move {
            app.append(admin.id, inbox.id, raw, vec![], None)
                .await
                .unwrap()
                .1
        });
    }
    let mut uids = Vec::new();
    while let Some(result) = tasks.join_next().await {
        uids.push(result.unwrap());
    }
    uids.sort();
    assert_eq!(uids, (1..=12).collect::<Vec<_>>());
    let mailbox = fixture.app.mailbox(admin.id, inbox.id).await.unwrap();
    assert_eq!(mailbox.total, 12);
    assert_eq!(mailbox.uid_next, 13);
    fixture.close().await;
}

#[tokio::test]
#[ignore = "requires isolated PostgreSQL; executed by the integration test job"]
async fn changing_password_revokes_existing_sessions() {
    let fixture = Fixture::new().await;
    let admin = fixture.admin().await;
    let secret = fixture.app.create_session(admin.id).await.unwrap();
    assert!(fixture.app.session(&secret).await.unwrap().is_some());
    fixture
        .app
        .set_password(&admin, admin.id, "a replacement secure password".into())
        .await
        .unwrap();
    assert!(fixture.app.session(&secret).await.unwrap().is_none());
    assert!(
        fixture
            .app
            .authenticate(&admin.email, "correct admin test password")
            .await
            .unwrap()
            .is_none()
    );
    assert!(
        fixture
            .app
            .authenticate(&admin.email, "a replacement secure password")
            .await
            .unwrap()
            .is_some()
    );
    assert!(!auth::verify_token("wrong", &auth::digest(&secret)));
    fixture.close().await;
}

#[tokio::test]
#[ignore = "requires isolated PostgreSQL; executed by the integration test job"]
async fn native_protocols_work_with_independent_clients() {
    use solidmailer::{net::Wire, protocols, tls::TlsManager};
    use tokio::{net::TcpListener, process::Command};
    let fixture = Fixture::new().await;
    fixture.admin().await;
    let tls = TlsManager::open(&fixture.app.config).await.unwrap();
    let mut listeners = tokio::task::JoinSet::new();
    let mut ports = Vec::new();
    for kind in 0..4 {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        ports.push(listener.local_addr().unwrap().port());
        let app = fixture.app.clone();
        let tls = tls.clone();
        listeners.spawn(async move {
            let mut connections=tokio::task::JoinSet::new();
            loop {
                tokio::select! {
                    accepted=listener.accept()=>{
                        let (stream,peer)=accepted.unwrap();let app=app.clone();let tls=tls.clone();
                        connections.spawn(async move {
                            let wire=Wire::plain(stream,peer);
                            let result=match kind{0=>protocols::imap::connection(app,tls,wire).await,1|2=>protocols::smtp::connection(app,tls,wire,kind==2).await,_=>protocols::pop3::connection(app,tls,wire).await};
                            if let Err(error)=result{eprintln!("Test protocol connection closed: {error:#}");}
                        });
                    }
                    _=connections.join_next(),if !connections.is_empty()=>{}
                }
            }
        });
    }
    let output = tokio::time::timeout(
        std::time::Duration::from_secs(90),
        Command::new("python3")
            .arg(concat!(
                env!("CARGO_MANIFEST_DIR"),
                "/tests/protocol_clients.py"
            ))
            .args(ports.iter().map(u16::to_string))
            .output(),
    )
    .await
    .unwrap()
    .unwrap();
    listeners.abort_all();
    while listeners.join_next().await.is_some() {}
    assert!(
        output.status.success(),
        "{}\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    fixture.close().await;
}

async fn http_request(
    router: &axum::Router,
    method: &str,
    path: &str,
    token: Option<&str>,
    origin: Option<&str>,
    body: serde_json::Value,
    secure: bool,
) -> (u16, axum::http::HeaderMap, serde_json::Value) {
    use tower::ServiceExt;
    let mut request = axum::http::Request::builder()
        .method(method)
        .uri(path)
        .header("host", "mail.example.test")
        .header("content-type", "application/json");
    if let Some(token) = token {
        request = request.header(
            "authorization",
            if token.starts_with("Basic ") {
                token.to_string()
            } else {
                format!("Bearer {token}")
            },
        );
    }
    if let Some(origin) = origin {
        request = request.header("origin", origin);
    }
    let mut request = request
        .body(axum::body::Body::from(serde_json::to_vec(&body).unwrap()))
        .unwrap();
    request
        .extensions_mut()
        .insert(solidmailer::http::Transport {
            peer: "127.0.0.1:12345".parse().unwrap(),
            secure,
        });
    let response = router.clone().oneshot(request).await.unwrap();
    let status = response.status().as_u16();
    let headers = response.headers().clone();
    let bytes = axum::body::to_bytes(response.into_body(), 1024 * 1024)
        .await
        .unwrap();
    let value = serde_json::from_slice(&bytes).unwrap_or(serde_json::Value::Null);
    (status, headers, value)
}

#[tokio::test]
#[ignore = "requires isolated PostgreSQL; executed by the integration test job"]
async fn http_enforces_tls_origins_roles_and_private_credentials() {
    use serde_json::json;
    let fixture = Fixture::new().await;
    let admin = fixture.admin().await;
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
    let admin_token = fixture.app.create_session(admin.id).await.unwrap();
    let token = fixture.app.create_session(alice.id).await.unwrap();
    let tls = solidmailer::tls::TlsManager::open(&fixture.app.config)
        .await
        .unwrap();
    let router = solidmailer::http::router(solidmailer::http::HttpState {
        app: fixture.app.clone(),
        tls,
    });
    assert_eq!(
        http_request(&router, "GET", "/api/me", None, None, json!(null), true)
            .await
            .0,
        401
    );
    assert_eq!(
        http_request(
            &router,
            "GET",
            "/api/me",
            Some(&token),
            None,
            json!(null),
            false
        )
        .await
        .0,
        403
    );
    assert_eq!(
        http_request(
            &router,
            "GET",
            "/api/me",
            Some(&token),
            None,
            json!(null),
            true
        )
        .await
        .2["id"],
        alice.id.to_string()
    );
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
    assert_eq!(
        http_request(
            &router,
            "POST",
            "/api/credentials",
            Some(&token),
            Some("https://attacker.example"),
            json!({"label":"test"}),
            true
        )
        .await
        .0,
        403
    );
    let created = http_request(
        &router,
        "POST",
        "/api/credentials",
        Some(&token),
        Some("https://mail.example.test"),
        json!({"label":"Test client"}),
        true,
    )
    .await;
    assert_eq!(created.0, 200);
    let secret = created.2["password"].as_str().unwrap();
    assert!(
        fixture
            .app
            .authenticate(&alice.email, secret)
            .await
            .unwrap()
            .is_some()
    );
    assert_eq!(
        http_request(
            &router,
            "POST",
            "/api/login",
            None,
            None,
            json!({"email":alice.email,"password":secret}),
            true
        )
        .await
        .0,
        401
    );
    assert_eq!(
        http_request(
            &router,
            "PUT",
            "/api/password",
            Some(&token),
            None,
            json!({"current_password":secret,"password":"an unauthorized password"}),
            true
        )
        .await
        .0,
        401
    );
    let (_, admin_app_password) = fixture
        .app
        .create_app_password(admin.id, "Mail client")
        .await
        .unwrap();
    use base64::Engine;
    let basic = format!(
        "Basic {}",
        base64::engine::general_purpose::STANDARD
            .encode(format!("{}:{admin_app_password}", admin.email))
    );
    assert_eq!(
        http_request(
            &router,
            "GET",
            "/api/admin/overview",
            Some(&basic),
            None,
            json!(null),
            true
        )
        .await
        .0,
        403
    );
    let listed = http_request(
        &router,
        "GET",
        "/api/credentials",
        Some(&token),
        None,
        json!(null),
        true,
    )
    .await;
    assert!(!listed.2.to_string().contains(secret));
    assert_eq!(listed.1["x-content-type-options"], "nosniff");
    assert_eq!(listed.1["cache-control"], "no-store");
    fixture
        .app
        .set_password(&admin, alice.id, "replacement alice password".into())
        .await
        .unwrap();
    assert!(
        fixture
            .app
            .authenticate(&alice.email, secret)
            .await
            .unwrap()
            .is_none()
    );
    assert_eq!(
        http_request(
            &router,
            "GET",
            "/api/me",
            Some(&token),
            None,
            json!(null),
            true
        )
        .await
        .0,
        401
    );
    assert_eq!(
        http_request(
            &router,
            "GET",
            "/api/admin/overview",
            Some(&admin_token),
            None,
            json!(null),
            true
        )
        .await
        .0,
        200
    );
    fixture.close().await;
}

#[tokio::test]
#[ignore = "requires isolated PostgreSQL; executed by the integration test job"]
async fn concurrent_address_creation_cannot_assign_one_address_to_two_accounts() {
    let fixture = Fixture::new().await;
    let admin = fixture.admin().await;
    let (account, alias) = tokio::join!(
        fixture.app.create_user(
            &admin,
            "raced@example.test",
            "Race",
            "correct raced password".into(),
            "user",
            1048576
        ),
        fixture
            .app
            .add_alias(&admin, "raced@example.test", admin.id)
    );
    assert_ne!(account.is_ok(), alias.is_ok());
    let allocated:i64=sqlx::query_scalar("SELECT count(*) FROM (SELECT email FROM users WHERE email='raced@example.test' UNION ALL SELECT address FROM aliases WHERE address='raced@example.test') addresses").fetch_one(&fixture.app.pool).await.unwrap();
    assert_eq!(allocated, 1);
    fixture.close().await;
}

#[tokio::test]
#[ignore = "requires isolated PostgreSQL; executed by the integration test job"]
async fn concurrent_role_updates_keep_an_active_administrator() {
    use solidmailer::management::UserUpdate;
    let fixture = Fixture::new().await;
    let admin = fixture.admin().await;
    let other = fixture
        .app
        .create_user(
            &admin,
            "other@example.test",
            "Other",
            "correct other password".into(),
            "admin",
            1048576,
        )
        .await
        .unwrap();
    let update = || UserUpdate {
        display_name: "User".into(),
        role: "user".into(),
        active: true,
        quota_bytes: 1048576,
    };
    let (a, b) = tokio::join!(
        fixture.app.update_user(&admin, admin.id, update()),
        fixture.app.update_user(&other, other.id, update())
    );
    assert_ne!(a.is_ok(), b.is_ok());
    let count: i64 = sqlx::query_scalar("SELECT count(*) FROM users WHERE active AND role='admin'")
        .fetch_one(&fixture.app.pool)
        .await
        .unwrap();
    assert_eq!(count, 1);
    let former = if a.is_ok() { admin } else { other };
    assert!(
        fixture
            .app
            .create_user(
                &former,
                "unauthorized@example.test",
                "No",
                "correct denied password".into(),
                "user",
                10000
            )
            .await
            .is_err()
    );
    fixture.close().await;
}

#[tokio::test]
#[ignore = "requires isolated PostgreSQL; executed by the integration test job"]
async fn backup_contains_restorable_mail_configuration_and_tls_material() {
    use std::{
        io::{Read, Write},
        os::unix::fs::{OpenOptionsExt, PermissionsExt},
    };
    let fixture = Fixture::new().await;
    let admin = fixture.admin().await;
    let inbox = fixture.app.mailbox_named(admin.id, "INBOX").await.unwrap();
    let raw = message(&admin.email);
    let (id, _) = fixture
        .app
        .append(admin.id, inbox.id, raw.clone(), vec![], None)
        .await
        .unwrap();
    solidmailer::tls::TlsManager::open(&fixture.app.config)
        .await
        .unwrap();
    let config = fixture._directory.path().join("config.toml");
    let output = fixture._directory.path().join("backup.tar.gz");
    let mut file = std::fs::OpenOptions::new()
        .create_new(true)
        .write(true)
        .mode(0o600)
        .open(&config)
        .unwrap();
    file.write_all(toml::to_string(&fixture.app.config).unwrap().as_bytes())
        .unwrap();
    drop(file);
    solidmailer::backup::create(&fixture.app.config, &config, &output)
        .await
        .unwrap();
    assert_eq!(
        std::fs::metadata(&output).unwrap().permissions().mode() & 0o777,
        0o600
    );
    let mut archive = tar::Archive::new(flate2::read::GzDecoder::new(
        std::fs::File::open(&output).unwrap(),
    ));
    let dump = fixture._directory.path().join("restore.dump");
    let mut names = Vec::new();
    for entry in archive.entries().unwrap() {
        let mut entry = entry.unwrap();
        let name = entry.path().unwrap().to_string_lossy().to_string();
        if name == "database.dump" {
            let mut bytes = Vec::new();
            entry.read_to_end(&mut bytes).unwrap();
            std::fs::write(&dump, bytes).unwrap();
        }
        names.push(name);
    }
    for required in [
        "config.toml",
        "database.dump",
        "manifest.json",
        "tls/certificate.pem",
        "tls/private-key.pem",
    ] {
        assert!(names.iter().any(|name| name == required));
    }
    let restored = format!("sm_test_{}", Uuid::new_v4().simple());
    sqlx::query(sqlx::AssertSqlSafe(format!("CREATE DATABASE {restored}")))
        .execute(&fixture.maintenance)
        .await
        .unwrap();
    let mut url = url::Url::parse(&fixture.app.config.database_url).unwrap();
    url.set_path(&format!("/{restored}"));
    let status = solidmailer::backup::postgres_command("pg_restore", url.as_str())
        .unwrap()
        .args([
            "--no-owner",
            "--no-acl",
            "--single-transaction",
            "--exit-on-error",
            "--dbname",
            &restored,
        ])
        .arg(&dump)
        .output()
        .await
        .unwrap();
    assert!(
        status.status.success(),
        "Database restore failed: {}",
        String::from_utf8_lossy(&status.stderr)
            .lines()
            .take(2)
            .collect::<Vec<_>>()
            .join("\n")
    );
    let pool = PgPoolOptions::new()
        .max_connections(1)
        .connect(url.as_str())
        .await
        .unwrap();
    let stored: Vec<u8> = sqlx::query_scalar(
        "SELECT b.raw FROM messages m JOIN blobs b ON b.id=m.blob_id WHERE m.id=$1",
    )
    .bind(id)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(stored, raw);
    pool.close().await;
    sqlx::query(sqlx::AssertSqlSafe(format!(
        "DROP DATABASE {restored} WITH (FORCE)"
    )))
    .execute(&fixture.maintenance)
    .await
    .unwrap();
    fixture.close().await;
}

fn calendar(uid: &str, summary: &str) -> Vec<u8> {
    format!("BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//solidMailer//Tests//EN\r\nBEGIN:VEVENT\r\nUID:{uid}\r\nDTSTAMP:20261211T120000Z\r\nDTSTART:20261212T100000Z\r\nDTEND:20261212T110000Z\r\nSUMMARY:{summary}\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n").into_bytes()
}

#[tokio::test]
#[ignore = "requires isolated PostgreSQL; executed by the integration test job"]
async fn dav_conditional_writes_are_atomic_and_maintain_unique_collection_uids() {
    use solidmailer::dav::store::{Conditions, DavError};
    let fixture = Fixture::new().await;
    let admin = fixture.admin().await;
    let path = "calendars/default/one.ics";
    let first = fixture
        .app
        .dav_put(
            admin.id,
            path,
            calendar("event-1", "First"),
            "text/calendar",
            &Conditions {
                if_none_match: Some("*".into()),
                ..Conditions::default()
            },
        )
        .await
        .unwrap();
    assert!(first.created);
    let stale = Conditions {
        if_match: Some(format!("\"{}\"", first.etag)),
        ..Conditions::default()
    };
    let (a, b) = tokio::join!(
        fixture.app.dav_put(
            admin.id,
            path,
            calendar("event-1", "Second A"),
            "text/calendar",
            &stale
        ),
        fixture.app.dav_put(
            admin.id,
            path,
            calendar("event-1", "Second B"),
            "text/calendar",
            &stale
        )
    );
    assert_ne!(a.is_ok(), b.is_ok());
    let winner = a.or(b).unwrap();
    assert_eq!(winner.id, first.id);
    assert!(!winner.created);
    assert!(
        fixture
            .app
            .dav_delete(admin.id, path, &stale)
            .await
            .unwrap_err()
            .is::<DavError>()
    );
    assert!(
        fixture
            .app
            .dav_put(
                admin.id,
                "calendars/default/duplicate.ics",
                calendar("event-1", "Duplicate"),
                "text/calendar",
                &Conditions::default()
            )
            .await
            .unwrap_err()
            .is::<DavError>()
    );
    assert!(
        fixture
            .app
            .dav_put(
                admin.id,
                "calendars/default/invalid.ics",
                b"unparseable".to_vec(),
                "text/calendar",
                &Conditions::default()
            )
            .await
            .is_err()
    );
    let alice = fixture
        .app
        .create_user(
            &admin,
            "alice@example.test",
            "Alice",
            "correct alice password".into(),
            "user",
            1024 * 1024,
        )
        .await
        .unwrap();
    assert!(
        fixture
            .app
            .dav_node(alice.id, path)
            .await
            .unwrap()
            .is_none()
    );
    assert!(
        fixture
            .app
            .dav_delete(admin.id, "calendars/default", &Conditions::default())
            .await
            .is_err()
    );
    assert_eq!(
        fixture
            .app
            .dav_resources(admin.id, "calendars/default", true)
            .await
            .unwrap()
            .len(),
        2
    );
    fixture
        .app
        .dav_delete(
            admin.id,
            path,
            &Conditions {
                if_match: Some(format!("\"{}\"", winner.etag)),
                ..Conditions::default()
            },
        )
        .await
        .unwrap();
    assert!(
        fixture
            .app
            .dav_node(admin.id, path)
            .await
            .unwrap()
            .is_none()
    );
    fixture.close().await;
}

#[tokio::test]
#[ignore = "requires isolated PostgreSQL; executed by the integration test job"]
async fn mail_and_dav_share_one_atomic_account_quota() {
    use solidmailer::dav::store::Conditions;
    let fixture = Fixture::new().await;
    let admin = fixture.admin().await;
    let alice = fixture
        .app
        .create_user(
            &admin,
            "alice@example.test",
            "Alice",
            "correct alice password".into(),
            "user",
            1024,
        )
        .await
        .unwrap();
    let first = fixture
        .app
        .dav_put(
            alice.id,
            "files/test.bin",
            vec![7; 900],
            "application/octet-stream",
            &Conditions::default(),
        )
        .await
        .unwrap();
    let inbox = fixture.app.mailbox_named(alice.id, "INBOX").await.unwrap();
    assert!(
        fixture
            .app
            .append(alice.id, inbox.id, message(&alice.email), vec![], None)
            .await
            .is_err()
    );
    assert!(
        fixture
            .app
            .dav_put(
                alice.id,
                "files/test.bin",
                vec![7; 2048],
                "application/octet-stream",
                &Conditions::default()
            )
            .await
            .is_err()
    );
    assert_eq!(
        fixture
            .app
            .dav_node(alice.id, "files/test.bin")
            .await
            .unwrap()
            .unwrap()
            .content
            .len(),
        900
    );
    fixture
        .app
        .dav_delete(
            alice.id,
            "files/test.bin",
            &Conditions {
                if_match: Some(format!("\"{}\"", first.etag)),
                ..Conditions::default()
            },
        )
        .await
        .unwrap();
    fixture
        .app
        .append(alice.id, inbox.id, message(&alice.email), vec![], None)
        .await
        .unwrap();
    fixture.close().await;
}
