#[path = "support/ai.rs"]
mod ai;
#[path = "support/imap_scale.rs"]
mod imap_scale;
#[path = "support/mail_operations.rs"]
mod mail_operations;
#[path = "support/meetings.rs"]
mod meetings;
use solidmailer::{
    auth,
    config::Config,
    core::App,
    model::{Setup, User},
};
use sqlx::{PgPool, postgres::PgPoolOptions};
use std::sync::Arc;
use uuid::Uuid;

#[cfg(feature = "exchange")]
#[path = "support/native_http.rs"]
mod native_http;

#[path = "support/credential_sessions.rs"]
mod credential_sessions;

#[path = "support/antivirus.rs"]
mod antivirus;
#[path = "support/migration.rs"]
mod migration;
#[path = "support/operations.rs"]
mod operations;
#[path = "support/protection.rs"]
mod protection;
#[path = "support/scheduled.rs"]
mod scheduled;
#[path = "support/screening.rs"]
mod screening;
#[path = "support/snapshots.rs"]
mod snapshots;
#[path = "support/traffic.rs"]
mod traffic;
#[path = "support/transport.rs"]
mod transport;

#[path = "support/api_v1.rs"]
mod api_v1;

#[path = "support/console.rs"]
mod console;

#[path = "support/direct_management.rs"]
mod direct_management;

#[path = "support/management_access.rs"]
mod management_access;

#[path = "support/administration.rs"]
mod administration;
#[path = "support/delivery.rs"]
mod delivery;
#[path = "support/directory.rs"]
mod directory;

struct Fixture {
    app: Arc<App>,
    database: String,
    maintenance: PgPool,
    _directory: tempfile::TempDir,
}

#[tokio::test]
#[ignore = "requires isolated PostgreSQL, Node.js and the Playwright Chromium browser"]
async fn web_panel_works_in_a_real_browser() {
    browser_test("full").await;
}
#[tokio::test]
#[ignore = "requires isolated PostgreSQL and Chromium"]
async fn web_panel_mobile_domainless_setup() {
    browser_test("domainless").await;
}
#[tokio::test]
#[ignore = "requires isolated PostgreSQL and Chromium"]
async fn web_panel_standalone_webmail() {
    browser_test("webmail").await;
}
async fn browser_test(scenario: &str) {
    use solidmailer::{
        http::{HttpState, Transport},
        net::Wire,
        tls::TlsManager,
    };
    use tokio::io::AsyncWriteExt;
    let mut fixture = Fixture::new().await;
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    if scenario == "webmail" {
        Arc::get_mut(&mut fixture.app).unwrap().config.https_bind =
            Some(listener.local_addr().unwrap());
    }
    let token =
        std::fs::read_to_string(fixture.app.config.data_dir.join("bootstrap-token")).unwrap();
    let tls = TlsManager::open(&fixture.app.config).await.unwrap();
    let download_attempts = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let counted_downloads = download_attempts.clone();
    let limited_downloads = fixture.app.clone();
    let router = solidmailer::http::router(HttpState {
        app: fixture.app.clone(),
        tls: tls.clone(),
    })
    .layer(axum::middleware::from_fn(
        move |request: axum::extract::Request, next: axum::middleware::Next| {
            let app = limited_downloads.clone();
            let attempts = counted_downloads.clone();
            async move {
                // Chromium's native downloads bypass page routing. Exercise real
                // server admission, not a Playwright response substitute.
                let busy = request.uri().path().starts_with("/jmap/download/")
                    && request.uri().path().ends_with("/tiny.bin")
                    && attempts.fetch_add(1, std::sync::atomic::Ordering::Relaxed) == 0;
                let held = if busy {
                    Some(
                        app.transfer_slots
                            .clone()
                            .acquire_many_owned(app.transfer_capacity as u32)
                            .await
                            .unwrap(),
                    )
                } else {
                    None
                };
                let response = next.run(request).await;
                drop(held);
                response
            }
        },
    ));
    let server = tokio::spawn(async move {
        let mut connections = tokio::task::JoinSet::new();
        loop {
            tokio::select! {
                accepted=listener.accept()=>{let (stream,peer)=accepted.unwrap();let tls=tls.clone();let router=router.clone();connections.spawn(async move {if let Ok(wire)=Wire::plain(stream,peer).upgrade(tls.server_config(true).await).await {let _=solidmailer::server::serve_http(wire.reader.into_inner(),router,Transport {peer,secure:true,channel_binding:None}).await;}});}
                _=connections.join_next(),if !connections.is_empty()=>{}
            }
        }
    });
    let mut child = tokio::process::Command::new("node")
        .arg(concat!(env!("CARGO_MANIFEST_DIR"), "/web/tests/panel.mjs"))
        .arg(port.to_string())
        .current_dir(concat!(env!("CARGO_MANIFEST_DIR"), "/web"))
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .kill_on_drop(true)
        .spawn()
        .unwrap();
    let input = serde_json::json!({"scenario":scenario,"token":token.trim(),"operatorPassword":"correct browser operator password","adminPassword":"correct browser admin password","userPassword":"correct browser user password"});
    let mut stdin = child.stdin.take().unwrap();
    stdin.write_all(input.to_string().as_bytes()).await.unwrap();
    drop(stdin);
    let output = tokio::time::timeout(
        std::time::Duration::from_secs(240),
        child.wait_with_output(),
    )
    .await
    .unwrap()
    .unwrap();
    server.abort();
    let _ = server.await;
    assert!(
        output.status.success(),
        "{}\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    if scenario != "full" {
        fixture.close().await;
        return;
    }
    assert_eq!(
        download_attempts.load(std::sync::atomic::Ordering::Relaxed),
        3,
        "busy recovery and the explicit attachment retry did not reach the server"
    );
    fixture.close().await;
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
            // The isolated database fixture has no local Rspamd service.
            setup_rspamd: false,
            setup_clamav: false,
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
            backups: None,
            webmail: None,
            api: None,
            hostname: "mail.example.test".into(),
            domain: "example.test".into(),
            admin_username: "operator".into(),
            mailbox_email: "admin@example.test".into(),
            mailbox_name: "Administrator".into(),
            recovery_email: String::new(),
            mailbox_password: "correct admin test password".into(),
            admin_name: "Administrator".into(),
            password: "correct operator password".into(),
            tls_mode: "manual".into(),
            timezone: "UTC".into(),
            notification_email: String::new(),
            accept_acme_terms: false,
        }
    }
    async fn admin(&self) -> User {
        let secret =
            std::fs::read_to_string(self.app.config.data_dir.join("bootstrap-token")).unwrap();
        self.app
            .complete_setup(secret.trim(), Self::setup())
            .await
            .unwrap();
        let id = sqlx::query_scalar("SELECT id FROM users WHERE email='admin@example.test'")
            .fetch_one(&self.app.pool)
            .await
            .unwrap();
        solidmailer::db::user(&self.app.pool, id)
            .await
            .unwrap()
            .unwrap()
    }
    async fn operator(&self) -> User {
        self.app.first_admin().await.unwrap()
    }
    async fn console_token(&self) -> String {
        self.app
            .console_login(
                "operator",
                Self::setup().password,
                "",
                [127, 0, 0, 1].into(),
            )
            .await
            .unwrap()
            .unwrap()
            .1
    }
    async fn second_operator(&self) -> User {
        self.app
            .add_admin(
                &self.operator().await,
                solidmailer::console::NewAdmin {
                    username: "other".into(),
                    display_name: "Other".into(),
                    password: "correct second password".into(),
                    recovery_email: "".into(),
                },
            )
            .await
            .unwrap();
        self.app
            .console_login(
                "other",
                "correct second password".into(),
                "",
                [127, 0, 0, 1].into(),
            )
            .await
            .unwrap()
            .unwrap()
            .0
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

#[tokio::test]
#[ignore = "requires isolated PostgreSQL; verifies real query cancellation and lock recovery"]
async fn database_timeouts_release_connections_and_rollback_partial_changes() {
    use std::time::Duration;
    let fixture = Fixture::new().await;
    let admin = fixture.admin().await;
    let mut config = fixture.app.config.clone();
    config.database_connections = 2;
    config.database_statement_timeout_secs = 2;
    config.database_lock_timeout_secs = 1;
    let limited = App::open(config).await.unwrap();
    let mut tx = limited.pool.begin().await.unwrap();
    sqlx::query("UPDATE users SET display_name='must roll back after timeout' WHERE id=$1")
        .bind(admin.id)
        .execute(&mut *tx)
        .await
        .unwrap();
    let canceled = tokio::time::timeout(
        Duration::from_secs(5),
        sqlx::query("SELECT pg_sleep(10)").execute(&mut *tx),
    )
    .await;
    assert!(
        matches!(&canceled,Ok(Err(sqlx::Error::Database(error))) if error.code().as_deref()==Some("57014")),
        "a slow database statement did not hit its configured deadline"
    );
    let error: anyhow::Error = canceled.unwrap().unwrap_err().into();
    assert!(matches!(
        solidmailer::core::classify_error(&error),
        Some(solidmailer::core::CoreError::RateLimited)
    ));
    tx.rollback().await.unwrap();
    let name: String = sqlx::query_scalar("SELECT display_name FROM users WHERE id=$1")
        .bind(admin.id)
        .fetch_one(&limited.pool)
        .await
        .unwrap();
    assert_eq!(
        name, admin.display_name,
        "a canceled transaction committed a partial change"
    );

    let mut blocker = fixture.app.pool.begin().await.unwrap();
    sqlx::query("SELECT id FROM users WHERE id=$1 FOR UPDATE")
        .bind(admin.id)
        .execute(&mut *blocker)
        .await
        .unwrap();
    let blocked = tokio::time::timeout(
        Duration::from_secs(4),
        limited.create_mailbox(admin.id, "must not survive a lock timeout"),
    )
    .await;
    assert!(
        matches!(&blocked,Ok(Err(error)) if matches!(solidmailer::core::classify_error(error),Some(solidmailer::core::CoreError::RateLimited))),
        "a blocked mutation did not return a retryable timeout"
    );
    blocker.rollback().await.unwrap();
    let exists: bool =
        sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM mailboxes WHERE owner_id=$1 AND name=$2)")
            .bind(admin.id)
            .bind("must not survive a lock timeout")
            .fetch_one(&limited.pool)
            .await
            .unwrap();
    assert!(!exists);
    limited
        .create_mailbox(admin.id, "usable after a database timeout")
        .await
        .unwrap();
    // Closing a physical connection must not remove the protection from the
    // replacement connection created by the pool.
    limited.pool.acquire().await.unwrap().close().await.unwrap();
    let replacement = tokio::time::timeout(
        Duration::from_secs(5),
        sqlx::query("SELECT pg_sleep(10)").execute(&limited.pool),
    )
    .await;
    assert!(
        matches!(&replacement,Ok(Err(sqlx::Error::Database(error))) if error.code().as_deref()==Some("57014")),
        "replacement connections lost their statement deadline"
    );
    limited.pool.close().await;
    fixture.close().await;
}

#[tokio::test]
#[ignore = "requires isolated PostgreSQL; verifies ACME coordination with one runtime connection"]
async fn certificate_coordination_does_not_hold_the_runtime_pool_during_network_waits() {
    use sqlx::Connection;
    let fixture = Fixture::new().await;
    let admin = fixture.admin().await;
    let mut config = fixture.app.config.clone();
    config.database_connections = 1;
    let single = App::open(config).await.unwrap();
    let held = solidmailer::tls::try_order_lock(&single)
        .await
        .unwrap()
        .expect("first process must own the order lock");
    let count = tokio::time::timeout(
        std::time::Duration::from_secs(2),
        single.create_mailbox(admin.id, "usable during certificate issuance"),
    )
    .await;
    assert!(
        matches!(count, Ok(Ok(_))),
        "certificate coordination occupied the only runtime connection"
    );
    assert!(
        solidmailer::tls::try_order_lock(&single)
            .await
            .unwrap()
            .is_none()
    );
    let mut other = single.pool.begin().await.unwrap();
    let old_style: bool = sqlx::query_scalar("SELECT pg_try_advisory_xact_lock(833742913)")
        .fetch_one(&mut *other)
        .await
        .unwrap();
    assert!(
        !old_style,
        "coordination must also exclude older transaction-based order locks"
    );
    other.rollback().await.unwrap();
    held.close().await.unwrap();
    let next = solidmailer::tls::try_order_lock(&single)
        .await
        .unwrap()
        .expect("closing the owner connection must release the order lock");
    next.close().await.unwrap();
    single.pool.close().await;
    fixture.close().await;
}

#[tokio::test]
#[ignore = "requires isolated PostgreSQL; upgrades an actual pre-content-version schema"]
async fn mapi_content_metadata_upgrade_preserves_existing_mail() {
    let url = std::env::var("SOLIDMAILER_TEST_DATABASE_URL").unwrap();
    let maintenance = PgPoolOptions::new()
        .max_connections(1)
        .connect(&url)
        .await
        .unwrap();
    let database = format!("sm_test_{}", Uuid::new_v4().simple());
    sqlx::query(sqlx::AssertSqlSafe(format!("CREATE DATABASE {database}")))
        .execute(&maintenance)
        .await
        .unwrap();
    let mut parsed = url::Url::parse(&url).unwrap();
    parsed.set_path(&format!("/{database}"));
    let pool = PgPoolOptions::new()
        .max_connections(2)
        .connect(parsed.as_str())
        .await
        .unwrap();
    let all = sqlx::migrate!("./migrations");
    let legacy = sqlx::migrate::Migrator::with_migrations(
        all.iter()
            .filter(|migration| migration.version <= 19)
            .cloned()
            .collect(),
    );
    legacy.run(&pool).await.unwrap();
    let (owner, mailbox, blob, id) = (
        Uuid::new_v4(),
        Uuid::new_v4(),
        Uuid::new_v4(),
        Uuid::new_v4(),
    );
    let raw = message("legacy@example.test");
    sqlx::query("INSERT INTO domains(name,dkim_selector,dkim_private_key,dkim_public_key) VALUES('example.test','sm1','unused fixture key','unused fixture key')").execute(&pool).await.unwrap();
    sqlx::query("INSERT INTO users(id,email,domain,password_hash) VALUES($1,'legacy@example.test','example.test','unused fixture password hash')").bind(owner).execute(&pool).await.unwrap();
    sqlx::query(
        "INSERT INTO mailboxes(id,owner_id,name,role,uid_next) VALUES($1,$2,'INBOX','inbox',2)",
    )
    .bind(mailbox)
    .bind(owner)
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query("INSERT INTO blobs(id,sha256,raw) VALUES($1,encode(sha256($2),'hex'),$2)")
        .bind(blob)
        .bind(&raw)
        .execute(&pool)
        .await
        .unwrap();
    sqlx::query("INSERT INTO messages(id,owner_id,blob_id,thread_id,size,received_at) VALUES($1,$2,$3,$4,$5,'2025-01-02T03:04:05Z')").bind(id).bind(owner).bind(blob).bind(Uuid::new_v4()).bind(raw.len() as i64).execute(&pool).await.unwrap();
    sqlx::query("INSERT INTO mailbox_messages(mailbox_id,message_id,uid,flags) VALUES($1,$2,1,$3)")
        .bind(mailbox)
        .bind(id)
        .bind(vec!["\\Seen".to_string()])
        .execute(&pool)
        .await
        .unwrap();
    let (seq, modified): (i64,chrono::DateTime<chrono::Utc>) = sqlx::query_as("INSERT INTO changes(owner_id,entity,object_id,operation) VALUES($1,'Email',$2,'created') RETURNING seq,created_at").bind(owner).bind(id.to_string()).fetch_one(&pool).await.unwrap();
    let before: (i64, i64, i64) =
        sqlx::query_as("SELECT uid,mapi_id,modseq FROM mailbox_messages WHERE message_id=$1")
            .bind(id)
            .fetch_one(&pool)
            .await
            .unwrap();
    all.run(&pool).await.unwrap();
    let after: (i64, i64, i64) =
        sqlx::query_as("SELECT uid,mapi_id,modseq FROM mailbox_messages WHERE message_id=$1")
            .bind(id)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(before, after);
    let metadata: (i64, i64, chrono::DateTime<chrono::Utc>) = sqlx::query_as(
        "SELECT change_seq,mapi_change_number,mapi_modified_at FROM messages WHERE id=$1",
    )
    .bind(id)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(metadata.0, seq);
    assert!(metadata.1 > 0 && metadata.1 != before.1);
    assert_eq!(metadata.2, modified);
    let restored: Vec<u8> = sqlx::query_scalar("SELECT raw FROM blobs WHERE id=$1")
        .bind(blob)
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(restored, raw);
    all.run(&pool).await.unwrap(); // Repeat startup must retain the assigned version.
    let repeated: i64 = sqlx::query_scalar("SELECT mapi_change_number FROM messages WHERE id=$1")
        .bind(id)
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(repeated, metadata.1);
    pool.close().await;
    sqlx::query(sqlx::AssertSqlSafe(format!("DROP DATABASE {database}")))
        .execute(&maintenance)
        .await
        .unwrap();
    maintenance.close().await;
}

#[tokio::test]
#[ignore = "requires isolated PostgreSQL; verifies read/content separation and real journal compaction"]
async fn mapi_content_versions_survive_read_changes_rollback_and_compaction() {
    let fixture = Fixture::new().await;
    let admin = fixture.admin().await;
    let inbox = fixture.app.mailbox_named(admin.id, "INBOX").await.unwrap();
    let raw = message(&admin.email);
    let (id, _) = fixture
        .app
        .append(admin.id, inbox.id, raw.clone(), vec![], None)
        .await
        .unwrap();
    let before: (Uuid,i64,i64,i64,i64,i64,chrono::DateTime<chrono::Utc>) = sqlx::query_as("SELECT m.blob_id,mm.uid,mm.mapi_id,mm.modseq,m.change_seq,m.mapi_change_number,m.mapi_modified_at FROM messages m JOIN mailbox_messages mm ON mm.message_id=m.id WHERE m.owner_id=$1 AND m.id=$2")
        .bind(admin.id).bind(id).fetch_one(&fixture.app.pool).await.unwrap();
    fixture
        .app
        .store_flags(admin.id, inbox.id, id, "add", &["\\Seen".into()])
        .await
        .unwrap();
    let after: (Uuid,i64,i64,i64,i64,i64,chrono::DateTime<chrono::Utc>) = sqlx::query_as("SELECT m.blob_id,mm.uid,mm.mapi_id,mm.modseq,m.change_seq,m.mapi_change_number,m.mapi_modified_at FROM messages m JOIN mailbox_messages mm ON mm.message_id=m.id WHERE m.owner_id=$1 AND m.id=$2")
        .bind(admin.id).bind(id).fetch_one(&fixture.app.pool).await.unwrap();
    assert_eq!(
        (after.0, after.1, after.2, after.5, after.6),
        (before.0, before.1, before.2, before.5, before.6)
    );
    assert!(
        after.3 > before.3 && after.4 > before.4,
        "read status still needs IMAP/JMAP synchronization"
    );
    fixture
        .app
        .store_flags(admin.id, inbox.id, id, "add", &["\\Seen".into()])
        .await
        .unwrap();
    let unchanged: i64 = sqlx::query_scalar("SELECT change_seq FROM messages WHERE id=$1")
        .bind(id)
        .fetch_one(&fixture.app.pool)
        .await
        .unwrap();
    assert_eq!(
        unchanged, after.4,
        "repeated flags must not flood change journals"
    );
    fixture
        .app
        .store_flags(admin.id, inbox.id, id, "add", &["\\Flagged".into()])
        .await
        .unwrap();
    let content: (i64, chrono::DateTime<chrono::Utc>) =
        sqlx::query_as("SELECT mapi_change_number,mapi_modified_at FROM messages WHERE id=$1")
            .bind(id)
            .fetch_one(&fixture.app.pool)
            .await
            .unwrap();
    assert!(
        content.0 > after.5 && content.1 >= after.6,
        "other message properties must create a content version"
    );
    let mut tx = fixture.app.pool.begin().await.unwrap();
    solidmailer::core::lock_owner(&mut tx, admin.id)
        .await
        .unwrap();
    solidmailer::core::change(&mut tx, admin.id, "Email", &id.to_string(), "updated")
        .await
        .unwrap();
    let staged: i64 = sqlx::query_scalar("SELECT mapi_change_number FROM messages WHERE id=$1")
        .bind(id)
        .fetch_one(&mut *tx)
        .await
        .unwrap();
    assert!(staged > content.0);
    tx.rollback().await.unwrap();
    let restored: (i64, chrono::DateTime<chrono::Utc>) =
        sqlx::query_as("SELECT mapi_change_number,mapi_modified_at FROM messages WHERE id=$1")
            .bind(id)
            .fetch_one(&fixture.app.pool)
            .await
            .unwrap();
    assert_eq!(
        restored, content,
        "transaction failure must also roll back content metadata"
    );
    // Drive the real statement-level retention trigger past its threshold.
    // The content-version event is pruned while later read-state events remain.
    sqlx::query("INSERT INTO changes(owner_id,entity,object_id,operation,read_state_only) SELECT $1,'Email',$2,'updated',true FROM generate_series(1,110000)")
        .bind(admin.id).bind(id.to_string()).execute(&fixture.app.pool).await.unwrap();
    let compacted: (i64, chrono::DateTime<chrono::Utc>) =
        sqlx::query_as("SELECT mapi_change_number,mapi_modified_at FROM messages WHERE id=$1")
            .bind(id)
            .fetch_one(&fixture.app.pool)
            .await
            .unwrap();
    assert_eq!(compacted, content);
    let floor: i64 = sqlx::query_scalar(
        "SELECT floor_seq FROM entity_states WHERE owner_id=$1 AND entity='Email'",
    )
    .bind(admin.id)
    .fetch_one(&fixture.app.pool)
    .await
    .unwrap();
    assert!(
        floor > after.4,
        "the fixture must actually compact old message history"
    );
    assert_eq!(fixture.app.raw_message(admin.id, id).await.unwrap(), raw);
    fixture.close().await;
}

#[tokio::test]
#[ignore = "requires isolated PostgreSQL; upgrades legacy derived MIME metadata"]
async fn body_format_index_upgrades_preserve_native_mail_and_membership_identity() {
    let fixture = Fixture::new().await;
    let admin = fixture.admin().await;
    let inbox = fixture.app.mailbox_named(admin.id, "INBOX").await.unwrap();
    let raw=b"From: Represented <sender@example.test>\r\nSender: Actual <actual@example.test>\r\nTo: admin@example.test\r\nSubject: Legacy HTML\r\nContent-Type: text/html; charset=utf-8\r\n\r\n<html><body>Legacy &amp; HTML.</body></html>\r\n".to_vec();
    let (id, _) = fixture
        .app
        .append(admin.id, inbox.id, raw.clone(), vec![], None)
        .await
        .unwrap();
    let before:(Uuid,i64,i64,i64,i64)=sqlx::query_as("SELECT m.blob_id,mm.uid,mm.mapi_id,mm.modseq,m.change_seq FROM messages m JOIN mailbox_messages mm ON mm.message_id=m.id WHERE m.id=$1 AND mm.mailbox_id=$2")
        .bind(id).bind(inbox.id).fetch_one(&fixture.app.pool).await.unwrap();
    let native_before: (
        i64,
        chrono::DateTime<chrono::Utc>,
        chrono::DateTime<chrono::Utc>,
    ) = sqlx::query_as(
        "SELECT mapi_change_number,mapi_modified_at,mapi_committed_at FROM messages WHERE id=$1",
    )
    .bind(id)
    .fetch_one(&fixture.app.pool)
    .await
    .unwrap();
    sqlx::query("UPDATE messages SET headers=headers-'sender' WHERE id=$1")
        .bind(id)
        .execute(&fixture.app.pool)
        .await
        .unwrap();
    sqlx::query(
        "UPDATE blob_mail_index SET version=3,has_html=NULL,imap_grams=NULL WHERE blob_id=$1",
    )
    .bind(before.0)
    .execute(&fixture.app.pool)
    .await
    .unwrap();
    let reopened = App::open(fixture.app.config.clone()).await.unwrap();
    let indexed: (i16, bool, bool) = sqlx::query_as(
        "SELECT version,COALESCE(has_html,false),COALESCE(cardinality(imap_grams),0)>0 FROM blob_mail_index WHERE blob_id=$1",
    )
    .bind(before.0)
    .fetch_one(&reopened.pool)
    .await
    .unwrap();
    assert_eq!(
        indexed,
        (6, true, true),
        "legacy messages did not acquire both the body format and IMAP search keys"
    );
    let after:(Uuid,i64,i64,i64,i64)=sqlx::query_as("SELECT m.blob_id,mm.uid,mm.mapi_id,mm.modseq,m.change_seq FROM messages m JOIN mailbox_messages mm ON mm.message_id=m.id WHERE m.id=$1 AND mm.mailbox_id=$2")
        .bind(id).bind(inbox.id).fetch_one(&reopened.pool).await.unwrap();
    assert_eq!(
        after, before,
        "derived metadata changed native mail identities or synchronization state"
    );
    let sender: serde_json::Value =
        sqlx::query_scalar("SELECT headers->'sender' FROM messages WHERE id=$1")
            .bind(id)
            .fetch_one(&reopened.pool)
            .await
            .unwrap();
    assert_eq!(
        sender,
        serde_json::json!([{"name":"Actual","email":"actual@example.test"}])
    );
    let native_after: (
        i64,
        chrono::DateTime<chrono::Utc>,
        chrono::DateTime<chrono::Utc>,
    ) = sqlx::query_as(
        "SELECT mapi_change_number,mapi_modified_at,mapi_committed_at FROM messages WHERE id=$1",
    )
    .bind(id)
    .fetch_one(&reopened.pool)
    .await
    .unwrap();
    assert_eq!(
        native_after, native_before,
        "sender cache backfill changed native content versions or commit time"
    );
    let retained: Vec<u8> = sqlx::query_scalar("SELECT raw FROM blobs WHERE id=$1")
        .bind(before.0)
        .fetch_one(&reopened.pool)
        .await
        .unwrap();
    assert_eq!(retained, raw);
    reopened.pool.close().await;
    fixture.close().await;
}

#[tokio::test]
#[ignore = "requires isolated PostgreSQL; verifies backfill traversal with concurrent lower-ID changes"]
async fn derived_index_backfill_rescans_late_lower_ids_without_changing_mail_identity() {
    use std::time::Duration;
    let fixture = Fixture::new().await;
    let admin = fixture.admin().await;
    let inbox = fixture.app.mailbox_named(admin.id, "INBOX").await.unwrap();
    for number in 0..3 {
        let raw = format!(
            "From: Represented <sender@example.test>\r\nSender: Actual <actual@example.test>\r\nTo: admin@example.test\r\nSubject: Legacy {number}\r\nContent-Type: text/html; charset=utf-8\r\n\r\n<p>Legacy {number}</p>\r\n"
        );
        fixture
            .app
            .append(admin.id, inbox.id, raw.into_bytes(), vec![], None)
            .await
            .unwrap();
    }
    let blobs: Vec<Uuid> =
        sqlx::query_scalar("SELECT blob_id FROM messages WHERE owner_id=$1 ORDER BY blob_id")
            .bind(admin.id)
            .fetch_all(&fixture.app.pool)
            .await
            .unwrap();
    assert_eq!(blobs.len(), 3);
    sqlx::query("UPDATE messages SET headers=headers-'sender' WHERE owner_id=$1")
        .bind(admin.id)
        .execute(&fixture.app.pool)
        .await
        .unwrap();
    sqlx::query(
        "UPDATE blob_mail_index SET version=3,has_html=NULL,imap_grams=NULL WHERE blob_id=ANY($1)",
    )
    .bind(&blobs[1..])
    .execute(&fixture.app.pool)
    .await
    .unwrap();
    let snapshot = "SELECT jsonb_agg(jsonb_build_array(m.id,m.blob_id,mm.uid,mm.mapi_id,mm.modseq,m.change_seq,m.mapi_change_number,m.mapi_modified_at,m.mapi_committed_at) ORDER BY m.id) FROM messages m JOIN mailbox_messages mm ON mm.message_id=m.id AND mm.owner_id=m.owner_id WHERE m.owner_id=$1";
    let before: serde_json::Value = sqlx::query_scalar(snapshot)
        .bind(admin.id)
        .fetch_one(&fixture.app.pool)
        .await
        .unwrap();
    // Fixture-only trigger pauses the first stale blob's index update. The
    // lower UUID is current at startup, then becomes stale behind its cursor.
    let gate_function = format!(
        "CREATE FUNCTION sm_backfill_gate() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN IF NEW.blob_id='{}'::uuid THEN PERFORM pg_advisory_xact_lock(8100137); END IF; RETURN NEW; END $$",
        blobs[1]
    );
    sqlx::query(sqlx::AssertSqlSafe(gate_function))
        .execute(&fixture.app.pool)
        .await
        .unwrap();
    sqlx::query("CREATE TRIGGER sm_backfill_gate BEFORE INSERT OR UPDATE ON blob_mail_index FOR EACH ROW EXECUTE FUNCTION sm_backfill_gate()")
        .execute(&fixture.app.pool).await.unwrap();
    let mut gate = fixture.app.pool.begin().await.unwrap();
    sqlx::query("SELECT pg_advisory_xact_lock(8100137)")
        .execute(&mut *gate)
        .await
        .unwrap();
    let config = fixture.app.config.clone();
    let unblock = async {
        tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            let waiting: bool = sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM pg_stat_activity WHERE datname=current_database() AND wait_event_type='Lock' AND query LIKE 'INSERT INTO blob_mail_index%' AND cardinality(pg_blocking_pids(pid))>0)")
                .fetch_one(&fixture.app.pool).await.unwrap();
            if waiting { break; }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    }).await.expect("startup backfill never reached the controlled index update");
        sqlx::query(
            "UPDATE blob_mail_index SET version=3,has_html=NULL,imap_grams=NULL WHERE blob_id=$1",
        )
        .bind(blobs[0])
        .execute(&fixture.app.pool)
        .await
        .unwrap();
        gate.rollback().await.unwrap();
    };
    // Poll startup and the observer together; the startup/migration future
    // itself does not need to be moved onto a separate runtime task.
    let (reopened, ()) = tokio::time::timeout(Duration::from_secs(10), async {
        tokio::join!(App::open(config), unblock)
    })
    .await
    .unwrap();
    let reopened = reopened.unwrap();
    let versions: Vec<(i16,bool,bool)> = sqlx::query_as("SELECT version,COALESCE(has_html,false),COALESCE(cardinality(imap_grams),0)>0 FROM blob_mail_index WHERE blob_id=ANY($1) ORDER BY blob_id")
        .bind(&blobs).fetch_all(&reopened.pool).await.unwrap();
    assert_eq!(
        versions,
        vec![(6, true, true); 3],
        "backfill missed a lower-ID blob that became stale during traversal"
    );
    let senders: Vec<serde_json::Value> = sqlx::query_scalar(
        "SELECT headers->'sender' FROM messages WHERE owner_id=$1 ORDER BY blob_id",
    )
    .bind(admin.id)
    .fetch_all(&reopened.pool)
    .await
    .unwrap();
    assert_eq!(
        senders,
        vec![serde_json::json!([{"name":"Actual","email":"actual@example.test"}]); 3]
    );
    let after: serde_json::Value = sqlx::query_scalar(snapshot)
        .bind(admin.id)
        .fetch_one(&reopened.pool)
        .await
        .unwrap();
    assert_eq!(
        after, before,
        "backfill changed message IDs, UIDs, content versions or modification times"
    );
    sqlx::query("DROP TRIGGER sm_backfill_gate ON blob_mail_index")
        .execute(&fixture.app.pool)
        .await
        .unwrap();
    sqlx::query("DROP FUNCTION sm_backfill_gate()")
        .execute(&fixture.app.pool)
        .await
        .unwrap();
    reopened.pool.close().await;
    fixture.close().await;
}

#[cfg(feature = "exchange")]
#[tokio::test]
#[ignore = "requires isolated PostgreSQL; verifies aggregate MAPI cancellation and context recovery"]
async fn mapi_batches_have_a_total_deadline_and_abandoned_contexts_are_invalidated() {
    use axum::http::HeaderMap;
    use base64::{Engine, engine::general_purpose::STANDARD};
    use solidmailer::{
        http::{HttpState, Transport},
        net::Wire,
        tls::TlsManager,
    };
    use std::time::{Duration, Instant};
    let fixture = Fixture::new().await;
    let admin = fixture.admin().await;
    // Transport timing must not include repeated Argon2 password work from
    // this fixture and other concurrent tests on a small development VPS.
    let (_, transport_password) = fixture
        .app
        .create_app_password(admin.id, "MAPI cancellation fixture")
        .await
        .unwrap();
    let mut config = fixture.app.config.clone();
    config.database_lock_timeout_secs = 1;
    config.database_connections = 2;
    let app = App::open(config).await.unwrap();
    let tls = TlsManager::open(&app.config).await.unwrap();
    let router = solidmailer::http::router(HttpState {
        app: app.clone(),
        tls: tls.clone(),
    });
    async fn start(
        router: axum::Router,
        tls: Arc<TlsManager>,
    ) -> (u16, tokio::task::JoinHandle<()>) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = tokio::spawn(async move {
            let mut connections = tokio::task::JoinSet::new();
            loop {
                tokio::select! {
                    accepted=listener.accept()=>{
                        let (stream,peer)=accepted.unwrap();let tls=tls.clone();let router=router.clone();
                        connections.spawn(async move {
                            if let Ok(wire)=Wire::plain(stream,peer).upgrade(tls.server_config(true).await).await {
                                let _=solidmailer::server::serve_http(wire.reader.into_inner(),router,Transport {peer,secure:true,channel_binding:None}).await;
                            }
                        });
                    }
                    _=connections.join_next(),if !connections.is_empty()=>{}
                }
            }
        });
        (port, server)
    }
    let (port, server) = start(router.clone(), tls.clone()).await;
    let url = format!("https://127.0.0.1:{port}/mapi/emsmdb/");
    // Only the disposable fixture's self-signed certificate is bypassed.
    let http = reqwest::Client::builder()
        .danger_accept_invalid_certs(true)
        .timeout(Duration::from_secs(60))
        .build()
        .unwrap();
    let authorization = format!(
        "Basic {}",
        STANDARD.encode(format!("{}:{transport_password}", admin.email))
    );
    let client = Uuid::new_v4();
    async fn open_request(
        http: &reqwest::Client,
        url: &str,
        auth: &str,
        client: Uuid,
        kind: &str,
        cookie: Option<&str>,
        body: Vec<u8>,
    ) -> reqwest::Response {
        let mut builder = http
            .post(url)
            .header("content-type", "application/mapi-http")
            .header("authorization", auth)
            .header("X-RequestType", kind)
            .header("X-RequestId", format!("{client}:1"))
            .header("X-ClientInfo", client.to_string());
        if let Some(cookie) = cookie {
            builder = builder.header("cookie", cookie);
        }
        builder.body(body).send().await.unwrap()
    }
    fn decoded(mut headers: HeaderMap, bytes: &[u8]) -> (HeaderMap, Vec<u8>) {
        let offset = bytes
            .windows(4)
            .position(|part| part == b"\r\n\r\n")
            .unwrap()
            + 4;
        for line in std::str::from_utf8(&bytes[..offset - 4])
            .unwrap()
            .split("\r\n")
        {
            if let Some(code) = line.strip_prefix("X-ResponseCode: ") {
                headers.insert("X-ResponseCode", code.parse().unwrap());
            }
        }
        (headers, bytes[offset..].to_vec())
    }
    async fn call(
        http: &reqwest::Client,
        url: &str,
        auth: &str,
        client: Uuid,
        kind: &str,
        cookie: Option<&str>,
        body: Vec<u8>,
    ) -> (HeaderMap, Vec<u8>) {
        let response = open_request(http, url, auth, client, kind, cookie, body).await;
        assert_eq!(response.status(), 200);
        let headers = response.headers().clone();
        let bytes = response.bytes().await.unwrap();
        decoded(headers, &bytes)
    }
    fn execute(rops: &[u8], handles: &[u32]) -> Vec<u8> {
        let mut data = ((rops.len() + 2) as u16).to_le_bytes().to_vec();
        data.extend_from_slice(rops);
        for handle in handles {
            data.extend_from_slice(&handle.to_le_bytes());
        }
        let mut packet = Vec::new();
        for value in [0u16, 4, data.len() as u16, data.len() as u16] {
            packet.extend_from_slice(&value.to_le_bytes());
        }
        packet.extend(data);
        let mut body = 0u32.to_le_bytes().to_vec();
        body.extend_from_slice(&(packet.len() as u32).to_le_bytes());
        body.extend(packet);
        body.extend_from_slice(&262144u32.to_le_bytes());
        body.extend_from_slice(&0u32.to_le_bytes());
        body
    }
    let dn = format!(
        "/o=solidMailer/ou=Servers/cn=Recipients/cn={}",
        admin.id.simple()
    );
    let mut connect = dn.as_bytes().to_vec();
    connect.push(0);
    for value in [0u32, 1252, 1033, 1033, 0] {
        connect.extend_from_slice(&value.to_le_bytes());
    }
    let (headers, _) = call(
        &http,
        &url,
        &authorization,
        client,
        "Connect",
        None,
        connect.clone(),
    )
    .await;
    assert_eq!(headers["X-ResponseCode"], "0");
    let cookie = headers["set-cookie"]
        .to_str()
        .unwrap()
        .split(';')
        .next()
        .unwrap()
        .to_string();
    let mut logon = vec![0xfe, 0, 0, 1];
    logon.extend_from_slice(&[0u8; 8]);
    logon.extend_from_slice(&((dn.len() + 1) as u16).to_le_bytes());
    logon.extend_from_slice(dn.as_bytes());
    logon.push(0);
    let (headers, opened) = call(
        &http,
        &url,
        &authorization,
        client,
        "Execute",
        Some(&cookie),
        execute(&logon, &[u32::MAX]),
    )
    .await;
    assert_eq!(headers["X-ResponseCode"], "0");
    assert_eq!(&opened[..8], &[0u8; 8]);
    let store = u32::from_le_bytes(
        opened[opened.len() - 8..opened.len() - 4]
            .try_into()
            .unwrap(),
    );
    let inbox = u64::from_le_bytes(
        opened[24 + 2 + 7 + 4 * 8..24 + 2 + 7 + 5 * 8]
            .try_into()
            .unwrap(),
    );
    let mut lock = fixture.app.pool.begin().await.unwrap();
    solidmailer::core::lock_owner(&mut lock, admin.id)
        .await
        .unwrap();
    // Opening a folder succeeds before the remaining property ROPs block.
    // Each individual query has a one-second lock deadline, but a long batch
    // must not multiply that deadline into several minutes of occupied slots.
    let mut rops = vec![2, 0, 0, 1];
    rops.extend_from_slice(&inbox.to_le_bytes());
    rops.push(0);
    let mut properties = vec![7, 0, 0];
    for value in [0u16, 1, 1] {
        properties.extend_from_slice(&value.to_le_bytes());
    }
    properties.extend_from_slice(&0x3001001fu32.to_le_bytes());
    for _ in 0..45 {
        rops.extend_from_slice(&properties);
    }
    let started = Instant::now();
    let mut response = tokio::time::timeout(
        Duration::from_secs(3),
        open_request(
            &http,
            &url,
            &authorization,
            client,
            "Execute",
            Some(&cookie),
            execute(&rops, &[store, u32::MAX]),
        ),
    )
    .await
    .expect("accepted MAPI request did not return immediate headers");
    assert_eq!(response.status(), 200);
    assert_eq!(response.headers()["X-ResponseCode"], "0");
    assert_eq!(response.headers()["transfer-encoding"], "chunked");
    assert_eq!(response.headers()["X-PendingPeriod"], "15000");
    let headers = response.headers().clone();
    let mut progress = tokio::time::timeout(Duration::from_secs(2), response.chunk())
        .await
        .unwrap()
        .unwrap()
        .unwrap()
        .to_vec();
    assert_eq!(progress, b"PROCESSING\r\n");
    let pending = tokio::time::timeout(Duration::from_secs(17), response.chunk())
        .await
        .expect("long-running MAPI request did not send its PENDING keepalive")
        .unwrap()
        .unwrap();
    assert_eq!(pending, b"PENDING\r\n".as_slice());
    progress.extend_from_slice(&pending);
    let rest = tokio::time::timeout_at(
        tokio::time::Instant::from_std(started + Duration::from_secs(35)),
        response.bytes(),
    )
    .await
    .expect("individual query deadlines failed to bound the complete MAPI batch")
    .unwrap();
    progress.extend_from_slice(&rest);
    let (headers, _) = decoded(headers, &progress);
    assert_eq!(headers["X-ResponseCode"], "1");
    assert!(started.elapsed() < Duration::from_secs(35));
    let (headers, _) = call(
        &http,
        &url,
        &authorization,
        client,
        "PING",
        Some(&cookie),
        Vec::new(),
    )
    .await;
    assert_eq!(
        headers["X-ResponseCode"], "10",
        "a partially executed batch left its old context usable"
    );
    tokio::time::timeout(
        Duration::from_secs(3),
        sqlx::query("SELECT 1").execute(&app.pool),
    )
    .await
    .unwrap()
    .unwrap();
    lock.rollback().await.unwrap();
    let (headers, _) = call(
        &http,
        &url,
        &authorization,
        client,
        "Connect",
        Some(&cookie),
        connect.clone(),
    )
    .await;
    assert_eq!(headers["X-ResponseCode"], "0");
    // Dropping a streaming HTTP body must cancel its operation. The upstream
    // five-second handler timeout ends once immediate headers have been sent.
    let cookie = headers["set-cookie"]
        .to_str()
        .unwrap()
        .split(';')
        .next()
        .unwrap()
        .to_string();
    let (_, opened) = call(
        &http,
        &url,
        &authorization,
        client,
        "Execute",
        Some(&cookie),
        execute(&logon, &[u32::MAX]),
    )
    .await;
    let store = u32::from_le_bytes(
        opened[opened.len() - 8..opened.len() - 4]
            .try_into()
            .unwrap(),
    );
    let mut lock = fixture.app.pool.begin().await.unwrap();
    solidmailer::core::lock_owner(&mut lock, admin.id)
        .await
        .unwrap();
    let short = router.layer(tower_http::timeout::TimeoutLayer::with_status_code(
        axum::http::StatusCode::REQUEST_TIMEOUT,
        Duration::from_secs(5),
    ));
    let (short_port, short_server) = start(short, tls).await;
    let mut response = http
        .post(format!("https://127.0.0.1:{short_port}/mapi/emsmdb/"))
        .header("content-type", "application/mapi-http")
        .header("authorization", &authorization)
        .header("X-RequestType", "Execute")
        .header("X-RequestId", format!("{client}:2"))
        .header("X-ClientInfo", client.to_string())
        .header("cookie", &cookie)
        .body(execute(&rops, &[store, u32::MAX]))
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), 200);
    assert_eq!(
        tokio::time::timeout(Duration::from_secs(2), response.chunk())
            .await
            .unwrap()
            .unwrap()
            .unwrap(),
        b"PROCESSING\r\n".as_slice()
    );
    drop(response);
    lock.rollback().await.unwrap();
    let (headers, _) = call(
        &http,
        &url,
        &authorization,
        client,
        "PING",
        Some(&cookie),
        Vec::new(),
    )
    .await;
    assert_ne!(
        headers["X-ResponseCode"], "0",
        "an abandoned Execute kept its context live"
    );
    let (headers, _) = call(
        &http,
        &url,
        &authorization,
        client,
        "Connect",
        Some(&cookie),
        connect.clone(),
    )
    .await;
    assert_eq!(
        headers["X-ResponseCode"], "0",
        "a fresh context did not recover after cancellation"
    );

    // The outer HTTP concurrency limit is released at headers. Eight active
    // streamed requests still consume their own slots across separate contexts.
    let mut bounded_config = app.config.clone();
    bounded_config.database_connections = 12;
    let bounded = App::open(bounded_config).await.unwrap();
    let bounded_tls = TlsManager::open(&bounded.config).await.unwrap();
    let bounded_router = solidmailer::http::router(HttpState {
        app: bounded.clone(),
        tls: bounded_tls.clone(),
    });
    let (bounded_port, bounded_server) = start(bounded_router, bounded_tls).await;
    let bounded_url = format!("https://127.0.0.1:{bounded_port}/mapi/emsmdb/");
    let mut contexts = Vec::new();
    for _ in 0..9 {
        let client = Uuid::new_v4();
        let (headers, _) = call(
            &http,
            &bounded_url,
            &authorization,
            client,
            "Connect",
            None,
            connect.clone(),
        )
        .await;
        let cookie = headers["set-cookie"]
            .to_str()
            .unwrap()
            .split(';')
            .next()
            .unwrap()
            .to_string();
        let (_, opened) = call(
            &http,
            &bounded_url,
            &authorization,
            client,
            "Execute",
            Some(&cookie),
            execute(&logon, &[u32::MAX]),
        )
        .await;
        let store = u32::from_le_bytes(
            opened[opened.len() - 8..opened.len() - 4]
                .try_into()
                .unwrap(),
        );
        contexts.push((client, cookie, store));
    }
    let mut lock = fixture.app.pool.begin().await.unwrap();
    solidmailer::core::lock_owner(&mut lock, admin.id)
        .await
        .unwrap();
    let mut held = Vec::new();
    for (client, cookie, store) in &contexts[..8] {
        let mut response = tokio::time::timeout(
            Duration::from_secs(3),
            open_request(
                &http,
                &bounded_url,
                &authorization,
                *client,
                "Execute",
                Some(cookie),
                execute(&rops, &[*store, u32::MAX]),
            ),
        )
        .await
        .unwrap();
        assert_eq!(response.status(), 200);
        assert_eq!(
            tokio::time::timeout(Duration::from_secs(2), response.chunk())
                .await
                .unwrap()
                .unwrap()
                .unwrap(),
            b"PROCESSING\r\n".as_slice()
        );
        held.push(response);
    }
    let (last_client, last_cookie, last_store) = &contexts[8];
    let refused = open_request(
        &http,
        &bounded_url,
        &authorization,
        *last_client,
        "Execute",
        Some(last_cookie),
        execute(&rops, &[*last_store, u32::MAX]),
    )
    .await;
    assert_eq!(
        refused.status(),
        503,
        "streaming bypassed execution admission after headers"
    );
    assert_eq!(refused.headers()["retry-after"], "1");
    drop(refused);
    let (headers, _) = call(
        &http,
        &bounded_url,
        &authorization,
        *last_client,
        "PING",
        Some(last_cookie),
        Vec::new(),
    )
    .await;
    assert_eq!(
        headers["X-ResponseCode"], "0",
        "streamed work retained the outer handler slots"
    );
    drop(held);
    let mut recovered = tokio::time::timeout(Duration::from_secs(3), async {
        loop {
            let response = open_request(
                &http,
                &bounded_url,
                &authorization,
                *last_client,
                "Execute",
                Some(last_cookie),
                execute(&rops, &[*last_store, u32::MAX]),
            )
            .await;
            if response.status() == 200 {
                break response;
            }
            assert_eq!(response.status(), 503);
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("disconnected requests did not release their workers and admission");
    assert_eq!(
        recovered.chunk().await.unwrap().unwrap(),
        b"PROCESSING\r\n".as_slice()
    );
    drop(recovered);
    lock.rollback().await.unwrap();
    for (client, cookie, _) in &contexts[..8] {
        let (headers, _) = call(
            &http,
            &bounded_url,
            &authorization,
            *client,
            "PING",
            Some(cookie),
            Vec::new(),
        )
        .await;
        assert_ne!(
            headers["X-ResponseCode"], "0",
            "disconnected execution kept its context live"
        );
    }
    bounded_server.abort();
    let _ = bounded_server.await;
    tokio::time::timeout(Duration::from_secs(3), bounded.pool.close())
        .await
        .unwrap();

    // A canceled native save must close its in-flight SQL socket immediately.
    // Keep the owner lock held while probing a one-connection runtime pool:
    // returning the socket to SQLx's asynchronous drainer would stall the only
    // connection until the fifteen-second database lock timeout expires.
    let mut solo_config = app.config.clone();
    solo_config.database_connections = 1;
    solo_config.database_lock_timeout_secs = 15;
    let solo = App::open(solo_config).await.unwrap();
    let solo_tls = TlsManager::open(&solo.config).await.unwrap();
    let solo_router = solidmailer::http::router(HttpState {
        app: solo.clone(),
        tls: solo_tls.clone(),
    });
    let (solo_port, solo_server) = start(solo_router, solo_tls).await;
    let solo_url = format!("https://127.0.0.1:{solo_port}/mapi/emsmdb/");
    let solo_client = Uuid::new_v4();
    let (headers, _) = call(
        &http,
        &solo_url,
        &authorization,
        solo_client,
        "Connect",
        None,
        connect.clone(),
    )
    .await;
    assert_eq!(headers["X-ResponseCode"], "0");
    let solo_cookie = headers["set-cookie"]
        .to_str()
        .unwrap()
        .split(';')
        .next()
        .unwrap()
        .to_string();
    let (_, opened) = call(
        &http,
        &solo_url,
        &authorization,
        solo_client,
        "Execute",
        Some(&solo_cookie),
        execute(&logon, &[u32::MAX]),
    )
    .await;
    let solo_store = u32::from_le_bytes(
        opened[opened.len() - 8..opened.len() - 4]
            .try_into()
            .unwrap(),
    );
    let mut folder_rop = vec![2, 0, 0, 1];
    folder_rop.extend_from_slice(&inbox.to_le_bytes());
    folder_rop.push(0);
    let (_, opened) = call(
        &http,
        &solo_url,
        &authorization,
        solo_client,
        "Execute",
        Some(&solo_cookie),
        execute(&folder_rop, &[solo_store, u32::MAX]),
    )
    .await;
    let solo_folder = u32::from_le_bytes(
        opened[opened.len() - 8..opened.len() - 4]
            .try_into()
            .unwrap(),
    );
    let mut create = vec![6, 0, 0, 1];
    create.extend_from_slice(&0x0fffu16.to_le_bytes());
    create.extend_from_slice(&inbox.to_le_bytes());
    create.push(0);
    let (_, opened) = call(
        &http,
        &solo_url,
        &authorization,
        solo_client,
        "Execute",
        Some(&solo_cookie),
        execute(&create, &[solo_store, u32::MAX]),
    )
    .await;
    let solo_message = u32::from_le_bytes(
        opened[opened.len() - 8..opened.len() - 4]
            .try_into()
            .unwrap(),
    );
    let mut open_stream = vec![0x2b, 0, 0, 1];
    open_stream.extend_from_slice(&0x1000001fu32.to_le_bytes());
    open_stream.push(2);
    let (_, opened) = call(
        &http,
        &solo_url,
        &authorization,
        solo_client,
        "Execute",
        Some(&solo_cookie),
        execute(&open_stream, &[solo_message, u32::MAX]),
    )
    .await;
    let solo_stream = u32::from_le_bytes(
        opened[opened.len() - 8..opened.len() - 4]
            .try_into()
            .unwrap(),
    );
    let write = vec![0x2d, 0, 0, 2, 0, b'A', 0];
    let (_, written) = call(
        &http,
        &solo_url,
        &authorization,
        solo_client,
        "Execute",
        Some(&solo_cookie),
        execute(&write, &[solo_stream]),
    )
    .await;
    assert_eq!(&written[26..34], &[0x2d, 0, 0, 0, 0, 0, 2, 0]);
    let available = solo.transfer_slots.available_permits();
    let mut lock = fixture.app.pool.begin().await.unwrap();
    solidmailer::core::lock_owner(&mut lock, admin.id)
        .await
        .unwrap();
    let mut response = open_request(
        &http,
        &solo_url,
        &authorization,
        solo_client,
        "Execute",
        Some(&solo_cookie),
        execute(&[0x0c, 0, 0, 1, 2], &[solo_folder, solo_message]),
    )
    .await;
    assert_eq!(response.status(), 200);
    assert_eq!(
        response.chunk().await.unwrap().unwrap(),
        b"PROCESSING\r\n".as_slice()
    );
    let abandoned_backend = tokio::time::timeout(Duration::from_secs(3), async {
        loop {
            let waiting: Option<i32> = sqlx::query_scalar("SELECT pid FROM pg_stat_activity WHERE datname=current_database() AND wait_event_type='Lock' AND cardinality(pg_blocking_pids(pid))>0 LIMIT 1").fetch_optional(&fixture.app.pool).await.unwrap();
            if let Some(pid) = waiting { break pid; }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    }).await.expect("native save never reached its owner fence");
    assert_eq!(solo.transfer_slots.available_permits(), available - 1);
    drop(response);
    tokio::time::timeout(
        Duration::from_secs(3),
        sqlx::query("SELECT 1").execute(&solo.pool),
    )
    .await
    .expect("canceled save retained the only runtime SQL connection")
    .unwrap();
    assert_eq!(
        solo.transfer_slots.available_permits(),
        available,
        "canceled save retained its MIME admission"
    );
    tokio::time::timeout(Duration::from_secs(3), async {
        loop {
            let alive: bool =
                sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM pg_stat_activity WHERE pid=$1)")
                    .bind(abandoned_backend)
                    .fetch_one(&fixture.app.pool)
                    .await
                    .unwrap();
            if !alive {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("canceled save left a blocked PostgreSQL backend behind");
    let (headers, _) = call(
        &http,
        &solo_url,
        &authorization,
        solo_client,
        "PING",
        Some(&solo_cookie),
        Vec::new(),
    )
    .await;
    assert_ne!(
        headers["X-ResponseCode"], "0",
        "canceled save kept its context live"
    );
    lock.rollback().await.unwrap();
    // Exercise submission's separate delivery transaction, past the implicit
    // save: only an outbound queue fence is blocked, not the owner's row.
    let mailbox: Uuid =
        sqlx::query_scalar("SELECT id FROM mailboxes WHERE owner_id=$1 AND role='inbox'")
            .bind(admin.id)
            .fetch_one(&fixture.app.pool)
            .await
            .unwrap();
    let raw = format!("From: {}\r\nTo: native-cancel@external.test\r\nSubject: Canceled native submission\r\n\r\nRetain this draft.\r\n", admin.email).into_bytes();
    let (native_id, _) = fixture
        .app
        .append(admin.id, mailbox, raw, vec!["\\Draft".into()], None)
        .await
        .unwrap();
    let counter: i64 = sqlx::query_scalar("SELECT mapi_id FROM mailbox_messages WHERE owner_id=$1 AND mailbox_id=$2 AND message_id=$3")
        .bind(admin.id).bind(mailbox).bind(native_id).fetch_one(&fixture.app.pool).await.unwrap();
    let mut native_mid = [0u8; 8];
    native_mid[..2].copy_from_slice(&1u16.to_le_bytes());
    native_mid[2..].copy_from_slice(&counter.to_be_bytes()[2..]);
    let native_client = Uuid::new_v4();
    let (headers, _) = call(
        &http,
        &solo_url,
        &authorization,
        native_client,
        "Connect",
        None,
        connect.clone(),
    )
    .await;
    assert_eq!(headers["X-ResponseCode"], "0");
    let native_cookie = headers["set-cookie"]
        .to_str()
        .unwrap()
        .split(';')
        .next()
        .unwrap()
        .to_string();
    let (_, opened) = call(
        &http,
        &solo_url,
        &authorization,
        native_client,
        "Execute",
        Some(&native_cookie),
        execute(&logon, &[u32::MAX]),
    )
    .await;
    let native_store = u32::from_le_bytes(
        opened[opened.len() - 8..opened.len() - 4]
            .try_into()
            .unwrap(),
    );
    let mut open = vec![3, 0, 0, 1];
    open.extend_from_slice(&0x0fffu16.to_le_bytes());
    open.extend_from_slice(&inbox.to_le_bytes());
    open.push(1);
    open.extend_from_slice(&native_mid);
    let (_, opened) = call(
        &http,
        &solo_url,
        &authorization,
        native_client,
        "Execute",
        Some(&native_cookie),
        execute(&open, &[native_store, u32::MAX]),
    )
    .await;
    assert_eq!(&opened[26..33], &[3, 1, 0, 0, 0, 0, 0]);
    let native_message = u32::from_le_bytes(
        opened[opened.len() - 8..opened.len() - 4]
            .try_into()
            .unwrap(),
    );
    let available = solo.transfer_slots.available_permits();
    let mut lock = fixture.app.pool.begin().await.unwrap();
    sqlx::query("SELECT pg_advisory_xact_lock(833742915)")
        .execute(&mut *lock)
        .await
        .unwrap();
    let mut response = open_request(
        &http,
        &solo_url,
        &authorization,
        native_client,
        "Execute",
        Some(&native_cookie),
        execute(&[0x32, 0, 0, 0], &[native_message]),
    )
    .await;
    assert_eq!(response.status(), 200);
    assert_eq!(
        response.chunk().await.unwrap().unwrap(),
        b"PROCESSING\r\n".as_slice()
    );
    let abandoned_backend = tokio::time::timeout(Duration::from_secs(3), async {
        loop {
            let waiting: Option<i32> = sqlx::query_scalar("SELECT pid FROM pg_stat_activity WHERE datname=current_database() AND wait_event_type='Lock' AND query='SELECT pg_advisory_xact_lock(833742915)' AND cardinality(pg_blocking_pids(pid))>0 LIMIT 1").fetch_optional(&fixture.app.pool).await.unwrap();
            if let Some(pid) = waiting { break pid; }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    }).await.expect("native submission never reached the separate delivery queue fence");
    assert_eq!(solo.transfer_slots.available_permits(), available - 1);
    drop(response);
    tokio::time::timeout(
        Duration::from_secs(3),
        sqlx::query("SELECT 1").execute(&solo.pool),
    )
    .await
    .expect("canceled submission retained the only runtime SQL connection")
    .unwrap();
    assert_eq!(
        solo.transfer_slots.available_permits(),
        available,
        "canceled submission retained MIME/signing admission"
    );
    tokio::time::timeout(Duration::from_secs(3), async {
        loop {
            let alive: bool =
                sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM pg_stat_activity WHERE pid=$1)")
                    .bind(abandoned_backend)
                    .fetch_one(&fixture.app.pool)
                    .await
                    .unwrap();
            if !alive {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("canceled submission left a PostgreSQL backend blocked on delivery");
    let retained: (bool,i64) = sqlx::query_as("SELECT EXISTS(SELECT 1 FROM mailbox_messages WHERE owner_id=$1 AND message_id=$2 AND '\\Draft'=ANY(flags)),(SELECT count(*) FROM queue WHERE owner_id=$1 AND recipient='native-cancel@external.test')")
        .bind(admin.id).bind(native_id).fetch_one(&fixture.app.pool).await.unwrap();
    assert_eq!(
        retained,
        (true, 0),
        "abandoned native submission changed the draft or queued delivery"
    );
    let (headers, _) = call(
        &http,
        &solo_url,
        &authorization,
        native_client,
        "PING",
        Some(&native_cookie),
        Vec::new(),
    )
    .await;
    assert_ne!(
        headers["X-ResponseCode"], "0",
        "canceled submission kept its context live"
    );
    lock.rollback().await.unwrap();
    // Address-book reads share the same bounded response lifecycle, and their
    // canceled SQL must not strand the sole connection behind a directory lock.
    let book_url = format!("https://127.0.0.1:{solo_port}/mapi/nspi/");
    let book_client = Uuid::new_v4();
    let (headers, _) = call(
        &http,
        &book_url,
        &authorization,
        book_client,
        "Bind",
        None,
        vec![0; 9],
    )
    .await;
    assert_eq!(headers["X-ResponseCode"], "0");
    let book_cookie = headers["set-cookie"]
        .to_str()
        .unwrap()
        .split(';')
        .next()
        .unwrap()
        .to_string();
    let directory_id: i64 = sqlx::query_scalar("SELECT nspi_id FROM users WHERE id=$1")
        .bind(admin.id)
        .fetch_one(&fixture.app.pool)
        .await
        .unwrap();
    let mut request = 0u32.to_le_bytes().to_vec();
    request.push(0xff);
    for field in [0, 0, directory_id as u32, 0, 0, 0, 1252, 1033, 1033] {
        request.extend_from_slice(&field.to_le_bytes());
    }
    request.push(0xff);
    request.extend_from_slice(&1u32.to_le_bytes());
    request.extend_from_slice(&0x39fe001fu32.to_le_bytes());
    request.extend_from_slice(&0u32.to_le_bytes());
    let available = solo.transfer_slots.available_permits();
    let mut lock = fixture.app.pool.begin().await.unwrap();
    sqlx::query("LOCK TABLE domains IN ACCESS EXCLUSIVE MODE")
        .execute(&mut *lock)
        .await
        .unwrap();
    let mut response = open_request(
        &http,
        &book_url,
        &authorization,
        book_client,
        "GetProps",
        Some(&book_cookie),
        request,
    )
    .await;
    assert_eq!(response.status(), 200);
    assert_eq!(
        response.chunk().await.unwrap().unwrap(),
        b"PROCESSING\r\n".as_slice()
    );
    let abandoned_backend=tokio::time::timeout(Duration::from_secs(3),async {
        loop {
            let waiting:Option<i32>=sqlx::query_scalar("SELECT pid FROM pg_stat_activity WHERE datname=current_database() AND wait_event_type='Lock' AND query LIKE 'SELECT u.id,u.nspi_id,%' AND cardinality(pg_blocking_pids(pid))>0 LIMIT 1").fetch_optional(&fixture.app.pool).await.unwrap();
            if let Some(pid)=waiting {break pid;}
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    }).await.expect("address-book read never reached its directory query");
    assert_eq!(solo.transfer_slots.available_permits(), available - 1);
    drop(response);
    tokio::time::timeout(
        Duration::from_secs(3),
        sqlx::query("SELECT 1").execute(&solo.pool),
    )
    .await
    .expect("canceled address-book read retained the only connection")
    .unwrap();
    assert_eq!(
        solo.transfer_slots.available_permits(),
        available,
        "canceled address-book read retained transfer admission"
    );
    tokio::time::timeout(Duration::from_secs(3), async {
        loop {
            let alive: bool =
                sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM pg_stat_activity WHERE pid=$1)")
                    .bind(abandoned_backend)
                    .fetch_one(&fixture.app.pool)
                    .await
                    .unwrap();
            if !alive {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("canceled address-book read left a blocked backend behind");
    let (headers, _) = call(
        &http,
        &book_url,
        &authorization,
        book_client,
        "PING",
        Some(&book_cookie),
        Vec::new(),
    )
    .await;
    assert_ne!(
        headers["X-ResponseCode"], "0",
        "abandoned address-book read retained its context"
    );
    lock.rollback().await.unwrap();
    // Referrals are stateless, but their database work and response allocation
    // still share cancellation/admission with session-bound directory reads.
    let (headers, _) = call(
        &http,
        &book_url,
        &authorization,
        book_client,
        "Bind",
        None,
        vec![0; 9],
    )
    .await;
    let live_book_cookie = headers["set-cookie"]
        .to_str()
        .unwrap()
        .split(';')
        .next()
        .unwrap()
        .to_string();
    let mut request = 0u32.to_le_bytes().to_vec();
    for unit in dn.encode_utf16().chain(std::iter::once(0)) {
        request.extend_from_slice(&unit.to_le_bytes());
    }
    request.extend_from_slice(&0u32.to_le_bytes());
    let mut lock = fixture.app.pool.begin().await.unwrap();
    sqlx::query("LOCK TABLE settings IN ACCESS EXCLUSIVE MODE")
        .execute(&mut *lock)
        .await
        .unwrap();
    let mut response = open_request(
        &http,
        &book_url,
        &authorization,
        book_client,
        "GetAddressBookUrl",
        Some(&live_book_cookie),
        request,
    )
    .await;
    assert_eq!(response.status(), 200);
    assert!(response.headers().get("set-cookie").is_none());
    assert_eq!(
        response.chunk().await.unwrap().unwrap(),
        b"PROCESSING\r\n".as_slice()
    );
    let abandoned_backend = tokio::time::timeout(Duration::from_secs(3), async {
        loop {
            let waiting: Option<i32> = sqlx::query_scalar("SELECT pid FROM pg_stat_activity WHERE datname=current_database() AND wait_event_type='Lock' AND query='SELECT hostname FROM settings WHERE singleton' AND cardinality(pg_blocking_pids(pid))>0 LIMIT 1")
                .fetch_optional(&fixture.app.pool).await.unwrap();
            if let Some(pid) = waiting { break pid; }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    }).await.expect("referral never reached its settings query");
    drop(response);
    tokio::time::timeout(
        Duration::from_secs(3),
        sqlx::query("SELECT 1").execute(&solo.pool),
    )
    .await
    .expect("canceled referral retained the only connection")
    .unwrap();
    tokio::time::timeout(Duration::from_secs(3), async {
        loop {
            let alive: bool =
                sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM pg_stat_activity WHERE pid=$1)")
                    .bind(abandoned_backend)
                    .fetch_one(&fixture.app.pool)
                    .await
                    .unwrap();
            if !alive {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("canceled referral left a blocked backend behind");
    let (headers, _) = call(
        &http,
        &book_url,
        &authorization,
        book_client,
        "PING",
        Some(&live_book_cookie),
        Vec::new(),
    )
    .await;
    assert_eq!(
        headers["X-ResponseCode"], "0",
        "stateless referral cancellation destroyed an unrelated context"
    );
    lock.rollback().await.unwrap();
    // Unsaved sender projection resolves a directory EntryID/address too. Its
    // short read transaction must have the same cancellation behavior as NSPI.
    let preview_client = Uuid::new_v4();
    let (headers, _) = call(
        &http,
        &solo_url,
        &authorization,
        preview_client,
        "Connect",
        None,
        connect,
    )
    .await;
    assert_eq!(headers["X-ResponseCode"], "0");
    let preview_cookie = headers["set-cookie"]
        .to_str()
        .unwrap()
        .split(';')
        .next()
        .unwrap()
        .to_string();
    let (_, opened) = call(
        &http,
        &solo_url,
        &authorization,
        preview_client,
        "Execute",
        Some(&preview_cookie),
        execute(&logon, &[u32::MAX]),
    )
    .await;
    let preview_store = u32::from_le_bytes(
        opened[opened.len() - 8..opened.len() - 4]
            .try_into()
            .unwrap(),
    );
    let (_, opened) = call(
        &http,
        &solo_url,
        &authorization,
        preview_client,
        "Execute",
        Some(&preview_cookie),
        execute(&create, &[preview_store, u32::MAX]),
    )
    .await;
    let preview_message = u32::from_le_bytes(
        opened[opened.len() - 8..opened.len() - 4]
            .try_into()
            .unwrap(),
    );
    let mut values = 2u16.to_le_bytes().to_vec();
    for (tag, text) in [(0x0064001fu32, "EX"), (0x0065001fu32, dn.as_str())] {
        values.extend_from_slice(&tag.to_le_bytes());
        for unit in text.encode_utf16().chain(std::iter::once(0)) {
            values.extend_from_slice(&unit.to_le_bytes());
        }
    }
    let mut set = vec![0x0a, 0, 0];
    set.extend_from_slice(&(values.len() as u16).to_le_bytes());
    set.extend(values);
    let (_, result) = call(
        &http,
        &solo_url,
        &authorization,
        preview_client,
        "Execute",
        Some(&preview_cookie),
        execute(&set, &[preview_message]),
    )
    .await;
    assert_eq!(&result[26..34], &[0x0a, 0, 0, 0, 0, 0, 0, 0]);
    let mut lock = fixture.app.pool.begin().await.unwrap();
    sqlx::query("LOCK TABLE domains IN ACCESS EXCLUSIVE MODE")
        .execute(&mut *lock)
        .await
        .unwrap();
    let mut get = vec![7, 0, 0, 0, 0, 1, 0, 1, 0];
    get.extend_from_slice(&0x5d02001fu32.to_le_bytes());
    let mut response = open_request(
        &http,
        &solo_url,
        &authorization,
        preview_client,
        "Execute",
        Some(&preview_cookie),
        execute(&get, &[preview_message]),
    )
    .await;
    assert_eq!(response.status(), 200);
    assert_eq!(
        response.chunk().await.unwrap().unwrap(),
        b"PROCESSING\r\n".as_slice()
    );
    let abandoned_backend=tokio::time::timeout(Duration::from_secs(3),async {
        loop {
            let waiting:Option<i32>=sqlx::query_scalar("SELECT pid FROM pg_stat_activity WHERE datname=current_database() AND wait_event_type='Lock' AND query LIKE 'SELECT u.id,u.email,u.display_name FROM users u JOIN domains%' AND cardinality(pg_blocking_pids(pid))>0 LIMIT 1").fetch_optional(&fixture.app.pool).await.unwrap();
            if let Some(pid)=waiting {break pid;}
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    }).await.expect("sender preview never reached its directory query");
    drop(response);
    tokio::time::timeout(
        Duration::from_secs(3),
        sqlx::query("SELECT 1").execute(&solo.pool),
    )
    .await
    .expect("canceled sender preview retained the only connection")
    .unwrap();
    tokio::time::timeout(Duration::from_secs(3), async {
        loop {
            let alive: bool =
                sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM pg_stat_activity WHERE pid=$1)")
                    .bind(abandoned_backend)
                    .fetch_one(&fixture.app.pool)
                    .await
                    .unwrap();
            if !alive {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("canceled sender preview left a blocked backend behind");
    let (headers, _) = call(
        &http,
        &solo_url,
        &authorization,
        preview_client,
        "PING",
        Some(&preview_cookie),
        Vec::new(),
    )
    .await;
    assert_ne!(
        headers["X-ResponseCode"], "0",
        "abandoned sender preview retained its context"
    );
    lock.rollback().await.unwrap();
    solo_server.abort();
    let _ = solo_server.await;
    tokio::time::timeout(Duration::from_secs(3), solo.pool.close())
        .await
        .unwrap();
    short_server.abort();
    server.abort();
    let _ = short_server.await;
    let _ = server.await;
    app.pool.close().await;
    fixture.close().await;
}

#[cfg(feature = "exchange")]
#[tokio::test]
#[ignore = "requires isolated PostgreSQL and the independent Python NTLM client"]
async fn exchange_discovery_and_ntlm_work_with_an_independent_client() {
    exchange_clients(4).await;
}

#[tokio::test]
#[ignore = "requires isolated PostgreSQL; verifies durable native sync versions, real retention and rollback"]
async fn native_sync_versions_survive_read_changes_parent_moves_and_journal_pruning() {
    async fn state(pool: &PgPool, owner: Uuid, id: Uuid) -> (i64, i64, i64, i64) {
        sqlx::query_as("SELECT m.mapi_change_number,mm.mapi_read_number,mm.mapi_id,mm.uid FROM messages m JOIN mailbox_messages mm ON mm.owner_id=m.owner_id AND mm.message_id=m.id WHERE m.owner_id=$1 AND m.id=$2")
            .bind(owner).bind(id).fetch_one(pool).await.unwrap()
    }
    async fn folder(pool: &PgPool, owner: Uuid, id: Uuid) -> i64 {
        sqlx::query_scalar("SELECT mapi_change_number FROM exchange_objects WHERE owner_id=$1 AND kind='folder' AND source_id=$2")
            .bind(owner).bind(id).fetch_one(pool).await.unwrap()
    }
    let fixture = Fixture::new().await;
    let admin = fixture.admin().await;
    let inbox = fixture.app.mailbox_named(admin.id, "INBOX").await.unwrap();
    let (id, _) = fixture
        .app
        .append(admin.id, inbox.id, message(&admin.email), vec![], None)
        .await
        .unwrap();
    let original = state(&fixture.app.pool, admin.id, id).await;
    let original_folder = folder(&fixture.app.pool, admin.id, inbox.id).await;
    fixture
        .app
        .store_flags(admin.id, inbox.id, id, "add", &["\\Seen".into()])
        .await
        .unwrap();
    let seen = state(&fixture.app.pool, admin.id, id).await;
    assert_eq!(
        (seen.0, seen.2, seen.3),
        (original.0, original.2, original.3)
    );
    assert!(seen.1 > original.1);
    assert_eq!(
        folder(&fixture.app.pool, admin.id, inbox.id).await,
        original_folder,
        "read-count changes altered the folder's own hierarchy version"
    );
    fixture
        .app
        .store_flags(admin.id, inbox.id, id, "add", &["\\Seen".into()])
        .await
        .unwrap();
    assert_eq!(state(&fixture.app.pool, admin.id, id).await, seen);
    fixture
        .app
        .store_flags(admin.id, inbox.id, id, "add", &["\\Flagged".into()])
        .await
        .unwrap();
    let flagged = state(&fixture.app.pool, admin.id, id).await;
    assert!(flagged.0 > seen.0);
    assert_eq!((flagged.1, flagged.2, flagged.3), (seen.1, seen.2, seen.3));
    assert_eq!(
        folder(&fixture.app.pool, admin.id, inbox.id).await,
        original_folder,
        "message content changes altered the folder's own hierarchy version"
    );

    let parent = fixture
        .app
        .create_mailbox(admin.id, "Sync parent")
        .await
        .unwrap();
    let before = folder(&fixture.app.pool, admin.id, parent).await;
    let child = fixture
        .app
        .create_mailbox(admin.id, "Sync parent/Child")
        .await
        .unwrap();
    let created = folder(&fixture.app.pool, admin.id, parent).await;
    assert!(created > before, "a new child did not version its parent");
    fixture
        .app
        .rename_mailbox(admin.id, child, "Moved sync child")
        .await
        .unwrap();
    assert!(
        folder(&fixture.app.pool, admin.id, parent).await > created,
        "moving the last child did not version its former parent"
    );

    let before_folder = folder(&fixture.app.pool, admin.id, inbox.id).await;
    let mut tx = fixture.app.pool.begin().await.unwrap();
    solidmailer::core::lock_owner(&mut tx, admin.id)
        .await
        .unwrap();
    solidmailer::core::change(&mut tx, admin.id, "Email", &id.to_string(), "updated")
        .await
        .unwrap();
    sqlx::query(r"UPDATE mailbox_messages SET flags=array_remove(flags,'\Seen') WHERE owner_id=$1 AND message_id=$2")
        .bind(admin.id).bind(id).execute(&mut *tx).await.unwrap();
    let staged: (i64, i64) = sqlx::query_as("SELECT m.mapi_change_number,mm.mapi_read_number FROM messages m JOIN mailbox_messages mm ON mm.message_id=m.id WHERE m.id=$1")
        .bind(id).fetch_one(&mut *tx).await.unwrap();
    assert!(staged.0 > flagged.0 && staged.1 > flagged.1);
    tx.rollback().await.unwrap();
    assert_eq!(state(&fixture.app.pool, admin.id, id).await, flagged);
    assert_eq!(
        folder(&fixture.app.pool, admin.id, inbox.id).await,
        before_folder
    );

    sqlx::query("INSERT INTO exchange_events(owner_id,collection_id,kind,source_id,public_id,operation) SELECT $1,$2,'message',$3,$3,'updated' FROM generate_series(1,110000)")
        .bind(admin.id).bind(inbox.id).bind(id).execute(&fixture.app.pool).await.unwrap();
    let floor: i64 =
        sqlx::query_scalar("SELECT floor_seq FROM exchange_event_states WHERE owner_id=$1")
            .bind(admin.id)
            .fetch_one(&fixture.app.pool)
            .await
            .unwrap();
    assert!(floor > 0);
    assert_eq!(state(&fixture.app.pool, admin.id, id).await, flagged);
    assert_eq!(
        folder(&fixture.app.pool, admin.id, inbox.id).await,
        before_folder
    );
    let mut config = fixture.app.config.clone();
    config.database_connections = 1;
    let restarted = App::open(config).await.unwrap();
    assert_eq!(state(&restarted.pool, admin.id, id).await, flagged);
    assert_eq!(
        folder(&restarted.pool, admin.id, inbox.id).await,
        before_folder
    );
    restarted.pool.close().await;
    fixture.close().await;
}

#[cfg(feature = "exchange")]
#[tokio::test]
#[ignore = "requires isolated PostgreSQL; verifies native directory result bounds over real TLS"]
async fn nspi_search_limits_return_complete_tables_or_errors_without_truncating() {
    use base64::{Engine, engine::general_purpose::STANDARD};
    use solidmailer::{
        http::{HttpState, Transport},
        net::Wire,
        tls::TlsManager,
    };
    let fixture = Fixture::new().await;
    let admin = fixture.admin().await;
    // Controlled fixture rows avoid hashing 129 unused human credentials.
    // Their regular directory identities are allocated by the real schema.
    sqlx::query("INSERT INTO users(id,email,domain,display_name,password_hash) SELECT gen_random_uuid(),'limit-'||g::text||'@example.test',domain,'Directory '||g::text,password_hash FROM users CROSS JOIN generate_series(1,129) g WHERE id=$1")
        .bind(admin.id).execute(&fixture.app.pool).await.unwrap();
    sqlx::query("UPDATE users SET nspi_id=4294967295 WHERE email='limit-129@example.test'")
        .execute(&fixture.app.pool)
        .await
        .unwrap();
    let (_, password) = fixture
        .app
        .create_app_password(admin.id, "Directory bounds fixture")
        .await
        .unwrap();
    let tls = TlsManager::open(&fixture.app.config).await.unwrap();
    let router = solidmailer::http::router(HttpState {
        app: fixture.app.clone(),
        tls: tls.clone(),
    });
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let server = tokio::spawn(async move {
        let mut connections = tokio::task::JoinSet::new();
        loop {
            tokio::select! {
                accepted=listener.accept()=>{
                    let (stream,peer)=accepted.unwrap();let tls=tls.clone();let router=router.clone();
                    connections.spawn(async move {
                        if let Ok(wire)=Wire::plain(stream,peer).upgrade(tls.server_config(true).await).await {
                            let _=solidmailer::server::serve_http(wire.reader.into_inner(),router,Transport {peer,secure:true,channel_binding:None}).await;
                        }
                    });
                }
                _=connections.join_next(),if !connections.is_empty()=>{}
            }
        }
    });
    let http = reqwest::Client::builder()
        .danger_accept_invalid_certs(true)
        .timeout(std::time::Duration::from_secs(30))
        .build()
        .unwrap();
    let url = format!("https://127.0.0.1:{port}/mapi/nspi/");
    let authorization = format!(
        "Basic {}",
        STANDARD.encode(format!("{}:{password}", admin.email))
    );
    let client = Uuid::new_v4().to_string();
    let call = |kind: &str, cookie: Option<String>, body: Vec<u8>| {
        let mut builder = http
            .post(&url)
            .header("content-type", "application/mapi-http")
            .header("authorization", &authorization)
            .header("X-RequestType", kind)
            .header("X-RequestId", format!("{client}:1"))
            .header("X-ClientInfo", &client);
        if let Some(cookie) = cookie {
            builder = builder.header("cookie", cookie);
        }
        builder.body(body).send()
    };
    let response = call("Bind", None, vec![0; 9]).await.unwrap();
    assert_eq!(response.status(), 200);
    assert_eq!(response.headers()["X-ResponseCode"], "0");
    let cookie = response.headers()["set-cookie"]
        .to_str()
        .unwrap()
        .split(';')
        .next()
        .unwrap()
        .to_string();
    response.bytes().await.unwrap();
    let all = vec![0; 5]; // Empty AND, with its 32-bit child count.
    let mut instance = vec![4, 4];
    instance.extend(0x0ff60102u32.to_le_bytes());
    instance.extend(0x0ff60102u32.to_le_bytes());
    instance.extend(4u32.to_le_bytes());
    instance.extend(u32::MAX.to_le_bytes());
    let mut numeric = vec![4, 4];
    numeric.extend(0xfffd0003u32.to_le_bytes());
    numeric.extend(0xfffd0003u32.to_le_bytes());
    numeric.extend(u32::MAX.to_le_bytes());
    for (count, columns, restriction, expected_error, expected_count) in [
        (130u32, false, all.clone(), 0u32, 130),
        (129, false, all.clone(), 0x80040403, 0),
        (130, true, all, 0x80040403, 0),
        (1, false, instance, 0, 1),
        (1, false, numeric, 0, 1),
    ] {
        // Reserved, no STAT, no reserved MIDs, interface flags, filter present,
        // restriction, no named property, row count and optional columns.
        let mut request = vec![0; 4];
        request.push(0);
        request.push(0);
        request.extend([0; 4]);
        request.push(0xff);
        request.extend(restriction);
        request.push(0);
        request.extend(count.to_le_bytes());
        request.push(if columns { 0xff } else { 0 });
        if columns {
            request.extend(1u32.to_le_bytes());
            request.extend(0xfffd0003u32.to_le_bytes());
        }
        request.extend([0; 4]);
        let response = call("GetMatches", Some(cookie.clone()), request)
            .await
            .unwrap();
        assert_eq!(response.status(), 200);
        let bytes = response.bytes().await.unwrap();
        let start = bytes.windows(4).position(|p| p == b"\r\n\r\n").unwrap() + 4;
        let header = std::str::from_utf8(&bytes[..start]).unwrap();
        assert!(header.contains("X-ResponseCode: 0"));
        let body = &bytes[start..];
        let mut offset = 0;
        let number = |offset: &mut usize| {
            let v = u32::from_le_bytes(body[*offset..*offset + 4].try_into().unwrap());
            *offset += 4;
            v
        };
        assert_eq!(number(&mut offset), 0);
        assert_eq!(number(&mut offset), expected_error);
        assert_eq!(body[offset], 1);
        offset += 1;
        let stat: Vec<u32> = (0..9).map(|_| number(&mut offset)).collect();
        assert_eq!(stat, [0, 0, 0, 0, 0, 0, 1252, 1033, 1033]);
        if expected_error == 0 {
            assert_eq!(body[offset], 1);
            offset += 1;
            assert_eq!(number(&mut offset), expected_count);
            let ids: std::collections::BTreeSet<u32> =
                (0..expected_count).map(|_| number(&mut offset)).collect();
            assert_eq!(ids.len(), expected_count as usize);
            assert!(ids.iter().all(|id| *id >= 256));
            assert!(ids.contains(&u32::MAX));
        } else {
            assert_eq!(body[offset], 0);
            offset += 1;
        }
        assert_eq!(body[offset], 0);
        offset += 1;
        assert_eq!(number(&mut offset), 0);
        assert_eq!(offset, body.len());
    }
    server.abort();
    let _ = server.await;
    fixture.close().await;
}

#[cfg(feature = "exchange")]
#[tokio::test]
#[ignore = "requires isolated PostgreSQL; verifies persistent NSPI directory identities"]
async fn nspi_directory_ids_survive_updates_and_restart_without_reusing_removed_accounts() {
    let fixture = Fixture::new().await;
    let admin = fixture.admin().await;
    let before:(Uuid,i64)=sqlx::query_as("SELECT s.nspi_guid,u.nspi_id FROM settings s CROSS JOIN users u WHERE s.singleton AND u.id=$1")
        .bind(admin.id).fetch_one(&fixture.app.pool).await.unwrap();
    fixture
        .app
        .update_user(
            &fixture.operator().await,
            admin.id,
            solidmailer::management::UserUpdate {
                display_name: "Updated directory name".into(),
                role: "user".into(),
                active: true,
                quota_bytes: admin.quota_bytes,
            },
        )
        .await
        .unwrap();
    let removed = fixture
        .app
        .create_user(
            &fixture.operator().await,
            "removed@example.test",
            "Temporary",
            "correct temporary test password".into(),
            "user",
            1000000,
        )
        .await
        .unwrap();
    let removed_id: i64 = sqlx::query_scalar("SELECT nspi_id FROM users WHERE id=$1")
        .bind(removed.id)
        .fetch_one(&fixture.app.pool)
        .await
        .unwrap();
    let reopened = App::open(fixture.app.config.clone()).await.unwrap();
    let after:(Uuid,i64)=sqlx::query_as("SELECT s.nspi_guid,u.nspi_id FROM settings s CROSS JOIN users u WHERE s.singleton AND u.id=$1")
        .bind(admin.id).fetch_one(&reopened.pool).await.unwrap();
    assert_eq!(
        after, before,
        "directory identities changed after an account update or application restart"
    );
    sqlx::query("DELETE FROM users WHERE id=$1")
        .bind(removed.id)
        .execute(&reopened.pool)
        .await
        .unwrap();
    let replacement = reopened
        .create_user(
            &fixture.operator().await,
            "removed@example.test",
            "Replacement",
            "correct replacement test password".into(),
            "user",
            1000000,
        )
        .await
        .unwrap();
    let replacement_id: i64 = sqlx::query_scalar("SELECT nspi_id FROM users WHERE id=$1")
        .bind(replacement.id)
        .fetch_one(&reopened.pool)
        .await
        .unwrap();
    assert_ne!(replacement.id, removed.id);
    assert!(
        replacement_id > removed_id,
        "a removed account's cached directory ID was reassigned"
    );
    reopened.pool.close().await;
    fixture.close().await;
}

#[cfg(feature = "exchange")]
#[tokio::test]
#[ignore = "requires isolated PostgreSQL and the independent Python Exchange clients"]
async fn exchange_reads_and_sync_work_with_one_runtime_connection() {
    exchange_clients(1).await;
}

#[cfg(feature = "exchange")]
async fn exchange_clients(connections: u32) {
    exchange_clients_mode(connections, "all").await;
}

#[cfg(feature = "exchange")]
#[tokio::test]
#[ignore = "requires isolated PostgreSQL; verifies native notifications over actual TLS with one runtime connection"]
async fn native_notifications_preserve_ids_scope_and_separate_wait_admission() {
    exchange_clients_mode(1, "notifications").await;
}

#[cfg(feature = "exchange")]
#[tokio::test]
#[ignore = "requires isolated PostgreSQL; verifies live MAPI refresh against a fully reserved snapshot budget"]
async fn live_mapi_tables_reuse_their_reservations_and_recover_after_growth_is_denied() {
    exchange_clients_mode(1, "table-budget").await;
}

#[cfg(feature = "exchange")]
#[tokio::test]
#[ignore = "requires isolated PostgreSQL; verifies PCL and stable read-state versions through native MIME saves"]
async fn native_sync_properties_and_mime_saves_preserve_read_state_identity() {
    exchange_clients_mode(1, "sync-state").await;
}

#[cfg(feature = "exchange")]
#[tokio::test]
#[ignore = "requires isolated PostgreSQL; independently decodes native FastTransfer through actual TLS"]
async fn native_fast_transfer_preserves_atoms_full_values_and_subobject_filters() {
    exchange_clients_mode(1, "fast-transfer").await;
}

#[cfg(feature = "exchange")]
#[tokio::test]
#[ignore = "requires isolated PostgreSQL; verifies lazy native message-list transfer under file admission"]
async fn native_fast_transfer_sequences_are_lazy_ordered_and_recover_individual_failures() {
    exchange_clients_mode(1, "fx-sequence").await;
}

#[cfg(feature = "exchange")]
#[tokio::test]
#[ignore = "requires isolated PostgreSQL; verifies real hierarchy ICS and frozen checkpoint state over TLS"]
async fn native_hierarchy_synchronization_tracks_parents_deletions_and_frozen_state() {
    exchange_clients_mode(1, "hierarchy-sync").await;
}

#[cfg(feature = "exchange")]
#[tokio::test]
#[ignore = "requires isolated PostgreSQL; independently decodes native contents changes over actual TLS"]
async fn native_contents_synchronization_preserves_delivered_versions_and_read_scope() {
    exchange_clients_mode(1, "contents-sync").await;
}

#[cfg(feature = "exchange")]
#[tokio::test]
#[ignore = "requires isolated PostgreSQL; independently imports native folder history and subtree moves over TLS"]
async fn native_folder_imports_preserve_ids_history_and_atomic_parent_changes() {
    exchange_clients_mode(1, "folder-uploads").await;
}

#[cfg(feature = "exchange")]
#[tokio::test]
#[ignore = "requires isolated PostgreSQL; verifies contiguous native client ID reservations against concurrent server writes"]
async fn native_client_id_reservations_cannot_overlap_server_changes_or_failed_work() {
    exchange_clients_mode(4, "replica-ids").await;
}

#[cfg(feature = "exchange")]
#[tokio::test]
#[ignore = "requires isolated PostgreSQL; verifies durable per-folder unused ID ranges and private upload races over TLS"]
async fn native_unused_ids_are_scoped_durable_and_cannot_resurrect_through_open_uploads() {
    exchange_clients_mode(1, "replica-holes").await;
}

#[cfg(feature = "exchange")]
#[tokio::test]
#[ignore = "requires isolated PostgreSQL; verifies atomic native hard deletes, shared labels and pending-upload fences over TLS"]
async fn native_hard_deletes_preserve_other_labels_and_reject_partial_batches() {
    exchange_clients_mode(1, "hard-deletes").await;
}

#[cfg(feature = "exchange")]
#[tokio::test]
#[ignore = "requires isolated PostgreSQL; verifies atomic native hierarchy hard deletes and shared mail through independent TLS clients"]
async fn native_hierarchy_hard_deletes_preserve_scope_defaults_and_shared_mail() {
    exchange_clients_mode(1, "hierarchy-deletes").await;
}

#[cfg(feature = "exchange")]
#[tokio::test]
#[ignore = "requires isolated PostgreSQL; verifies native moves, shared-label collisions and newer-client warnings over TLS"]
async fn native_message_moves_preserve_versions_and_destination_collisions() {
    exchange_clients_mode(1, "message-moves").await;
}

#[tokio::test]
#[ignore = "requires isolated PostgreSQL; verifies the imported-history reader boundary against live leases and lost backends"]
async fn upload_compatibility_boundary_excludes_live_readers_and_invalidates_old_pools() {
    let fixture = Fixture::new().await;
    let admin = fixture.admin().await;
    let validity = fixture
        .app
        .mailbox_named(admin.id, "INBOX")
        .await
        .unwrap()
        .uid_validity;
    let identity: Uuid = sqlx::query_scalar("SELECT id FROM database_identity WHERE singleton")
        .fetch_one(&fixture.app.pool)
        .await
        .unwrap();
    let directory: Uuid = sqlx::query_scalar("SELECT nspi_guid FROM settings WHERE singleton")
        .fetch_one(&fixture.app.pool)
        .await
        .unwrap();
    // Remove this generation's additive objects to model its actual predecessor,
    // rather than rerunning CREATE statements on an already migrated fixture.
    sqlx::raw_sql("DROP TABLE mapi_folder_holes; ALTER TABLE mapi_client_ids DROP COLUMN issued_ids; DROP FUNCTION sm_mapi_issued_ranges_valid(int8multirange); DROP FUNCTION sm_mapi_range_count(int8multirange)")
        .execute(&fixture.app.pool).await.unwrap();
    // Model the last additive generation-4 schema with an already-live reader.
    // Its database lease and reconnect guard are the same cooperative protocol.
    sqlx::raw_sql("ALTER TABLE settings ADD COLUMN acme_email text NOT NULL DEFAULT '', DROP CONSTRAINT tls_choice,ADD CONSTRAINT settings_tls_mode_check CHECK(tls_mode IN ('automatic','manual')); ALTER TABLE users DROP CONSTRAINT mailbox_role; ALTER TABLE audit_log ADD CONSTRAINT audit_log_actor_id_fkey FOREIGN KEY(actor_id) REFERENCES users(id) ON DELETE SET NULL NOT VALID;").execute(&fixture.app.pool).await.unwrap();
    sqlx::query("DELETE FROM _sqlx_migrations WHERE version IN (36,41)")
        .execute(&fixture.app.pool)
        .await
        .unwrap();
    sqlx::query("UPDATE settings SET database_schema=4 WHERE singleton")
        .execute(&fixture.app.pool)
        .await
        .unwrap();
    let attempted = App::open(fixture.app.config.clone()).await;
    assert!(
        attempted.is_err(),
        "compatibility migration ran alongside a live old reader"
    );
    let error = attempted.err().unwrap();
    assert!(
        format!("{error:#}").contains("Stop other solidMailer processes"),
        "unexpected compatibility boundary failure"
    );
    let generation: i32 =
        sqlx::query_scalar("SELECT database_schema FROM settings WHERE singleton")
            .fetch_one(&fixture.app.pool)
            .await
            .unwrap();
    assert_eq!(
        generation, 4,
        "failed reader exclusion changed the compatibility generation"
    );
    // Kill only backends in this fixture's unique, disposable database. Keep
    // the old App alive, so connection loss cannot masquerade as process exit.
    assert!(fixture.database.starts_with("sm_test_") && fixture.database.len() == 40);
    let closed:Vec<bool>=sqlx::query_scalar("SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE datname=$1 AND pid<>pg_backend_pid()")
        .bind(&fixture.database).fetch_all(&fixture.maintenance).await.unwrap();
    assert!(!closed.is_empty() && closed.iter().all(|closed| *closed));
    let fresh = App::open(fixture.app.config.clone()).await.unwrap();
    let current:(i32,Uuid,Uuid)=sqlx::query_as("SELECT database_schema,(SELECT id FROM database_identity WHERE singleton),nspi_guid FROM settings WHERE singleton").fetch_one(&fresh.pool).await.unwrap();
    assert_eq!(current.0, solidmailer::db::DATABASE_SCHEMA as i32);
    assert_ne!(
        current.1, identity,
        "lost old readers can reconnect without a changed admission identity"
    );
    assert_eq!(
        current.2, directory,
        "binary reader migration changed the address-book namespace"
    );
    assert_eq!(
        solidmailer::db::user(&fresh.pool, admin.id)
            .await
            .unwrap()
            .unwrap()
            .sync_id,
        admin.sync_id
    );
    assert_eq!(
        fresh
            .mailbox_named(admin.id, "INBOX")
            .await
            .unwrap()
            .uid_validity,
        validity
    );
    let old = tokio::time::timeout(std::time::Duration::from_secs(15), fixture.app.settings())
        .await
        .expect("old reader did not finish its bounded reconnect attempt");
    assert!(
        old.is_err(),
        "old reader served a database from another compatibility generation"
    );
    fresh.pool.close().await;
    fixture.close().await;
}

#[cfg(feature = "exchange")]
#[tokio::test]
#[ignore = "requires isolated PostgreSQL; verifies upload collector read changes and frozen checkpoints over actual TLS"]
async fn native_upload_collectors_preserve_read_state_and_private_message_imports() {
    exchange_clients_mode(1, "collector-read").await;
}

#[cfg(feature = "exchange")]
async fn exchange_clients_mode(connections: u32, mode: &str) {
    let _ = tracing_subscriber::fmt()
        .with_env_filter("solidmailer::exchange=debug")
        .with_test_writer()
        .try_init();
    use solidmailer::{
        http::{HttpState, Transport},
        net::Wire,
        tls::TlsManager,
    };
    use tokio::io::AsyncWriteExt;
    let fixture = Fixture::new().await;
    let admin = fixture.admin().await;
    fixture
        .app
        .add_alias(
            &fixture.operator().await,
            "native-alias@example.test",
            admin.id,
        )
        .await
        .unwrap();
    fixture
        .app
        .create_user(
            &fixture.operator().await,
            "alice@example.test",
            "Áaron 📨",
            "correct alice password".into(),
            "user",
            1000000,
        )
        .await
        .unwrap();
    let (credential, password) = fixture
        .app
        .create_app_password(admin.id, "NTLM test")
        .await
        .unwrap();
    let mut config = fixture.app.config.clone();
    config.database_connections = connections;
    if matches!(mode, "contents-sync" | "replica-ids" | "message-moves") {
        config.database_statement_timeout_secs = 2;
        config.database_lock_timeout_secs = 1;
    }
    let app = App::open(config).await.unwrap();
    if mode == "hierarchy-sync" {
        // Model a pruned folder history: the client's deleted Given IDs are
        // below an allocator that has continued advancing over its lifetime.
        sqlx::query("SELECT setval('exchange_objects_id_seq',2000000,true)")
            .execute(&app.pool)
            .await
            .unwrap();
    }
    let sync_seed: Option<(Uuid, i64, i64, i64)> = if mode == "sync-state" {
        let inbox = app.mailbox_named(admin.id, "INBOX").await.unwrap();
        let (id, _) = app
            .append(
                admin.id,
                inbox.id,
                message(&admin.email),
                vec!["\\Seen".into()],
                None,
            )
            .await
            .unwrap();
        Some(sqlx::query_as("SELECT m.id,m.mapi_change_number,mm.mapi_read_number,mm.mapi_id FROM messages m JOIN mailbox_messages mm ON mm.message_id=m.id WHERE m.id=$1")
            .bind(id).fetch_one(&app.pool).await.unwrap())
    } else {
        None
    };
    let _row_reservation = if mode == "table-budget" {
        Some(
            app.snapshot_budget
                .clone()
                .try_acquire_many_owned((app.snapshot_budget.available_permits() - 2) as u32)
                .unwrap(),
        )
    } else {
        None
    };
    let tls = TlsManager::open(&app.config).await.unwrap();
    let mut router = solidmailer::http::router(HttpState {
        app: app.clone(),
        tls: tls.clone(),
    });
    if matches!(mode, "contents-sync" | "replica-ids" | "message-moves") {
        // The independent client can interrupt an already captured contents
        // scan with a real PostgreSQL lock timeout, then retry the same handle.
        let blocked = Arc::new(tokio::sync::Mutex::new(
            None::<sqlx::Transaction<'static, sqlx::Postgres>>,
        ));
        let lock = blocked.clone();
        let pool = fixture.app.pool.clone();
        let (prefix, statement) = if mode == "contents-sync" {
            (
                "/__test/contents",
                "LOCK TABLE mailbox_messages IN ACCESS EXCLUSIVE MODE",
            )
        } else if mode == "replica-ids" {
            (
                "/__test/replica",
                "ALTER SEQUENCE exchange_objects_id_seq NO CYCLE",
            )
        } else {
            ("/__test/moves", "LOCK TABLE mailboxes IN SHARE MODE")
        };
        router = router
            .route(
                &format!("{prefix}-lock"),
                axum::routing::post(move || {
                    let lock = lock.clone();
                    let pool = pool.clone();
                    async move {
                        let mut blocked = lock.lock().await;
                        assert!(blocked.is_none());
                        let mut transaction = pool.begin().await.unwrap();
                        sqlx::query(statement)
                            .execute(&mut *transaction)
                            .await
                            .unwrap();
                        *blocked = Some(transaction);
                        axum::Json(serde_json::json!({"locked": true}))
                    }
                }),
            )
            .route(
                &format!("{prefix}-unlock"),
                axum::routing::post(move || {
                    let blocked = blocked.clone();
                    async move {
                        blocked
                            .lock()
                            .await
                            .take()
                            .unwrap()
                            .rollback()
                            .await
                            .unwrap();
                        axum::Json(serde_json::json!({"locked": false}))
                    }
                }),
            );
    }
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let server = tokio::spawn(async move {
        let mut connections = tokio::task::JoinSet::new();
        loop {
            tokio::select! {
                accepted=listener.accept()=>{let (stream,peer)=accepted.unwrap();let tls=tls.clone();let router=router.clone();connections.spawn(async move{let (parameters,channel_binding)=tls.server_parameters(true).await;if let Ok(wire)=Wire::plain(stream,peer).upgrade(parameters).await{let _=solidmailer::server::serve_http(wire.reader.into_inner(),router,Transport{peer,secure:true,channel_binding}).await;}});}
                _=connections.join_next(),if !connections.is_empty()=>{}
            }
        }
    });
    let mut child = tokio::process::Command::new(
        std::env::var("SOLIDMAILER_TEST_PYTHON").unwrap_or("python3".into()),
    )
    .arg(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/exchange_clients.py"
    ))
    .arg(port.to_string())
    .arg(mode)
    .stdin(std::process::Stdio::piped())
    .stdout(std::process::Stdio::piped())
    .stderr(std::process::Stdio::piped())
    .kill_on_drop(true)
    .spawn()
    .unwrap();
    let input = serde_json::json!({"owner":admin.id,"email":admin.email,"password":password,"credential":credential,"primary_password":Fixture::setup().mailbox_password,"management_token":fixture.app.create_session(admin.id).await.unwrap(),"sync_mid_counter":sync_seed.as_ref().map(|seed| seed.3)});
    let other_writes = if mode == "replica-ids" {
        // A second owner does not share the allocator's account fence. These
        // ordinary writes must still stay outside every reserved global range.
        let writer = fixture.app.clone();
        let owner = admin.id;
        let stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let finished = stop.clone();
        let task = tokio::spawn(async move {
            let other: Uuid =
                sqlx::query_scalar("SELECT id FROM users WHERE email='alice@example.test'")
                    .fetch_one(&writer.pool)
                    .await
                    .unwrap();
            let inbox = writer.mailbox_named(other, "INBOX").await.unwrap();
            while !finished.load(std::sync::atomic::Ordering::Relaxed) {
                let ready: bool = sqlx::query_scalar(
                    "SELECT COALESCE(sum(upper(r)-lower(r)),0)>=66065 FROM mapi_client_ids c CROSS JOIN LATERAL unnest(c.free_ids) r WHERE owner_id=$1",
                )
                .bind(owner)
                .fetch_one(&writer.pool)
                .await
                .unwrap();
                if ready {
                    break;
                }
                tokio::time::sleep(std::time::Duration::from_millis(5)).await;
            }
            let mut count = 0;
            while !finished.load(std::sync::atomic::Ordering::Relaxed) {
                writer
                    .append(
                        other,
                        inbox.id,
                        message("alice@example.test"),
                        Vec::new(),
                        None,
                    )
                    .await
                    .unwrap();
                count += 1;
                tokio::time::sleep(std::time::Duration::from_millis(5)).await;
            }
            count
        });
        Some((stop, task))
    } else {
        None
    };
    let mut stdin = child.stdin.take().unwrap();
    stdin.write_all(input.to_string().as_bytes()).await.unwrap();
    drop(stdin);
    let output = tokio::time::timeout(
        std::time::Duration::from_secs(180),
        child.wait_with_output(),
    )
    .await
    .unwrap()
    .unwrap();
    server.abort();
    let _ = server.await;
    let other_count = if let Some((stop, task)) = other_writes {
        stop.store(true, std::sync::atomic::Ordering::Relaxed);
        Some(task.await.unwrap())
    } else {
        None
    };
    assert!(
        output.status.success(),
        "{}\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    if let Some(count) = other_count {
        assert!(
            count >= 8,
            "second-owner native writes did not exercise the global allocator"
        );
    }
    if mode == "replica-ids" {
        // Check real saved IDs and every native version allocator, not just
        // distinct IDs among the client's own reservation replies.
        let overlaps: i64 = sqlx::query_scalar("SELECT count(*) FROM (SELECT id value FROM exchange_objects UNION ALL SELECT mapi_change_number FROM exchange_objects UNION ALL SELECT mapi_id FROM mailbox_messages UNION ALL SELECT mapi_read_number FROM mailbox_messages UNION ALL SELECT mapi_change_number FROM messages) ids JOIN mapi_client_ids c ON c.owner_id=$1 WHERE c.free_ids @> ids.value")
            .bind(admin.id).fetch_one(&app.pool).await.unwrap();
        assert_eq!(
            overlaps, 0,
            "server IDs or versions fell inside acknowledged offline reservations"
        );
        let remaining: i64 = sqlx::query_scalar("SELECT COALESCE(sum(upper(r)-lower(r)),0)::bigint FROM mapi_client_ids c CROSS JOIN LATERAL unnest(c.free_ids) r WHERE owner_id=$1")
            .bind(admin.id).fetch_one(&app.pool).await.unwrap();
        assert_eq!(remaining, 65536 + 512 + 17 + 8 * 512);
    }
    if mode == "replica-holes" {
        let bounds: (i64,i64,i64) = sqlx::query_as("SELECT count(*)::bigint,COALESCE(sum(sm_mapi_range_count(ranges)),0)::bigint,COALESCE(sum((SELECT sum(upper(r)-lower(r)) FROM unnest(ranges) r)),0)::bigint FROM mapi_folder_holes WHERE owner_id=$1")
            .bind(admin.id).fetch_one(&app.pool).await.unwrap();
        assert_eq!(
            bounds,
            (2, 2, 65536 + 8192),
            "declared ranges were not compressed and durable"
        );
        let free: bool = sqlx::query_scalar(
            "SELECT free_ids <@ issued_ids FROM mapi_client_ids WHERE owner_id=$1",
        )
        .bind(admin.id)
        .fetch_one(&app.pool)
        .await
        .unwrap();
        assert!(free);
    }
    if mode == "hard-deletes" {
        let safe: bool = sqlx::query_scalar("SELECT NOT EXISTS(SELECT 1 FROM mapi_folder_holes h CROSS JOIN LATERAL unnest(h.ranges) r WHERE h.owner_id=$1 AND upper(r)>(SELECT max(upper(i)) FROM mapi_client_ids c CROSS JOIN LATERAL unnest(c.issued_ids) i WHERE c.owner_id=$1))")
            .bind(admin.id).fetch_one(&app.pool).await.unwrap();
        assert!(
            safe,
            "an unallocated future deletion poisoned the ID namespace"
        );
    }
    if mode == "hierarchy-deletes" {
        let leaked: i64 = sqlx::query_scalar("SELECT count(*) FROM mapi_folder_holes h JOIN exchange_objects x ON x.id=h.folder_id WHERE h.owner_id=$1 AND x.deleted")
            .bind(admin.id).fetch_one(&app.pool).await.unwrap();
        assert_eq!(
            leaked, 0,
            "hierarchy hard deletion retained unused-ID hints for dead folders"
        );
    }
    if mode == "table-budget" {
        assert_eq!(
            app.snapshot_budget.available_permits(),
            2,
            "table release leaked row admission"
        );
    }
    if let Some((source, content, read, mid)) = sync_seed {
        let saved: (Uuid, i64, i64) = sqlx::query_as("SELECT m.id,m.mapi_change_number,mm.mapi_read_number FROM messages m JOIN mailbox_messages mm ON mm.message_id=m.id WHERE mm.owner_id=$1 AND mm.mapi_id=$2")
            .bind(admin.id).bind(mid).fetch_one(&app.pool).await.unwrap();
        assert_ne!(
            saved.0, source,
            "native save did not replace immutable MIME"
        );
        assert!(saved.1 > content);
        assert_eq!(
            saved.2, read,
            "content-only MIME save changed read-state version"
        );
    }
    let remaining: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM exchange_devices WHERE owner_id=$1 AND credential_id=$2",
    )
    .bind(admin.id)
    .bind(credential)
    .fetch_one(&fixture.app.pool)
    .await
    .unwrap();
    assert_eq!(
        remaining, 0,
        "revoking the application credential must remove its device state"
    );
    let remaining: (i64, i64) = sqlx::query_as("SELECT embedded_count,(SELECT count(*) FROM mapi_embedded_messages WHERE owner_id=$1) FROM account_resources WHERE owner_id=$1")
        .bind(admin.id).fetch_one(&fixture.app.pool).await.unwrap();
    assert_eq!(
        remaining,
        (0, 0),
        "removing the native root must release persistent embedded identities"
    );
    let metadata:(i64,i64,i64)=sqlx::query_as("SELECT exchange_property_bytes,(SELECT COALESCE(sum(octet_length(properties::text)),0)::bigint FROM exchange_objects WHERE owner_id=$1),(SELECT count(*) FROM exchange_objects WHERE owner_id=$1 AND kind='message' AND deleted AND properties<>'{}'::jsonb) FROM account_resources WHERE owner_id=$1")
        .bind(admin.id).fetch_one(&fixture.app.pool).await.unwrap();
    assert_eq!(
        metadata.0, metadata.1,
        "Exchange metadata byte accounting drifted during replacements and deletion"
    );
    assert_eq!(
        metadata.2, 0,
        "deleted messages retained quota-bearing recipient metadata"
    );
    app.pool.close().await;
    fixture.close().await;
}

fn message(from: &str) -> Vec<u8> {
    format!("From: {from}\r\nTo: bob@example.test\r\nSubject: Integration test\r\nMessage-ID: <{}@example.test>\r\n\r\nA durable message.\r\n",Uuid::new_v4()).into_bytes()
}

#[tokio::test]
#[ignore = "requires isolated PostgreSQL; verifies shared Exchange metadata copies and quota reclamation"]
async fn copied_messages_keep_exchange_metadata_and_permanent_deletion_reclaims_its_quota() {
    let fixture = Fixture::new().await;
    let admin = fixture.admin().await;
    let baseline: i64 = sqlx::query_scalar(
        "SELECT exchange_property_bytes FROM account_resources WHERE owner_id=$1",
    )
    .bind(admin.id)
    .fetch_one(&fixture.app.pool)
    .await
    .unwrap();
    let inbox = fixture.app.mailbox_named(admin.id, "INBOX").await.unwrap();
    let drafts = fixture.app.mailbox_named(admin.id, "Drafts").await.unwrap();
    let (source, _) = fixture
        .app
        .append(admin.id, inbox.id, message(&admin.email), vec![], None)
        .await
        .unwrap();
    let metadata = serde_json::json!({"marker":"x".repeat(70000),"mapiSubmission":{"submitted":true,"at":"2026-01-02T03:04:05Z","jobs":[Uuid::new_v4()]}});
    let mut copied_metadata = metadata.clone();
    copied_metadata
        .as_object_mut()
        .unwrap()
        .remove("mapiSubmission");
    sqlx::query("INSERT INTO exchange_objects(owner_id,kind,source_id,public_id,properties) VALUES($1,'message',$2,$2,$3)")
        .bind(admin.id).bind(source).bind(&metadata).execute(&fixture.app.pool).await.unwrap();
    let denied=sqlx::query("UPDATE exchange_objects SET properties=$3 WHERE owner_id=$1 AND source_id=$2 AND kind='message'")
        .bind(admin.id).bind(source).bind(serde_json::json!({"marker":"x".repeat(1048576)})).execute(&fixture.app.pool).await.unwrap_err();
    assert!(
        solidmailer::core::is_quota(&denied.into()),
        "oversized object metadata did not map to a quota response"
    );
    assert_eq!(
        fixture
            .app
            .copy_or_move(admin.id, inbox.id, drafts.id, &[source], false)
            .await
            .unwrap()
            .len(),
        1
    );
    let copy: Uuid = sqlx::query_scalar(
        "SELECT message_id FROM mailbox_messages WHERE owner_id=$1 AND mailbox_id=$2",
    )
    .bind(admin.id)
    .bind(drafts.id)
    .fetch_one(&fixture.app.pool)
    .await
    .unwrap();
    assert_ne!(copy, source);
    let copied:(Uuid,serde_json::Value)=sqlx::query_as("SELECT public_id,properties FROM exchange_objects WHERE owner_id=$1 AND kind='message' AND source_id=$2 AND NOT deleted")
        .bind(admin.id).bind(copy).fetch_one(&fixture.app.pool).await.unwrap();
    assert_eq!(copied, (copy, copied_metadata.clone()));
    fixture.app.destroy_message(admin.id, source).await.unwrap();
    let retired:(bool,serde_json::Value)=sqlx::query_as("SELECT deleted,properties FROM exchange_objects WHERE owner_id=$1 AND kind='message' AND source_id=$2")
        .bind(admin.id).bind(source).fetch_one(&fixture.app.pool).await.unwrap();
    assert_eq!(retired, (true, serde_json::json!({})));
    let live:serde_json::Value=sqlx::query_scalar("SELECT properties FROM exchange_objects WHERE owner_id=$1 AND kind='message' AND source_id=$2")
        .bind(admin.id).bind(copy).fetch_one(&fixture.app.pool).await.unwrap();
    assert_eq!(
        live, copied_metadata,
        "deleting a source altered its independent copy"
    );
    fixture.app.destroy_message(admin.id, copy).await.unwrap();
    let bytes: i64 = sqlx::query_scalar(
        "SELECT exchange_property_bytes FROM account_resources WHERE owner_id=$1",
    )
    .bind(admin.id)
    .fetch_one(&fixture.app.pool)
    .await
    .unwrap();
    assert_eq!(
        bytes,
        baseline + 4,
        "retired message metadata continued consuming quota"
    );
    fixture.close().await;
}

#[tokio::test]
#[ignore = "requires isolated PostgreSQL; verifies actual object-cap boundaries"]
async fn resource_counts_enforce_atomic_admission_and_membership_ownership() {
    let fixture = Fixture::new().await;
    let admin = fixture.admin().await;
    let alice = fixture
        .app
        .create_user(
            &fixture.operator().await,
            "alice@example.test",
            "Alice",
            "correct alice password".into(),
            "user",
            1024 * 1024,
        )
        .await
        .unwrap();
    let raw = message(&admin.email);
    let blob = fixture
        .app
        .upload_blob(admin.id, raw.clone(), "message/rfc822", "")
        .await
        .unwrap();
    sqlx::query("INSERT INTO messages(id,owner_id,blob_id,thread_id,size) SELECT gen_random_uuid(),$1,$2,$3,$4 FROM generate_series(1,100000)").bind(admin.id).bind(blob).bind(Uuid::new_v4()).bind(raw.len() as i64).execute(&fixture.app.pool).await.unwrap();
    let inbox = fixture.app.mailbox_named(admin.id, "INBOX").await.unwrap();
    let foreign = fixture.app.mailbox_named(alice.id, "INBOX").await.unwrap();
    let failure = fixture
        .app
        .append(admin.id, inbox.id, raw, vec![], None)
        .await
        .unwrap_err();
    assert!(solidmailer::core::is_quota(&failure));
    let counts: (i64, i64) = sqlx::query_as(
        "SELECT message_count,membership_count FROM account_resources WHERE owner_id=$1",
    )
    .bind(admin.id)
    .fetch_one(&fixture.app.pool)
    .await
    .unwrap();
    assert_eq!(counts, (100000, 0));
    let selected: Uuid = sqlx::query_scalar("SELECT id FROM messages WHERE owner_id=$1 LIMIT 1")
        .bind(admin.id)
        .fetch_one(&fixture.app.pool)
        .await
        .unwrap();
    assert!(
        sqlx::query("INSERT INTO mailbox_messages(mailbox_id,message_id,uid) VALUES($1,$2,1)")
            .bind(foreign.id)
            .bind(selected)
            .execute(&fixture.app.pool)
            .await
            .is_err()
    );
    sqlx::query("INSERT INTO mailbox_messages(mailbox_id,message_id,uid) VALUES($1,$2,1)")
        .bind(inbox.id)
        .bind(selected)
        .execute(&fixture.app.pool)
        .await
        .unwrap();
    let owner: Uuid = sqlx::query_scalar(
        "SELECT owner_id FROM mailbox_messages WHERE mailbox_id=$1 AND message_id=$2",
    )
    .bind(inbox.id)
    .bind(selected)
    .fetch_one(&fixture.app.pool)
    .await
    .unwrap();
    assert_eq!(owner, admin.id);
    sqlx::query("DELETE FROM messages WHERE owner_id=$1 AND id=$2")
        .bind(admin.id)
        .bind(selected)
        .execute(&fixture.app.pool)
        .await
        .unwrap();
    let counts: (i64, i64) = sqlx::query_as(
        "SELECT message_count,membership_count FROM account_resources WHERE owner_id=$1",
    )
    .bind(admin.id)
    .fetch_one(&fixture.app.pool)
    .await
    .unwrap();
    assert_eq!(
        counts,
        (99999, 0),
        "cascading deletion must release both counters"
    );
    let seed = serde_json::json!({"payload":"x".repeat(256000)});
    sqlx::query("INSERT INTO dav_nodes(id,owner_id,path,properties,etag) SELECT gen_random_uuid(),$1,'files/metadata-'||n::text,$2,gen_random_uuid()::text FROM generate_series(1,262) AS objects(n)").bind(admin.id).bind(&seed).execute(&fixture.app.pool).await.unwrap();
    let failure=sqlx::query("INSERT INTO dav_nodes(id,owner_id,path,properties,etag) VALUES($1,$2,'files/overflow',$3,'overflow')").bind(Uuid::new_v4()).bind(admin.id).bind(seed).execute(&fixture.app.pool).await.unwrap_err();
    assert!(solidmailer::core::is_quota(&failure.into()));
    let count: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM dav_nodes WHERE owner_id=$1 AND path='files/overflow'",
    )
    .bind(admin.id)
    .fetch_one(&fixture.app.pool)
    .await
    .unwrap();
    assert_eq!(count, 0);
    fixture.close().await;
}

#[tokio::test]
#[ignore = "requires isolated PostgreSQL; validates native embedded-message ownership and admission"]
async fn mapi_embedded_identities_are_owned_bounded_and_removed_with_their_root() {
    let fixture = Fixture::new().await;
    let admin = fixture.admin().await;
    let alice = fixture
        .app
        .create_user(
            &fixture.operator().await,
            "alice@example.test",
            "Alice",
            "correct alice password".into(),
            "user",
            1000000,
        )
        .await
        .unwrap();
    let inbox = fixture.app.mailbox_named(admin.id, "INBOX").await.unwrap();
    let raw = b"From: sender@example.test\r\nTo: admin@example.test\r\nSubject: Root\r\nContent-Type: multipart/mixed; boundary=example\r\n\r\n--example\r\nContent-Type: text/plain\r\n\r\nRoot body\r\n--example\r\nContent-Type: message/rfc822\r\nContent-Disposition: attachment\r\n\r\nFrom: inner@example.test\r\nSubject: Inner\r\n\r\nInner body\r\n--example--\r\n".to_vec();
    let (id, _) = fixture
        .app
        .append(admin.id, inbox.id, raw, vec![], None)
        .await
        .unwrap();
    let (root, blob): (i64, Uuid) = sqlx::query_as("SELECT mm.mapi_id,m.blob_id FROM mailbox_messages mm JOIN messages m ON m.id=mm.message_id WHERE mm.owner_id=$1 AND mm.message_id=$2")
        .bind(admin.id).bind(id).fetch_one(&fixture.app.pool).await.unwrap();
    for (owner, version) in [(alice.id, blob), (admin.id, Uuid::new_v4())] {
        let error = sqlx::query("INSERT INTO mapi_embedded_messages(owner_id,root_mid,blob_id,message_index) VALUES($1,$2,$3,1)")
            .bind(owner).bind(root).bind(version).execute(&fixture.app.pool).await.unwrap_err();
        assert_eq!(
            error
                .as_database_error()
                .and_then(|value| value.code())
                .as_deref(),
            Some("23503")
        );
    }
    // Put the fixture at the admission boundary without materializing 250,000
    // MIME identities merely to exercise one transactional constraint.
    sqlx::query("UPDATE account_resources SET embedded_count=249999 WHERE owner_id=$1")
        .bind(admin.id)
        .execute(&fixture.app.pool)
        .await
        .unwrap();
    let embedded: i64 = sqlx::query_scalar("INSERT INTO mapi_embedded_messages(owner_id,root_mid,blob_id,message_index) VALUES($1,$2,$3,1) RETURNING mapi_id")
        .bind(admin.id).bind(root).bind(blob).fetch_one(&fixture.app.pool).await.unwrap();
    assert_ne!(root, embedded);
    let failure = sqlx::query("INSERT INTO mapi_embedded_messages(owner_id,root_mid,blob_id,message_index) VALUES($1,$2,$3,2)")
        .bind(admin.id).bind(root).bind(blob).execute(&fixture.app.pool).await.unwrap_err();
    assert!(solidmailer::core::is_quota(&failure.into()));
    let counts: (i64,i64) = sqlx::query_as("SELECT embedded_count,(SELECT count(*) FROM mapi_embedded_messages WHERE owner_id=$1) FROM account_resources WHERE owner_id=$1")
        .bind(admin.id).fetch_one(&fixture.app.pool).await.unwrap();
    assert_eq!(
        counts,
        (250000, 1),
        "quota failure must roll back both row and counter"
    );
    assert!(
        sqlx::query("UPDATE mapi_embedded_messages SET owner_id=$1 WHERE mapi_id=$2")
            .bind(alice.id)
            .bind(embedded)
            .execute(&fixture.app.pool)
            .await
            .is_err()
    );
    sqlx::query("UPDATE account_resources SET embedded_count=1 WHERE owner_id=$1")
        .bind(admin.id)
        .execute(&fixture.app.pool)
        .await
        .unwrap();
    sqlx::query("DELETE FROM messages WHERE owner_id=$1 AND id=$2")
        .bind(admin.id)
        .bind(id)
        .execute(&fixture.app.pool)
        .await
        .unwrap();
    let counts: (i64,i64) = sqlx::query_as("SELECT embedded_count,(SELECT count(*) FROM mapi_embedded_messages WHERE owner_id=$1) FROM account_resources WHERE owner_id=$1")
        .bind(admin.id).fetch_one(&fixture.app.pool).await.unwrap();
    assert_eq!(
        counts,
        (0, 0),
        "native deletion must cascade embedded IDs and release admission"
    );
    fixture.close().await;
}

#[tokio::test]
#[ignore = "requires isolated PostgreSQL; exercises real change-history compaction"]
async fn resource_change_compaction_preserves_states_and_rejects_expired_cursors() {
    use base64::Engine;
    let fixture = Fixture::new().await;
    let admin = fixture.admin().await;
    let inbox = fixture.app.mailbox_named(admin.id, "INBOX").await.unwrap();
    let (id, _) = fixture
        .app
        .append(admin.id, inbox.id, message(&admin.email), vec![], None)
        .await
        .unwrap();
    let original: i64 =
        sqlx::query_scalar("SELECT change_seq FROM messages WHERE owner_id=$1 AND id=$2")
            .bind(admin.id)
            .bind(id)
            .fetch_one(&fixture.app.pool)
            .await
            .unwrap();
    let mut tx = fixture.app.pool.begin().await.unwrap();
    sqlx::query("SET LOCAL statement_timeout='90s'")
        .execute(&mut *tx)
        .await
        .unwrap();
    sqlx::query("INSERT INTO changes(owner_id,entity,object_id,operation) SELECT $1,'Email',gen_random_uuid()::text,'updated' FROM generate_series(1,110005)").bind(admin.id).execute(&mut *tx).await.unwrap();
    let (newest,delivery,floor,retained):(i64,i64,i64,i64)=sqlx::query_as("SELECT current_seq,created_seq,floor_seq,retained FROM entity_states WHERE owner_id=$1 AND entity='Email'").bind(admin.id).fetch_one(&mut *tx).await.unwrap();
    assert!(floor > original && newest > floor && retained <= 110000);
    assert_eq!(
        delivery, original,
        "delivery state must survive removal of old creation records"
    );
    assert_eq!(
        solidmailer::jmap::types::current(&mut tx, admin.id, "Email")
            .await
            .unwrap(),
        newest
    );
    assert_eq!(
        solidmailer::jmap::types::current(&mut tx, admin.id, "EmailDelivery")
            .await
            .unwrap(),
        original
    );
    let surviving: i64 =
        sqlx::query_scalar("SELECT change_seq FROM messages WHERE owner_id=$1 AND id=$2")
            .bind(admin.id)
            .bind(id)
            .fetch_one(&mut *tx)
            .await
            .unwrap();
    assert_eq!(
        surviving, original,
        "object change keys must not regress after compaction"
    );
    tx.commit().await.unwrap();
    // Exercise the HTTP adapter, rather than only duplicating the cursor comparison.
    let tls = solidmailer::tls::TlsManager::open(&fixture.app.config)
        .await
        .unwrap();
    let router = solidmailer::http::router(solidmailer::http::HttpState {
        app: fixture.app.clone(),
        tls,
    });
    use tower::ServiceExt;
    let authorization = format!(
        "Basic {}",
        base64::engine::general_purpose::STANDARD.encode(format!(
            "{}:{}",
            admin.email,
            Fixture::setup().mailbox_password
        ))
    );
    let body = serde_json::json!({"using":["urn:ietf:params:jmap:core","urn:ietf:params:jmap:mail"],"methodCalls":[["Email/changes",{"accountId":admin.id,"sinceState":solidmailer::jmap::types::state(admin.id,"Email",original)},"c"]]});
    let request = axum::http::Request::builder()
        .method("POST")
        .uri("/jmap")
        .header("Authorization", authorization)
        .header("Content-Type", "application/json")
        .extension(solidmailer::http::Transport {
            peer: "127.0.0.1:12345".parse().unwrap(),
            secure: true,
            channel_binding: None,
        })
        .body(axum::body::Body::from(body.to_string()))
        .unwrap();
    let response = router.oneshot(request).await.unwrap();
    assert_eq!(response.status(), 200);
    let bytes = axum::body::to_bytes(response.into_body(), 1024 * 1024)
        .await
        .unwrap();
    let value: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(value["methodResponses"][0][0], "error");
    assert_eq!(
        value["methodResponses"][0][1]["type"],
        "cannotCalculateChanges"
    );
    fixture.close().await;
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
    fixture.admin().await;
    let alice = fixture
        .app
        .create_user(
            &fixture.operator().await,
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
            &fixture.operator().await,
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
    let ambiguous = format!("From: {}\r\nSender: forged@external.test\r\nSender: {}\r\nTo: {}\r\nSubject: Ambiguous submission sender\r\n\r\nbody\r\n", admin.email, admin.email, admin.email).into_bytes();
    assert!(
        fixture
            .app
            .deliver(
                &admin.email,
                &[admin.email.clone()],
                ambiguous,
                Some(&admin)
            )
            .await
            .is_err(),
        "duplicate Sender fields bypassed submission authorization"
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
async fn external_recipient_case_is_preserved_and_hosted_sender_authorization_is_case_insensitive()
{
    let fixture = Fixture::new().await;
    let admin = fixture.admin().await;
    let jobs = fixture
        .app
        .deliver(
            "Admin@EXAMPLE.TEST",
            &["CaseSensitive@REMOTE.example".into()],
            message("ADMIN@EXAMPLE.TEST"),
            Some(&admin),
        )
        .await
        .unwrap();
    assert_eq!(jobs.len(), 1);
    let (recipient, envelope): (String, String) =
        sqlx::query_as("SELECT recipient,envelope_from FROM queue WHERE id=$1")
            .bind(jobs[0])
            .fetch_one(&fixture.app.pool)
            .await
            .unwrap();
    assert_eq!(recipient, "CaseSensitive@remote.example");
    assert_eq!(envelope, "Admin@example.test");
    fixture.close().await;
}

#[tokio::test]
#[ignore = "requires isolated PostgreSQL; executed by the integration test job"]
async fn quota_failure_rolls_back_every_recipient_and_blob() {
    let fixture = Fixture::new().await;
    fixture.admin().await;
    let alice = fixture
        .app
        .create_user(
            &fixture.operator().await,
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
            &fixture.operator().await,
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
    fixture
        .app
        .create_user(
            &fixture.operator().await,
            "full@example.test",
            "Full",
            "fixture only password".into(),
            "user",
            32,
        )
        .await
        .unwrap();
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
    if output.status.success() {
        let db = &fixture.app.pool;
        assert_eq!(
            sqlx::query_scalar::<_, i64>("SELECT count(*) FROM queue WHERE status='local'")
                .fetch_one(db)
                .await
                .unwrap(),
            1
        );
        sqlx::query("UPDATE users SET quota_bytes=1000000 WHERE email='full@example.test'")
            .execute(db)
            .await
            .unwrap();
        let resolver = hickory_resolver::TokioResolver::builder_tokio()
            .unwrap()
            .build()
            .unwrap();
        assert!(
            solidmailer::delivery::attempt(&fixture.app, &resolver)
                .await
                .unwrap()
        );
        assert!(
            !solidmailer::delivery::attempt(&fixture.app, &resolver)
                .await
                .unwrap()
        );
        assert_eq!(sqlx::query_scalar::<_,i64>("SELECT count(*) FROM messages WHERE owner_id=(SELECT id FROM users WHERE email='full@example.test')").fetch_one(db).await.unwrap(),1);
    }
    let last_thread_change: Option<String> = sqlx::query_scalar(
        "SELECT operation FROM changes WHERE entity='Thread' AND owner_id=(SELECT id FROM users WHERE email='admin@example.test') ORDER BY seq DESC LIMIT 1",
    )
    .fetch_optional(&fixture.app.pool)
    .await
    .unwrap();
    fixture.close().await;
    assert!(
        output.status.success(),
        "{}\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(last_thread_change.as_deref(), Some("destroyed"));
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
            channel_binding: None,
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
            &fixture.operator().await,
            "alice@example.test",
            "Alice",
            "correct alice password".into(),
            "user",
            1048576,
        )
        .await
        .unwrap();
    let admin_token = fixture.console_token().await;
    let token = fixture.app.create_session(alice.id).await.unwrap();
    let tls = solidmailer::tls::TlsManager::open(&fixture.app.config)
        .await
        .unwrap();
    let router = solidmailer::http::router(solidmailer::http::HttpState {
        app: fixture.app.clone(),
        tls,
    });
    #[cfg(not(feature = "exchange"))]
    for (method, path) in [
        ("POST", "/autodiscover/autodiscover.xml"),
        ("POST", "/Autodiscover/Autodiscover.xml"),
        ("POST", "/EWS/Exchange.asmx"),
        ("OPTIONS", "/Microsoft-Server-ActiveSync"),
        ("POST", "/mapi/emsmdb/"),
        ("POST", "/mapi/nspi/"),
    ] {
        let (status, headers, _) =
            http_request(&router, method, path, None, None, json!(null), true).await;
        assert_eq!(status, 404, "unexpected route {path} in the release build");
        assert!(!headers.contains_key("www-authenticate"));
    }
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
        .set_password(
            &fixture.operator().await,
            alice.id,
            "replacement alice password".into(),
        )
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
    let operator = fixture.operator().await;
    let (account, alias) = tokio::join!(
        fixture.app.create_user(
            &operator,
            "raced@example.test",
            "Race",
            "correct raced password".into(),
            "user",
            1048576
        ),
        fixture
            .app
            .add_alias(&operator, "raced@example.test", admin.id)
    );
    assert_ne!(account.is_ok(), alias.is_ok());
    let allocated:i64=sqlx::query_scalar("SELECT count(*) FROM (SELECT email FROM users WHERE email='raced@example.test' UNION ALL SELECT address FROM aliases WHERE address='raced@example.test') addresses").fetch_one(&fixture.app.pool).await.unwrap();
    assert_eq!(allocated, 1);
    fixture.close().await;
}

#[tokio::test]
#[ignore = "requires isolated PostgreSQL; executed by the integration test job"]
async fn concurrent_role_updates_keep_an_active_administrator() {
    let fixture = Fixture::new().await;
    fixture.admin().await;
    let admin = fixture.operator().await;
    let other = fixture.second_operator().await;
    let (a, b) = tokio::join!(
        fixture.app.set_admin_active(&admin, other.id, false),
        fixture.app.set_admin_active(&other, admin.id, false)
    );
    assert_ne!(a.is_ok(), b.is_ok());
    let count: i64 = sqlx::query_scalar("SELECT count(*) FROM server_admins WHERE active")
        .fetch_one(&fixture.app.pool)
        .await
        .unwrap();
    assert_eq!(count, 1);
    let former = if a.is_ok() { other } else { admin };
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
#[ignore = "requires isolated PostgreSQL and pg_dump; verifies a real concurrent backup snapshot"]
async fn live_backups_keep_identity_tls_and_resolved_configuration_together() {
    use std::{io::Read, time::Duration};
    let fixture = Fixture::new().await;
    fixture.admin().await;
    let tls = solidmailer::tls::TlsManager::open(&fixture.app.config)
        .await
        .unwrap();
    let original = rcgen::generate_simple_self_signed(vec!["mail.example.test".into()]).unwrap();
    let original_pem = original.cert.pem();
    tls.install(
        &original_pem,
        &original.signing_key.serialize_pem(),
        "mail.example.test",
    )
    .await
    .unwrap();
    let config = fixture._directory.path().join("source-config.toml");
    let output = fixture._directory.path().join("concurrent-backup.tar.gz");
    std::fs::write(&config, toml::to_string(&fixture.app.config).unwrap()).unwrap();
    let mut blocker = fixture.app.pool.begin().await.unwrap();
    sqlx::query("LOCK TABLE blobs IN ACCESS EXCLUSIVE MODE")
        .execute(&mut *blocker)
        .await
        .unwrap();
    let backup_config = fixture.app.config.clone();
    let backup_path = config.clone();
    let backup_output = output.clone();
    let backup = tokio::spawn(async move {
        solidmailer::backup::create(&backup_config, &backup_path, &backup_output).await
    });
    let limit = tokio::time::Instant::now() + Duration::from_secs(8);
    let mut dumping = false;
    while tokio::time::Instant::now() < limit {
        dumping=sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM pg_stat_activity WHERE datname=current_database() AND application_name='pg_dump' AND wait_event_type='Lock')").fetch_one(&fixture.app.pool).await.unwrap();
        if dumping {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    if !dumping {
        backup.abort();
        blocker.rollback().await.unwrap();
        let _ = backup.await;
        fixture.close().await;
        panic!("pg_dump did not reach the controlled table lock");
    }
    let app = fixture.app.clone();
    let changing_tls = tls.clone();
    let updated = rcgen::generate_simple_self_signed(vec!["new.example.test".into()]).unwrap();
    let cert = updated.cert.pem();
    let key = updated.signing_key.serialize_pem();
    let operator = fixture.operator().await;
    let change = tokio::spawn(async move {
        app.update_identity(
            &operator,
            solidmailer::management::IdentityUpdate {
                hostname: "new.example.test".into(),
                timezone: "UTC".into(),
                notification_email: String::new(),
                tls_mode: "manual".into(),
                accept_acme_terms: false,
            },
        )
        .await?;
        changing_tls.install(&cert, &key, "new.example.test").await
    });
    // The short file-capture fence must not block identity administration for
    // the whole database dump. The table lock keeps that dump definitely live.
    let limit = tokio::time::Instant::now() + Duration::from_secs(5);
    while tokio::time::Instant::now() < limit && !change.is_finished() {
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    let administration_available = change.is_finished();
    let mut edited = fixture.app.config.clone();
    edited.http_bind = "127.0.0.1:19090".parse().unwrap();
    std::fs::write(&config, toml::to_string(&edited).unwrap()).unwrap();
    blocker.rollback().await.unwrap();
    tokio::time::timeout(Duration::from_secs(15), backup)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    tokio::time::timeout(Duration::from_secs(15), change)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    let mut archive = tar::Archive::new(flate2::read::GzDecoder::new(
        std::fs::File::open(&output).unwrap(),
    ));
    let mut certificate = Vec::new();
    let mut saved_config = Vec::new();
    let dump = fixture._directory.path().join("concurrent.dump");
    for entry in archive.entries().unwrap() {
        let mut entry = entry.unwrap();
        let name = entry.path().unwrap().into_owned();
        if name == std::path::Path::new("tls/certificate.pem") {
            entry.read_to_end(&mut certificate).unwrap();
        } else if name == std::path::Path::new("config.toml") {
            entry.read_to_end(&mut saved_config).unwrap();
        } else if name == std::path::Path::new("database.dump") {
            let mut file = std::fs::File::create(&dump).unwrap();
            std::io::copy(&mut entry, &mut file).unwrap();
        }
    }
    let data =
        solidmailer::backup::postgres_command("pg_restore", &fixture.app.config.database_url)
            .unwrap()
            .args(["--data-only", "--table=settings", "--file=-"])
            .arg(dump)
            .output()
            .await
            .unwrap();
    assert!(
        data.status.success(),
        "the captured database dump could not be decoded"
    );
    let old_identity = String::from_utf8_lossy(&data.stdout)
        .lines()
        .any(|line| line.split('\t').any(|field| field == "mail.example.test"));
    let restored: Config = toml::from_str(std::str::from_utf8(&saved_config).unwrap()).unwrap();
    let config_matches = restored.http_bind == fixture.app.config.http_bind;
    let certificate_matches = certificate == original_pem.as_bytes();
    fixture.close().await;
    assert!(
        old_identity && certificate_matches,
        "database identity and TLS files came from different backup states"
    );
    assert!(
        config_matches,
        "backup copied a later config edit instead of its resolved input configuration"
    );
    assert!(
        administration_available,
        "backup blocked identity administration for the entire database dump"
    );
}

#[tokio::test]
#[ignore = "requires isolated PostgreSQL and pg_dump; verifies backup encryption-key admission"]
async fn backups_refuse_missing_or_mismatched_application_keys() {
    use std::{io::Write, os::unix::fs::OpenOptionsExt};
    let fixture = Fixture::new().await;
    let admin = fixture.admin().await;
    fixture
        .app
        .create_app_password(admin.id, "backup key admission")
        .await
        .unwrap();
    let key = fixture
        .app
        .config
        .data_dir
        .join("keys/app-credentials-v1.key");
    let original = std::fs::read(&key).unwrap();
    let source = fixture._directory.path().join("source-config.toml");
    std::fs::write(&source, toml::to_string(&fixture.app.config).unwrap()).unwrap();
    let wrong = fixture._directory.path().join("wrong-key-backup.tar.gz");
    std::fs::write(&key, [0x55; 32]).unwrap();
    let wrong_result = solidmailer::backup::create(&fixture.app.config, &source, &wrong).await;
    std::fs::remove_file(&key).unwrap();
    let missing = fixture._directory.path().join("missing-key-backup.tar.gz");
    let missing_result = solidmailer::backup::create(&fixture.app.config, &source, &missing).await;
    let mut restored = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&key)
        .unwrap();
    restored.write_all(&original).unwrap();
    drop(restored);
    let no_invalid_archive = !wrong.exists() && !missing.exists();
    fixture.close().await;
    assert!(
        wrong_result.is_err(),
        "backup accepted a key that cannot decrypt its application credentials"
    );
    assert!(
        missing_result.is_err(),
        "backup accepted encrypted credentials without their key"
    );
    assert!(
        no_invalid_archive,
        "a refused backup must not publish a completed archive"
    );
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
    let (credential, password) = fixture
        .app
        .create_app_password(admin.id, "Backup restore verification")
        .await
        .unwrap();
    let verifier: Vec<u8> =
        sqlx::query_scalar("SELECT ntlm_verifier FROM app_passwords WHERE owner_id=$1 AND id=$2")
            .bind(admin.id)
            .bind(credential)
            .fetch_one(&fixture.app.pool)
            .await
            .unwrap();
    assert_eq!(verifier.len(), 45);
    let credential_key = std::fs::read(
        fixture
            .app
            .config
            .data_dir
            .join("keys/app-credentials-v1.key"),
    )
    .unwrap();
    let inbox = fixture.app.mailbox_named(admin.id, "INBOX").await.unwrap();
    let raw = message(&admin.email);
    let (id, _) = fixture
        .app
        .append(admin.id, inbox.id, raw.clone(), vec![], None)
        .await
        .unwrap();
    let mapi_instance: i64 = sqlx::query_scalar("SELECT mapi_id FROM mailbox_messages WHERE owner_id=$1 AND message_id=$2 AND mailbox_id=$3")
        .bind(admin.id).bind(id).bind(inbox.id).fetch_one(&fixture.app.pool).await.unwrap();
    let rename_source = fixture
        .app
        .create_mailbox(admin.id, "Recovery A")
        .await
        .unwrap();
    let rename_target = fixture
        .app
        .create_mailbox(admin.id, "Recovery B")
        .await
        .unwrap();
    let (_, source_uid) = fixture
        .app
        .append(
            admin.id,
            rename_source,
            b"Subject: Folder A\r\n\r\nA unique body\r\n".to_vec(),
            vec![],
            None,
        )
        .await
        .unwrap();
    let (_, target_uid) = fixture
        .app
        .append(
            admin.id,
            rename_target,
            b"Subject: Folder B\r\n\r\nA different body\r\n".to_vec(),
            vec![],
            None,
        )
        .await
        .unwrap();
    assert_eq!(source_uid, target_uid);
    sqlx::query("INSERT INTO scheduled_mail(id,owner_id,message_id,blob,identity_id,due,retry_at) SELECT gen_random_uuid(),owner_id,id,blob_id,'draft-test',now(),now() FROM messages WHERE id=$1")
        .bind(id).execute(&fixture.app.pool).await.unwrap();
    sqlx::query("UPDATE api_access SET enabled=true")
        .execute(&fixture.app.pool)
        .await
        .unwrap();
    sqlx::query("INSERT INTO api_keys(admin_id,name,secret_hash) VALUES($1,'Recovery test',$2)")
        .bind(fixture.operator().await.id)
        .bind(auth::digest(&auth::token()))
        .execute(&fixture.app.pool)
        .await
        .unwrap();
    let browser_session = fixture.app.create_session(admin.id).await.unwrap();
    let pending = Uuid::new_v4();
    let failed = Uuid::new_v4();
    sqlx::query("INSERT INTO queue(id,owner_id,blob_id,envelope_from,recipient,status,notification_pending,lease_until,lease_token) SELECT $1,owner_id,blob_id,$2,'recovery-recipient@external.test','pending',false,now()+interval '10 minutes',gen_random_uuid() FROM messages WHERE id=$3")
        .bind(pending).bind(&admin.email).bind(id).execute(&fixture.app.pool).await.unwrap();
    sqlx::query("INSERT INTO queue(id,owner_id,blob_id,envelope_from,recipient,status,notification_pending,last_error) SELECT $1,owner_id,blob_id,$2,'failed-recipient@external.test','failed',true,'Recovery fixture failure' FROM messages WHERE id=$3")
        .bind(failed).bind(&admin.email).bind(id).execute(&fixture.app.pool).await.unwrap();
    let mut probe = serde_json::json!({"owner":admin.id,"email":admin.email,"password":password,"replica":admin.sync_id,"mid":mapi_instance});
    let client_state = recovery_protocol_probe(fixture.app.clone(), &probe, "capture").await;
    let refused = solidmailer::recovery::complete(&fixture.app.config, None)
        .await
        .unwrap_err();
    assert!(refused.to_string().contains("Stop solidMailer"));
    assert!(
        fixture
            .app
            .session(&browser_session)
            .await
            .unwrap()
            .is_some()
    );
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
    let (_, future_uid) = fixture
        .app
        .append(
            admin.id,
            inbox.id,
            b"Subject: After the backup\r\n\r\nOriginal future mail\r\n".to_vec(),
            vec![],
            None,
        )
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
        if name == "keys/app-credentials-v1.key" {
            let mut bytes = Vec::new();
            entry.read_to_end(&mut bytes).unwrap();
            assert_eq!(bytes, credential_key);
            assert_eq!(entry.header().mode().unwrap() & 0o777, 0o600);
        }
        names.push(name);
    }
    for required in [
        "config.toml",
        "database.dump",
        "manifest.json",
        "tls/certificate.pem",
        "tls/private-key.pem",
        "keys/app-credentials-v1.key",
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
    let restored_instance: i64 = sqlx::query_scalar("SELECT mapi_id FROM mailbox_messages WHERE owner_id=$1 AND message_id=$2 AND mailbox_id=$3")
        .bind(admin.id).bind(id).bind(inbox.id).fetch_one(&pool).await.unwrap();
    assert_eq!(
        restored_instance, mapi_instance,
        "MAPI instance identities must survive backup and restore"
    );
    let restored_verifier: Vec<u8> =
        sqlx::query_scalar("SELECT ntlm_verifier FROM app_passwords WHERE owner_id=$1 AND id=$2")
            .bind(admin.id)
            .bind(credential)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(
        restored_verifier, verifier,
        "the encrypted credential and its exact encryption key must survive together"
    );
    pool.close().await;
    let restored_data = fixture._directory.path().join("restored-data");
    let mut restored_config = fixture.app.config.clone();
    restored_config.database_url = url.to_string();
    restored_config.data_dir = restored_data.clone();
    std::fs::create_dir(&restored_data).unwrap();
    let missing_key = solidmailer::recovery::complete(&restored_config, None)
        .await
        .unwrap_err();
    assert!(
        missing_key
            .to_string()
            .contains("credential key is missing")
    );
    let failure = App::open(restored_config.clone()).await.err().unwrap();
    assert!(failure.to_string().contains("credential key is missing"));
    let key_path = restored_data.join("keys/app-credentials-v1.key");
    assert!(
        !key_path.exists(),
        "never replace a lost encryption key with an unrelated new key"
    );
    let mut key_file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&key_path)
        .unwrap();
    key_file.write_all(&[0x5a; 32]).unwrap();
    drop(key_file);
    let failure = App::open(restored_config.clone()).await.err().unwrap();
    assert!(failure.to_string().contains("does not match the database"));
    std::fs::write(&key_path, &credential_key).unwrap();
    let offline = App::open(restored_config.clone()).await.unwrap();
    offline.pool.close().await;
    let idle_server = solidmailer::recovery::complete(&restored_config, None)
        .await
        .unwrap_err();
    assert!(idle_server.to_string().contains("Stop solidMailer"));
    drop(offline);
    // Exhaustion must fail before changing any durable account or mailbox state.
    assert!(
        solidmailer::recovery::complete(&restored_config, Some(u32::MAX))
            .await
            .is_err()
    );
    let restored_config_path = fixture._directory.path().join("restored-config.toml");
    let mut config_file = std::fs::OpenOptions::new()
        .create_new(true)
        .write(true)
        .mode(0o600)
        .open(&restored_config_path)
        .unwrap();
    config_file
        .write_all(toml::to_string(&restored_config).unwrap().as_bytes())
        .unwrap();
    drop(config_file);
    let validity_floor = u32::try_from(chrono::Utc::now().timestamp() + 86400).unwrap();
    let completed = tokio::process::Command::new(env!("CARGO_BIN_EXE_solidmailer"))
        .env_remove("SOLIDMAILER_DATABASE_URL")
        .arg("--config")
        .arg(&restored_config_path)
        .args(["recover", "--uid-validity-floor"])
        .arg(validity_floor.to_string())
        .output()
        .await
        .unwrap();
    assert!(
        completed.status.success(),
        "Recovery CLI failed: {}",
        String::from_utf8_lossy(&completed.stderr)
    );
    let report: serde_json::Value = serde_json::from_slice(&completed.stdout).unwrap();
    assert_eq!(report["accounts"], 1);
    assert_eq!(report["held_deliveries"], 2);
    assert_eq!(report["held_schedules"], 1);
    assert_eq!(report["revoked_sessions"], 1);
    assert_eq!(
        report["uid_validity"],
        validity_floor + report["mailboxes"].as_u64().unwrap() as u32
    );
    let restored_app = App::open(restored_config.clone()).await.unwrap();
    assert!(
        sqlx::query_scalar::<_, bool>(
            "SELECT NOT enabled AND NOT EXISTS(SELECT 1 FROM api_keys) FROM api_access"
        )
        .fetch_one(&restored_app.pool)
        .await
        .unwrap()
    );
    assert!(!restored_app.deliver_due().await.unwrap());
    let recovered_user = solidmailer::db::user(&restored_app.pool, admin.id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(recovered_user.id, admin.id);
    assert_ne!(recovered_user.sync_id, admin.sync_id);
    assert!(
        restored_app
            .session(&browser_session)
            .await
            .unwrap()
            .is_none()
    );
    probe["replica"] = serde_json::json!(recovered_user.sync_id);
    probe["state"] = client_state;
    assert_eq!(
        recovery_protocol_probe(restored_app.clone(), &probe, "verify").await["verified"],
        true
    );
    let cached_target = restored_app.mailbox(admin.id, rename_target).await.unwrap();
    restored_app
        .delete_mailbox(admin.id, rename_target)
        .await
        .unwrap();
    restored_app
        .rename_mailbox(admin.id, rename_source, "Recovery B")
        .await
        .unwrap();
    let renamed = restored_app
        .mailbox_named(admin.id, "Recovery B")
        .await
        .unwrap();
    assert_ne!(
        (renamed.uid_validity, source_uid),
        (cached_target.uid_validity, target_uid),
        "a restored folder renamed into a deleted name must not alias that name's cached mail"
    );
    let next_mailbox = restored_app
        .create_mailbox(admin.id, "Recovery C")
        .await
        .unwrap();
    assert!(
        restored_app
            .mailbox(admin.id, next_mailbox)
            .await
            .unwrap()
            .uid_validity
            > report["uid_validity"].as_i64().unwrap()
    );
    assert!(
        !solidmailer::delivery::attempt_notice(&restored_app)
            .await
            .unwrap()
    );
    let resolver = hickory_resolver::TokioResolver::builder_tokio()
        .unwrap()
        .build()
        .unwrap();
    assert!(
        !solidmailer::delivery::attempt(&restored_app, &resolver)
            .await
            .unwrap()
    );
    let queue = restored_app
        .queue(&restored_app.first_admin().await.unwrap())
        .await
        .unwrap();
    assert_eq!(queue.iter().filter(|row| row["held"] == true).count(), 2);
    restored_app
        .retry_queue(&restored_app.first_admin().await.unwrap(), pending)
        .await
        .unwrap();
    let held: (bool,bool) = sqlx::query_as("SELECT (SELECT recovery_hold FROM queue WHERE id=$1),(SELECT recovery_hold FROM queue WHERE id=$2)")
        .bind(pending).bind(failed).fetch_one(&restored_app.pool).await.unwrap();
    assert_eq!(held, (false, true));
    restored_app
        .retry_queue(&restored_app.first_admin().await.unwrap(), failed)
        .await
        .unwrap();
    let restored_inbox = restored_app.mailbox_named(admin.id, "INBOX").await.unwrap();
    let (_, restored_uid) = restored_app
        .append(
            admin.id,
            inbox.id,
            b"Subject: After recovery\r\n\r\nDifferent future mail\r\n".to_vec(),
            vec![],
            None,
        )
        .await
        .unwrap();
    assert_ne!(
        (restored_inbox.uid_validity, restored_uid),
        (inbox.uid_validity, future_uid),
        "restoring an older backup must not identify different mail as a cached message"
    );
    restored_app.pool.close().await;
    let reopened = App::open(restored_config).await.unwrap();
    assert_eq!(
        solidmailer::db::user(&reopened.pool, admin.id)
            .await
            .unwrap()
            .unwrap()
            .sync_id,
        recovered_user.sync_id
    );
    assert_eq!(
        reopened
            .mailbox_named(admin.id, "INBOX")
            .await
            .unwrap()
            .uid_validity,
        restored_inbox.uid_validity
    );
    reopened.pool.close().await;
    sqlx::query(sqlx::AssertSqlSafe(format!(
        "DROP DATABASE {restored} WITH (FORCE)"
    )))
    .execute(&fixture.maintenance)
    .await
    .unwrap();
    fixture.close().await;
}

async fn recovery_protocol_probe(
    app: Arc<App>,
    input: &serde_json::Value,
    mode: &str,
) -> serde_json::Value {
    use solidmailer::{
        http::{HttpState, Transport},
        net::Wire,
        tls::TlsManager,
    };
    use tokio::io::AsyncWriteExt;
    let tls = TlsManager::open(&app.config).await.unwrap();
    let router = solidmailer::http::router(HttpState {
        app,
        tls: tls.clone(),
    });
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let server = tokio::spawn(async move {
        let mut connections = tokio::task::JoinSet::new();
        loop {
            tokio::select! {
                accepted=listener.accept()=>{let (stream,peer)=accepted.unwrap();let tls=tls.clone();let router=router.clone();connections.spawn(async move {if let Ok(wire)=Wire::plain(stream,peer).upgrade(tls.server_config(true).await).await {let _=solidmailer::server::serve_http(wire.reader.into_inner(),router,Transport {peer,secure:true,channel_binding:None}).await;}});}
                _=connections.join_next(),if !connections.is_empty()=>{}
            }
        }
    });
    let mut child = tokio::process::Command::new(
        std::env::var("SOLIDMAILER_TEST_PYTHON").unwrap_or_else(|_| "python3".into()),
    )
    .arg(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/recovery_clients.py"
    ))
    .arg(port.to_string())
    .arg(mode)
    .arg(if cfg!(feature = "exchange") {
        "exchange"
    } else {
        "standard"
    })
    .stdin(std::process::Stdio::piped())
    .stdout(std::process::Stdio::piped())
    .stderr(std::process::Stdio::piped())
    .kill_on_drop(true)
    .spawn()
    .unwrap();
    let mut stdin = child.stdin.take().unwrap();
    stdin.write_all(input.to_string().as_bytes()).await.unwrap();
    drop(stdin);
    let output = tokio::time::timeout(std::time::Duration::from_secs(60), child.wait_with_output())
        .await
        .unwrap()
        .unwrap();
    server.abort();
    let _ = server.await;
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    serde_json::from_slice(&output.stdout).unwrap()
}

fn calendar(uid: &str, summary: &str) -> Vec<u8> {
    format!("BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//solidMailer//Tests//EN\r\nBEGIN:VEVENT\r\nUID:{uid}\r\nDTSTAMP:20261211T120000Z\r\nDTSTART:20261212T100000Z\r\nDTEND:20261212T110000Z\r\nSUMMARY:{summary}\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n").into_bytes()
}

#[tokio::test]
#[ignore = "requires isolated PostgreSQL; executed by the integration test job"]
async fn certificate_orders_cannot_overwrite_a_changed_server_identity() {
    use solidmailer::tls::{TlsManager, finalize_order};
    let fixture = Fixture::new().await;
    fixture.admin().await;
    let tls = TlsManager::open(&fixture.app.config).await.unwrap();
    sqlx::query("UPDATE settings SET tls_mode='automatic',tls_status='pending' WHERE singleton")
        .execute(&fixture.app.pool)
        .await
        .unwrap();
    let expected = fixture.app.settings().await.unwrap();
    let pair = rcgen::generate_simple_self_signed(vec![expected.hostname.clone()]).unwrap();
    sqlx::query("UPDATE settings SET hostname='new.example.test' WHERE singleton")
        .execute(&fixture.app.pool)
        .await
        .unwrap();
    let mut tx = fixture.app.pool.begin().await.unwrap();
    assert!(
        !finalize_order(
            &mut tx,
            &tls,
            &expected,
            Ok((pair.cert.pem(), pair.signing_key.serialize_pem()))
        )
        .await
        .unwrap()
    );
    tx.commit().await.unwrap();
    assert_eq!(tls.info().unwrap().names, vec!["localhost"]);
    let mut tx = fixture.app.pool.begin().await.unwrap();
    assert!(
        !finalize_order(
            &mut tx,
            &tls,
            &expected,
            Err(anyhow::anyhow!("an obsolete CA error"))
        )
        .await
        .unwrap()
    );
    tx.commit().await.unwrap();
    assert_eq!(fixture.app.settings().await.unwrap().tls_status, "pending");
    let expected = fixture.app.settings().await.unwrap();
    let pair = rcgen::generate_simple_self_signed(vec![expected.hostname.clone()]).unwrap();
    let mut tx = fixture.app.pool.begin().await.unwrap();
    assert!(
        finalize_order(
            &mut tx,
            &tls,
            &expected,
            Ok((pair.cert.pem(), pair.signing_key.serialize_pem()))
        )
        .await
        .unwrap()
    );
    tx.commit().await.unwrap();
    assert_eq!(tls.info().unwrap().names, vec!["new.example.test"]);
    assert_eq!(fixture.app.settings().await.unwrap().tls_status, "ready");
    sqlx::query("UPDATE settings SET tls_mode='manual' WHERE singleton")
        .execute(&fixture.app.pool)
        .await
        .unwrap();
    let mut tx = fixture.app.pool.begin().await.unwrap();
    assert!(
        !finalize_order(
            &mut tx,
            &tls,
            &expected,
            Err(anyhow::anyhow!("obsolete after manual import"))
        )
        .await
        .unwrap()
    );
    tx.commit().await.unwrap();
    assert_eq!(fixture.app.settings().await.unwrap().tls_status, "ready");
    fixture.close().await;
}

#[tokio::test]
#[ignore = "requires isolated PostgreSQL; executed by the integration test job"]
async fn uploaded_and_queued_blobs_keep_owner_acls_and_cannot_bypass_quota() {
    let fixture = Fixture::new().await;
    // Isolate upload/queue references from the independent deleted-mail store.
    sqlx::query("UPDATE retention SET recover_days=0")
        .execute(&fixture.app.pool)
        .await
        .unwrap();
    let admin = fixture.admin().await;
    let alice = fixture
        .app
        .create_user(
            &fixture.operator().await,
            "alice@example.test",
            "Alice",
            "correct alice password".into(),
            "user",
            1000000,
        )
        .await
        .unwrap();
    let inbox = fixture.app.mailbox_named(admin.id, "INBOX").await.unwrap();
    let raw = message(&admin.email);
    let blob = fixture
        .app
        .upload_blob(admin.id, raw.clone(), "message/rfc822", "test.eml")
        .await
        .unwrap();
    assert_eq!(fixture.app.storage_usage(admin.id).await.unwrap().0, 0);
    assert_eq!(
        fixture.app.upload_storage_usage(admin.id).await.unwrap().0,
        raw.len() as i64
    );
    assert!(fixture.app.download_blob(alice.id, blob).await.is_err());
    let alice_inbox = fixture.app.mailbox_named(alice.id, "INBOX").await.unwrap();
    assert!(
        fixture
            .app
            .import_blob(alice.id, blob, alice_inbox.id, vec![])
            .await
            .is_err()
    );
    let (id, _) = fixture
        .app
        .import_blob(admin.id, blob, inbox.id, vec![])
        .await
        .unwrap();
    assert_eq!(
        fixture.app.storage_usage(admin.id).await.unwrap().0,
        raw.len() as i64
    );
    fixture.app.destroy_message(admin.id, id).await.unwrap();
    assert_eq!(fixture.app.storage_usage(admin.id).await.unwrap().0, 0);
    fixture.app.collect_blobs().await.unwrap();
    assert_eq!(
        fixture.app.download_blob(admin.id, blob).await.unwrap(),
        raw
    );
    sqlx::query("UPDATE uploads SET expires_at=now()-interval '1 second' WHERE owner_id=$1")
        .bind(admin.id)
        .execute(&fixture.app.pool)
        .await
        .unwrap();
    assert_eq!(fixture.app.storage_usage(admin.id).await.unwrap().0, 0);
    assert!(fixture.app.download_blob(admin.id, blob).await.is_err());
    sqlx::query("DELETE FROM uploads WHERE expires_at<now()")
        .execute(&fixture.app.pool)
        .await
        .unwrap();
    assert_eq!(fixture.app.collect_blobs().await.unwrap(), 1);
    let jobs = fixture
        .app
        .deliver_with_sent(
            &admin.email,
            &["recipient@example.net".into()],
            raw,
            Some(&admin),
            true,
        )
        .await
        .unwrap();
    assert_eq!(jobs.len(), 1);
    let used = fixture.app.storage_usage(admin.id).await.unwrap().0;
    let sent = fixture.app.mailbox_named(admin.id, "Sent").await.unwrap();
    let messages = fixture
        .app
        .messages(admin.id, Some(sent.id), 10, 0)
        .await
        .unwrap();
    assert_eq!(messages.len(), 1);
    fixture
        .app
        .destroy_message(admin.id, messages[0].id)
        .await
        .unwrap();
    assert_eq!(fixture.app.storage_usage(admin.id).await.unwrap().0, used);
    sqlx::query("UPDATE users SET quota_bytes=$1 WHERE id=$2")
        .bind(used + 10)
        .bind(admin.id)
        .execute(&fixture.app.pool)
        .await
        .unwrap();
    assert!(
        fixture
            .app
            .append(admin.id, inbox.id, message(&admin.email), vec![], None)
            .await
            .is_err()
    );
    assert!(
        fixture
            .app
            .dav_put(
                admin.id,
                "files/over-quota.bin",
                vec![0; 11],
                "application/octet-stream",
                &Default::default()
            )
            .await
            .is_err()
    );
    fixture.app.collect_blobs().await.unwrap();
    let exists: bool = sqlx::query_scalar(
        "SELECT EXISTS(SELECT 1 FROM blobs b JOIN queue q ON q.blob_id=b.id WHERE q.id=$1)",
    )
    .bind(jobs[0])
    .fetch_one(&fixture.app.pool)
    .await
    .unwrap();
    assert!(exists);
    sqlx::query("UPDATE queue SET status='delivered',blob_id=NULL,completed_at=now() WHERE id=$1")
        .bind(jobs[0])
        .execute(&fixture.app.pool)
        .await
        .unwrap();
    assert_eq!(fixture.app.storage_usage(admin.id).await.unwrap().0, 0);
    assert_eq!(fixture.app.collect_blobs().await.unwrap(), 1);
    fixture.close().await;
}

#[tokio::test]
#[ignore = "requires isolated PostgreSQL; executed by the integration test job"]
async fn permanent_delivery_failure_is_retired_even_when_the_sender_mailbox_is_full() {
    use std::sync::atomic::{AtomicUsize, Ordering};
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
    let fixture = Fixture::new().await;
    let admin = fixture.admin().await;
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let recipients = Arc::new(AtomicUsize::new(0));
    let received = recipients.clone();
    let smtp = tokio::spawn(async move {
        loop {
            let (stream, _) = listener.accept().await.unwrap();
            let mut reader = BufReader::new(stream);
            reader
                .get_mut()
                .write_all(b"220 test ESMTP\r\n")
                .await
                .unwrap();
            let mut line = String::new();
            while reader.read_line(&mut line).await.unwrap_or(0) > 0 {
                let command = line
                    .split_whitespace()
                    .next()
                    .unwrap_or("")
                    .to_ascii_uppercase();
                let reply = match command.as_str() {
                    "EHLO" => "250 test\r\n",
                    "MAIL" => "250 Sender accepted\r\n",
                    "RCPT" => {
                        received.fetch_add(1, Ordering::SeqCst);
                        "550 5.1.1 Recipient rejected\r\n"
                    }
                    "QUIT" => "221 Bye\r\n",
                    _ => "500 Unsupported\r\n",
                };
                if reader.get_mut().write_all(reply.as_bytes()).await.is_err() {
                    break;
                }
                if command == "QUIT" {
                    break;
                }
                line.clear();
            }
        }
    });
    let mut config = fixture.app.config.clone();
    config.allow_insecure_auth_on_loopback = true;
    config.outbound_relay = Some(solidmailer::config::Relay {
        host: "127.0.0.1".into(),
        port,
        implicit_tls: false,
        username: None,
        password: None,
    });
    let app = App::open(config).await.unwrap();
    let jobs = app
        .deliver(
            &admin.email,
            &["recipient@example.net".into()],
            message(&admin.email),
            Some(&admin),
        )
        .await
        .unwrap();
    sqlx::query("UPDATE users SET quota_bytes=1 WHERE id=$1")
        .bind(admin.id)
        .execute(&app.pool)
        .await
        .unwrap();
    let resolver = hickory_resolver::TokioResolver::builder_tokio()
        .unwrap()
        .build()
        .unwrap();
    assert!(
        solidmailer::delivery::attempt(&app, &resolver)
            .await
            .unwrap()
    );
    let (status, pending, payload): (String, bool, Option<Uuid>) =
        sqlx::query_as("SELECT status,notification_pending,blob_id FROM queue WHERE id=$1")
            .bind(jobs[0])
            .fetch_one(&app.pool)
            .await
            .unwrap();
    assert_eq!(status, "failed");
    assert!(pending);
    assert!(payload.is_none());
    assert!(solidmailer::delivery::attempt_notice(&app).await.is_err());
    assert!(
        !solidmailer::delivery::attempt(&app, &resolver)
            .await
            .unwrap()
    );
    assert_eq!(recipients.load(Ordering::SeqCst), 1);
    sqlx::query("UPDATE users SET quota_bytes=1000000 WHERE id=$1")
        .bind(admin.id)
        .execute(&app.pool)
        .await
        .unwrap();
    sqlx::query("UPDATE queue SET notification_next_at=now() WHERE id=$1")
        .bind(jobs[0])
        .execute(&app.pool)
        .await
        .unwrap();
    assert!(solidmailer::delivery::attempt_notice(&app).await.unwrap());
    assert!(!solidmailer::delivery::attempt_notice(&app).await.unwrap());
    let inbox = app.mailbox_named(admin.id, "INBOX").await.unwrap();
    assert_eq!(
        app.messages(admin.id, Some(inbox.id), 10, 0)
            .await
            .unwrap()
            .len(),
        1
    );
    smtp.abort();
    let _ = smtp.await;
    app.pool.close().await;
    fixture.close().await;
}

#[tokio::test]
#[ignore = "requires isolated PostgreSQL; executed by the integration test job"]
async fn authentication_abuse_is_peer_scoped_and_slow_downloads_retain_their_memory_budget() {
    use axum::{
        body::Body,
        http::{Request, StatusCode},
    };
    use futures::StreamExt;
    use solidmailer::{
        http::{HttpState, Transport},
        tls::TlsManager,
    };
    use tower::ServiceExt;
    let fixture = Fixture::new().await;
    let admin = fixture.admin().await;
    let attacker = "192.0.2.1".parse().unwrap();
    let other = "192.0.2.2".parse().unwrap();
    for index in 0..60 {
        assert!(
            fixture
                .app
                .authenticate_from(
                    &format!("unknown-{index}@example.test"),
                    "smapp_invalid",
                    attacker
                )
                .await
                .unwrap()
                .is_none()
        );
    }
    assert!(
        fixture
            .app
            .authenticate_from(&admin.email, "correct admin test password", attacker)
            .await
            .is_err()
    );
    assert!(
        fixture
            .app
            .authenticate_from(&admin.email, "correct admin test password", other)
            .await
            .unwrap()
            .is_some()
    );
    let tls = TlsManager::open(&fixture.app.config).await.unwrap();
    let router = solidmailer::http::router(HttpState {
        app: fixture.app.clone(),
        tls,
    });
    let token = fixture.app.create_session(admin.id).await.unwrap();
    let bytes = vec![42u8; 1024 * 1024];
    fixture
        .app
        .dav_put(
            admin.id,
            "files/budget.bin",
            bytes,
            "application/octet-stream",
            &Default::default(),
        )
        .await
        .unwrap();
    let request = || {
        Request::builder()
            .method("GET")
            .uri(format!("/dav/{}/files/budget.bin", admin.id))
            .header("Authorization", format!("Bearer {token}"))
            .extension(Transport {
                peer: "192.0.2.2:40000".parse().unwrap(),
                secure: true,
                channel_binding: None,
            })
            .body(Body::empty())
            .unwrap()
    };
    let capacity = fixture.app.response_bytes.available_permits();
    let response = router.clone().oneshot(request()).await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(
        fixture.app.response_bytes.available_permits(),
        capacity - 1024 * 1024
    );
    let mut stream = response.into_body().into_data_stream();
    let retained_chunk = stream.next().await.unwrap().unwrap();
    drop(stream);
    // Dropping the producer must not release bytes still held by a socket writer.
    assert_eq!(
        fixture.app.response_bytes.available_permits(),
        capacity - 1024 * 1024
    );
    drop(retained_chunk);
    assert_eq!(fixture.app.response_bytes.available_permits(), capacity);
    let full = fixture
        .app
        .response_bytes
        .clone()
        .try_acquire_many_owned(capacity as u32)
        .unwrap();
    assert_eq!(
        router.clone().oneshot(request()).await.unwrap().status(),
        StatusCode::SERVICE_UNAVAILABLE
    );
    drop(full);
    assert_eq!(
        router.oneshot(request()).await.unwrap().status(),
        StatusCode::OK
    );
    fixture.close().await;
}

#[tokio::test]
#[ignore = "requires isolated PostgreSQL and tests/requirements.txt; executed by the integration test job"]
async fn dkim_signatures_verify_independently_and_align_with_the_visible_sender() {
    use base64::Engine;
    use std::process::Stdio;
    use tokio::io::AsyncWriteExt;
    let fixture = Fixture::new().await;
    let admin = fixture.admin().await;
    fixture
        .app
        .add_domain_with_target(&fixture.operator().await, "secondary.test", Some(admin.id))
        .await
        .unwrap();
    assert_eq!(
        fixture
            .app
            .resolve_recipient("postmaster@secondary.test")
            .await
            .unwrap(),
        Some(admin.id)
    );
    let raw = format!(
        "From: Alias <abuse@secondary.test>\r\nTo: {}\r\nBcc: hidden@example.test\r\nSubject: Integrity test\r\nDate: {}\r\nMessage-ID: <{}@secondary.test>\r\n\r\nSigned body.\r\n",
        admin.email,
        chrono::Utc::now().to_rfc2822(),
        Uuid::new_v4()
    );
    fixture
        .app
        .deliver(
            &admin.email,
            &[admin.email.clone()],
            raw.into_bytes(),
            Some(&admin),
        )
        .await
        .unwrap();
    let inbox = fixture.app.mailbox_named(admin.id, "INBOX").await.unwrap();
    let message = fixture
        .app
        .messages(admin.id, Some(inbox.id), 10, 0)
        .await
        .unwrap()
        .remove(0);
    let raw = fixture.app.raw_message(admin.id, message.id).await.unwrap();
    let public: String =
        sqlx::query_scalar("SELECT dkim_public_key FROM domains WHERE name='secondary.test'")
            .fetch_one(&fixture.app.pool)
            .await
            .unwrap();
    let input=serde_json::to_vec(&serde_json::json!({"domain":"secondary.test","public_key":public,"raw":base64::engine::general_purpose::STANDARD.encode(&raw)})).unwrap();
    let python = std::env::var("SOLIDMAILER_TEST_PYTHON").unwrap_or("python3".into());
    let mut child = tokio::process::Command::new(&python)
        .arg(concat!(env!("CARGO_MANIFEST_DIR"), "/tests/dkim_client.py"))
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child.stdin.take().unwrap().write_all(&input).await.unwrap();
    let output = child.wait_with_output().await.unwrap();
    assert!(
        output.status.success(),
        "{}\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    // Preserve installations whose existing DKIM key is PKCS#1. Convert a
    // fresh PKCS#8 key independently without embedding private test material.
    let private: String =
        sqlx::query_scalar("SELECT dkim_private_key FROM domains WHERE name='secondary.test'")
            .fetch_one(&fixture.app.pool)
            .await
            .unwrap();
    let mut convert = tokio::process::Command::new("openssl")
        .args(["rsa", "-inform", "DER", "-outform", "DER", "-traditional"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .spawn()
        .unwrap();
    convert
        .stdin
        .take()
        .unwrap()
        .write_all(
            &base64::engine::general_purpose::STANDARD
                .decode(private)
                .unwrap(),
        )
        .await
        .unwrap();
    let converted = convert.wait_with_output().await.unwrap();
    assert!(
        converted.status.success(),
        "OpenSSL could not convert the private fixture key"
    );
    assert!(
        matches!(
            rustls::pki_types::PrivateKeyDer::try_from(converted.stdout.as_slice()),
            Ok(rustls::pki_types::PrivateKeyDer::Pkcs1(_))
        ),
        "the compatibility fixture must actually use PKCS#1"
    );
    sqlx::query("UPDATE domains SET dkim_private_key=$1 WHERE name='secondary.test'")
        .bind(base64::engine::general_purpose::STANDARD.encode(converted.stdout))
        .execute(&fixture.app.pool)
        .await
        .unwrap();
    let signed = fixture
        .app
        .sign_message("abuse@secondary.test", raw)
        .await
        .unwrap();
    let input=serde_json::to_vec(&serde_json::json!({"domain":"secondary.test","public_key":public,"raw":base64::engine::general_purpose::STANDARD.encode(signed)})).unwrap();
    let mut child = tokio::process::Command::new(python)
        .arg(concat!(env!("CARGO_MANIFEST_DIR"), "/tests/dkim_client.py"))
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .spawn()
        .unwrap();
    child.stdin.take().unwrap().write_all(&input).await.unwrap();
    let output = child.wait_with_output().await.unwrap();
    assert!(
        output.status.success(),
        "legacy DKIM key interoperability failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    fixture.close().await;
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
            &fixture.operator().await,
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
    fixture.admin().await;
    let alice = fixture
        .app
        .create_user(
            &fixture.operator().await,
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

#[tokio::test]
#[ignore = "requires isolated PostgreSQL; executed by the integration test job"]
async fn administrator_revocation_cancels_an_already_started_account_creation() {
    let fixture = Fixture::new().await;
    fixture.admin().await;
    let admin = fixture.operator().await;
    fixture.second_operator().await;
    let mut role_change = fixture.app.pool.begin().await.unwrap();
    sqlx::query("SELECT singleton FROM settings WHERE singleton FOR UPDATE")
        .execute(&mut *role_change)
        .await
        .unwrap();
    let app = fixture.app.clone();
    let actor = admin.clone();
    let creating = tokio::spawn(async move {
        app.create_user(
            &actor,
            "forbidden@example.test",
            "Unauthorized",
            "a sufficiently long password".into(),
            "user",
            1024 * 1024,
        )
        .await
    });
    // Wait until account creation has authenticated and reached its write transaction.
    tokio::time::timeout(std::time::Duration::from_secs(20),async {
        loop {
            let blocked:bool=sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM pg_stat_activity WHERE datname=$1 AND wait_event_type='Lock' AND query LIKE '%settings%')").bind(&fixture.database).fetch_one(&fixture.maintenance).await.unwrap();
            if blocked{break}tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        }
    }).await.unwrap();
    sqlx::query("UPDATE server_admins SET active=false WHERE id=$1")
        .bind(admin.id)
        .execute(&mut *role_change)
        .await
        .unwrap();
    role_change.commit().await.unwrap();
    assert!(creating.await.unwrap().is_err());
    let created: bool = sqlx::query_scalar(
        "SELECT EXISTS(SELECT 1 FROM users WHERE email='forbidden@example.test')",
    )
    .fetch_one(&fixture.app.pool)
    .await
    .unwrap();
    assert!(!created);
    fixture.close().await;
}

#[tokio::test]
#[ignore = "requires isolated PostgreSQL; executed by the integration test job"]
async fn dav_http_works_with_an_independent_https_xml_client() {
    use solidmailer::{
        http::{HttpState, Transport},
        net::Wire,
        tls::TlsManager,
    };
    let fixture = Fixture::new().await;
    fixture.admin().await;
    let tls = TlsManager::open(&fixture.app.config).await.unwrap();
    let router = solidmailer::http::router(HttpState {
        app: fixture.app.clone(),
        tls: tls.clone(),
    });
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let server = tokio::spawn(async move {
        let mut connections = tokio::task::JoinSet::new();
        loop {
            tokio::select! {
                accepted=listener.accept()=>{let (stream,peer)=accepted.unwrap();let tls=tls.clone();let router=router.clone();connections.spawn(async move{let wire=Wire::plain(stream,peer).upgrade(tls.server_config(true).await).await.unwrap();let _=solidmailer::server::serve_http(wire.reader.into_inner(),router,Transport{peer,secure:true,channel_binding:None}).await;});}
                _=connections.join_next(),if !connections.is_empty()=>{}
            }
        }
    });
    let output = tokio::time::timeout(
        std::time::Duration::from_secs(120),
        tokio::process::Command::new("python3")
            .arg(concat!(env!("CARGO_MANIFEST_DIR"), "/tests/dav_clients.py"))
            .arg(port.to_string())
            .output(),
    )
    .await
    .unwrap()
    .unwrap();
    server.abort();
    let _ = server.await;
    assert!(
        output.status.success(),
        "{}\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    fixture.close().await;
}

#[cfg(feature = "exchange")]
#[tokio::test]
#[ignore = "requires isolated PostgreSQL; executed by the integration test job"]
async fn native_contexts_reject_a_rotated_replica_namespace() {
    let fixture = Fixture::new().await;
    let admin = fixture.admin().await;
    let (_, password) = fixture
        .app
        .create_app_password(admin.id, "Native namespace test")
        .await
        .unwrap();
    let tls = solidmailer::tls::TlsManager::open(&fixture.app.config)
        .await
        .unwrap();
    let router = solidmailer::http::router(solidmailer::http::HttpState {
        app: fixture.app.clone(),
        tls,
    });
    let server = native_http::Server::start(
        router,
        solidmailer::tls::TlsManager::open(&fixture.app.config)
            .await
            .unwrap(),
    )
    .await;
    let mail = native_http::Client::new(server.port, &admin, &password, "/mapi/emsmdb/");
    let directory = native_http::Client::new(server.port, &admin, &password, "/mapi/nspi/");
    let opened = mail.connect().await;
    assert_eq!(opened.code, Some(0));
    let mail_cookie = opened.cookie();
    let bound = directory.connect().await;
    assert_eq!(bound.code, Some(0));
    let directory_cookie = bound.cookie();
    let waiter = native_http::Client::new(server.port, &admin, &password, "/mapi/emsmdb/");
    let waiting_context = waiter.connect().await;
    assert_eq!(waiting_context.code, Some(0));
    let wait_cookie = waiting_context.cookie();
    assert_eq!(
        mail.call("PING", Some(&mail_cookie), Vec::new()).await.code,
        Some(0)
    );
    assert_eq!(
        directory
            .call("PING", Some(&directory_cookie), Vec::new())
            .await
            .code,
        Some(0)
    );
    // Keep an already accepted NotificationWait alive across the namespace
    // change. Its account check must cover more than initial HTTP lookup.
    let waiting = waiter
        .request("NotificationWait", Some(&wait_cookie), vec![0; 8])
        .await;
    assert_eq!(waiting.status(), 200);
    let wait = tokio::spawn(native_http::Reply::read(waiting));
    tokio::task::yield_now().await;
    sqlx::query("UPDATE users SET sync_identity=gen_random_uuid() WHERE id=$1")
        .bind(admin.id)
        .execute(&fixture.app.pool)
        .await
        .unwrap();
    // Let the accepted wait detect the epoch in its own DB check, before any
    // ordinary lookup or new Connect can invalidate its context for it.
    let finished = tokio::time::timeout(std::time::Duration::from_secs(3), wait)
        .await
        .expect("old notification wait survived replica replacement")
        .unwrap();
    assert!(matches!(finished.code, Some(10 | 11 | 15)));
    let stale = directory
        .call("PING", Some(&directory_cookie), Vec::new())
        .await;
    assert_eq!(stale.status, 200);
    assert!(
        matches!(stale.code, Some(10 | 11 | 15)),
        "old directory context accepted a different replica namespace: {:?}",
        stale.code
    );
    let stale = mail.call("PING", Some(&mail_cookie), Vec::new()).await;
    assert_eq!(stale.status, 200);
    assert!(
        matches!(stale.code, Some(10 | 11 | 15)),
        "old mailbox context accepted a different replica namespace: {:?}",
        stale.code
    );
    let reopened = mail.connect().await;
    assert_eq!(reopened.code, Some(0));
    assert_eq!(
        mail.call("PING", Some(&reopened.cookie()), Vec::new())
            .await
            .code,
        Some(0)
    );
    fixture.close().await;
}

#[tokio::test]
#[ignore = "requires isolated PostgreSQL; fault injection terminates only this test database's owned backends"]
async fn recovered_database_refuses_an_old_app_but_allows_a_fresh_process() {
    let fixture = Fixture::new().await;
    let admin = fixture.admin().await;
    fixture
        .app
        .set_management_access(
            Some(&fixture.operator().await),
            solidmailer::management_access::Update {
                enabled: true,
                username: "operator".into(),
                password: Some("correct recovery gate password".into()),
            },
        )
        .await
        .unwrap();
    fixture
        .app
        .create_app_password(admin.id, "Recovery epoch test")
        .await
        .unwrap();
    let console_token = fixture.console_token().await;
    let config = fixture.app.config.clone();
    // A restart or administrator can remove PostgreSQL's advisory leases
    // without dropping the old in-memory App. Never affect other test DBs.
    async fn disconnect(fixture: &Fixture) {
        assert!(fixture.database.strip_prefix("sm_test_").is_some_and(
            |suffix| suffix.len() == 32 && suffix.bytes().all(|c| c.is_ascii_hexdigit())
        ));
        sqlx::query("SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE datname=$1 AND usename=current_user AND backend_type='client backend'")
        .bind(&fixture.database).execute(&fixture.maintenance).await.unwrap();
        tokio::time::timeout(std::time::Duration::from_secs(3), async {
            loop {
                let count: i64 = sqlx::query_scalar(
                "SELECT count(*) FROM pg_stat_activity WHERE datname=$1 AND usename=current_user",
            )
            .bind(&fixture.database)
            .fetch_one(&fixture.maintenance)
            .await
            .unwrap();
                if count == 0 {
                    break;
                }
                tokio::time::sleep(std::time::Duration::from_millis(10)).await;
            }
        })
        .await
        .unwrap();
    }
    disconnect(&fixture).await;
    assert!(
        fixture.app.mailbox_named(admin.id, "INBOX").await.is_ok(),
        "ordinary backend loss must still allow reconnection before recovery"
    );
    disconnect(&fixture).await;
    let report = solidmailer::recovery::complete(&config, None)
        .await
        .unwrap();
    assert_eq!(report.accounts, 1);
    let old = fixture.app.mailbox_named(admin.id, "INBOX").await;
    assert!(
        old.is_err(),
        "an old App reconnected across recovery and can apply cached native IDs"
    );
    let reopened = App::open(config).await.unwrap();
    let remaining: i64 = sqlx::query_scalar("SELECT count(*) FROM browser_access_sessions")
        .fetch_one(&reopened.pool)
        .await
        .unwrap();
    assert_eq!(
        remaining, 0,
        "offline recovery retained management access cookies"
    );
    assert!(
        reopened
            .console_session(&console_token)
            .await
            .unwrap()
            .is_none()
    );
    let gate = reopened.management_access().await.unwrap();
    assert!(gate.enabled);
    assert_eq!(gate.username, "operator");
    let user = solidmailer::db::user(&reopened.pool, admin.id)
        .await
        .unwrap()
        .unwrap();
    assert_ne!(user.sync_id, admin.sync_id);
    assert!(reopened.mailbox_named(admin.id, "INBOX").await.is_ok());
    reopened.pool.close().await;
    fixture.close().await;
}

#[tokio::test]
#[ignore = "requires isolated PostgreSQL; executed by the integration test job"]
async fn mailbox_graph_batches_keep_native_parents_consistent() {
    use base64::Engine;
    use serde_json::{Value, json};
    let fixture = Fixture::new().await;
    let admin = fixture.admin().await;
    // The child sorts between the swapped parents. Per-row graph updates then
    // resolve its parent against two temporarily identical paths. A separate
    // subtree has a child that sorts before its parent for the native rename.
    let ids = (1..=5).map(Uuid::from_u128).collect::<Vec<_>>();
    sqlx::query("INSERT INTO mailboxes(id,owner_id,name) VALUES($1,$6,'Graph A'),($2,$6,'Graph A/Child'),($3,$6,'Graph B'),($4,$6,'Rename Root/Child'),($5,$6,'Rename Root')")
        .bind(ids[0]).bind(ids[1]).bind(ids[2]).bind(ids[3]).bind(ids[4]).bind(admin.id)
        .execute(&fixture.app.pool).await.unwrap();
    let (parent_native, child_native): (i64, i64) = sqlx::query_as("SELECT (SELECT id FROM exchange_objects WHERE owner_id=$1 AND kind='folder' AND source_id=$2),(SELECT id FROM exchange_objects WHERE owner_id=$1 AND kind='folder' AND source_id=$3)")
        .bind(admin.id).bind(ids[0]).bind(ids[1]).fetch_one(&fixture.app.pool).await.unwrap();
    // Existing installations can contain a missing parent from an earlier
    // child-first rename. Run the actual upgrade SQL over that stored state.
    let before_repair: i64 = sqlx::query_scalar("UPDATE exchange_objects SET mapi_parent_id=NULL WHERE owner_id=$1 AND id=$2 RETURNING mapi_change_number")
        .bind(admin.id).bind(child_native).fetch_one(&fixture.app.pool).await.unwrap();
    let upgrade = include_str!("../migrations/0030_atomic_folder_graph.sql");
    sqlx::raw_sql(upgrade)
        .execute(&fixture.app.pool)
        .await
        .unwrap();
    let repaired: (Option<i64>,i64) = sqlx::query_as("SELECT mapi_parent_id,mapi_change_number FROM exchange_objects WHERE owner_id=$1 AND id=$2")
        .bind(admin.id).bind(child_native).fetch_one(&fixture.app.pool).await.unwrap();
    assert_eq!(repaired.0, Some(parent_native));
    assert!(
        repaired.1 > before_repair,
        "upgrade did not advance the corrected folder's version"
    );
    let repairs: i64 = sqlx::query_scalar("SELECT count(*) FROM exchange_events WHERE owner_id=$1 AND kind='folder' AND source_id=$2 AND mapi_moved AND mapi_old_parent IS NULL AND mapi_parent=$3")
        .bind(admin.id).bind(ids[1]).bind(parent_native).fetch_one(&fixture.app.pool).await.unwrap();
    assert_eq!(repairs, 1);
    sqlx::raw_sql(upgrade)
        .execute(&fixture.app.pool)
        .await
        .unwrap();
    let unchanged: i64 = sqlx::query_scalar(
        "SELECT mapi_change_number FROM exchange_objects WHERE owner_id=$1 AND id=$2",
    )
    .bind(admin.id)
    .bind(child_native)
    .fetch_one(&fixture.app.pool)
    .await
    .unwrap();
    assert_eq!(
        unchanged, repaired.1,
        "an unchanged graph was repaired twice"
    );
    let (_, password) = fixture
        .app
        .create_app_password(admin.id, "Graph regression")
        .await
        .unwrap();
    let authorization = format!(
        "Basic {}",
        base64::engine::general_purpose::STANDARD.encode(format!("{}:{password}", admin.email))
    );
    let tls = solidmailer::tls::TlsManager::open(&fixture.app.config)
        .await
        .unwrap();
    let router = solidmailer::http::router(solidmailer::http::HttpState {
        app: fixture.app.clone(),
        tls,
    });
    async fn set(
        router: &axum::Router,
        owner: Uuid,
        authorization: &str,
        mut arguments: Value,
    ) -> Value {
        arguments["accountId"] = json!(owner);
        let body = json!({"using":["urn:ietf:params:jmap:core","urn:ietf:params:jmap:mail"],"methodCalls":[["Mailbox/set",arguments,"graph"]]});
        let (status, _, response) = http_request(
            router,
            "POST",
            "/jmap",
            Some(authorization),
            None,
            body,
            true,
        )
        .await;
        assert_eq!(status, 200);
        assert_eq!(
            response["methodResponses"][0][0], "Mailbox/set",
            "{response}"
        );
        response["methodResponses"][0][1].clone()
    }
    let validity_before: i64 =
        sqlx::query_scalar("SELECT last_value FROM mailboxes_uid_validity_seq")
            .fetch_one(&fixture.app.pool)
            .await
            .unwrap();
    let swapped = set(&router,admin.id,&authorization,json!({"update":{ids[0].to_string():{"name":"Graph B"},ids[2].to_string():{"name":"Graph A"}}})).await;
    assert_eq!(swapped["updated"].as_object().unwrap().len(), 2);
    let validity_after: i64 =
        sqlx::query_scalar("SELECT last_value FROM mailboxes_uid_validity_seq")
            .fetch_one(&fixture.app.pool)
            .await
            .unwrap();
    assert_eq!(
        validity_after, validity_before,
        "renaming consumed fresh IMAP identities"
    );
    let child: (String,Option<i64>) = sqlx::query_as("SELECT m.name,x.mapi_parent_id FROM mailboxes m JOIN exchange_objects x ON x.owner_id=m.owner_id AND x.kind='folder' AND x.source_id=m.id WHERE m.owner_id=$1 AND m.id=$2")
        .bind(admin.id).bind(ids[1]).fetch_one(&fixture.app.pool).await.unwrap();
    assert_eq!(child, ("Graph B/Child".into(), Some(parent_native)));
    let head: i64 =
        sqlx::query_scalar("SELECT COALESCE(max(seq),0) FROM exchange_events WHERE owner_id=$1")
            .bind(admin.id)
            .fetch_one(&fixture.app.pool)
            .await
            .unwrap();
    // An existing child can move under a parent created in the same batch.
    // Both native IDs and the move notification must use the final graph.
    let moved = set(&router,admin.id,&authorization,json!({"create":{"outer":{"name":"New Root"},"inner":{"name":"Inner","parentId":"#outer"}},"update":{ids[1].to_string():{"parentId":"#inner"}}})).await;
    assert_eq!(moved["created"].as_object().unwrap().len(), 2);
    assert!(
        moved["updated"].get(ids[1].to_string()).is_some(),
        "{moved}"
    );
    let inner: Uuid = moved["created"]["inner"]["id"]
        .as_str()
        .unwrap()
        .parse()
        .unwrap();
    let inner_native: i64 = sqlx::query_scalar(
        "SELECT id FROM exchange_objects WHERE owner_id=$1 AND kind='folder' AND source_id=$2",
    )
    .bind(admin.id)
    .bind(inner)
    .fetch_one(&fixture.app.pool)
    .await
    .unwrap();
    let native_parent: Option<i64> = sqlx::query_scalar(
        "SELECT mapi_parent_id FROM exchange_objects WHERE owner_id=$1 AND id=$2",
    )
    .bind(admin.id)
    .bind(child_native)
    .fetch_one(&fixture.app.pool)
    .await
    .unwrap();
    assert_eq!(native_parent, Some(inner_native));
    let moves: Vec<(Option<i64>,Option<i64>)> = sqlx::query_as("SELECT mapi_parent,mapi_old_parent FROM exchange_events WHERE owner_id=$1 AND seq>$2 AND kind='folder' AND source_id=$3 AND mapi_moved ORDER BY seq")
        .bind(admin.id).bind(head).bind(ids[1]).fetch_all(&fixture.app.pool).await.unwrap();
    assert_eq!(moves, vec![(Some(inner_native), Some(parent_native))]);
    fixture
        .app
        .rename_mailbox(admin.id, ids[4], "Renamed Root")
        .await
        .unwrap();
    let correct: bool = sqlx::query_scalar("SELECT x.mapi_parent_id IS NOT DISTINCT FROM p.id AND m.name='Renamed Root/Child' FROM mailboxes m JOIN exchange_objects x ON x.owner_id=m.owner_id AND x.kind='folder' AND x.source_id=m.id JOIN exchange_objects p ON p.owner_id=m.owner_id AND p.kind='folder' AND p.source_id=$3 WHERE m.owner_id=$1 AND m.id=$2")
        .bind(admin.id).bind(ids[3]).bind(ids[4]).fetch_one(&fixture.app.pool).await.unwrap();
    assert!(
        correct,
        "native subtree rename lost the child's durable parent"
    );
    fixture.close().await;
}

#[tokio::test]
#[ignore = "requires isolated PostgreSQL; executed by the integration test job"]
async fn jmap_works_with_an_independent_https_json_client() {
    use solidmailer::{
        http::{HttpState, Transport},
        net::Wire,
        tls::TlsManager,
    };
    use tokio::io::AsyncWriteExt;
    let fixture = Fixture::new().await;
    let admin = fixture.admin().await;
    let alice = fixture
        .app
        .create_user(
            &fixture.operator().await,
            "alice@example.test",
            "Alice",
            "correct alice password".into(),
            "user",
            1000000,
        )
        .await
        .unwrap();
    let inbox = fixture.app.mailbox_named(admin.id, "INBOX").await.unwrap();
    let other = fixture.app.mailbox_named(alice.id, "INBOX").await.unwrap();
    let raw = b"From: test@example.test\r\nTo: admin@example.test\r\nSubject: First subject\r\nSubject: Second subject\r\nMessage-ID: <jmap-wire@example.test>\r\nX-Test: first\r\nX-Test: second\r\nMIME-Version: 1.0\r\nContent-Type: multipart/mixed; boundary=sm-wire\r\n\r\n--sm-wire\r\nContent-Type: text/plain; charset=utf-8\r\n\r\nHello JMAP.\r\n\r\n--sm-wire\r\nContent-Type: application/octet-stream; name=tiny.bin\r\nContent-Disposition: attachment; filename=tiny.bin\r\nContent-Transfer-Encoding: base64\r\n\r\nAAEC/w==\r\n--sm-wire--\r\n".to_vec();
    let (message, _) = fixture
        .app
        .append(admin.id, inbox.id, raw, vec![], None)
        .await
        .unwrap();
    let reply_raw = b"From: test@example.test\r\nTo: admin@example.test\r\nSubject: Re: Second subject\r\nMessage-ID: <jmap-reply@example.test>\r\nIn-Reply-To: <jmap-wire@example.test>\r\n\r\nA reply.\r\n".to_vec();
    let (reply, _) = fixture
        .app
        .append(admin.id, inbox.id, reply_raw, vec![], None)
        .await
        .unwrap();
    fixture
        .app
        .flags(admin.id, inbox.id, message, vec!["\\Seen".into()])
        .await
        .unwrap();
    let foreign_raw =
        b"From: alice@example.test\r\nSubject: Private mail\r\n\r\nAlice only.\r\n".to_vec();
    let (foreign, _) = fixture
        .app
        .append(alice.id, other.id, foreign_raw, vec![], None)
        .await
        .unwrap();
    let foreign_blob = fixture
        .app
        .message(alice.id, foreign)
        .await
        .unwrap()
        .blob_id;
    let (_, password) = fixture
        .app
        .create_app_password(admin.id, "JMAP integration client")
        .await
        .unwrap();
    let relay = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let relay_port = relay.local_addr().unwrap().port();
    let captured = Arc::new(std::sync::Mutex::new(Vec::<Vec<u8>>::new()));
    let received = captured.clone();
    let smtp = tokio::spawn(async move {
        use tokio::io::{AsyncBufReadExt, BufReader};
        loop {
            let (stream, _) = relay.accept().await.unwrap();
            let mut reader = BufReader::new(stream);
            reader
                .get_mut()
                .write_all(b"220 test ESMTP\r\n")
                .await
                .unwrap();
            let mut line = String::new();
            while reader.read_line(&mut line).await.unwrap_or(0) > 0 {
                let command = line
                    .split_whitespace()
                    .next()
                    .unwrap_or("")
                    .to_ascii_uppercase();
                let reply = match command.as_str() {
                    "EHLO" => "250-test\r\n250-8BITMIME\r\n250 SIZE 30000000\r\n",
                    "MAIL" => "250 2.1.0 Sender accepted\r\n",
                    "RCPT" if line.contains("Failure@") => "550 5.1.1 Test recipient rejected\r\n",
                    "RCPT" => "250 2.1.5 Recipient accepted\r\n",
                    "DATA" => {
                        reader
                            .get_mut()
                            .write_all(b"354 Send message\r\n")
                            .await
                            .unwrap();
                        let mut raw = Vec::new();
                        loop {
                            line.clear();
                            if reader.read_line(&mut line).await.unwrap_or(0) == 0
                                || line == ".\r\n"
                            {
                                break;
                            }
                            raw.extend_from_slice(line.as_bytes());
                        }
                        received.lock().unwrap().push(raw);
                        "250 2.0.0 Stored\r\n"
                    }
                    "QUIT" => "221 Bye\r\n",
                    _ => "500 Unsupported\r\n",
                };
                if reader.get_mut().write_all(reply.as_bytes()).await.is_err() || command == "QUIT"
                {
                    break;
                }
                line.clear();
            }
        }
    });
    let mut config = fixture.app.config.clone();
    config.database_connections = 1;
    config.allow_insecure_auth_on_loopback = true;
    config.outbound_relay = Some(solidmailer::config::Relay {
        host: "127.0.0.1".into(),
        port: relay_port,
        implicit_tls: false,
        username: None,
        password: None,
    });
    let app = App::open(config).await.unwrap();
    let tls = TlsManager::open(&app.config).await.unwrap();
    let router = solidmailer::http::router(HttpState {
        app: app.clone(),
        tls: tls.clone(),
    });
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let server = tokio::spawn(async move {
        let mut connections = tokio::task::JoinSet::new();
        loop {
            tokio::select! {
                accepted=listener.accept()=>{let (stream,peer)=accepted.unwrap();let tls=tls.clone();let router=router.clone();connections.spawn(async move{let wire=Wire::plain(stream,peer).upgrade(tls.server_config(true).await).await.unwrap();let _=solidmailer::server::serve_http(wire.reader.into_inner(),router,Transport{peer,secure:true,channel_binding:None}).await;});}
                _=connections.join_next(),if !connections.is_empty()=>{}
            }
        }
    });
    let mut child = tokio::process::Command::new("python3")
        .arg(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/tests/jmap_clients.py"
        ))
        .arg(port.to_string())
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    let input = serde_json::json!({"owner":admin.id,"message":message,"reply":reply,"foreign_owner":alice.id,"foreign_box":other.id,"foreign_message":foreign,"foreign_blob":foreign_blob,"foreign_identity":solidmailer::model::identity_id(alice.id,&alice.email),"password":password});
    let mut stdin = child.stdin.take().unwrap();
    stdin.write_all(input.to_string().as_bytes()).await.unwrap();
    drop(stdin);
    let output = tokio::time::timeout(
        std::time::Duration::from_secs(120),
        child.wait_with_output(),
    )
    .await
    .unwrap()
    .unwrap();
    server.abort();
    let _ = server.await;
    assert!(
        output.status.success(),
        "{}\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    let queued:Vec<(String,Option<Uuid>,Vec<u8>)>=sqlx::query_as("SELECT q.recipient,q.submission_id,b.raw FROM queue q JOIN blobs b ON b.id=q.blob_id WHERE q.owner_id=$1 ORDER BY q.recipient").bind(admin.id).fetch_all(&app.pool).await.unwrap();
    assert_eq!(queued.len(), 3);
    assert!(queued.iter().any(|(address, submission, _)| address
        == "CaseSensitive@remote.example"
        && submission.is_none()));
    for (_, _, raw) in &queued {
        let parsed = solidmailer::mail::parsed(raw).unwrap();
        assert_eq!(parsed.all_bcc().count(), 0);
        assert!(raw.windows(15).any(|bytes| bytes == b"DKIM-Signature:"));
    }
    let resolver = hickory_resolver::TokioResolver::builder_tokio()
        .unwrap()
        .build()
        .unwrap();
    for _ in 0..3 {
        assert!(
            solidmailer::delivery::attempt(&app, &resolver)
                .await
                .unwrap()
        );
    }
    assert!(
        !solidmailer::delivery::attempt(&app, &resolver)
            .await
            .unwrap()
    );
    let status: serde_json::Value =
        sqlx::query_scalar("SELECT delivery_status FROM submissions WHERE owner_id=$1")
            .bind(admin.id)
            .fetch_one(&app.pool)
            .await
            .unwrap();
    assert_eq!(status["Success@remote.example"]["delivered"], "unknown");
    assert_eq!(status["Failure@remote.example"]["delivered"], "no");
    assert!(solidmailer::delivery::attempt_notice(&app).await.unwrap());
    assert_eq!(captured.lock().unwrap().len(), 2);
    smtp.abort();
    let _ = smtp.await;
    app.pool.close().await;
    fixture.close().await;
}

#[tokio::test]
#[ignore = "requires isolated PostgreSQL; executed by the integration test job"]
async fn temporary_upload_quota_evicts_oldest_grants_and_import_still_enforces_mail_quota() {
    let fixture = Fixture::new().await;
    let admin = fixture.admin().await;
    let mut config = fixture.app.config.clone();
    config.max_message_bytes = 1024;
    let app = App::open(config).await.unwrap();
    let inbox = app.mailbox_named(admin.id, "INBOX").await.unwrap();
    let mut ids = Vec::new();
    for index in 0..5 {
        let mut raw =
            format!("From: admin@example.test\r\nSubject: upload {index}\r\n\r\n").into_bytes();
        raw.resize(1022, b'x');
        raw.extend_from_slice(b"\r\n");
        ids.push(
            app.upload_blob(admin.id, raw, "message/rfc822", "")
                .await
                .unwrap(),
        );
    }
    assert_eq!(
        app.upload_storage_usage(admin.id).await.unwrap(),
        (4096, 4096)
    );
    assert_eq!(app.storage_usage(admin.id).await.unwrap().0, 0);
    assert!(app.download_blob(admin.id, ids[0]).await.is_err());
    for blob in &ids[1..] {
        assert_eq!(
            app.download_blob(admin.id, *blob).await.unwrap().len(),
            1024
        );
    }
    sqlx::query("UPDATE users SET quota_bytes=100 WHERE id=$1")
        .bind(admin.id)
        .execute(&app.pool)
        .await
        .unwrap();
    let failure = app
        .import_blob(admin.id, ids[4], inbox.id, vec![])
        .await
        .unwrap_err();
    assert!(matches!(
        failure.downcast_ref::<solidmailer::core::CoreError>(),
        Some(solidmailer::core::CoreError::Quota)
    ));
    assert!(
        app.messages(admin.id, None, 100, 0)
            .await
            .unwrap()
            .is_empty()
    );
    assert_eq!(app.upload_storage_usage(admin.id).await.unwrap().0, 4096);
    app.pool.close().await;
    fixture.close().await;
}

#[tokio::test]
#[ignore = "requires isolated PostgreSQL and root; executed by the root integration test job"]
async fn root_cli_imports_certificates_as_the_service_data_owner() {
    use std::{
        io::Write,
        os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt, symlink},
    };
    assert!(
        rustix::process::geteuid().is_root(),
        "Run this credential-boundary test as root"
    );
    let fixture = Fixture::new().await;
    fixture.admin().await;
    let directory = fixture._directory.path();
    std::fs::set_permissions(directory, std::fs::Permissions::from_mode(0o711)).unwrap();
    let data = directory.join("service-data");
    std::fs::create_dir(&data).unwrap();
    rustix::fs::chown(
        &data,
        Some(rustix::process::Uid::from_raw(62212)),
        Some(rustix::process::Gid::from_raw(62212)),
    )
    .unwrap();
    std::fs::set_permissions(&data, std::fs::Permissions::from_mode(0o700)).unwrap();
    let config = directory.join("root-private-config.toml");
    let mut configuration = fixture.app.config.clone();
    configuration.data_dir = data.clone();
    let mut file = std::fs::OpenOptions::new()
        .create_new(true)
        .write(true)
        .mode(0o600)
        .open(&config)
        .unwrap();
    file.write_all(toml::to_string(&configuration).unwrap().as_bytes())
        .unwrap();
    drop(file);
    let rcgen::CertifiedKey { cert, signing_key } =
        rcgen::generate_simple_self_signed(vec!["mail.example.test".into()]).unwrap();
    let certificate = directory.join("certificate.pem");
    let key = directory.join("root-private-key.pem");
    std::fs::write(&certificate, cert.pem()).unwrap();
    let mut file = std::fs::OpenOptions::new()
        .create_new(true)
        .write(true)
        .mode(0o600)
        .open(&key)
        .unwrap();
    file.write_all(signing_key.serialize_pem().as_bytes())
        .unwrap();
    drop(file);
    let output = tokio::process::Command::new(env!("CARGO_BIN_EXE_solidmailer"))
        .env_remove("SOLIDMAILER_DATABASE_URL")
        .arg("--config")
        .arg(&config)
        .args(["tls", "import"])
        .arg(&certificate)
        .arg(&key)
        .output()
        .await
        .unwrap();
    assert!(
        output.status.success(),
        "CLI certificate import failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let current = std::fs::canonicalize(data.join("tls/current")).unwrap();
    for path in [
        &current,
        &current.join("certificate.pem"),
        &current.join("private-key.pem"),
    ] {
        assert_eq!(std::fs::metadata(path).unwrap().uid(), 62212);
    }
    {
        use tokio::io::AsyncWriteExt;
        let mut child = tokio::process::Command::new(env!("CARGO_BIN_EXE_solidmailer"))
            .env_remove("SOLIDMAILER_DATABASE_URL")
            .arg("--config")
            .arg(&config)
            .args([
                "management-access",
                "enable",
                "--username",
                "operator",
                "--password-stdin",
            ])
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .kill_on_drop(true)
            .spawn()
            .unwrap();
        child
            .stdin
            .take()
            .unwrap()
            .write_all(b"correct service owner gate password\n")
            .await
            .unwrap();
        let output = child.wait_with_output().await.unwrap();
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        assert!(fixture.app.management_access().await.unwrap().enabled);
        let output = tokio::process::Command::new(env!("CARGO_BIN_EXE_solidmailer"))
            .env_remove("SOLIDMAILER_DATABASE_URL")
            .arg("--config")
            .arg(&config)
            .args(["management-access", "disable"])
            .output()
            .await
            .unwrap();
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        assert!(!fixture.app.management_access().await.unwrap().enabled);
    }
    std::fs::remove_dir_all(data.join("tls")).unwrap();
    let protected = directory.join("root-protected");
    std::fs::create_dir(&protected).unwrap();
    std::fs::set_permissions(&protected, std::fs::Permissions::from_mode(0o700)).unwrap();
    symlink(&protected, data.join("tls")).unwrap();
    let output = tokio::process::Command::new(env!("CARGO_BIN_EXE_solidmailer"))
        .env_remove("SOLIDMAILER_DATABASE_URL")
        .arg("--config")
        .arg(&config)
        .args(["tls", "status"])
        .output()
        .await
        .unwrap();
    assert!(!output.status.success());
    assert!(!protected.join("versions").exists());
    assert_eq!(std::fs::metadata(&protected).unwrap().mode() & 0o777, 0o700);
    fixture.close().await;
}
