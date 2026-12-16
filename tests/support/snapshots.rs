use super::Fixture;
use solidmailer::snapshots::{Request, Schedule, Storage, unlock};

#[tokio::test]
#[ignore = "uses an isolated PostgreSQL server and pg_dump/pg_restore"]
async fn encrypted_snapshot_recovers_mailbox_once_and_prunes_after_success() {
    let f = Fixture::new().await;
    let u = f.admin().await;
    let a = f.operator().await;
    let app = &f.app;
    let raw=b"From: sender@remote.test\r\nTo: admin@example.test\r\nSubject: backup test\r\n\r\nContent\r\n".to_vec();
    let inbox = app.mailbox_named(u.id, "INBOX").await.unwrap();
    app.append(u.id, inbox.id, raw.clone(), vec!["\\Seen".to_owned()], None)
        .await
        .unwrap();
    let schedule = Schedule {
        schedule: "off".into(),
        hour_utc: 3,
        retention: 1,
        storage: None,
    };
    app.backup_schedule(&a, schedule).await.unwrap();
    assert!(app.queue_backup(&u, Request::Create).await.is_err());
    let id = app.queue_backup(&a, Request::Create).await.unwrap();
    assert!(app.queue_backup(&a, Request::Create).await.is_err());
    app.run_backup_jobs().await.unwrap();
    let status = app.backup_status(&a).await.unwrap();
    assert_eq!(status["jobs"][0]["status"], "complete");
    let path = app.config.data_dir.join(format!("backups/{id}.smbak"));
    let key = app.config.data_dir.join("backup-recovery.key");
    let dest = app.config.data_dir.join("plain.tar.gz");
    unlock(&path, &key, &dest).unwrap();
    assert!(!std::fs::read(&path).unwrap().starts_with(&[31, 139]));
    assert!(std::fs::read(&dest).unwrap().starts_with(&[31, 139]));
    app.queue_backup(&a, Request::Verify { snapshot: id })
        .await
        .unwrap();
    app.run_backup_jobs().await.unwrap();
    for _ in 0..2 {
        app.queue_backup(
            &a,
            Request::Restore {
                snapshot: id,
                mailbox: u.email.clone(),
            },
        )
        .await
        .unwrap();
        app.run_backup_jobs().await.unwrap();
        assert_eq!(app.messages(u.id, None, 10, 0).await.unwrap().len(), 2);
    }
    let folder = format!("Restored-{}/INBOX", &id.simple().to_string()[..8]);
    let restored = app.mailbox_named(u.id, &folder).await.unwrap();
    let msg = app
        .messages(u.id, Some(restored.id), 1, 0)
        .await
        .unwrap()
        .remove(0);
    assert_eq!(app.raw_message(u.id, msg.id).await.unwrap(), raw);
    app.queue_backup(&a, Request::Create).await.unwrap();
    app.run_backup_jobs().await.unwrap();
    assert!(!path.exists());
    // Simulate unavailable remote credentials before any network access.
    let latest = app.backup_status(&a).await.unwrap()["jobs"][0]["id"]
        .as_str()
        .unwrap()
        .to_owned();
    app.backup_schedule(
        &a,
        Schedule {
            schedule: "off".into(),
            hour_utc: 3,
            retention: 1,
            storage: Some(Storage {
                endpoint: "https://objects.example.test".into(),
                region: "auto".into(),
                bucket: "fixture".into(),
                access_key: "test".into(),
                secret: "fixture-secret".into(),
            }),
        },
    )
    .await
    .unwrap();
    assert_eq!(
        app.backup_status(&a).await.unwrap()["health"]["offsite"],
        "missing"
    );
    // Simulate the recorded result of a verified off-site upload, without
    // contacting a bucket. The freshness window is independent of local pruning.
    use sha2::{Digest, Sha256};
    let bucket = hex::encode(Sha256::digest(b"https://objects.example.test:fixture"));
    sqlx::query("UPDATE snapshot_jobs SET remote=$1 WHERE id=$2")
        .bind(bucket)
        .bind(uuid::Uuid::parse_str(&latest).unwrap())
        .execute(&app.pool)
        .await
        .unwrap();
    assert_eq!(
        app.backup_status(&a).await.unwrap()["health"]["offsite"],
        "verified"
    );
    sqlx::query(
        "UPDATE snapshot_jobs SET created_at=now()-interval '40 hours' WHERE remote IS NOT NULL",
    )
    .execute(&app.pool)
    .await
    .unwrap();
    assert_eq!(
        app.backup_status(&a).await.unwrap()["health"]["offsite"],
        "stale"
    );
    sqlx::query("DELETE FROM service_secrets WHERE purpose='s3'")
        .execute(&app.pool)
        .await
        .unwrap();
    let next = app.queue_backup(&a, Request::Create).await.unwrap();
    assert!(app.run_backup_jobs().await.is_err());
    assert!(
        !app.config
            .data_dir
            .join(format!("backups/{latest}.smbak"))
            .exists()
    );
    assert!(
        app.config
            .data_dir
            .join(format!("backups/{next}.smbak"))
            .is_file()
    );
    assert_eq!(
        app.backup_status(&a).await.unwrap()["jobs"][0]["status"],
        "failed"
    );
    f.close().await;
}

#[tokio::test]
#[ignore = "uses an isolated PostgreSQL server and pg_dump/pg_restore"]
async fn full_restore_checks_an_empty_target_and_holds_pending_mail() {
    use solidmailer::{core::App, snapshots::restore_server, tls::TlsManager};
    let f = Fixture::new().await;
    let u = f.admin().await;
    let a = f.operator().await;
    let app = &f.app;
    let initial = app.backup_status(&a).await.unwrap();
    assert_eq!(initial["settings"]["schedule"], "daily");
    assert_eq!(initial["settings"]["retention"], 7);
    assert_eq!(initial["health"]["offsite"], "disabled");
    TlsManager::open(&app.config).await.unwrap();
    let mail = super::message(&u.email);
    let queued = app
        .deliver(
            &u.email,
            &[u.email.clone(), "test@remote.test".into()],
            mail,
            Some(&u),
        )
        .await
        .unwrap();
    let id = app.queue_backup(&a, Request::Create).await.unwrap();
    app.run_backup_jobs().await.unwrap();
    let source = app.config.data_dir.join(format!("backups/{id}.smbak"));
    let key = app.config.data_dir.join("backup-recovery.key");
    let empty = tempfile::tempdir().unwrap();
    let mut config = app.config.clone();
    config.data_dir = empty.path().to_owned();
    let database = format!("sm_restore_{}", uuid::Uuid::new_v4().simple());
    sqlx::query(sqlx::AssertSqlSafe(format!("CREATE DATABASE {database}")))
        .execute(&f.maintenance)
        .await
        .unwrap();
    let mut url = url::Url::parse(&config.database_url).unwrap();
    url.set_path(&format!("/{database}"));
    config.database_url = url.to_string();
    // A library call in this process would reuse the source App's TLS
    // provider. Exercise the installed CLI's cold start with a real pair.
    let destination = app.config.data_dir.join("restore-destination.toml");
    std::fs::write(&destination, toml::to_string(&config).unwrap()).unwrap();
    let dry_run = tokio::process::Command::new(env!("CARGO_BIN_EXE_solidmailer"))
        .env_remove("SOLIDMAILER_DATABASE_URL")
        .arg("--config")
        .arg(destination)
        .arg("restore")
        .arg(&source)
        .arg("--key")
        .arg(&key)
        .output()
        .await
        .unwrap();
    assert!(
        dry_run.status.success(),
        "{}",
        String::from_utf8_lossy(&dry_run.stderr)
    );
    assert!(String::from_utf8_lossy(&dry_run.stdout).contains("--apply"));
    assert_eq!(std::fs::read_dir(empty.path()).unwrap().count(), 0);
    let report = restore_server(&config, &source, Some(&key), true, None)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(report.held_deliveries, 1);
    assert!(
        restore_server(&config, &source, Some(&key), true, None)
            .await
            .is_err()
    );
    let saved: solidmailer::config::Config = toml::from_str(
        &std::fs::read_to_string(empty.path().join("restored-config.toml")).unwrap(),
    )
    .unwrap();
    assert!(saved.database_url == config.database_url);
    assert_eq!(saved.data_dir, empty.path());
    assert!(
        std::fs::read(empty.path().join("backup-recovery.key")).unwrap()
            == std::fs::read(&key).unwrap()
    );
    TlsManager::open(&saved).await.unwrap();
    let restored = App::open(saved).await.unwrap();
    assert!(
        sqlx::query_scalar::<_, bool>("SELECT recovery_hold FROM queue WHERE id=$1")
            .bind(queued[0])
            .fetch_one(&restored.pool)
            .await
            .unwrap()
    );
    assert!(
        !restored
            .messages(u.id, None, 10, 0)
            .await
            .unwrap()
            .is_empty()
    );
    restored.pool.close().await;
    sqlx::query(sqlx::AssertSqlSafe(format!(
        "DROP DATABASE {database} WITH (FORCE)"
    )))
    .execute(&f.maintenance)
    .await
    .unwrap();
    f.close().await;
}
