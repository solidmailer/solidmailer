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
