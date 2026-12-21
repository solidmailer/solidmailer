use super::*;
use crate::{config::Config, model::Setup};
use sqlx::postgres::PgPoolOptions;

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

#[tokio::test]
#[ignore = "uses an isolated PostgreSQL server and in-memory protocol fixtures"]
async fn imap_and_dav_resume_verify_and_protect_local_changes() -> Result<()> {
    let url = std::env::var("SOLIDMAILER_TEST_DATABASE_URL")?;
    let admin = PgPoolOptions::new()
        .max_connections(2)
        .connect(&url)
        .await?;
    let name = format!("sm_test_{}", Uuid::new_v4().simple());
    sqlx::query(sqlx::AssertSqlSafe(format!("CREATE DATABASE {name}")))
        .execute(&admin)
        .await?;
    let mut url = url::Url::parse(&url)?;
    url.set_path(&format!("/{name}"));
    let dir = tempfile::tempdir()?;
    let app = App::open(Config {
        database_url: url.to_string(),
        data_dir: dir.path().to_path_buf(),
        setup_rspamd: false,
        setup_clamav: false,
        ..Default::default()
    })
    .await?;
    let result = exercise(&app).await;
    app.pool.close().await;
    sqlx::query(sqlx::AssertSqlSafe(format!(
        "DROP DATABASE {name} WITH (FORCE)"
    )))
    .execute(&admin)
    .await?;
    result
}
async fn exercise(app: &App) -> Result<()> {
    let secret = std::fs::read_to_string(app.config.data_dir.join("bootstrap-token"))?;
    app.complete_setup(secret.trim(), setup()).await?;
    let actor = &app.first_admin().await?;
    let owner = sqlx::query_scalar("SELECT id FROM users WHERE email='admin@example.test'")
        .fetch_one(&app.pool)
        .await?;
    for (kind, destination) in [
        ("imap", "Family/Travel"),
        ("calendar", "calendars/default"),
        ("contacts", "addressbooks/default"),
    ] {
        let id=sqlx::query_scalar("INSERT INTO migration_sources(owner_id,source_key,kind,destination) VALUES($1,$2,$2,$3) RETURNING id")
            .bind(owner).bind(kind).bind(destination).fetch_one(&app.pool).await?;
        let run = Run {
            app,
            actor,
            id,
            owner,
            destination: destination.into(),
        };
        if kind == "imap" {
            imap::wizard_imap::exercise(&run).await?;
            continue;
        }
        let calendar = kind == "calendar";
        let collection = if calendar {
            r#"<calendar xmlns="urn:ietf:params:xml:ns:caldav"/>"#
        } else {
            r#"<addressbook xmlns="urn:ietf:params:xml:ns:carddav"/>"#
        };
        let xml = format!(
            r#"<multistatus xmlns="DAV:"><response><href>/a/</href><propstat><prop><resourcetype><collection/>{collection}</resourcetype></prop><status>HTTP/1.1 200 OK</status></propstat></response><response><href>/a/item</href><propstat><prop><resourcetype/><getetag>"r1"</getetag></prop><status>HTTP/1.1 200 OK</status></propstat></response></multistatus>"#
        );
        let mut items = remote_dav::parse(
            &remote_dav::collection("https://source.example/a/")?,
            xml.as_bytes(),
            calendar,
        )?;
        let item = &mut items[0];
        let body = if calendar {
            "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//test//EN\r\nBEGIN:VEVENT\r\nUID:test-id\r\nDTSTAMP:20251201T111111Z\r\nDTSTART:20260601T080000Z\r\nSUMMARY:First\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n"
        } else {
            "BEGIN:VCARD\r\nVERSION:4.0\r\nUID:test-id\r\nFN:First\r\nEND:VCARD\r\n"
        };
        for label in ["First", "First", "Second"] {
            item.etag = label.into();
            remote_dav::write(
                &run,
                item,
                body.replace("First", label).into_bytes(),
                calendar,
            )
            .await?;
        }
        let ids:Vec<Uuid>=sqlx::query_scalar("SELECT id FROM dav_nodes WHERE owner_id=$1 AND parent_path=$2 AND resource_uid='test-id'").bind(owner).bind(destination).fetch_all(&app.pool).await?;
        assert_eq!(ids.len(), 1);
        sqlx::query("UPDATE dav_nodes SET etag='local-edit' WHERE id=$1")
            .bind(ids[0])
            .execute(&app.pool)
            .await?;
        assert!(
            remote_dav::write(&run, item, body.as_bytes().to_vec(), calendar)
                .await
                .is_err()
        );
    }
    assert_eq!(
        sqlx::query_scalar::<_, i64>("SELECT count(*) FROM queue")
            .fetch_one(&app.pool)
            .await?,
        0
    );
    // Simulate permanent outcomes without connecting to any recipient.
    let mut tx = app.pool.begin().await?;
    crate::guard::admit(&mut tx, owner, 21).await?;
    for _ in 0..10 {
        crate::guard::outcome(&mut tx, owner, false).await?;
    }
    for _ in 0..10 {
        crate::guard::outcome(&mut tx, owner, true).await?;
    }
    tx.commit().await?;
    assert_eq!(app.guard_status(actor).await?["paused"][0]["rejected"], 10);
    app.guard_notices().await?;
    app.guard_notices().await?;
    assert_eq!(
        sqlx::query_scalar::<_, i64>(
            "SELECT count(*) FROM notifications WHERE title LIKE 'Sending paused for %'"
        )
        .fetch_one(&app.pool)
        .await?,
        1
    );
    app.resolve_guard(actor, owner, false).await?;
    let raw=b"From: sender@remote.test\r\nTo: admin@example.test\r\nSubject: Forward\r\n\r\nlocal only\r\n";
    let msg = mail_auth::AuthenticatedMessage::parse(raw).unwrap();
    let results = mail_auth::AuthenticationResults::new("mail.example.test");
    let arc = mail_auth::ArcOutput::default();
    let recipients = vec!["admin@example.test".into()];
    assert!(
        app.forward_seal(&recipients, &msg, &results, &arc)
            .await?
            .is_empty()
    );
    app.set_forwarder(
        actor,
        crate::forwarding::Route {
            address: recipients[0].clone(),
            keep_copy: true,
            standalone: false,
            destinations: vec!["target@example.invalid".into()],
        },
    )
    .await?;
    assert!(
        app.forward_seal(&recipients, &msg, &results, &arc)
            .await?
            .is_empty()
    );
    sqlx::query("UPDATE forward_targets SET verified=true,challenge=NULL WHERE destination='target@example.invalid'").execute(&app.pool).await?;
    let header = app.forward_seal(&recipients, &msg, &results, &arc).await?;
    for name in [
        "ARC-Seal:",
        "ARC-Message-Signature:",
        "ARC-Authentication-Results:",
    ] {
        assert!(header.contains(name));
    }
    Ok(())
}
