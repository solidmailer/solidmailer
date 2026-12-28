use super::Fixture;
use axum::{Json, Router, http::HeaderMap, routing::post};
use serde_json::json;
use solidmailer::{net::Wire, protocols::smtp, tls::TlsManager};
use tokio::{
    io::{AsyncBufReadExt, AsyncWriteExt, BufReader},
    net::{TcpListener, TcpStream},
};
use uuid::Uuid;

#[tokio::test]
#[ignore = "uses an isolated PostgreSQL server"]
async fn init_enables_rspamd_at_setup_unless_explicitly_skipped() {
    use solidmailer::config::Config;
    use std::sync::Arc;

    assert!(Config::default().setup_rspamd);
    assert!(Config::default().setup_clamav);
    for enabled in [true, false] {
        let mut f = Fixture::new().await;
        let config_path = f.app.config.data_dir.join("init.toml");
        let mut init = tokio::process::Command::new(env!("CARGO_BIN_EXE_solidmailer"));
        init.arg("--config")
            .arg(&config_path)
            .arg("init")
            .env("SOLIDMAILER_DATABASE_URL", &f.app.config.database_url);
        if !enabled {
            init.arg("--without-rspamd").arg("--without-clamav");
        }
        assert!(init.status().await.unwrap().success());
        let config = Config::load(&config_path).unwrap();
        assert_eq!(config.setup_rspamd, enabled);
        assert_eq!(config.setup_clamav, enabled);
        Arc::get_mut(&mut f.app).unwrap().config.setup_clamav = config.setup_clamav;
        Arc::get_mut(&mut f.app).unwrap().config.setup_rspamd = config.setup_rspamd;
        f.admin().await;
        let policy = f.app.spam_settings(&f.operator().await).await.unwrap();
        assert_eq!(policy.rspamd, enabled);
        assert_eq!(policy.antivirus, enabled);
        let status = f.app.antivirus_status(&f.operator().await).await.unwrap();
        for key in ["inbound", "outbound", "internal", "webdav"] {
            assert_eq!(status["policy"][key], enabled);
        }
        f.close().await;
    }
}

pub(super) async fn inbound(f: &Fixture, subject: &str) -> String {
    inbound_to(f, subject, &["admin@example.test"]).await
}

async fn inbound_to(f: &Fixture, subject: &str, recipients: &[&str]) -> String {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mut stream = BufReader::new(TcpStream::connect(l.local_addr().unwrap()).await.unwrap());
    let app = f.app.clone();
    let tls = TlsManager::open(&app.config).await.unwrap();
    let (conn, peer) = l.accept().await.unwrap();
    let server = tokio::spawn(smtp::connection(app, tls, Wire::plain(conn, peer), false));
    let rcpts = recipients
        .iter()
        .map(|email| format!("RCPT TO:<{email}>\r\n"))
        .collect::<String>();
    stream.write_all(format!("HELO remote.test\r\nMAIL FROM:<user@remote.test>\r\n{rcpts}DATA\r\nFrom: user@remote.test\r\nTo: admin@example.test\r\nSubject: {subject}\r\nAuthentication-Results: other; spf=pass\r\nX-solidMailer-Score: -99\r\n\r\nhello\r\n.\r\nQUIT\r\n").as_bytes()).await.unwrap();
    let mut line = String::new();
    for code in ["220", "250", "250"]
        .into_iter()
        .chain(recipients.iter().map(|_| "250"))
        .chain(["354", ""])
    {
        line.clear();
        stream.read_line(&mut line).await.unwrap();
        assert!(line.starts_with(code), "{line}");
    }
    server.await.unwrap().unwrap();
    line
}

#[tokio::test]
#[ignore = "uses an isolated PostgreSQL server"]
async fn smtp_scans_before_routing_and_reviews_quarantine_once() {
    let f = Fixture::new().await;
    let a = f.admin().await;
    let op = f.operator().await;
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mut policy = f.app.spam_settings(&op).await.unwrap();
    policy.rspamd = true;
    policy.rspamd_port = l.local_addr().unwrap().port() as i32;
    assert!(f.app.set_spam_settings(&a, policy.clone()).await.is_err());
    f.app.set_spam_settings(&op, policy.clone()).await.unwrap();
    let server = tokio::spawn(async move {
        axum::serve(
            l,
            Router::new().route(
                "/checkv2",
                post(|headers: HeaderMap, body: String| async move {
                    assert_eq!(headers["rcpt"], "admin@example.test");
                    assert_eq!(headers["from"], "user@remote.test");
                    assert!(body.starts_with("From:"));
                    let (score, action) = if body.contains("Subject: hold") {
                        (13, "no action")
                    } else if body.contains("Subject: reject") {
                        (4, "reject")
                    } else if body.contains("Subject: retry") {
                        (0, "soft reject")
                    } else if body.contains("Subject: file") {
                        (8, "no action")
                    } else {
                        (1, "no action")
                    };
                    Json(json!({"score":score,"action":action}))
                }),
            ),
        )
        .await
        .unwrap();
    });
    for (subject, code) in [
        ("retry", "451"),
        ("reject", "550"),
        ("hold ticket-99", "250"),
        ("hold another-99", "250"),
        ("file", "250"),
    ] {
        let result = inbound(&f, subject).await;
        assert!(result.starts_with(code), "{subject} {result}");
    }
    let folders = |role: &'static str| {
        sqlx::query_scalar::<_,i64>("SELECT count(*) FROM mailbox_messages m JOIN mailboxes b ON m.mailbox_id=b.id WHERE b.role=$1 AND b.owner_id=$2").bind(role).bind(a.id).fetch_one(&f.app.pool)
    };
    assert_eq!(folders("junk").await.unwrap(), 1);
    assert_eq!(folders("inbox").await.unwrap(), 0);
    assert!(f.app.quarantine(&a, "").await.is_err());
    let held = f.app.quarantine(&op, "remote.test").await.unwrap();
    assert_eq!(held.len(), 2);
    let id = |i: usize| Uuid::parse_str(held[i]["id"].as_str().unwrap()).unwrap();
    assert!(f.app.review_spam(&a, id(0), true).await.is_err());
    f.app.review_spam(&op, id(0), true).await.unwrap();
    assert!(f.app.review_spam(&op, id(0), true).await.is_err());
    f.app.review_spam(&op, id(1), false).await.unwrap();
    assert_eq!(folders("inbox").await.unwrap(), 1);
    let inbox = f.app.mailbox_named(a.id, "INBOX").await.unwrap();
    let msg = f
        .app
        .messages(a.id, Some(inbox.id), 1, 0)
        .await
        .unwrap()
        .remove(0);
    let raw = f.app.raw_message(a.id, msg.id).await.unwrap();
    let parsed = solidmailer::mail::parsed(&raw).unwrap();
    // The subject and the generated Received ID can legitimately contain "-99".
    for (name, expected) in [
        ("Authentication-Results", "mail.example.test; none"),
        ("X-solidMailer-Score", "13.00"),
    ] {
        let values: Vec<_> = parsed
            .headers()
            .all(name)
            .map(|header| header.raw_value().trim_ascii())
            .collect();
        assert_eq!(values, [expected.as_bytes()], "{name}");
    }
    f.app.report_spam(&a, msg.id, true).await.unwrap();
    assert_eq!(f.app.spam_reports(&op).await.unwrap()[0]["spam"], 1);
    assert!(inbound(&f, "next").await.starts_with("250"));
    assert_eq!(folders("junk").await.unwrap(), 2);
    server.abort();
    let _ = server.await;
    assert!(inbound(&f, "offline").await.starts_with("451"));
    policy.defer_on_error = false;
    f.app.set_spam_settings(&op, policy.clone()).await.unwrap();
    assert!(inbound(&f, "offline").await.starts_with("250"));
    policy.block_list.push("remote.test".into());
    f.app.set_spam_settings(&op, policy).await.unwrap();
    assert!(inbound(&f, "blocked").await.starts_with("550"));
    f.close().await;
}

#[tokio::test]
#[ignore = "uses an isolated PostgreSQL server"]
async fn rotation_and_aggregate_report() {
    let f = Fixture::new().await;
    let a = f.admin().await;
    let op = f.operator().await;
    let domain = "example.test";
    assert!(f.app.rotate_dkim(&a, domain, "stage").await.is_err());
    let v = f.app.rotate_dkim(&op, domain, "stage").await.unwrap();
    assert_eq!(v["rotation"]["active"], "sm1");
    assert_ne!(v["rotation"]["selector"], "sm1");
    assert!(v["rotation"]["private_key"].is_null());
    let dns = f.app.desired_dns(&op, domain).await.unwrap();
    assert_eq!(
        dns.iter()
            .filter(|r| r.name.contains("._domainkey."))
            .count(),
        2
    );
    assert!(f.app.rotate_dkim(&op, domain, "stage").await.is_err());
    f.app.rotate_dkim(&op, domain, "cancel").await.unwrap();
    let raw=b"<feedback><policy_published><domain>example.test</domain></policy_published><report_metadata><org_name>test</org_name><report_id>a</report_id><date_range><begin>1734000000</begin><end>1734086399</end></date_range></report_metadata><record><row><source_ip>192.0.2.1</source_ip><count>7</count><policy_evaluated><dkim>fail</dkim><spf>pass</spf></policy_evaluated></row></record></feedback>";
    use std::io::Write;
    let mut gzip = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
    gzip.write_all(raw).unwrap();
    f.app
        .import_aggregate(&op, domain, &gzip.finish().unwrap())
        .await
        .unwrap();
    f.app.import_aggregate(&op, domain, raw).await.unwrap();
    assert!(
        f.app
            .import_aggregate(&op, "other.test", raw)
            .await
            .is_err()
    );
    let v = f.app.reputation(&op, domain).await.unwrap();
    assert_eq!(v["reports"].as_array().unwrap().len(), 1);
    assert_eq!(v["reports"][0]["passed"], 7);
    f.close().await;
}

#[tokio::test]
#[ignore = "uses an isolated PostgreSQL server"]
async fn one_junk_verdict_cannot_discard_another_recipients_forward() {
    use solidmailer::{forwarding::Route, screening::Preferences};
    let f = Fixture::new().await;
    let first = f.admin().await;
    let op = f.operator().await;
    let second = f
        .app
        .create_user(
            &op,
            "second@example.test",
            "Second",
            "test password for mail".into(),
            "user",
            10485760,
        )
        .await
        .unwrap();
    let destination = "shared@outside.test";
    for u in [&first, &second] {
        f.app
            .set_forwarder(
                &op,
                Route {
                    address: u.email.clone(),
                    keep_copy: false,
                    standalone: false,
                    destinations: vec![destination.into()],
                },
            )
            .await
            .unwrap();
    }
    // Both destinations have already consented in this fixture.
    sqlx::query("UPDATE forward_targets SET verified=true,challenge=NULL WHERE destination=$1")
        .bind(destination)
        .execute(&f.app.pool)
        .await
        .unwrap();
    f.app
        .set_spam_preferences(
            &first,
            Preferences {
                block_list: vec!["user@remote.test".into()],
                ..Default::default()
            },
        )
        .await
        .unwrap();
    for rcpt in [
        [first.email.as_str(), second.email.as_str()],
        [second.email.as_str(), first.email.as_str()],
    ] {
        assert!(
            inbound_to(&f, "Mixed recipients", &rcpt)
                .await
                .starts_with("250")
        );
    }
    let owners: Vec<Uuid> = sqlx::query_scalar(
        "SELECT owner_id FROM queue WHERE automation='forward' AND recipient=$1",
    )
    .bind(destination)
    .fetch_all(&f.app.pool)
    .await
    .unwrap();
    let junk = f.app.mailbox_named(first.id, "Junk").await.unwrap();
    f.app
        .set_spam_preferences(&first, Preferences::default())
        .await
        .unwrap();
    assert!(
        inbound_to(&f, "Both accepted", &[&first.email, &second.email])
            .await
            .starts_with("250")
    );
    let jobs: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM queue WHERE automation='forward' AND recipient=$1",
    )
    .bind(destination)
    .fetch_one(&f.app.pool)
    .await
    .unwrap();
    f.close().await;
    assert_eq!(junk.total, 2);
    assert_eq!(owners, vec![second.id, second.id]);
    assert_eq!(jobs, 3);
}

#[tokio::test]
#[ignore = "uses an isolated PostgreSQL server"]
async fn mixed_recipient_policies_keep_hold_release_and_forwards_separate() {
    let f = Fixture::new().await;
    let a = f.admin().await;
    let op = f.operator().await;
    let other = f
        .app
        .create_user(
            &op,
            "other@example.test",
            "Other",
            "long recipient password".into(),
            "user",
            10485760,
        )
        .await
        .unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mut s = f.app.spam_settings(&op).await.unwrap();
    s.rspamd = true;
    s.rspamd_port = listener.local_addr().unwrap().port() as i32;
    f.app.set_spam_settings(&op, s.clone()).await.unwrap();
    let worker = tokio::spawn(async move {
        axum::serve(
            listener,
            Router::new().route(
                "/checkv2",
                post(|| async { Json(json!({"score":16,"action":"no action"})) }),
            ),
        )
        .await
        .unwrap()
    });
    // One mailbox rejects, the domain accepts. No bounce or duplicate copy.
    sqlx::query("INSERT INTO protection_rules (domain,rules) VALUES('example.test',$1)")
        .bind(json!({"scores":[18,19,25]}))
        .execute(&f.app.pool)
        .await
        .unwrap();
    sqlx::query("INSERT INTO protection_rules (owner_id,rules) VALUES($1,$2)")
        .bind(a.id)
        .bind(json!({"scores":[4,8,15]}))
        .execute(&f.app.pool)
        .await
        .unwrap();
    let mixed = [a.email.as_str(), other.email.as_str()];
    assert!(inbound_to(&f, "mixed", &mixed).await.starts_with("250"));
    assert_eq!(f.app.mailbox_named(a.id, "INBOX").await.unwrap().total, 0);
    assert_eq!(
        f.app.mailbox_named(other.id, "INBOX").await.unwrap().total,
        1
    );
    let held = f.app.quarantine(&op, "mixed").await.unwrap();
    assert_eq!(held.len(), 1);
    assert_eq!(held[0]["recipients"], json!([a.email]));
    let id = Uuid::parse_str(held[0]["id"].as_str().unwrap()).unwrap();
    f.app.review_spam(&op, id, true).await.unwrap();
    assert_eq!(f.app.mailbox_named(a.id, "INBOX").await.unwrap().total, 1);
    assert_eq!(
        f.app.mailbox_named(other.id, "INBOX").await.unwrap().total,
        1
    );
    assert!(inbound(&f, "single").await.starts_with("550"));
    assert!(f.app.quarantine(&op, "").await.unwrap().is_empty());
    s.lock_scores = true;
    f.app.set_spam_settings(&op, s).await.unwrap();
    assert!(inbound_to(&f, "locked", &mixed).await.starts_with("250"));
    assert_eq!(
        f.app.quarantine(&op, "locked").await.unwrap()[0]["recipients"]
            .as_array()
            .unwrap()
            .len(),
        2
    );
    assert_eq!(
        f.app.mailbox_named(other.id, "INBOX").await.unwrap().total,
        1
    );
    worker.abort();
    f.close().await;
}
