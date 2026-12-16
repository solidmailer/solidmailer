use super::{Fixture, message};
use std::time::Duration;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};

#[tokio::test]
#[ignore = "requires isolated PostgreSQL"]
async fn smtp_acceptance_is_durable_before_the_relay_replies_to_quit() {
    let f = Fixture::new().await;
    let u = f.admin().await;
    let relay = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mut config = f.app.config.clone();
    config.allow_insecure_auth_on_loopback = true;
    config.outbound_relay = Some(solidmailer::config::Relay {
        host: "127.0.0.1".into(),
        port: relay.local_addr().unwrap().port(),
        implicit_tls: false,
        username: None,
        password: None,
    });
    let app = solidmailer::core::App::open(config).await.unwrap();
    let jobs = app
        .deliver(
            &u.email,
            &["reader@remote.test".into()],
            message(&u.email),
            Some(&u),
        )
        .await
        .unwrap();
    let later = app
        .deliver(
            &u.email,
            &["later@remote.test".into()],
            message(&u.email),
            Some(&u),
        )
        .await
        .unwrap();
    sqlx::query("UPDATE queue SET next_attempt=now()-interval '1 minute' WHERE id=$1")
        .bind(jobs[0])
        .execute(&app.pool)
        .await
        .unwrap();
    let shutdown = tokio_util::sync::CancellationToken::new();
    // Request shutdown while the relay is about to confirm DATA. The worker
    // must finish this job, record acceptance before QUIT and leave the next one.
    let server = async {
        loop {
            let (socket, _) = relay.accept().await.unwrap();
            let mut reader = BufReader::new(socket);
            reader
                .get_mut()
                .write_all(b"220 relay ESMTP\r\n")
                .await
                .unwrap();
            let mut data = false;
            let mut line = String::new();
            loop {
                line.clear();
                if reader.read_line(&mut line).await.unwrap_or_default() == 0 {
                    break;
                }
                let response = if data {
                    if line != ".\r\n" {
                        continue;
                    }
                    data = false;
                    shutdown.cancel();
                    "250 accepted\r\n"
                } else {
                    match line.split_whitespace().next().unwrap() {
                        "EHLO" | "MAIL" | "RCPT" => "250 OK\r\n",
                        "DATA" => {
                            data = true;
                            "354 Go ahead\r\n"
                        }
                        "QUIT" => {
                            let status: String =
                                sqlx::query_scalar("SELECT status FROM queue WHERE id=$1")
                                    .bind(jobs[0])
                                    .fetch_one(&app.pool)
                                    .await
                                    .unwrap();
                            let _ = reader.get_mut().write_all(b"221 Bye\r\n").await;
                            return status;
                        }
                        other => panic!("unexpected command {other}"),
                    }
                };
                if reader
                    .get_mut()
                    .write_all(response.as_bytes())
                    .await
                    .is_err()
                {
                    break;
                }
            }
        }
    };
    let (observed, ()) = tokio::time::timeout(Duration::from_secs(20), async {
        tokio::join!(
            server,
            solidmailer::delivery::worker(app.clone(), shutdown.clone())
        )
    })
    .await
    .unwrap();
    let attempts: i32 = sqlx::query_scalar("SELECT attempts FROM queue WHERE id=$1")
        .bind(later[0])
        .fetch_one(&app.pool)
        .await
        .unwrap();
    app.pool.close().await;
    f.close().await;
    assert_eq!(attempts, 0);
    assert_eq!(observed, "delivered");
}

#[tokio::test]
#[ignore = "requires isolated PostgreSQL"]
async fn upgrade_restores_missing_folders_without_reusing_or_moving_mail() {
    let f = Fixture::new().await;
    let u = f.admin().await;
    let app = &f.app;
    let sent = app.mailbox_named(u.id, "Sent").await.unwrap();
    let (msg, _) = app
        .append(u.id, sent.id, message(&u.email), vec![], None)
        .await
        .unwrap();
    sqlx::query("UPDATE mailboxes SET role=NULL WHERE id=$1")
        .bind(sent.id)
        .execute(&app.pool)
        .await
        .unwrap();
    sqlx::query("DELETE FROM mailboxes WHERE owner_id=$1 AND role='junk'")
        .bind(u.id)
        .execute(&app.pool)
        .await
        .unwrap();
    let previous = app.state(u.id).await.unwrap();
    let repair = include_str!("../../migrations/0055_restore_mail_folders.sql");
    sqlx::raw_sql(repair).execute(&app.pool).await.unwrap();
    let after = app.state(u.id).await.unwrap();
    assert!(after > previous);
    let restored = app.mailbox_named(u.id, "Sent (2)").await.unwrap();
    assert_eq!(restored.role.as_deref(), Some("sent"));
    assert_eq!(
        app.mailbox_named(u.id, "Junk")
            .await
            .unwrap()
            .role
            .as_deref(),
        Some("junk")
    );
    assert_eq!(
        app.messages(u.id, Some(sent.id), 1, 0).await.unwrap()[0].id,
        msg
    );
    assert_eq!(restored.total, 0);
    sqlx::raw_sql(repair).execute(&app.pool).await.unwrap();
    assert_eq!(app.state(u.id).await.unwrap(), after);
    app.deliver_with_sent(
        &u.email,
        std::slice::from_ref(&u.email),
        message(&u.email),
        Some(&u),
        true,
    )
    .await
    .unwrap();
    assert_eq!(app.mailbox(u.id, restored.id).await.unwrap().total, 1);
    f.close().await;
}
