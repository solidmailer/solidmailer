use super::{Fixture, message, screening::inbound};
use axum::{Json, Router, http::HeaderMap, routing::post};
use serde_json::json;
use solidmailer::{delivery, guard::Policy};
use tokio::net::TcpListener;

fn resolver() -> hickory_resolver::TokioResolver {
    hickory_resolver::TokioResolver::builder_tokio()
        .unwrap()
        .build()
        .unwrap()
}

#[tokio::test]
#[ignore = "uses an isolated PostgreSQL server"]
async fn burst_pauses_outbound_only_and_cancellation_survives_resume() {
    let f = Fixture::new().await;
    let u = f.admin().await;
    let op = f.operator().await;
    let app = &f.app;
    assert!(app.guard_status(&u).await.is_err());
    let mut policy: Policy =
        serde_json::from_value(app.guard_status(&op).await.unwrap()["policy"].clone()).unwrap();
    policy.burst = 1;
    app.set_guard_policy(&op, policy).await.unwrap();
    let dest = vec!["peer@example.invalid".into()];
    for _ in 0..2 {
        app.deliver(&u.email, &dest, message(&u.email), Some(&u))
            .await
            .unwrap();
    }
    let paused = &app.guard_status(&op).await.unwrap()["paused"][0];
    assert_eq!(paused["pending"], 2);
    assert_eq!(paused["burst"], 2);
    let rows = app.queue_page(&op, "review", 0).await.unwrap();
    assert_eq!(rows.len(), 2);
    assert_eq!(rows[0]["review"], "paused");
    assert!(
        app.deliver(&u.email, &dest, message(&u.email), Some(&u))
            .await
            .is_err()
    );
    assert!(inbound(&f, "still receiving").await.starts_with("250"));
    assert!(!delivery::attempt(app, &resolver()).await.unwrap());
    assert!(app.resolve_guard(&u, u.id, true).await.is_err());
    app.resolve_guard(&op, u.id, true).await.unwrap();
    assert!(app.resolve_guard(&op, u.id, false).await.is_err());
    for _ in 0..2 {
        assert!(delivery::attempt(app, &resolver()).await.unwrap());
    }
    assert_eq!(
        sqlx::query_scalar::<_, i64>(
            "SELECT count(*) FROM queue WHERE status='failed' AND last_error LIKE 'Cancelled%'"
        )
        .fetch_one(&app.pool)
        .await
        .unwrap(),
        2
    );
    app.deliver(&u.email, &dest, message(&u.email), Some(&u))
        .await
        .unwrap();
    f.close().await;
}

#[tokio::test]
#[ignore = "uses an isolated PostgreSQL server and a loopback scanner"]
async fn local_rspamd_checks_authenticated_sends_and_holds_before_relay() {
    let f = Fixture::new().await;
    let u = f.admin().await;
    let op = f.operator().await;
    let app = &f.app;
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mut policy = app.spam_settings(&op).await.unwrap();
    policy.rspamd = true;
    policy.rspamd_port = l.local_addr().unwrap().port() as i32;
    app.set_spam_settings(&op, policy).await.unwrap();
    let server = tokio::spawn(async move {
        axum::serve(
            l,
            Router::new().route(
                "/checkv2",
                post(|headers: HeaderMap| async move {
                    assert_eq!(headers["user"], "admin@example.test");
                    Json(json!({"score":14.0,"action":"no action","symbols":{}}))
                }),
            ),
        )
        .await
        .unwrap();
    });
    let dest = vec!["peer@example.invalid".into()];
    app.deliver(&u.email, &dest, message(&u.email), Some(&u))
        .await
        .unwrap();
    assert!(delivery::attempt(app, &resolver()).await.unwrap());
    assert_eq!(
        app.guard_status(&op).await.unwrap()["paused"][0]["flagged"],
        1
    );
    app.resolve_guard(&op, u.id, false).await.unwrap();
    assert_eq!(
        sqlx::query_scalar::<_, String>("SELECT outbound_review FROM queue")
            .fetch_one(&app.pool)
            .await
            .unwrap(),
        "approved"
    );
    server.abort();
    f.close().await;
}

#[tokio::test]
#[ignore = "uses an isolated PostgreSQL server"]
async fn junk_moves_learn_once_and_trash_does_not_vote_safe() {
    let f = Fixture::new().await;
    let u = f.admin().await;
    let op = f.operator().await;
    let app = &f.app;
    assert!(inbound(&f, "first offer").await.starts_with("250"));
    let inbox = app.mailbox_named(u.id, "INBOX").await.unwrap().id;
    let junk = app.mailbox_named(u.id, "Junk").await.unwrap().id;
    let trash = app.mailbox_named(u.id, "Trash").await.unwrap().id;
    let first = app.messages(u.id, Some(inbox), 1, 0).await.unwrap()[0].id;
    assert_eq!(app.explain_filing(&u, first).await.unwrap()["junk"], false);
    assert!(app.explain_filing(&op, first).await.unwrap().is_null());
    app.copy_or_move(u.id, inbox, junk, &[first], true)
        .await
        .unwrap();
    assert_eq!(app.learning_stats(&op).await.unwrap()[0]["spam"], 1);
    assert!(inbound(&f, "second offer").await.starts_with("250"));
    let messages = app.messages(u.id, Some(junk), 10, 0).await.unwrap();
    assert_eq!(messages.len(), 2);
    let next = messages.iter().find(|m| m.id != first).unwrap().id;
    assert_eq!(
        app.explain_filing(&u, next).await.unwrap()["reason"],
        "Previous sender feedback"
    );
    app.copy_or_move(u.id, junk, trash, &[first], true)
        .await
        .unwrap();
    app.copy_or_move(u.id, junk, inbox, &[next], true)
        .await
        .unwrap();
    app.report_spam(&u, next, false).await.unwrap();
    let stats = app.learning_stats(&op).await.unwrap();
    assert_eq!(stats[0]["spam"], 1);
    assert_eq!(stats[0]["safe"], 1);
    assert!(app.reset_learning(&u, u.id).await.is_err());
    app.reset_learning(&op, u.id).await.unwrap();
    assert!(app.learning_stats(&op).await.unwrap().is_empty());
    f.close().await;
}

#[tokio::test]
#[ignore = "uses an isolated PostgreSQL server"]
async fn diagnostics_and_source_controls_enforce_privileges_and_input_bounds() {
    let f = Fixture::new().await;
    let u = f.admin().await;
    let op = f.operator().await;
    let app = &f.app;
    let domain = "example.test";
    assert!(app.diagnostic_history(&u, domain).await.is_err());
    let data = app.diagnostic_history(&op, domain).await.unwrap();
    assert_eq!(data["plan"]["monitor"], false);
    assert_eq!(data["history"], json!([]));
    assert!(app.migration_sources(&u).await.is_err());
    let request = || {
        serde_json::from_value(json!({"kind":"calendar","server":"http://127.0.0.1/","mailbox":u.email,"username":"login","password":"ignored"})).unwrap()
    };
    assert!(app.wizard(&u, request(), true).await.is_err());
    assert!(app.wizard(&op, request(), false).await.is_err());
    assert!(app.migration_sources(&op).await.unwrap().is_empty());
    assert!(
        app.analyze_authentication(&op, [127, 0, 0, 1].into(), "invalid hostname", "", b"")
            .await
            .is_err()
    );
    f.close().await;
}
