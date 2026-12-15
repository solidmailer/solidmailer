use super::{Fixture, http_request};
use serde_json::json;
use solidmailer::{
    http::{HttpState, router},
    jmap::Schedule,
    model,
    tls::TlsManager,
};

#[tokio::test]
#[ignore = "uses an isolated PostgreSQL server"]
async fn delayed_submission_cancels_or_delivers_once() {
    let f = Fixture::new().await;
    let u = f.admin().await;
    let app = &f.app;
    let draft = app
        .mailboxes(u.id)
        .await
        .unwrap()
        .into_iter()
        .find(|m| m.role.as_deref() == Some("drafts"))
        .unwrap();
    let raw = format!(
        "From: {}\r\nTo: {}\r\nBcc: other@outside.test\r\nSubject: delayed\r\n\r\nbody\r\n",
        u.email, u.email
    )
    .into_bytes();
    let (msg, _) = app
        .append(u.id, draft.id, raw, vec!["\\Draft".into()], None)
        .await
        .unwrap();
    let input = || Schedule {
        email_id: msg,
        identity_id: model::identity_id(u.id, &u.email),
        send_at: None,
        delay_seconds: Some(30),
    };
    let task = app.schedule_email(&u, input()).await.unwrap();
    assert!(app.schedule_email(&u, input()).await.is_err());
    assert!(app.retire_draft(&u, msg).await.is_err());
    assert!(!app.deliver_due().await.unwrap());
    app.cancel_email(&u, task["id"].as_str().unwrap().parse().unwrap())
        .await
        .unwrap();
    assert_eq!(app.messages(u.id, None, 10, 0).await.unwrap().len(), 1);
    app.schedule_email(&u, input()).await.unwrap();
    sqlx::query("UPDATE scheduled_mail SET retry_at=now()-interval '1 minute',due=now()-interval '1 minute'").execute(&app.pool).await.unwrap();
    let (a, b) = tokio::join!(app.deliver_due(), app.deliver_due());
    assert!(a.unwrap() || b.unwrap());
    assert!(app.scheduled_emails(&u).await.unwrap().is_empty());
    assert!(app.retire_draft(&u, msg).await.is_err());
    assert_eq!(app.messages(u.id, None, 10, 0).await.unwrap().len(), 2);
    let queue: Vec<Vec<u8>> =
        sqlx::query_scalar("SELECT raw FROM queue q JOIN blobs b ON q.blob_id=b.id")
            .fetch_all(&app.pool)
            .await
            .unwrap();
    assert_eq!(queue.len(), 1);
    assert!(!String::from_utf8_lossy(&queue[0]).contains("Bcc:"));
    let token = app.create_session(u.id).await.unwrap();
    let r = router(HttpState {
        app: app.clone(),
        tls: TlsManager::open(&app.config).await.unwrap(),
    });
    let origin = Some("https://mail.example.test");
    assert_eq!(
        http_request(
            &r,
            "POST",
            "/api/mail/templates",
            Some(&token),
            origin,
            json!({"name":"Thanks","subject":"Re","body":"hello","html":""}),
            true
        )
        .await
        .0,
        204
    );
    assert_eq!(
        http_request(
            &r,
            "GET",
            "/api/mail/templates",
            Some(&token),
            origin,
            json!(null),
            true
        )
        .await
        .2[0]["body"],
        "hello"
    );
    assert_eq!(
        http_request(
            &r,
            "PUT",
            "/api/mail/rules",
            Some(&token),
            origin,
            json!({"vacation":"Hello"}),
            true
        )
        .await
        .0,
        204
    );
    let result = http_request(
        &r,
        "GET",
        "/api/mail/resources?path=files",
        Some(&token),
        origin,
        json!(null),
        true,
    )
    .await;
    assert_eq!(result.0, 200, "{:?}", result.2);
    f.close().await;
}
