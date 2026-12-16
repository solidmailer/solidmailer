use super::Fixture;
use solidmailer::operations::Channels;
#[tokio::test]
#[ignore = "uses an isolated PostgreSQL server"]
async fn monitoring_and_notification_controls() {
    let f = Fixture::new().await;
    let u = f.admin().await;
    let a = f.operator().await;
    let app = &f.app;
    assert!(app.monitor(&u).await.is_err());
    let m = app.monitor(&a).await.unwrap();
    for field in ["database", "disk", "memory"] {
        assert!(m[field].as_u64().unwrap() > 0);
    }
    assert!(app.maintain_database(&u).await.is_err());
    app.maintain_database(&a).await.unwrap();
    assert!(app.test_delivery(&a, "admin@example.test").await.is_err());
    app.test_delivery(&a, "remote@outside.test").await.unwrap();
    let mut settings: Channels =
        serde_json::from_value(app.notification_center(&a).await.unwrap()["settings"].clone())
            .unwrap();
    settings.email = false;
    app.set_channels(&a, settings).await.unwrap();
    app.test_alert(&a).await.unwrap();
    let center = app.notification_center(&a).await.unwrap();
    assert!(center["items"][0]["seen_at"].is_null());
    app.mark_notifications(&a).await.unwrap();
    assert!(app.notification_center(&a).await.unwrap()["items"][0]["seen_at"].is_string());
    f.close().await;
}

#[tokio::test]
#[ignore = "uses an isolated PostgreSQL server"]
async fn queue_watchdog_skips_recovery_holds_and_reports_outages_once() {
    let f = Fixture::new().await;
    let u = f.admin().await;
    let a = f.operator().await;
    let app = &f.app;
    let m = app.monitor(&a).await.unwrap();
    assert_eq!(m["storage_warning_percent"], 90);
    assert!(
        m["volumes"]
            .as_array()
            .unwrap()
            .iter()
            .any(|row| row["available"] == true && row["total"].as_u64().unwrap() > 0)
    );
    app.deliver(
        &u.email,
        &["a@remote.test".into()],
        super::message(&u.email),
        Some(&u),
    )
    .await
    .unwrap();
    sqlx::query("UPDATE queue SET created_at=now()-interval '2 hours',next_attempt=now()-interval '30 minutes',recovery_hold=true").execute(&app.pool).await.unwrap();
    app.server_alerts().await.unwrap();
    let titles = || {
        sqlx::query_scalar::<_, String>(
            "SELECT title FROM notifications WHERE category IN ('delivery','backup') ORDER BY id",
        )
        .fetch_all(&app.pool)
    };
    assert_eq!(titles().await.unwrap(), ["Offsite backup warning"]);
    sqlx::query("UPDATE queue SET recovery_hold=false")
        .execute(&app.pool)
        .await
        .unwrap();
    app.server_alerts().await.unwrap();
    app.server_alerts().await.unwrap();
    assert_eq!(
        titles().await.unwrap(),
        ["Offsite backup warning", "Queue stalled"]
    );
    sqlx::query("INSERT INTO delivery_turns VALUES ('other.test',now())")
        .execute(&app.pool)
        .await
        .unwrap();
    app.server_alerts().await.unwrap();
    assert_eq!(
        titles().await.unwrap(),
        ["Offsite backup warning", "Queue stalled", "Queue delayed"]
    );
    f.close().await;
}
