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
