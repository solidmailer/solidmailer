use super::Fixture;
use solidmailer::{
    config::Relay,
    hosts::ConsoleHost,
    transport::{DomainPolicy, Transport},
};
#[tokio::test]
#[ignore = "uses an isolated PostgreSQL server"]
async fn publish_sts_and_manage_relay() {
    let f = Fixture::new().await;
    let a = f.admin().await;
    let op = f.operator().await;
    let app = &f.app;
    let policy = || DomainPolicy {
        mode: "testing".into(),
        max_age: 1800,
        reports: true,
    };
    assert!(app.transport_status(&a).await.is_err());
    assert!(app.sts_document("mta-sts.example.test").await.is_err());
    let site = |name: &str| ConsoleHost {
        hostname: name.into(),
        public_https: true,
    };
    app.set_console_host(&op, site("mta-sts.example.test"))
        .await
        .unwrap();
    assert!(
        app.set_domain_policy(&op, "example.test", policy())
            .await
            .is_err()
    );
    app.set_console_host(&op, site("")).await.unwrap();
    app.set_domain_policy(&op, "example.test", policy())
        .await
        .unwrap();
    assert!(
        app.set_console_host(&op, site("mta-sts.example.test"))
            .await
            .is_err()
    );
    let policy = app.sts_document("mta-sts.example.test").await.unwrap();
    assert!(policy.contains("mode: testing\r\nmx: mail.example.test\r\n"));
    let records = app.desired_dns(&op, "example.test").await.unwrap();
    for prefix in ["_mta-sts.", "_smtp._tls."] {
        assert!(
            records
                .iter()
                .any(|r| r.name.starts_with(prefix)
                    && solidmailer::dns::matches(r, &r.content, None))
        );
    }
    let mut t: Transport =
        serde_json::from_value(app.transport_status(&op).await.unwrap()["settings"].clone())
            .unwrap();
    assert!(t.sts);
    assert!(!t.send_reports);
    t.dane = true;
    t.relay = Some(Relay {
        host: "relay.example.test".into(),
        username: Some("relay".into()),
        password: Some("fixture-only-secret".into()),
        implicit_tls: false,
        port: 587,
    });
    app.set_transport(&op, t).await.unwrap();
    let v = app.transport_status(&op).await.unwrap();
    assert!(!v.to_string().contains("fixture-only-secret"));
    assert_eq!(v["settings"]["relay"]["host"], "relay.example.test");
    let mut t: Transport = serde_json::from_value(v["settings"].clone()).unwrap();
    app.set_transport(&op, t.clone()).await.unwrap();
    t.relay.as_mut().unwrap().host = "other.example.test".into();
    assert!(app.set_transport(&op, t.clone()).await.is_err());
    t.relay = None;
    app.set_transport(&op, t).await.unwrap();
    assert_eq!(
        sqlx::query_scalar::<_, i64>("SELECT count(*) FROM service_secrets WHERE purpose='relay'")
            .fetch_one(&app.pool)
            .await
            .unwrap(),
        0
    );
    f.close().await;
}
