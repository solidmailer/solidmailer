use super::{Fixture, http_request, message};
use serde_json::{Value, json};
use solidmailer::{
    http::{HttpState, router},
    tls::TlsManager,
    traffic::{Limit, Policy, Search, SendingLimit},
};

#[tokio::test]
#[ignore = "uses an isolated PostgreSQL server"]
async fn concurrent_sends_share_utc_budgets_and_track_only_committed_mail() {
    let f = Fixture::new().await;
    let a = f.admin().await;
    let op = f.operator().await;
    let b = f
        .app
        .create_user(
            &op,
            "two@example.test",
            "Two",
            "second mailbox test password".into(),
            "user",
            5_000_000,
        )
        .await
        .unwrap();
    let limit = |target: &str, hourly, daily| Limit {
        target: target.into(),
        hourly,
        daily,
    };
    assert!(
        f.app
            .set_send_limit(&a, limit("example.test", 1, 2))
            .await
            .is_err()
    );
    f.app
        .set_send_limit(&op, limit(&a.email, 1, 1))
        .await
        .unwrap();
    f.app
        .set_send_limit(&op, limit("example.test", 1, 2))
        .await
        .unwrap();
    let recipients = vec!["external@outside.test".into()];
    let (first, second) = tokio::join!(
        f.app
            .deliver(&a.email, &recipients, message(&a.email), Some(&a)),
        f.app
            .deliver(&b.email, &recipients, message(&b.email), Some(&b))
    );
    let (jobs, failed) = match (first, second) {
        (Ok(ok), Err(e)) | (Err(e), Ok(ok)) => (ok, e),
        _ => panic!("only one sender should fit"),
    };
    assert!(failed.is::<SendingLimit>());
    let events = f.app.track_mail(&op, Search::default()).await.unwrap();
    assert_eq!(events.len(), 1);
    assert_eq!(events[0]["job"], json!(jobs[0]));
    assert_eq!(events[0]["status"], "queued");
    let mid = events[0]["message_ref"].as_str().unwrap();
    assert!(mid.contains("@example.test"));
    let matched = f
        .app
        .track_mail(
            &op,
            Search {
                message_id: format!("<{mid}>"),
                recipient: "EXTERNAL".into(),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    assert_eq!(matched.len(), 1);
    let limits = f.app.traffic_settings(&op).await.unwrap();
    assert_eq!(limits["limits"][1]["day_used"], 1);
    assert_eq!(
        limits["limits"][0]["day_used"],
        if events[0]["sender"] == a.email { 1 } else { 0 }
    );
    sqlx::query("UPDATE queue SET lease_token=gen_random_uuid(),attempts=1 WHERE id=$1")
        .bind(jobs[0])
        .execute(&f.app.pool)
        .await
        .unwrap();
    sqlx::query("UPDATE queue SET lease_token=NULL,last_error='delay' WHERE id=$1")
        .bind(jobs[0])
        .execute(&f.app.pool)
        .await
        .unwrap();
    let stats = f.app.mail_stats(&op).await.unwrap();
    assert_eq!(stats["hours"].as_array().unwrap().len(), 24);
    assert_eq!(stats["destinations"][0]["deferred"], 1);
    assert_eq!(stats["queue"]["pending"], 1);
    sqlx::query("UPDATE send_limits SET hour_start=now()-interval '2 hours'")
        .execute(&f.app.pool)
        .await
        .unwrap();
    f.app
        .deliver(
            &b.email,
            std::slice::from_ref(&a.email),
            message(&b.email),
            Some(&b),
        )
        .await
        .unwrap();
    f.app
        .set_send_limit(&op, limit("example.test", 10, 2))
        .await
        .unwrap();
    assert!(
        f.app
            .deliver(&b.email, &recipients, message(&b.email), Some(&b))
            .await
            .unwrap_err()
            .is::<SendingLimit>()
    );
    f.app
        .set_send_limit(&op, limit("example.test", 0, 0))
        .await
        .unwrap();
    f.app
        .deliver(
            "sender@outside.test",
            std::slice::from_ref(&a.email),
            message("sender@outside.test"),
            None,
        )
        .await
        .unwrap();
    let incoming = f
        .app
        .track_mail(
            &op,
            Search {
                sender: "sender@".into(),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    assert_eq!(incoming[0]["direction"], "incoming");
    assert!(f.app.track_mail(&a, Search::default()).await.is_err());
    let admin = f.console_token().await;
    let route = router(HttpState {
        app: f.app.clone(),
        tls: TlsManager::open(&f.app.config).await.unwrap(),
    });
    for path in [
        "/api/admin/traffic",
        "/api/admin/traffic/stats",
        "/api/admin/tracking?recipient=external&start=2020-01-01T00%3A00%3A00Z",
        "/api/admin/audit?query=sending.limit",
    ] {
        let (status, _, data) =
            http_request(&route, "GET", path, Some(&admin), None, Value::Null, true).await;
        assert_eq!(status, 200, "{path} {data}");
        assert!(!data.is_null());
        if path.contains("audit") {
            assert_eq!(data.as_array().unwrap().len(), 4);
        }
        if path.contains("tracking") {
            assert_eq!(data.as_array().unwrap().len(), 2);
        }
    }
    f.close().await;
}

#[tokio::test]
#[ignore = "uses an isolated PostgreSQL server"]
async fn reserve_rolls_back_storage_and_recipient_usage() {
    let f = Fixture::new().await;
    let a = f.admin().await;
    let op = f.operator().await;
    let mut policy: Policy =
        serde_json::from_value(f.app.traffic_settings(&op).await.unwrap()["policy"].clone())
            .unwrap();
    policy.reserve_mib = 1_048_576;
    f.app.update_traffic_policy(&op, policy).await.unwrap();
    f.app
        .set_send_limit(
            &op,
            Limit {
                target: a.email.clone(),
                hourly: 1,
                daily: 1,
            },
        )
        .await
        .unwrap();
    let recipients = vec!["external@outside.test".into()];
    let result = f
        .app
        .deliver(&a.email, &recipients, message(&a.email), Some(&a))
        .await;
    assert!(
        result
            .unwrap_err()
            .is::<solidmailer::storage::DiskReserve>()
    );
    assert_eq!(
        f.app.traffic_settings(&op).await.unwrap()["limits"][0]["day_used"],
        0
    );
    assert!(
        f.app
            .track_mail(&op, Search::default())
            .await
            .unwrap()
            .is_empty()
    );
    policy.reserve_mib = 0;
    f.app.update_traffic_policy(&op, policy).await.unwrap();
    f.app
        .deliver(&a.email, &recipients, message(&a.email), Some(&a))
        .await
        .unwrap();
    assert_eq!(
        f.app.traffic_settings(&op).await.unwrap()["limits"][0]["day_used"],
        1
    );
    f.close().await;
}
