use super::Fixture;
use solidmailer::dav::store::Conditions;
use uuid::Uuid;

const EVENT: &str = "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//solidMailer//Test//EN\r\nBEGIN:VEVENT\r\nUID:weekly\r\nDTSTAMP:20261010T100000Z\r\nDTSTART:20261011T120000Z\r\nDTEND:20261011T130000Z\r\nRRULE:FREQ=DAILY;COUNT=4\r\nEXDATE:20261013T120000Z\r\nSUMMARY:Lunch\r\nORGANIZER:mailto:admin@example.test\r\nATTENDEE;RSVP=TRUE:mailto:guest@example.test\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n";
async fn calendar(f: &Fixture, user: Uuid) -> String {
    let bytes: Vec<u8> = sqlx::query_scalar(
        "SELECT content FROM dav_nodes WHERE owner_id=$1 AND resource_uid='weekly'",
    )
    .bind(user)
    .fetch_one(&f.app.pool)
    .await
    .unwrap();
    String::from_utf8(bytes).unwrap()
}
async fn advance(f: &Fixture) {
    let resolver = hickory_resolver::TokioResolver::builder_tokio()
        .unwrap()
        .build()
        .unwrap();
    assert!(
        solidmailer::delivery::attempt(&f.app, &resolver)
            .await
            .unwrap()
    );
    let pending: Vec<(String, Option<String>)> =
        sqlx::query_as("SELECT status,last_error FROM queue WHERE status IN ('pending','local')")
            .fetch_all(&f.app.pool)
            .await
            .unwrap();
    assert!(pending.is_empty(), "{pending:?}");
}

#[tokio::test]
#[ignore = "isolated PostgreSQL and local mail"]
async fn recurring_imip_request_rsvp_dedup_update_cancel_and_availability() {
    let f = Fixture::new().await;
    let u = f.admin().await;
    let v = f
        .app
        .create_user(
            &f.operator().await,
            "guest@example.test",
            "Guest",
            "correct test password".into(),
            "user",
            1024 * 1024,
        )
        .await
        .unwrap();
    let path = "calendars/default/weekly.ics";
    // One occurrence starts an hour later. Both components intentionally
    // have the same SEQUENCE and DTSTAMP.
    let shifted = "BEGIN:VEVENT\r\nUID:weekly\r\nDTSTAMP:20261010T100000Z\r\nRECURRENCE-ID:20261012T120000Z\r\nDTSTART:20261012T130000Z\r\nDURATION:PT1H\r\nSUMMARY:Late lunch\r\nORGANIZER:mailto:admin@example.test\r\nATTENDEE;RSVP=TRUE:mailto:guest@example.test\r\nEND:VEVENT\r\n";
    let series = EVENT.replace("END:VCALENDAR", &format!("{shifted}END:VCALENDAR"));
    for _ in 0..2 {
        f.app
            .dav_put(
                u.id,
                path,
                series.as_bytes().to_vec(),
                "text/calendar",
                &Conditions::default(),
            )
            .await
            .unwrap();
    }
    advance(&f).await;
    let messages = f.app.messages(v.id, None, 10, 0).await.unwrap();
    assert_eq!(messages.len(), 1);
    let id = messages[0].id;
    let raw = f.app.raw_message(v.id, id).await.unwrap();
    let parsed = solidmailer::mail::parsed(&raw).unwrap();
    let part = parsed
        .root()
        .parts()
        .find(|p| p.is_attachment())
        .expect("calendar MIME attachment")
        .id()
        .to_string();
    let info = f.app.meeting(&v, id, &part, None).await.unwrap();
    assert_eq!(info["can_reply"], true);
    for status in ["TENTATIVE", "ACCEPTED", "DECLINED", "ACCEPTED"] {
        for _ in 0..2 {
            f.app.meeting(&v, id, &part, Some(status)).await.unwrap();
        }
        advance(&f).await;
        for user in [u.id, v.id] {
            assert!(
                calendar(&f, user)
                    .await
                    .contains(&format!("PARTSTAT={status}")),
                "{status} missing in {}",
                calendar(&f, user).await
            );
        }
    }
    let start = "2026-10-10T00:00:00Z".parse().unwrap();
    let end = "2026-10-16T00:00:00Z".parse().unwrap();
    assert!(
        f.app
            .availability(u.id, Some(&v.email), start, end)
            .await
            .is_err()
    );
    let result = f.app.availability(v.id, None, start, end).await.unwrap();
    assert_eq!(result["busy"].as_array().unwrap().len(), 3);
    assert_eq!(result["busy"][1][0], "2026-10-12T13:00:00Z");
    assert_eq!(
        calendar(&f, v.id)
            .await
            .matches("PARTSTAT=ACCEPTED")
            .count(),
        2
    );
    // A CalDAV client declines one occurrence without changing the series.
    let declined = shifted
        .replace("12T120000Z", "14T120000Z")
        .replace("12T130000Z", "14T120000Z")
        .replace("RSVP=TRUE", "PARTSTAT=DECLINED");
    let changed = calendar(&f, v.id)
        .await
        .replace("END:VCALENDAR", &format!("{declined}END:VCALENDAR"));
    f.app
        .dav_put(
            v.id,
            &sqlx::query_scalar::<_, String>(
                "SELECT path FROM dav_nodes WHERE owner_id=$1 AND resource_uid='weekly'",
            )
            .bind(v.id)
            .fetch_one(&f.app.pool)
            .await
            .unwrap(),
            changed.into_bytes(),
            "text/calendar",
            &Conditions::default(),
        )
        .await
        .unwrap();
    advance(&f).await;
    let organizer = calendar(&f, u.id).await;
    assert!(organizer.contains("RECURRENCE-ID:20261014T120000Z"));
    assert_eq!(organizer.matches("PARTSTAT=DECLINED").count(), 1);
    let result = f.app.availability(v.id, None, start, end).await.unwrap();
    assert_eq!(result["busy"].as_array().unwrap().len(), 2);
    sqlx::query("UPDATE users SET share_busy=true WHERE id=$1")
        .bind(v.id)
        .execute(&f.app.pool)
        .await
        .unwrap();
    assert_eq!(
        f.app
            .availability(u.id, Some(&v.email), start, end)
            .await
            .unwrap()["busy"],
        result["busy"]
    );
    let update = EVENT
        .replace("Lunch", "New lunch")
        .replace("120000Z", "130000Z")
        .replace("DTEND:20261011T130000Z", "DTEND:20261011T140000Z");
    f.app
        .dav_put(
            u.id,
            path,
            update.into_bytes(),
            "text/calendar",
            &Conditions::default(),
        )
        .await
        .unwrap();
    advance(&f).await;
    assert!(calendar(&f, v.id).await.contains("SUMMARY:New lunch"));
    assert!(!calendar(&f, v.id).await.contains("RECURRENCE-ID"));
    assert_eq!(
        f.app.availability(v.id, None, start, end).await.unwrap()["busy"]
            .as_array()
            .unwrap()
            .len(),
        3
    );
    assert!(
        f.app
            .meeting(&v, id, &part, Some("ACCEPTED"))
            .await
            .is_err()
    );
    f.app
        .dav_delete(u.id, path, &Conditions::default())
        .await
        .unwrap();
    advance(&f).await;
    assert!(calendar(&f, v.id).await.contains("STATUS:CANCELLED"));
    assert_eq!(
        f.app.availability(v.id, None, start, end).await.unwrap()["busy"],
        serde_json::json!([])
    );
    f.close().await;
}

#[tokio::test]
#[ignore = "isolated PostgreSQL, stops before outbound SMTP"]
async fn scheduling_handoff_keeps_the_job_until_remote_delivery() {
    let f = Fixture::new().await;
    let u = f.admin().await;
    let event = EVENT.replace("guest@example.test", "remote@outside.test");
    f.app
        .dav_put(
            u.id,
            "calendars/default/invite.ics",
            event.into_bytes(),
            "text/calendar",
            &Conditions::default(),
        )
        .await
        .unwrap();
    let job: Uuid = sqlx::query_scalar("SELECT id FROM queue WHERE status='local'")
        .fetch_one(&f.app.pool)
        .await
        .unwrap();
    let resolver = hickory_resolver::TokioResolver::builder_tokio()
        .unwrap()
        .build()
        .unwrap();
    assert!(
        solidmailer::delivery::attempt(&f.app, &resolver)
            .await
            .unwrap()
    );
    let active:Vec<Uuid>=sqlx::query_scalar("SELECT id FROM queue WHERE status='pending' AND blob_id IS NOT NULL AND recovery_blob IS NULL AND attempts=0").fetch_all(&f.app.pool).await.unwrap();
    assert_eq!(active, vec![job]);
    assert!(
        !sqlx::query_scalar::<_, bool>(
            "SELECT EXISTS(SELECT FROM mail_events WHERE job=$1 AND status='delivered')"
        )
        .bind(job)
        .fetch_one(&f.app.pool)
        .await
        .unwrap()
    );
    f.close().await;
}
