use super::Fixture;
use solidmailer::migration::Format;
use std::fs;
#[tokio::test]
#[ignore = "uses an isolated PostgreSQL server"]
async fn mail_roundtrip_csv_resume_and_dav() {
    let f = Fixture::new().await;
    let u = f.admin().await;
    let a = f.operator().await;
    let app = &f.app;
    let dir = tempfile::tempdir().unwrap();
    let path = |n: &str| dir.path().join(n);
    let bytes=b"From: remote@outside.test\r\nTo: admin@example.test\r\nSubject: import\r\n\r\nFrom start\r\n>From quoted\r\n\r\n";
    fs::write(path("one.eml"), bytes).unwrap();
    app.migrate_file(&a, Some(u.id), Format::Eml, &path("one.eml"), "INBOX", None)
        .await
        .unwrap();
    assert_eq!(
        app.export_mail(&a, u.id, "INBOX", &path("mail"), true)
            .await
            .unwrap(),
        1
    );
    app.migrate_file(
        &a,
        Some(u.id),
        Format::Mbox,
        &path("mail"),
        "Archive/From MBOX",
        None,
    )
    .await
    .unwrap();
    assert_eq!(
        app.export_mail(&a, u.id, "Archive/From MBOX", &path("eml"), false)
            .await
            .unwrap(),
        1
    );
    let file = fs::read_dir(path("eml"))
        .unwrap()
        .next()
        .unwrap()
        .unwrap()
        .path();
    assert_eq!(fs::read(file).unwrap(), bytes);
    let rows = "email,name,password,quota_bytes\none@example.test,\"Doe, Alice\",secure fixture password,10000000\ntwo@example.test,Two,weak,10000000\n";
    fs::write(path("accounts.csv"), rows).unwrap();
    assert!(
        app.migrate_file(
            &a,
            None,
            Format::Accounts,
            &path("accounts.csv"),
            "INBOX",
            None
        )
        .await
        .is_err()
    );
    let status = app.migrations(&a).await.unwrap();
    assert_eq!(status[0]["processed"], 1);
    let id = status[0]["id"].as_str().unwrap().parse().unwrap();
    fs::write(
        path("accounts.csv"),
        rows.replace("weak", "new fixture password"),
    )
    .unwrap();
    app.migrate_file(
        &a,
        None,
        Format::Accounts,
        &path("accounts.csv"),
        "INBOX",
        Some(id),
    )
    .await
    .unwrap();
    let cards=b"BEGIN:VCARD\nVERSION:4.0\nFN:Jane\nUID:1\nEMAIL:jane@example.test\nEND:VCARD\nBEGIN:VCARD\nVERSION:4.0\nFN:Ada\nUID:2\nEND:VCARD\n";
    for _ in 0..2 {
        assert_eq!(app.import_organizer(&u, cards, false).await.unwrap(), 2);
    }
    let calendar=b"BEGIN:VCALENDAR\nVERSION:2.0\nPRODID:-//Test//EN\nBEGIN:VEVENT\nUID:3\nDTSTAMP:20261010T100000Z\nDTSTART:20261011T120000Z\nSUMMARY:Test\nEND:VEVENT\nEND:VCALENDAR\n";
    assert_eq!(app.import_organizer(&u, calendar, true).await.unwrap(), 1);
    assert_eq!(
        app.dav_resources(u.id, "addressbooks/default", true)
            .await
            .unwrap()
            .len(),
        3
    );
    f.close().await;
}
