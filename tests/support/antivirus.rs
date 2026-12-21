use super::{Fixture, screening::inbound};
use solidmailer::{
    antivirus::{Action, Policy},
    dav::store::Conditions,
};
use std::sync::{
    Arc,
    atomic::{AtomicUsize, Ordering},
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::UnixListener,
};
use uuid::Uuid;

fn sample() -> String {
    [
        r"X5O!P%@AP[4\PZX54(P^)7CC)7}$",
        r"EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*",
    ]
    .concat()
}
fn mail(subject: &str) -> Vec<u8> {
    format!(
        "From: admin@example.test\r\nTo: admin@example.test\r\nSubject: {subject}\r\n\r\nbody\r\n"
    )
    .into_bytes()
}
#[tokio::test]
#[ignore = "uses an isolated PostgreSQL server"]
async fn antivirus_delivery_quarantine_outages_and_signature_cache() {
    let mut f = Fixture::new().await;
    let path = f.app.config.data_dir.join("test.sock");
    Arc::get_mut(&mut f.app).unwrap().config.clamav_socket = path.clone();
    let socket = UnixListener::bind(path).unwrap();
    let generation = Arc::new(AtomicUsize::new(1));
    let version = generation.clone();
    let task = tokio::spawn(async move {
        loop {
            let (mut client, _) = socket.accept().await.unwrap();
            let mut command = Vec::new();
            while let b @ 1..=255 = client.read_u8().await.unwrap() {
                command.push(b);
            }
            if command == b"zVERSION" {
                client
                    .write_all(
                        format!(
                            "ClamAV 1.5.5/{}/Mon Dec  7 11:20:30 2026\0",
                            version.load(Ordering::Relaxed)
                        )
                        .as_bytes(),
                    )
                    .await
                    .unwrap();
                continue;
            }
            assert_eq!(command, b"zINSTREAM");
            let mut bytes = Vec::new();
            loop {
                let n = client.read_u32().await.unwrap() as usize;
                if n == 0 {
                    break;
                }
                assert!(n <= 65536);
                let mut chunk = vec![0; n];
                client.read_exact(&mut chunk).await.unwrap();
                bytes.extend(chunk);
            }
            let body = String::from_utf8_lossy(&bytes);
            let result = if body.contains("detect-me") || body.contains(&sample()) {
                "stream: Eicar-Signature FOUND\0"
            } else if body.contains("broken-scan") {
                "stream: incomplete ERROR\0"
            } else {
                "stream: OK\0"
            };
            client.write_all(result.as_bytes()).await.unwrap();
        }
    });
    let user = f.admin().await;
    let op = f.operator().await;
    let app = &f.app;
    let mut p: Policy =
        serde_json::from_value(app.antivirus_status(&op).await.unwrap()["policy"].clone()).unwrap();
    assert!(!p.inbound && !p.outbound && !p.internal && !p.webdav);
    assert!(app.antivirus_status(&user).await.is_err());
    assert!(app.set_antivirus(&user, p.clone()).await.is_err());
    assert!(app.antivirus_action(&user, Action::Test).await.is_err());
    app.antivirus_action(&op, Action::Test).await.unwrap();
    let remote = vec!["user@external.invalid".to_owned()];
    app.deliver(
        &user.email,
        &remote,
        mail("detect-me old queue"),
        Some(&user),
    )
    .await
    .unwrap();
    p.inbound = true;
    p.outbound = true;
    p.internal = true;
    p.webdav = true;
    app.set_antivirus(&op, p.clone()).await.unwrap();
    let resolver = hickory_resolver::TokioResolver::builder_tokio()
        .unwrap()
        .build()
        .unwrap();
    assert!(
        solidmailer::delivery::attempt(app, &resolver)
            .await
            .unwrap()
    );
    assert_eq!(
        sqlx::query_scalar::<_, String>(
            "SELECT status FROM queue WHERE recipient='user@external.invalid'"
        )
        .fetch_one(&app.pool)
        .await
        .unwrap(),
        "failed"
    );
    assert!(inbound(&f, "detect-me").await.starts_with("550"));
    assert!(inbound(&f, "broken-scan").await.starts_with("451"));
    assert!(inbound(&f, "clean").await.starts_with("250"));
    p.quarantine = true;
    app.set_antivirus(&op, p.clone()).await.unwrap();
    assert!(inbound(&f, "detect-me").await.starts_with("250"));
    let held = app.quarantine(&op, "").await.unwrap();
    assert_eq!(held.len(), 1);
    assert_eq!(held[0]["antivirus_hold"], true);
    let id = Uuid::parse_str(held[0]["id"].as_str().unwrap()).unwrap();
    p.inbound = false;
    app.set_antivirus(&op, p.clone()).await.unwrap();
    assert!(app.review_spam(&op, id, true).await.is_err());
    app.review_spam(&op, id, false).await.unwrap();
    for dest in [vec![user.email.clone()], remote] {
        let error = app
            .deliver(&user.email, &dest, mail("detect-me"), Some(&user))
            .await
            .unwrap_err();
        assert!(format!("{error:#}").contains("Malware detected"));
    }
    let put = |name: &'static str, data: &'static [u8]| async move {
        app.dav_put(
            user.id,
            name,
            data.to_vec(),
            "application/octet-stream",
            &Conditions::default(),
        )
        .await
    };
    for (name, data) in [
        ("files/bad.txt", b"detect-me".as_slice()),
        ("files/calc.Js", b"script"),
        ("/files/other.exe", b"script"),
        ("files/x.png", b"%PDF-1.6"),
        ("files/docs.zip", b"PK\x03\x04\0\0\x01"),
        ("files/x.docx", b"PK\x03\x04\0\0\0vbaProject.bin"),
    ] {
        assert!(put(name, data).await.is_err(), "{name}");
    }
    put("files/one.txt", b"safe").await.unwrap();
    for moving in [true, false] {
        assert!(
            app.dav_copy_or_move(
                user.id,
                "files/one.txt",
                "files/test.cmd",
                moving,
                true,
                false,
                &Conditions::default()
            )
            .await
            .is_err()
        );
    }
    let before = app.antivirus_status(&op).await.unwrap();
    put("files/two.txt", b"safe").await.unwrap();
    let hit = app.antivirus_status(&op).await.unwrap();
    assert_eq!(
        hit["cached"].as_u64().unwrap(),
        before["cached"].as_u64().unwrap() + 1
    );
    generation.store(2, Ordering::Relaxed);
    put("files/three.txt", b"safe").await.unwrap();
    let miss = app.antivirus_status(&op).await.unwrap();
    assert_eq!(
        miss["scans"].as_u64().unwrap(),
        hit["scans"].as_u64().unwrap() + 1
    );
    let mime=b"From: admin@example.test\r\nTo: admin@example.test\r\nSubject: policy\r\nContent-Type: application/octet-stream\r\nContent-Disposition: attachment; filename=demo.cmd\r\n\r\nscript\r\n".to_vec();
    let err = app
        .deliver(
            &user.email,
            std::slice::from_ref(&user.email),
            mime,
            Some(&user),
        )
        .await
        .unwrap_err();
    assert!(format!("{err:#}").contains("Dangerous file type"));
    p.max_mib = 1;
    app.set_antivirus(&op, p.clone()).await.unwrap();
    let err = app
        .dav_put(
            user.id,
            "files/large.bin",
            vec![0; 1024 * 1024 + 1],
            "application/octet-stream",
            &Conditions::default(),
        )
        .await
        .unwrap_err();
    assert!(format!("{err:#}").contains("Scan size limit"));
    task.abort();
    let _ = task.await;
    assert!(put("files/four.txt", b"safe").await.is_err());
    p.inbound = true;
    app.set_antivirus(&op, p).await.unwrap();
    assert!(inbound(&f, "clean").await.starts_with("451"));
    f.close().await;
}

#[tokio::test]
#[ignore = "uses an isolated PostgreSQL server and optional live local scanner"]
async fn antivirus_real_clamd_and_mime() {
    let Some(path) = std::env::var_os("SOLIDMAILER_TEST_CLAMAV_SOCKET") else {
        return;
    };
    let mut f = Fixture::new().await;
    Arc::get_mut(&mut f.app).unwrap().config.clamav_socket = path.into();
    let u = f.admin().await;
    let op = f.operator().await;
    let app = &f.app;
    let mut p: Policy =
        serde_json::from_value(app.antivirus_status(&op).await.unwrap()["policy"].clone()).unwrap();
    app.antivirus_action(&op, Action::Test).await.unwrap();
    p.inbound = true;
    p.internal = true;
    p.webdav = true;
    app.set_antivirus(&op, p).await.unwrap();
    assert!(inbound(&f, "clean").await.starts_with("250"));
    let status = app.antivirus_status(&op).await.unwrap();
    assert!(status["age_hours"].as_i64().is_some(), "{status}");
    assert!(
        app.dav_put(
            u.id,
            "files/test.txt",
            sample().into_bytes(),
            "text/plain",
            &Conditions::default()
        )
        .await
        .is_err()
    );
    use base64::{Engine, engine::general_purpose::STANDARD};
    let body = format!(
        "From: {}\r\nTo: {}\r\nSubject: Test\r\nMIME-Version: 1.0\r\nContent-Type: multipart/mixed; boundary=example\r\n\r\n--example\r\nContent-Type: text/plain\r\n\r\nbody\r\n--example\r\nContent-Disposition: attachment; filename=\"sample.txt\"\r\nContent-Type: text/plain\r\nContent-Transfer-Encoding: base64\r\n\r\n{}\r\n--example--\r\n",
        u.email,
        u.email,
        STANDARD.encode(sample())
    );
    let e = app
        .deliver(
            &u.email,
            std::slice::from_ref(&u.email),
            body.into_bytes(),
            Some(&u),
        )
        .await
        .unwrap_err();
    assert!(format!("{e:#}").contains("Malware detected"), "{e:#}");
    f.close().await;
}
