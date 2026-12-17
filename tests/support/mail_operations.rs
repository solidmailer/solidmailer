use super::{Fixture, http_request, message};
use serde_json::{Value, json};
use solidmailer::{
    http::{HttpState, router},
    net::Wire,
    protocols::imap,
    tls::TlsManager,
};
use tokio::{net::TcpListener, process::Command};
use uuid::Uuid;

#[tokio::test]
#[ignore = "isolated PostgreSQL"]
async fn recovery_honors_age_limits_and_only_the_last_copy() {
    let f = Fixture::new().await;
    let u = f.admin().await;
    let op = f.operator().await;
    let a = &f.app;
    let trash = a.mailbox_named(u.id, "Trash").await.unwrap();
    let junk = a.mailbox_named(u.id, "Junk").await.unwrap();
    let (id, _) = a
        .append(u.id, trash.id, message("writer@example.test"), vec![], None)
        .await
        .unwrap();
    a.expire_mail().await.unwrap();
    assert_eq!(a.mailbox_named(u.id, "Trash").await.unwrap().total, 1);
    sqlx::query(
        "UPDATE mailbox_messages SET entered_at=now()-interval '31 days' WHERE message_id=$1",
    )
    .bind(id)
    .execute(&a.pool)
    .await
    .unwrap();
    a.expire_mail().await.unwrap();
    assert_eq!(a.mailbox_named(u.id, "Trash").await.unwrap().total, 0);
    assert!(a.deleted_mail(&u, "").await.is_err());
    let saved = a.deleted_mail(&op, "writer@").await.unwrap();
    assert_eq!(saved[0]["id"], json!(id));
    assert!(
        !sqlx::query_scalar::<_, bool>(
            "SELECT EXISTS(SELECT FROM reclaimable_blobs b JOIN deleted_mail d ON d.blob_id=b.id)"
        )
        .fetch_one(&a.pool)
        .await
        .unwrap()
    );
    assert!(a.recover_mail(&u, id).await.is_err());
    a.recover_mail(&op, id).await.unwrap();
    assert!(a.recover_mail(&op, id).await.is_err());
    assert_eq!(a.mailbox_named(u.id, "INBOX").await.unwrap().total, 1);
    let mut policy = a.retention().await.unwrap();
    policy.limit_mib = 1;
    a.set_retention(&op, policy).await.unwrap();
    for _ in 0..2 {
        let mut raw = message("bulk@example.test");
        raw.extend(vec![b'x'; 600000]);
        let (id, _) = a.append(u.id, junk.id, raw, vec![], None).await.unwrap();
        a.destroy_message(u.id, id).await.unwrap();
    }
    assert_eq!(a.deleted_mail(&op, "bulk").await.unwrap().len(), 1);
    policy.recover_days = 0;
    a.set_retention(&op, policy).await.unwrap();
    a.expire_mail().await.unwrap();
    assert_eq!(
        sqlx::query_scalar::<_, i64>("SELECT count(*) FROM deleted_mail")
            .fetch_one(&a.pool)
            .await
            .unwrap(),
        0
    );
    f.close().await;
}

#[tokio::test]
#[ignore = "isolated PostgreSQL and HTTP"]
async fn discovery_and_domain_jobs_follow_active_domains() {
    use tower::ServiceExt;
    let f = Fixture::new().await;
    let u = f.admin().await;
    let op = f.operator().await;
    let a = &f.app;
    let router = router(HttpState {
        app: a.clone(),
        tls: TlsManager::open(&a.config).await.unwrap(),
    });
    let token = a.create_session(u.id).await.unwrap();
    for (host, path, contains) in [
        (
            "autoconfig.example.test",
            "/mail/config-v1.1.xml?emailaddress=nobody@example.test",
            "%EMAILADDRESS%",
        ),
        (
            "ua-auto-config.example.test",
            "/.well-known/user-agent-configuration.json",
            "https://mail.example.test/.well-known/jmap",
        ),
        (
            "mail.example.test",
            "/api/mail/device/apple.mobileconfig",
            "com.apple.mail.managed",
        ),
    ] {
        let mut req = axum::http::Request::builder()
            .uri(path)
            .header("host", host)
            .extension(solidmailer::http::Transport {
                secure: true,
                channel_binding: None,
                peer: "127.0.0.1:12345".parse().unwrap(),
            });
        if path.starts_with("/api") {
            req = req.header("authorization", format!("Bearer {token}"));
        }
        let resp = router
            .clone()
            .oneshot(req.body(axum::body::Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(resp.status(), 200, "{path}");
        let bytes = axum::body::to_bytes(resp.into_body(), 64000).await.unwrap();
        let body = std::str::from_utf8(&bytes).unwrap();
        assert!(body.contains(contains), "{path}");
        assert!(!body.contains("correct admin test password"));
        if host.starts_with("ua-") {
            use base64::Engine;
            use sha2::Digest;
            let hash =
                base64::engine::general_purpose::STANDARD.encode(sha2::Sha256::digest(&bytes));
            assert!(a.desired_dns(&op,"example.test").await.unwrap().iter().any(|r|r.name=="_ua-auto-config.example.test" && r.content.ends_with(&hash)));
        }
    }
    let records = a.desired_dns(&op, "example.test").await.unwrap();
    assert!(records.iter().any(|r| r.kind == "CNAME"
        && r.name == "autoconfig.example.test"
        && r.content == "mail.example.test"));
    let initial = a.automation(&op, "example.test").await.unwrap();
    assert_eq!(initial["certificate"], "off");
    let policy = |mode: &str| solidmailer::automation::Settings {
        certificate: mode.into(),
        monitor: false,
        rotation_days: 0,
        accept_acme_terms: true,
    };
    assert!(
        a.set_automation(&op, "example.test", policy("wildcard"))
            .await
            .is_err()
    );
    sqlx::query(
        "INSERT INTO domain_automation(domain,certificate) VALUES('example.test','wildcard')",
    )
    .execute(&a.pool)
    .await
    .unwrap();
    let sites: Vec<String> = sqlx::query_scalar("SELECT hostname FROM automated_names")
        .fetch_all(&a.pool)
        .await
        .unwrap();
    assert_eq!(sites, ["*.example.test"]);
    a.set_automation(&op, "example.test", policy("off"))
        .await
        .unwrap();
    a.run_automation().await.unwrap();
    f.close().await;
}

#[tokio::test]
#[ignore = "isolated PostgreSQL, JMAP and IMAP4"]
async fn team_grants_apply_to_jmap_and_imap() {
    let f = Fixture::new().await;
    let user = f.admin().await;
    let op = f.operator().await;
    let a = &f.app;
    let team = a
        .create_user(
            &op,
            "support@example.test",
            "Support",
            "correct support password".into(),
            "user",
            10485760,
        )
        .await
        .unwrap();
    let inbox = a.mailbox_named(team.id, "INBOX").await.unwrap();
    let (id, _) = a
        .append(
            team.id,
            inbox.id,
            message("writer@example.test"),
            vec![],
            None,
        )
        .await
        .unwrap();
    let router = router(HttpState {
        app: a.clone(),
        tls: TlsManager::open(&a.config).await.unwrap(),
    });
    let token = a.create_session(user.id).await.unwrap();
    let jmap = |calls: Value| {
        http_request(
            &router,
            "POST",
            "/jmap",
            Some(&token),
            None,
            json!({"using":["urn:ietf:params:jmap:core","urn:ietf:params:jmap:mail","urn:ietf:params:jmap:submission"],"methodCalls":calls}),
            true,
        )
    };
    let get = json!([["Mailbox/get",{"accountId":team.id},"m"],["Email/get",{"accountId":team.id,"ids":[id],"properties":["subject"]},"r"],["Email/set",{"accountId":team.id,"destroy":[id]},"d"]]);
    let change = |member: Option<&str>, rights: &str| solidmailer::teams::Change {
        mailbox: team.email.clone(),
        member: member.map(str::to_string),
        enabled: member.is_none().then_some(true),
        rights: rights.into(),
    };
    assert!(a.change_team(&user, false, change(None, "")).await.is_err());
    a.change_team(&op, true, change(None, "")).await.unwrap();
    assert_eq!(
        jmap(get.clone()).await.2["methodResponses"][0][1]["type"],
        "accountNotFound"
    );
    a.change_team(&op, true, change(Some(&user.email), "lr"))
        .await
        .unwrap();
    let list = http_request(
        &router,
        "GET",
        "/jmap/session",
        Some(&token),
        None,
        Value::Null,
        true,
    )
    .await
    .2;
    assert_eq!(list["accounts"][team.id.to_string()]["isReadOnly"], true);
    let (_, _, resp) = jmap(get.clone()).await;
    let results = &resp["methodResponses"];
    assert_eq!(
        results[0][1]["list"][0]["myRights"]["maySubmit"], false,
        "{resp}"
    );
    assert_eq!(results[1][1]["list"][0]["subject"], "Integration test");
    assert_eq!(results[2][1]["type"], "forbidden");
    a.change_team(&op, true, change(Some(&user.email), "lrpa"))
        .await
        .unwrap();
    let drafts = a.mailbox_named(team.id, "Drafts").await.unwrap();
    let (draft, _) = a
        .append(
            team.id,
            drafts.id,
            message(&team.email),
            vec!["\\Draft".into()],
            None,
        )
        .await
        .unwrap();
    let sent=jmap(json!([["EmailSubmission/set",{"accountId":team.id,"create":{"m":{"emailId":draft,"identityId":solidmailer::model::identity_id(team.id,&team.email),"envelope":{"mailFrom":{"email":team.email},"rcptTo":[{"email":user.email}]}}}},"s"]])).await.2;
    assert!(
        sent["methodResponses"][0][1]["created"]["m"]["id"].is_string(),
        "{sent}"
    );
    assert_eq!(a.mailbox_named(team.id, "Sent").await.unwrap().total, 1);
    let smtp = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let tls = TlsManager::open(&a.config).await.unwrap();
    let port = smtp.local_addr().unwrap().port();
    let app = a.clone();
    let server = tokio::spawn(async move {
        let (s, p) = smtp.accept().await.unwrap();
        solidmailer::protocols::smtp::connection(app, tls, Wire::plain(s, p), true)
            .await
            .unwrap();
    });
    let sent=Command::new("python3").arg("-c").arg(r#"
import smtplib,ssl,sys
with smtplib.SMTP('127.0.0.1',int(sys.argv[1]),timeout=30) as c:
    c.starttls(context=ssl._create_unverified_context())
    c.login('admin@example.test','correct admin test password')
    assert not c.sendmail('support@example.test',['admin@example.test'],'From: support@example.test\r\nTo: admin@example.test\r\nSubject: via SMTP\r\n\r\nshared\r\n')
"#).arg(port.to_string()).output().await.unwrap();
    assert!(
        sent.status.success(),
        "{}",
        String::from_utf8_lossy(&sent.stderr)
    );
    server.await.unwrap();
    assert_eq!(a.mailbox_named(team.id, "Sent").await.unwrap().total, 2);
    let listen = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listen.local_addr().unwrap().port();
    let tls = TlsManager::open(&a.config).await.unwrap();
    let app = a.clone();
    let task = tokio::spawn(async move {
        let (s, p) = listen.accept().await.unwrap();
        imap::connection(app, tls, Wire::plain(s, p)).await.unwrap();
    });
    let child = Command::new("python3")
        .arg("-c")
        .arg(
            r#"
import imaplib,sys,ssl
c=imaplib.IMAP4("127.0.0.1",int(sys.argv[1]),timeout=20)
c.starttls(ssl._create_unverified_context())
c.login('admin@example.test','correct admin test password')
path='Shared/support@example.test/INBOX'
assert any(path.encode() in line for line in c.list()[1])
assert b'lrpa' in c.myrights(path)[1][0]
assert c.select(path,readonly=True)[0]=='OK'
assert c.fetch('1','(BODY.PEEK[HEADER])')[0]=='OK'
assert c.setacl(path,'admin@example.test','lrswa')[0]=='OK'
assert c.select(path)[0]=='OK'
assert c.store('1','+FLAGS',r'(\Seen)')[0]=='OK'
assert c.store('1','+FLAGS',r'(\Deleted)')[0]=='NO'
assert c.deleteacl(path,'admin@example.test')[0]=='OK'
assert c.fetch('1','(FLAGS)')[0]=='NO'
c.logout()
"#,
        )
        .arg(port.to_string())
        .output()
        .await
        .unwrap();
    assert!(
        child.status.success(),
        "{}",
        String::from_utf8_lossy(&child.stderr)
    );
    task.await.unwrap();
    assert_eq!(
        jmap(get).await.2["methodResponses"][0][1]["type"],
        "accountNotFound"
    );
    f.close().await;
}

#[tokio::test]
#[ignore = "isolated PostgreSQL and SMTP"]
async fn pacing_and_slowdown_are_per_destination() {
    use solidmailer::{config::Relay, routing::Rule};
    use tokio::io::AsyncWriteExt;
    let f = Fixture::new().await;
    let user = f.admin().await;
    let op = f.operator().await;
    let relay = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mut config = f.app.config.clone();
    config.allow_insecure_auth_on_loopback = true;
    config.outbound_relay = Some(Relay {
        host: "127.0.0.1".into(),
        port: relay.local_addr().unwrap().port(),
        username: None,
        password: None,
        implicit_tls: false,
    });
    let a = solidmailer::core::App::open(config).await.unwrap();
    let rule = |password: Option<&str>| Rule::Route {
        domain: "example.test".into(),
        transactional: true,
        relays: vec![
            Relay {
                host: "first.example.test".into(),
                port: 465,
                username: Some("robot".into()),
                password: password.map(str::to_string),
                implicit_tls: true,
            },
            Relay {
                host: "backup.example.test".into(),
                port: 587,
                username: None,
                password: None,
                implicit_tls: false,
            },
        ],
    };
    assert!(a.set_routing(&user, rule(Some("no"))).await.is_err());
    let send = |address: &str| {
        let a = &a;
        let user = &user;
        let rcpt = [address.to_owned()];
        async move {
            a.deliver(&user.email, &rcpt, message(&user.email), Some(user))
                .await
                .unwrap()[0]
        }
    };
    let normal = send("first@remote.test").await;
    a.set_routing(&op, rule(Some("isolated-fixture")))
        .await
        .unwrap();
    a.set_routing(&op, rule(None)).await.unwrap();
    assert!(
        !a.routing(&op)
            .await
            .unwrap()
            .to_string()
            .contains("isolated-fixture")
    );
    let urgent = send("later@remote.test").await;
    a.set_routing(
        &op,
        Rule::Remove {
            domain: "example.test".into(),
        },
    )
    .await
    .unwrap();
    a.set_routing(
        &op,
        Rule::Destination {
            domain: "remote.test".into(),
            per_minute: 1,
        },
    )
    .await
    .unwrap();
    let resolver = hickory_resolver::TokioResolver::builder_tokio()
        .unwrap()
        .build()
        .unwrap();
    let attempt = solidmailer::delivery::attempt(&a, &resolver);
    let server = async {
        let (mut socket, _) = relay.accept().await.unwrap();
        socket.write_all(b"421 4.7.0 slow down\r\n").await.unwrap();
    };
    let (result, _) = tokio::join!(attempt, server);
    assert!(result.unwrap());
    let processed: Uuid = sqlx::query_scalar("SELECT id FROM queue WHERE attempts=1")
        .fetch_one(&a.pool)
        .await
        .unwrap();
    assert_eq!(processed, urgent);
    assert_ne!(processed, normal);
    assert!(
        sqlx::query_scalar::<_, bool>(
            "SELECT next_slot>now() AND paused_until>now() FROM destination_pacing"
        )
        .fetch_one(&a.pool)
        .await
        .unwrap()
    );
    assert!(!solidmailer::delivery::attempt(&a, &resolver).await.unwrap());
    assert_eq!(
        a.routing(&op).await.unwrap()["destinations"][0]["warning"],
        true
    );
    a.pool.close().await;
    f.close().await;
}
