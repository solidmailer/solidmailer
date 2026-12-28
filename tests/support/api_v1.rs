use super::{Fixture, http_request};
use axum::{Router, http::HeaderMap};
use base64::{Engine, engine::general_purpose::STANDARD};
use serde_json::{Value, json};
use solidmailer::{
    http::{HttpState, Transport, router},
    tls::TlsManager,
};
use tower::ServiceExt;

const SETTINGS: &str = "/api/admin/api-access";
const KEYS: &str = "/api/admin/api-access/keys";
const STATUS: &str = "/api/v1/status";
const LOCAL: &str = "127.0.0.1:12345";

async fn service(f: &Fixture) -> Router {
    router(HttpState {
        app: f.app.clone(),
        tls: TlsManager::open(&f.app.config).await.unwrap(),
    })
}
async fn call(
    r: &Router,
    method: &str,
    path: &str,
    key: &str,
    data: Value,
    expected: u16,
) -> Value {
    let (status, _, body) = http_request(r, method, path, Some(key), None, data, true).await;
    assert_eq!(status, expected, "{method} {path}");
    body
}
async fn read(r: &Router, path: &str, key: &str) -> Value {
    call(r, "GET", path, key, Value::Null, 200).await
}
async fn configure(r: &Router, token: &str, ips: Value, rate: i32, basic: Value) -> Value {
    let initial = read(r, SETTINGS, token).await;
    let input = json!({"revision":initial["revision"],"enabled":true,"allowed_ips":ips,"requests_per_minute":rate,"basic":basic});
    call(r, "PUT", SETTINGS, token, input.clone(), 204).await;
    input
}
async fn status(
    r: &Router,
    key: &str,
    basic: Option<&str>,
    peer: &str,
    host: &str,
) -> (u16, HeaderMap) {
    let mut request = axum::http::Request::builder()
        .uri(STATUS)
        .header("host", host)
        .header("x-api-key", key)
        .header("x-forwarded-for", "127.0.0.1")
        .header("forwarded", "for=127.0.0.1");
    if let Some(value) = basic {
        request = request.header("authorization", format!("Basic {}", STANDARD.encode(value)));
    }
    let req = request
        .extension(Transport {
            secure: true,
            peer: peer.parse().unwrap(),
            channel_binding: None,
        })
        .body(axum::body::Body::empty())
        .unwrap();
    let reply = r.clone().oneshot(req).await.unwrap();
    (reply.status().as_u16(), reply.headers().clone())
}

#[tokio::test]
#[ignore = "requires isolated PostgreSQL"]
async fn dkim_legacy_exports_keep_active_and_staged_selectors() {
    fn historical(spki: &str) -> String {
        let der = STANDARD.decode(spki).unwrap();
        let key = aws_lc_rs::rsa::PublicKey::from_der(&der).unwrap();
        let raw = STANDARD.encode(key.as_ref());
        assert_ne!(raw, spki);
        raw
    }
    let f = Fixture::new().await;
    f.admin().await;
    let op = f.operator().await;
    let admin = f.console_token().await;
    let r = service(&f).await;
    configure(&r, &admin, json!([]), 60, Value::Null).await;
    let reader = call(
        &r,
        "POST",
        KEYS,
        &admin,
        json!({"name":"DKIM inventory"}),
        200,
    )
    .await;
    let key = reader["key"].as_str().unwrap();
    let domain = "example.test";
    let active = f.app.domains(&op).await.unwrap().remove(0).dkim_public_key;
    let rotation = f.app.rotate_dkim(&op, domain, "stage").await.unwrap();
    let staged = rotation["rotation"]["public_key"].as_str().unwrap();
    // Simulate an existing server with both a live and a pending PKCS#1 record.
    sqlx::query("UPDATE domains SET dkim_public_key=$1 WHERE name=$2")
        .bind(historical(&active))
        .bind(domain)
        .execute(&f.app.pool)
        .await
        .unwrap();
    sqlx::query("UPDATE dkim_rotation SET public_key=$1 WHERE domain=$2")
        .bind(historical(staged))
        .bind(domain)
        .execute(&f.app.pool)
        .await
        .unwrap();
    let api = read(&r, "/api/v1/domains", key).await;
    assert_eq!(api["items"][0]["dkim_public_key"], active);
    assert_eq!(
        read(&r, "/api/admin/domains", &admin).await[0]["dkim_public_key"],
        active
    );
    assert_eq!(
        f.app.reputation(&op, domain).await.unwrap()["rotation"],
        rotation["rotation"]
    );
    let records = f.app.desired_dns(&op, domain).await.unwrap();
    for (selector, value) in [
        ("sm1", active.as_str()),
        (rotation["rotation"]["selector"].as_str().unwrap(), staged),
    ] {
        let record = records
            .iter()
            .find(|r| r.name == format!("{selector}._domainkey.{domain}"))
            .unwrap();
        assert_eq!(record.content, format!("v=DKIM1; k=rsa; p={value}"));
    }
    f.close().await;
}

#[tokio::test]
#[ignore = "requires isolated PostgreSQL"]
async fn off_by_default_then_provision_and_revoke() {
    let f = Fixture::new().await;
    let mailbox = f.admin().await;
    let admin = f.console_token().await;
    let r = service(&f).await;
    let initial = read(&r, SETTINGS, &admin).await;
    assert_eq!(initial["enabled"], false);
    assert_eq!(initial["requests_per_minute"], 60);
    for path in [
        "/api/v1",
        "/api/v1/",
        STATUS,
        "/api/v1/mailboxes",
        "/api/v1/missing",
    ] {
        call(&r, "GET", path, &admin, Value::Null, 404).await;
    }
    call(&r, "POST", KEYS, &admin, json!({"name":"Disabled"}), 400).await;
    let saved = configure(&r, &admin, json!([]), 60, Value::Null).await;
    call(&r, "PUT", SETTINGS, &admin, saved, 409).await;
    call(&r, "GET", STATUS, &admin, Value::Null, 401).await;
    let mail_session = f.app.create_session(mailbox.id).await.unwrap();
    call(&r, "GET", STATUS, &mail_session, Value::Null, 401).await;
    let reader = call(&r, "POST", KEYS, &admin, json!({"name":"Inventory"}), 200).await;
    let key = reader["key"].as_str().unwrap();
    let details = read(&r, SETTINGS, &admin).await;
    assert!(!details.to_string().contains(key));
    assert_eq!(details["keys"][0]["scope"], "admin_read");
    assert_eq!(
        http_request(&r, "GET", STATUS, Some(key), None, Value::Null, false)
            .await
            .0,
        403
    );
    assert_eq!(read(&r, "/api/v1", key).await["scope"], "admin_read");
    assert_eq!(read(&r, STATUS, key).await["mailboxes"], 1);
    call(&r, "GET", SETTINGS, key, Value::Null, 403).await;
    call(
        &r,
        "POST",
        "/api/v1/domains",
        key,
        json!({"name":"second.test"}),
        403,
    )
    .await;
    let writer = call(
        &r,
        "POST",
        KEYS,
        &admin,
        json!({"name":"Provisioning","scope":"admin_write"}),
        200,
    )
    .await;
    let write = writer["key"].as_str().unwrap();
    call(
        &r,
        "POST",
        "/api/v1/domains",
        write,
        json!({"name":"second.test"}),
        201,
    )
    .await;
    let list = read(&r, "/api/v1/domains?limit=1", key).await;
    assert_eq!(list["next_offset"], 1);
    assert!(!list.to_string().contains("private_key"));
    let last = read(&r, "/api/v1/domains?limit=1&offset=1", key).await;
    assert_eq!(last["items"][0]["name"], "second.test");
    assert_eq!(last["next_offset"], Value::Null);
    call(
        &r,
        "GET",
        "/api/v1/mailboxes?limit=0",
        key,
        Value::Null,
        400,
    )
    .await;
    let new=call(&r,"POST","/api/v1/mailboxes",write,json!({"email":"new@second.test","password":"a fresh test password","display_name":"New","quota_bytes":1048576}),201).await;
    assert_eq!(new["email"], "new@second.test");
    assert!(new["id"].is_string());
    let boxes = read(&r, "/api/v1/mailboxes", key).await;
    assert_eq!(boxes["items"].as_array().unwrap().len(), 2);
    assert!(!boxes.to_string().contains("password"));
    let addr = "info@second.test";
    let path = "/api/v1/aliases/info%40second.test";
    call(
        &r,
        "POST",
        "/api/v1/aliases",
        write,
        json!({"address":addr,"owner_id":new["id"],"send_as":false}),
        201,
    )
    .await;
    let aliases = read(&r, "/api/v1/aliases", key).await;
    assert!(
        aliases["items"]
            .as_array()
            .unwrap()
            .iter()
            .any(|a| a["address"] == addr && a["send_as"] == false)
    );
    call(
        &r,
        "PUT",
        path,
        write,
        json!({"owner_id":new["id"],"send_as":true}),
        204,
    )
    .await;
    call(&r, "DELETE", path, key, Value::Null, 403).await;
    call(&r, "DELETE", path, write, Value::Null, 204).await;
    assert!(f.app.resolve_recipient(addr).await.unwrap().is_none());
    assert_eq!(read(&r, "/api/v1/queue", key).await["items"], json!([]));
    let retry = format!("/api/v1/queue/{}/retry", uuid::Uuid::new_v4());
    call(&r, "POST", &retry, key, Value::Null, 403).await;
    call(&r, "POST", &retry, write, Value::Null, 409).await;
    f.app.deliver(
        &mailbox.email,
        &["queued@outside.test".into()],
        b"From: admin@example.test\r\nTo: queued@outside.test\r\nSubject: API queue\r\n\r\nMail body.\r\n".to_vec(),
        Some(&mailbox),
    ).await.unwrap();
    let queue = read(&r, "/api/v1/queue", key).await;
    let item = &queue["items"][0];
    assert_eq!(item["recipient"], "queued@outside.test");
    assert!(!item.to_string().contains("Mail body"));
    let retry = format!("/api/v1/queue/{}/retry", item["id"].as_str().unwrap());
    call(&r, "POST", &retry, write, Value::Null, 204).await;
    let malformed=call(&r,"POST","/api/v1/mailboxes",write,json!({"email":"new@second.test","password":"one-time test password","quota_bytes":"invalid-value"}),422).await;
    assert_eq!(malformed["error"], "invalid_request");
    assert!(!malformed.to_string().contains("invalid-value"));
    call(
        &r,
        "DELETE",
        &format!("{KEYS}/{}", reader["id"].as_str().unwrap()),
        &admin,
        Value::Null,
        204,
    )
    .await;
    call(&r, "GET", STATUS, key, Value::Null, 401).await;
    assert_eq!(read(&r, STATUS, write).await["mailboxes"], 2);
    f.second_operator().await;
    f.app
        .set_admin_active_locally("operator", false)
        .await
        .unwrap();
    f.app
        .set_admin_active_locally("operator", true)
        .await
        .unwrap();
    call(&r, "GET", STATUS, write, Value::Null, 401).await;
    f.close().await;
}

#[tokio::test]
#[ignore = "requires isolated PostgreSQL"]
async fn access_policy_is_independent_and_applies_to_the_direct_peer() {
    let f = Fixture::new().await;
    let mailbox = f.admin().await;
    let admin = f.console_token().await;
    let r = service(&f).await;
    let operator = f.operator().await;
    f.app
        .set_delegate(&operator, "example.test", mailbox.id, true)
        .await
        .unwrap();
    let delegate = f
        .app
        .console_login(
            &mailbox.email,
            Fixture::setup().mailbox_password,
            "",
            "127.0.0.1".parse().unwrap(),
        )
        .await
        .unwrap()
        .unwrap()
        .1;
    call(&r, "GET", SETTINGS, &delegate, Value::Null, 403).await;
    call(
        &r,
        "POST",
        KEYS,
        &delegate,
        json!({"name":"Delegated"}),
        403,
    )
    .await;
    let current = read(&r, SETTINGS, &admin).await;
    for (ips, rate, basic) in [
        (json!(["bad"]), 1, Value::Null),
        (json!([]), 0, Value::Null),
        (json!([]), 6001, Value::Null),
        (json!([]), 60, json!({"username":"ops"})),
    ] {
        call(&r,"PUT",SETTINGS,&admin,json!({"enabled":true,"revision":current["revision"],"allowed_ips":ips,"requests_per_minute":rate,"basic":basic}),400).await;
    }
    let ips = json!(["127.0.0.1", "2001:db8:1::/48"]);
    configure(
        &r,
        &admin,
        ips.clone(),
        3,
        json!({"username":"ops","password":"test basic password"}),
    )
    .await;
    let created = call(&r, "POST", KEYS, &admin, json!({"name":"Metrics"}), 200).await;
    let key = created["key"].as_str().unwrap();
    let host = "mail.example.test";
    let credentials = Some("ops:test basic password");
    assert_eq!(
        status(&r, key, credentials, "192.0.2.1:25", host).await.0,
        403
    );
    let (code, headers) = status(&r, key, None, LOCAL, host).await;
    assert_eq!(code, 401);
    assert!(
        headers["www-authenticate"]
            .to_str()
            .unwrap()
            .starts_with("Basic ")
    );
    assert_eq!(
        status(&r, key, Some("ops:incorrect"), LOCAL, host).await.0,
        401
    );
    assert_eq!(status(&r, key, credentials, LOCAL, host).await.0, 200);
    let (code, headers) = status(&r, key, credentials, LOCAL, host).await;
    assert_eq!(code, 429);
    assert!(
        headers["retry-after"]
            .to_str()
            .unwrap()
            .parse::<u64>()
            .unwrap()
            > 0
    );
    assert_eq!(
        status(&r, key, credentials, "[2001:db8:1::1]:25", host)
            .await
            .0,
        200
    );
    let current = read(&r, SETTINGS, &admin).await;
    assert!(!current.to_string().contains("password"));
    assert_eq!(current["basic_username"], "ops");
    configure(&r, &admin, ips, 10, json!({"username":"ops"})).await;
    assert_eq!(status(&r, key, credentials, LOCAL, host).await.0, 200);
    configure(&r, &admin, json!([]), 10, Value::Null).await;
    assert_eq!(status(&r, key, None, LOCAL, host).await.0, 200);
    sqlx::query("UPDATE settings SET webmail_hostname='web.example.test',admin_hostname='admin.example.test'").execute(&f.app.pool).await.unwrap();
    assert_eq!(status(&r, key, None, LOCAL, host).await.0, 404);
    assert_eq!(
        status(&r, key, None, LOCAL, "web.example.test").await.0,
        404
    );
    assert_eq!(
        status(&r, key, None, LOCAL, "admin.example.test").await.0,
        200
    );
    f.app
        .set_panel(Some(solidmailer::web_interfaces::Mode::Disabled), None)
        .await
        .unwrap();
    assert_eq!(
        status(&r, key, None, LOCAL, "admin.example.test").await.0,
        200
    );
    sqlx::query("UPDATE api_access SET public_https=false")
        .execute(&f.app.pool)
        .await
        .unwrap();
    assert_eq!(
        status(&r, key, None, LOCAL, "admin.example.test").await.0,
        404
    );
    f.close().await;
}

async fn grant(r: &Router, admin: &str, scope: &str, mailbox: Option<&str>) -> String {
    let name = format!("{scope} {}", mailbox.unwrap_or("global"));
    let data = json!({"name":name,"scope":scope,"mailbox":mailbox});
    call(r, "POST", KEYS, admin, data, 200).await["key"]
        .as_str()
        .unwrap()
        .to_string()
}

async fn download(r: &Router, key: &str, path: &str) -> Vec<u8> {
    let request = axum::http::Request::builder()
        .uri(path)
        .header("host", "mail.example.test")
        .header("x-api-key", key)
        .extension(Transport {
            secure: true,
            peer: LOCAL.parse().unwrap(),
            channel_binding: None,
        })
        .body(axum::body::Body::empty())
        .unwrap();
    let response = r.clone().oneshot(request).await.unwrap();
    assert_eq!(response.status(), 200);
    assert_eq!(response.headers()["content-disposition"], "attachment");
    axum::body::to_bytes(response.into_body(), 1024 * 1024)
        .await
        .unwrap()
        .to_vec()
}

#[tokio::test]
#[ignore = "requires isolated PostgreSQL"]
async fn send_receive_and_webmail_are_bound_to_one_mailbox() {
    let f = Fixture::new().await;
    let sender = f.admin().await;
    let recipient = f
        .app
        .create_user(
            &f.operator().await,
            "reader@example.test",
            "Reader",
            "inbox test password".into(),
            "user",
            10485760,
        )
        .await
        .unwrap();
    let admin = f.console_token().await;
    let r = service(&f).await;
    configure(&r, &admin, json!([]), 100, Value::Null).await;
    for invalid in [
        json!({"name":"inactive","scope":"mail_read","mailbox":"unknown@example.test"}),
        json!({"name":"unbound","scope":"mail_send"}),
        json!({"name":"wrong","scope":"admin_write","mailbox":sender.email}),
    ] {
        call(&r, "POST", KEYS, &admin, invalid, 400).await;
    }
    let manage = grant(&r, &admin, "admin_write", None).await;
    let send = grant(&r, &admin, "mail_send", Some(&sender.email)).await;
    let receive = grant(&r, &admin, "mail_read", Some(&recipient.email)).await;
    let both = grant(&r, &admin, "mail_read_send", Some(&sender.email)).await;
    let webmail = grant(&r, &admin, "webmail", Some(&recipient.email)).await;
    let inbox = "/api/v1/messages";
    let out = "/api/v1/messages/send";
    let mail = json!({"to":[recipient.email],"subject":"API delivery ✓","text":"Local message body.",
            "html":"<p>Local message body.</p>","bcc":["hidden@outside.test"],
            "attachments":[{"name":"note.txt","content_type":"text/plain","content_base64":STANDARD.encode("Attached from v1")}]});
    for key in [&manage, &send] {
        call(&r, "GET", inbox, key, Value::Null, 403).await;
    }
    for key in [&manage, &receive] {
        call(&r, "POST", out, key, mail.clone(), 403).await;
    }
    call(&r, "GET", "/api/v1/admin/users", &webmail, Value::Null, 403).await;
    call(&r, "GET", "/api/v1/mail/me", &both, Value::Null, 403).await;
    call(&r, "GET", "/api/v1/mail/me", &manage, Value::Null, 403).await;
    let mut invalid = mail.clone();
    invalid["from"] = json!(recipient.email);
    call(&r, "POST", out, &send, invalid, 403).await;
    let mut bad = mail.clone();
    bad["subject"] = json!("Invalid\r\nHeader: content");
    call(&r, "POST", out, &send, bad, 400).await;
    assert_eq!(read(&r, inbox, &receive).await["items"], json!([]));
    let accepted = call(&r, "POST", out, &send, mail, 202).await;
    assert_eq!(accepted["accepted"], 2);
    assert_eq!(accepted["queued"], 1);
    let list = read(&r, inbox, &receive).await;
    let first = &list["items"][0];
    assert_eq!(first["subject"], "API delivery ✓");
    assert_eq!(first["has_attachments"], true);
    let path = format!("{inbox}/{}", first["id"].as_str().unwrap());
    let body = read(&r, &path, &receive).await;
    assert_eq!(body["message_id"], accepted["message_id"]);
    assert!(
        body["text"]
            .as_str()
            .unwrap()
            .contains("Local message body.")
    );
    assert!(
        body["html"]
            .as_str()
            .unwrap()
            .contains("<p>Local message body.</p>")
    );
    assert_eq!(body["attachments"][0]["name"], "note.txt");
    assert_eq!(
        download(&r, &receive, &format!("{path}/attachments/0")).await,
        b"Attached from v1"
    );
    let raw = String::from_utf8(download(&r, &receive, &format!("{path}/raw")).await).unwrap();
    assert!(raw.contains("DKIM-Signature:"));
    assert!(!raw.contains("hidden@outside.test"));
    call(&r, "GET", &path, &both, Value::Null, 404).await;
    call(
        &r,
        "GET",
        &format!("{path}/attachments/0"),
        &both,
        Value::Null,
        404,
    )
    .await;
    let sent = read(&r, "/api/v1/messages?folder=Sent", &both).await;
    assert_eq!(sent["items"][0]["message_id"], accepted["message_id"]);
    let next = format!(
        "{inbox}?after_uid={}&uid_validity={}",
        list["next_uid"], list["uid_validity"]
    );
    assert_eq!(read(&r, &next, &receive).await["items"], json!([]));
    call(
        &r,
        "GET",
        "/api/v1/messages?uid_validity=0",
        &receive,
        Value::Null,
        409,
    )
    .await;
    call(
        &r,
        "POST",
        out,
        &both,
        json!({"to":[recipient.email],"subject":"Next delivery","text":"Next"}),
        202,
    )
    .await;
    assert_eq!(
        read(&r, &next, &receive).await["items"][0]["subject"],
        "Next delivery"
    );
    let flags = json!({"folder_id":list["folder_id"],"operation":"add","flags":["\\Seen"]});
    call(
        &r,
        "PUT",
        &format!("{path}/flags"),
        &receive,
        flags.clone(),
        403,
    )
    .await;
    call(&r, "PUT", &format!("{path}/flags"), &webmail, flags, 200).await;
    let folder = call(
        &r,
        "POST",
        "/api/v1/folders",
        &webmail,
        json!({"name":"Processed"}),
        201,
    )
    .await;
    let dest = json!({"from_folder":list["folder_id"],"to_folder":folder["id"]});
    call(&r, "POST", &format!("{path}/move"), &webmail, dest, 204).await;
    let moved = read(&r, "/api/v1/messages?folder=Processed", &receive).await;
    assert_eq!(moved["items"][0]["id"], first["id"]);
    assert!(
        moved["items"][0]["flags"]
            .as_array()
            .unwrap()
            .contains(&json!("\\Seen"))
    );
    let me = read(&r, "/api/v1/mail/me", &webmail).await;
    assert_eq!(me["email"], recipient.email);
    for route in [
        "templates",
        "scheduled",
        "spam",
        "rules",
        "resources?path=files",
        "resources?path=calendars/default",
        "resources?path=addressbooks/default",
    ] {
        read(&r, &format!("/api/v1/mail/{route}"), &webmail).await;
    }
    let jmap = json!({"using":["urn:ietf:params:jmap:core","urn:ietf:params:jmap:mail"],
        "methodCalls":[["Mailbox/get",{"accountId":me["id"]},"m"]]});
    let result = call(&r, "POST", "/api/v1/mail/jmap", &webmail, jmap.clone(), 200).await;
    assert_eq!(result["methodResponses"][0][0], "Mailbox/get");
    call(&r, "POST", "/api/v1/mail/jmap", &receive, jmap, 403).await;
    f.app
        .rename_account(
            &f.operator().await,
            recipient.id,
            "renamed@example.test",
            false,
        )
        .await
        .unwrap();
    call(&r, "GET", inbox, &receive, Value::Null, 401).await;
    f.close().await;
}

#[tokio::test]
#[ignore = "requires isolated PostgreSQL"]
async fn admin_actions_use_the_same_data_and_keep_access_controls_private() {
    let f = Fixture::new().await;
    let user = f.admin().await;
    let admin = f.console_token().await;
    let r = service(&f).await;
    configure(&r, &admin, json!([]), 60, Value::Null).await;
    let reader = grant(&r, &admin, "admin_read", None).await;
    let writer = grant(&r, &admin, "admin_write", None).await;
    for resource in [
        "overview",
        "me",
        "administrators",
        "domains",
        "aliases",
        "users",
        "queue",
        "protocols",
        "protocols/access",
        "webmail",
        "dns-identity",
        "integrations/cloudflare",
        "hosts",
        "certificates",
        "migrations",
        "backups",
        "logs/settings",
        "traffic",
        "traffic/stats",
        "spam",
        "antivirus",
        "updates/components",
        "transport",
        "notifications",
        "forwarders",
    ] {
        let path = format!("/api/v1/admin/{resource}");
        read(&r, &path, &reader).await;
    }
    let maintenance = "/api/v1/admin/updates/components";
    call(
        &r,
        "POST",
        maintenance,
        &reader,
        json!({"action":"check"}),
        403,
    )
    .await;
    call(
        &r,
        "POST",
        maintenance,
        &writer,
        json!({"action":"unknown"}),
        400,
    )
    .await;
    call(
        &r,
        "POST",
        maintenance,
        &writer,
        json!({"action":"check"}),
        400,
    )
    .await;
    for resource in [
        "api-access",
        "management-access",
        "login",
        "factor",
        "recovery",
    ] {
        call(
            &r,
            "GET",
            &format!("/api/v1/admin/{resource}"),
            &writer,
            Value::Null,
            404,
        )
        .await;
    }
    let policy = format!("/api/v1/admin/protocols/access?mailbox={}", user.id);
    let params = json!({"app_only":true,"protocols":["imap","smtp"]});
    call(&r, "PUT", &policy, &reader, params.clone(), 403).await;
    call(&r, "PUT", &policy, &writer, params.clone(), 204).await;
    assert_eq!(read(&r, &policy, &reader).await["policy"], params);
    let (id, secret) = f
        .app
        .issue_app_password(user.id, "Calendar", vec!["caldav".into()], Some(30))
        .await
        .unwrap();
    let (other, _) = f
        .app
        .create_app_password(user.id, "Unaffected")
        .await
        .unwrap();
    let info = read(&r, &policy, &reader).await;
    assert_eq!(info["credentials"].as_array().unwrap().len(), 2);
    assert!(!info.to_string().contains(&secret));
    let url = format!("/api/v1/admin/protocols/credentials/{}/{id}", user.id);
    call(&r, "DELETE", &url, &reader, Value::Null, 403).await;
    call(&r, "DELETE", &url, &writer, Value::Null, 204).await;
    let remaining = f.app.app_passwords(user.id).await.unwrap();
    assert_eq!(remaining.len(), 1);
    assert_eq!(remaining[0]["id"], json!(other));
    let routing = "/api/v1/admin/domains/example.test/routing";
    let input = json!({"plus_addressing":false,"catch_all":null});
    call(&r, "PUT", routing, &reader, input.clone(), 403).await;
    call(&r, "PUT", routing, &writer, input, 204).await;
    assert_eq!(
        read(&r, "/api/admin/domains", &admin).await[0]["plus_addressing"],
        false
    );
    assert_eq!(
        read(&r, "/api/v1/admin/domains", &reader).await[0]["plus_addressing"],
        false
    );
    f.close().await;
}

async fn mail_method(
    r: &Router,
    key: &str,
    owner: uuid::Uuid,
    name: &str,
    mut args: Value,
) -> Value {
    args["accountId"] = json!(owner);
    let response = call(
        r,
        "POST",
        "/api/v1/mail/jmap",
        key,
        json!({
            "using":["urn:ietf:params:jmap:core","urn:ietf:params:jmap:mail"],
            "methodCalls":[[name,args,"test"]]
        }),
        200,
    )
    .await;
    assert_eq!(response["methodResponses"][0][0], name, "{response}");
    response["methodResponses"][0][1].clone()
}

#[tokio::test]
#[ignore = "requires isolated PostgreSQL"]
async fn required_folders_survive_api_and_jmap_edits() {
    let f = Fixture::new().await;
    let u = f.admin().await;
    let admin = f.console_token().await;
    let r = service(&f).await;
    configure(&r, &admin, json!([]), 100, Value::Null).await;
    let key = grant(&r, &admin, "webmail", Some(&u.email)).await;
    let boxes = mail_method(&r, &key, u.id, "Mailbox/get", json!({})).await;
    let folder = |role: &str| {
        boxes["list"]
            .as_array()
            .unwrap()
            .iter()
            .find(|f| f["role"] == role)
            .unwrap()
    };
    let sent = folder("sent")["id"].as_str().unwrap();
    let junk = folder("junk")["id"].as_str().unwrap();
    let drafts = folder("drafts")["id"].as_str().unwrap();
    let trash = folder("trash")["id"].as_str().unwrap();
    let failed = mail_method(
        &r,
        &key,
        u.id,
        "Mailbox/set",
        json!({
            "update":{drafts:{"role":null}},
            "destroy":[junk,trash],"onDestroyRemoveEmails":true,
            "create":{"project":{"name":"Project"}}
        }),
    )
    .await;
    let (status, _, _) = http_request(
        &r,
        "DELETE",
        &format!("/api/v1/folders/{sent}"),
        Some(&key),
        None,
        Value::Null,
        true,
    )
    .await;
    let (accepted, _, _) = http_request(
        &r,
        "POST",
        "/api/v1/messages/send",
        Some(&key),
        None,
        json!({"to":[u.email],"subject":"after folder edit","text":"Local"}),
        true,
    )
    .await;
    let project = failed["created"]["project"]["id"].as_str().unwrap();
    let reassigned = mail_method(
        &r,
        &key,
        u.id,
        "Mailbox/set",
        json!({
            "update":{sent:{"role":null},project:{"role":"sent"}}
        }),
    )
    .await;
    f.close().await;
    assert_eq!(
        (status, accepted),
        (403, 202),
        "Deleting Sent must not disable delivery"
    );
    for role in ["inbox", "sent", "junk", "trash", "drafts"] {
        assert_eq!(folder(role)["myRights"]["mayDelete"], false);
    }
    assert_eq!(failed["notUpdated"][drafts]["type"], "forbidden");
    for id in [junk, trash] {
        assert_eq!(failed["notDestroyed"][id]["type"], "forbidden");
    }
    assert_eq!(
        reassigned["updated"].as_object().unwrap().len(),
        2,
        "{reassigned}"
    );
}

#[tokio::test]
#[ignore = "requires isolated PostgreSQL"]
async fn moving_into_an_existing_membership_updates_sync_and_keeps_the_message() {
    let f = Fixture::new().await;
    let u = f.admin().await;
    let r = service(&f).await;
    let admin = f.console_token().await;
    configure(&r, &admin, json!([]), 100, Value::Null).await;
    let key = grant(&r, &admin, "webmail", Some(&u.email)).await;
    let inbox = f.app.mailbox_named(u.id, "INBOX").await.unwrap().id;
    let archive = f.app.mailbox_named(u.id, "Archive").await.unwrap().id;
    let (id, _) = f
        .app
        .append(u.id, inbox, super::message(&u.email), vec![], None)
        .await
        .unwrap();
    let added = mail_method(
        &r,
        &key,
        u.id,
        "Email/set",
        json!({"update":{id.to_string():{
            "mailboxIds":{inbox.to_string():true,archive.to_string():true}
        }}}),
    )
    .await;
    assert!(added["updated"].get(id.to_string()).is_some(), "{added}");
    f.app
        .store_flags(u.id, archive, id, "add", &["\\Deleted".into()])
        .await
        .unwrap();
    let before = mail_method(
        &r,
        &key,
        u.id,
        "Email/get",
        json!({"ids":[id],"properties":["mailboxIds"]}),
    )
    .await;
    let path = "/api/v1/messages?folder=Archive";
    let old_uid = read(&r, path, &key).await["items"][0]["uid"].clone();
    call(
        &r,
        "POST",
        &format!("/api/v1/messages/{id}/move"),
        &key,
        json!({"from_folder":inbox,"to_folder":archive}),
        204,
    )
    .await;
    let changes = mail_method(
        &r,
        &key,
        u.id,
        "Email/changes",
        json!({"sinceState":before["state"]}),
    )
    .await;
    let after = read(&r, path, &key).await;
    let source = read(&r, "/api/v1/messages", &key).await;
    let op = f.operator().await;
    assert!(f.app.learning_stats(&op).await.unwrap().is_empty());
    let junk = f.app.mailbox_named(u.id, "Junk").await.unwrap().id;
    for (folder, label) in [(junk, "spam"), (inbox, "safe")] {
        let update = mail_method(
            &r,
            &key,
            u.id,
            "Email/set",
            json!({"update":{id.to_string():{"mailboxIds":{folder.to_string():true}}}}),
        )
        .await;
        assert!(update["updated"].get(id.to_string()).is_some(), "{update}");
        let stats = f.app.learning_stats(&op).await.unwrap();
        assert_eq!(stats[0][label], 1);
        assert_eq!(stats[0]["id"], json!(u.id));
    }
    f.close().await;
    assert_eq!(changes["updated"], json!([id]));
    assert_eq!(source["items"], json!([]));
    assert_eq!(after["items"].as_array().unwrap().len(), 1);
    assert_eq!(after["items"][0]["uid"], old_uid);
    assert!(
        !after["items"][0]["flags"]
            .as_array()
            .unwrap()
            .contains(&json!("\\Deleted"))
    );
}

#[tokio::test]
#[ignore = "requires isolated PostgreSQL"]
async fn idempotency_and_delivery_events_commit_together() {
    let f = Fixture::new().await;
    let sender = f.admin().await;
    let admin = f.console_token().await;
    let r = service(&f).await;
    configure(&r, &admin, json!([]), 100, Value::Null).await;
    let key = grant(&r, &admin, "mail_send", Some(&sender.email)).await;
    let other = grant(&r, &admin, "mail_read_send", Some(&sender.email)).await;
    let access = read(&r, SETTINGS, &admin).await;
    assert_eq!(access["webhook"]["events"], json!([]));
    // Exercise durable capture without opening an external HTTP connection.
    sqlx::query("UPDATE mail_webhook SET events='{incoming,delivered,deferred,bounced}'")
        .execute(&f.app.pool)
        .await
        .unwrap();
    let send = |subject: &str| {
        let req = axum::http::Request::builder()
            .uri("/api/v1/messages/send")
            .method("POST")
            .header("host", "mail.example.test")
            .header("x-api-key", &key)
            .header("idempotency-key", "payment-7")
            .header("content-type", "application/json")
            .extension(Transport {
                secure: true,
                peer: LOCAL.parse().unwrap(),
                channel_binding: None,
            })
            .body(axum::body::Body::from(
                json!({"to":[sender.email,"r@external.test"],"text":"hello","subject":subject})
                    .to_string(),
            ))
            .unwrap();
        r.clone().oneshot(req)
    };
    let (a, b) = tokio::join!(send("hello"), send("hello"));
    let mut receipts = vec![];
    for v in [a.unwrap(), b.unwrap()] {
        assert_eq!(v.status(), 202);
        let b = axum::body::to_bytes(v.into_body(), 4096).await.unwrap();
        receipts.push(serde_json::from_slice::<Value>(&b).unwrap());
    }
    assert_eq!(receipts[0], receipts[1]);
    assert_eq!(send("new").await.unwrap().status(), 409);
    let path = format!(
        "/api/v1/deliveries/{}",
        receipts[0]["delivery_id"].as_str().unwrap()
    );
    call(&r, "GET", &path, &other, Value::Null, 404).await;
    let v = read(&r, &path, &key).await;
    assert_eq!(v["recipients"][0]["status"], "delivered");
    assert_eq!(v["recipients"][1]["status"], "queued");
    assert_eq!(
        sqlx::query_scalar::<_, i64>(
            "SELECT count(*) FROM queue WHERE recipient='r@external.test'"
        )
        .fetch_one(&f.app.pool)
        .await
        .unwrap(),
        1
    );
    sqlx::query("UPDATE queue SET lease_token=gen_random_uuid() WHERE recipient='r@external.test'")
        .execute(&f.app.pool)
        .await
        .unwrap();
    sqlx::query("UPDATE queue SET lease_token=NULL,last_error='fixture',attempts=1 WHERE recipient='r@external.test'").execute(&f.app.pool).await.unwrap();
    assert_eq!(
        read(&r, &path, &key).await["recipients"][1]["status"],
        "deferred"
    );
    sqlx::query("UPDATE queue SET status='failed',completed_at=now(),blob_id=NULL WHERE recipient='r@external.test'").execute(&f.app.pool).await.unwrap();
    assert_eq!(
        read(&r, &path, &key).await["recipients"][1]["status"],
        "bounced"
    );
    let events: Vec<String> =
        sqlx::query_scalar("SELECT event FROM mail_webhook_jobs ORDER BY event")
            .fetch_all(&f.app.pool)
            .await
            .unwrap();
    assert_eq!(events, ["bounced", "deferred", "delivered", "incoming"]);
    call(
        &r,
        "PUT",
        "/api/admin/api-access/webhook",
        &admin,
        json!({"revision":access["webhook"]["revision"],"events":[]}),
        204,
    )
    .await;
    assert_eq!(read(&r, SETTINGS, &admin).await["webhook"]["pending"], 0);
    f.close().await;
}
