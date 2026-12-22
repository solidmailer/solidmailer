use super::{Fixture, http_request, screening};
use axum::{Json, Router, routing::post};
use serde_json::{Value, json};
use solidmailer::http::{HttpState, router};
use std::time::Duration;

const ADMIN: &str = "/api/admin/integrations/ai";
async fn send(
    app: &Router,
    method: &str,
    path: &str,
    token: &str,
    input: Value,
    expect: u16,
) -> Value {
    let (status, _, data) = http_request(app, method, path, Some(token), None, input, true).await;
    assert_eq!(status, expect, "{method} {path} {data}");
    data
}

#[tokio::test]
#[ignore = "isolated PostgreSQL and an exclusive loopback provider fixture"]
async fn ai_permissions_privacy_delivery_and_concurrent_limits() {
    // Bind before enabling any task. Never call an existing model.
    let listener = tokio::net::TcpListener::bind("127.0.0.1:11434")
        .await
        .unwrap();
    let (observed, mut events) = tokio::sync::mpsc::channel(20);
    let fake=Router::new().route("/api/show",post(|Json(input):Json<Value>|async move{
        assert_eq!(input.as_object().unwrap().len(),1);
        Json(if input["model"]=="alias" {json!({"details":{},"remote_host":"https://external.invalid"})} else { json!({"details":{}}) })
    })).route("/api/chat",post(move |Json(input):Json<Value>|{
        let sent=observed.clone();
        async move{
            let reply=match input["model"].as_str().unwrap(){
                "risk"=>r#"{"risk":"high","evidence":[{"signal":"payment_change","quote":"changed payment details"},{"signal":"urgency","quote":"today"},{"signal":"credentials","quote":"invented"}]}"#,
                "draft"=>"Here is my reply",
                "translate"=>"Bonjour",
                "fail"=>return Json(json!({"error":"private test key or message"})),
                _=>"Summary",
            };
            sent.send(input).await.unwrap();
            Json(json!({"message":{"content":reply},"done_reason":"stop","prompt_eval_count":50,"eval_count":10}))
        }
    }));
    let service = tokio::spawn(async move { axum::serve(listener, fake).await.unwrap() });
    let f = Fixture::new().await;
    let user = f.admin().await;
    let admin = f.console_token().await;
    let token = f.app.create_session(user.id).await.unwrap();
    let other = f
        .app
        .create_user(
            &f.operator().await,
            "alice@example.test",
            "Alice",
            "correct alice password".into(),
            "user",
            1048576,
        )
        .await
        .unwrap();
    let alice = f.app.create_session(other.id).await.unwrap();
    let api = router(HttpState {
        app: f.app.clone(),
        tls: solidmailer::tls::TlsManager::open(&f.app.config)
            .await
            .unwrap(),
    });
    send(&api, "GET", ADMIN, &token, Value::Null, 403).await;
    let status = send(&api, "GET", ADMIN, &admin, Value::Null, 200).await;
    assert_eq!(status["settings"]["enabled"], false);
    assert_eq!(
        send(&api, "GET", "/api/mail/ai", &token, Value::Null, 200).await["available"],
        false
    );
    let mut update = json!({"revision":status["revision"],"settings":{"enabled":true,"routes":{"summary":{"provider":"openai","model":"text"}}},"keys":{"openai":"test-key-not-for-mail"}});
    send(&api, "PUT", ADMIN, &admin, update.clone(), 400).await; // local-only
    update["settings"]["local_only"] = json!(false);
    send(&api, "PUT", ADMIN, &admin, update.clone(), 204).await;
    send(&api, "PUT", ADMIN, &admin, update.clone(), 409).await;
    let status = send(&api, "GET", ADMIN, &admin, Value::Null, 200).await;
    assert!(!status.to_string().contains("test-key"));
    assert_eq!(status["connected"], json!(["openai"]));
    let ciphertext: Vec<u8> =
        sqlx::query_scalar("SELECT value FROM service_secrets WHERE purpose='ai.openai'")
            .fetch_one(&f.app.pool)
            .await
            .unwrap();
    assert!(!String::from_utf8_lossy(&ciphertext).contains("test-key"));
    let mut update = json!({"revision":status["revision"],"keys":{"openai":null},"settings":{
        "enabled":true,"allow":["example.test"],"automatic":true,"min_score":0,"monthly_requests":10,
        "routes":{"phishing":{"provider":"ollama","model":"risk"},"summary":{"provider":"ollama","model":"sum"},
        "translation":{"provider":"ollama","model":"translate"},"reply":{"provider":"ollama","model":"draft"}}}});
    send(&api, "PUT", ADMIN, &admin, update.clone(), 204).await;
    assert!(
        screening::inbound(&f, "Review changed payment details today 123456")
            .await
            .starts_with("250")
    );
    assert!(events.try_recv().is_err());
    let id = f.app.messages(user.id, None, 1, 0).await.unwrap()[0].id;
    let path = format!("/api/mail/ai/{id}");
    let info = send(&api, "GET", &path, &token, Value::Null, 200).await;
    assert_eq!(info["pending"], true);
    let worker = tokio::spawn(solidmailer::ai::worker(f.app.clone()));
    let first = tokio::time::timeout(Duration::from_secs(5), events.recv())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(first["model"], "risk");
    assert!(!first.to_string().contains("123456"));
    assert!(!first.to_string().contains("admin@example.test"));
    tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            let v = send(&api, "GET", &path, &token, Value::Null, 200).await;
            if v["risk"]["risk"] == "high" {
                assert_eq!(v["risk"]["signals"], json!(["payment_change", "urgency"]));
                assert!(v["risk"].get("evidence").is_none());
                assert!(!v["risk"].to_string().contains("changed payment details"));
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    })
    .await
    .unwrap();
    worker.abort();
    let rev = info["revision"].clone();
    let request = json!({"revision":rev,"task":"summary","thread":true});
    send(&api, "POST", &path, &alice, request.clone(), 404).await;
    send(&api, "GET", &path, &alice, Value::Null, 404).await;
    assert_eq!(f.app.messages(user.id, None, 5, 0).await.unwrap().len(), 1);
    assert_eq!(first["format"]["type"], "object");
    // All these messages are in the same conversation. Only the received
    // message and the ordinary sent copy should be shared for a summary.
    for (folder, flag, body) in [
        ("Sent", None, "prior reply"),
        ("Trash", None, "hidden trash"),
        ("Junk", None, "hidden junk"),
        ("Drafts", None, "hidden unsent"),
        ("INBOX", Some("\\Draft"), "hidden draft flag"),
        ("INBOX", Some("\\Deleted"), "hidden deleted flag"),
        ("INBOX", Some("$junk"), "hidden junk flag"),
    ] {
        let mailbox = f.app.mailbox_named(user.id, folder).await.unwrap();
        let raw = format!("From: sender@remote.test\r\nSubject: Review\r\n\r\n{body}\r\n");
        let (added, _) = f
            .app
            .append(
                user.id,
                mailbox.id,
                raw.into_bytes(),
                flag.into_iter().map(String::from).collect(),
                None,
            )
            .await
            .unwrap();
        sqlx::query("UPDATE messages SET thread_id=(SELECT thread_id FROM messages WHERE id=$1) WHERE id=$2")
            .bind(id).bind(added).execute(&f.app.pool).await.unwrap();
    }
    for (task, output) in [
        ("summary", "Summary"),
        ("translation", "Bonjour"),
        ("reply", "Here is my reply"),
    ] {
        let result = send(
            &api,
            "POST",
            &path,
            &token,
            json!({"revision":rev,"task":task,"language":"French","notes":"Thank you","thread":task=="summary"}),
            200,
        )
        .await;
        assert_eq!(result["text"], output);
        let sent = events.recv().await.unwrap();
        assert!(sent.get("format").is_none());
        assert!(!sent.to_string().contains("hidden"));
        assert_eq!(sent.to_string().contains("prior reply"), task == "summary");
        assert_eq!(result["messages"], if task == "summary" { 2 } else { 1 });
    }

    let status = send(&api, "GET", ADMIN, &admin, Value::Null, 200).await;
    assert_eq!(status["connected"], json!([]));
    assert_eq!(status["usage"].as_array().unwrap().len(), 4);
    assert!(
        status["usage"]
            .as_array()
            .unwrap()
            .iter()
            .all(|v| v["tokens"] == 60)
    );
    send(
        &api,
        "PUT",
        "/api/mail/ai",
        &token,
        json!({"opted_out":true}),
        204,
    )
    .await;
    send(&api, "POST", &path, &token, request.clone(), 403).await;
    send(
        &api,
        "PUT",
        "/api/mail/ai",
        &token,
        json!({"opted_out":false}),
        204,
    )
    .await;
    assert!(send(&api, "GET", &path, &token, Value::Null, 200).await["risk"].is_null());
    update["revision"] = rev.clone();
    update["settings"]["exclude"] = json!(["admin@example.test"]);
    send(&api, "PUT", ADMIN, &admin, update.clone(), 204).await;
    send(&api, "POST", &path, &token, request.clone(), 403).await;
    update["revision"] =
        send(&api, "GET", ADMIN, &admin, Value::Null, 200).await["revision"].clone();
    update["settings"]["exclude"] = json!([]);
    update["settings"]["monthly_requests"] = json!(5);
    send(&api, "PUT", ADMIN, &admin, update.clone(), 204).await;
    send(&api, "POST", &path, &token, request, 409).await;
    let rev = send(&api, "GET", &path, &token, Value::Null, 200).await["revision"].clone();
    let request = json!({"revision":rev,"task":"summary"});
    let one = http_request(
        &api,
        "POST",
        &path,
        Some(&token),
        None,
        request.clone(),
        true,
    );
    let two = http_request(&api, "POST", &path, Some(&token), None, request, true);
    let (a, b) = tokio::join!(one, two);
    let mut codes = [a.0, b.0];
    codes.sort();
    assert_eq!(codes, [200, 400]);
    update["revision"] = rev;
    update["settings"]["monthly_requests"] = json!(10);
    update["settings"]["monthly_tokens"] = json!(301);
    send(&api, "PUT", ADMIN, &admin, update.clone(), 204).await;
    let rev = send(&api, "GET", &path, &token, Value::Null, 200).await["revision"].clone();
    let message = send(
        &api,
        "POST",
        &path,
        &token,
        json!({"revision":rev,"task":"summary"}),
        400,
    )
    .await;
    assert!(
        message["message"]
            .as_str()
            .unwrap()
            .contains("token budget")
    );
    update["revision"] = rev;
    update["settings"]["monthly_tokens"] = json!(0);
    update["settings"]["routes"]["summary"]["model"] = json!("fail");
    send(&api, "PUT", ADMIN, &admin, update, 204).await;
    let rev = send(&api, "GET", &path, &token, Value::Null, 200).await["revision"].clone();
    let failure = send(
        &api,
        "POST",
        &path,
        &token,
        json!({"revision":rev,"task":"summary"}),
        400,
    )
    .await;
    assert!(!failure.to_string().contains("private"));
    let state = send(&api, "GET", ADMIN, &admin, Value::Null, 200).await;
    let mut s = state["settings"].clone();
    s["routes"]["summary"]["model"] = json!("alias");
    send(
        &api,
        "PUT",
        ADMIN,
        &admin,
        json!({"revision":state["revision"],"settings":s}),
        204,
    )
    .await;
    let rev = send(&api, "GET", &path, &token, Value::Null, 200).await["revision"].clone();
    let failure = send(
        &api,
        "POST",
        &path,
        &token,
        json!({"revision":rev,"task":"summary"}),
        400,
    )
    .await;
    assert!(failure["message"].as_str().unwrap().contains("local model"));
    for (field, limit) in [
        ("daily_per_mailbox", "Daily AI"),
        ("budget_cents", "spending budget"),
    ] {
        let state = send(&api, "GET", ADMIN, &admin, Value::Null, 200).await;
        let mut settings = state["settings"].clone();
        settings["routes"]["summary"] =
            json!({"provider":"ollama","model":"sum","input_rate":10000,"output_rate":10000});
        settings["daily_per_mailbox"] = json!(25);
        settings[field] = json!(1);
        send(
            &api,
            "PUT",
            ADMIN,
            &admin,
            json!({"revision":state["revision"],"settings":settings}),
            204,
        )
        .await;
        let rev = send(&api, "GET", &path, &token, Value::Null, 200).await["revision"].clone();
        let failure = send(
            &api,
            "POST",
            &path,
            &token,
            json!({"revision":rev,"task":"summary"}),
            400,
        )
        .await;
        assert!(failure["message"].as_str().unwrap().contains(limit));
    }
    service.abort();
    f.close().await;
}
