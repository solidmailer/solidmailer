use super::*;
use axum::{
    Json, Router,
    body::to_bytes,
    extract::{Query, Request, State},
    response::IntoResponse,
    routing::any,
};
use std::{
    collections::HashMap,
    sync::{Arc, Mutex},
};

#[derive(Default)]
struct Mock {
    entries: Vec<Value>,
    calls: usize,
}
async fn provider(
    State(state): State<Arc<Mutex<Mock>>>,
    Query(query): Query<HashMap<String, String>>,
    request: Request,
) -> axum::response::Response {
    let token = request
        .headers()
        .get("authorization")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    if token != "Bearer opaque-test-token" {
        return (
            axum::http::StatusCode::FORBIDDEN,
            Json(json!({"success":false,"errors":[{"message":"a sensitive upstream message"}]})),
        )
            .into_response();
    }
    let path = request.uri().path().to_owned();
    let method = request.method().clone();
    if path == "/zones" {
        return Json(json!({"success":true,"result":if query.get("name").is_none_or(|v|v=="example.test"){vec![json!({"id":"0123456789abcdef0123456789abcdef","name":"example.test","status":"active"})]}else{vec![]}})).into_response();
    }
    if method == Method::DELETE {
        let id = path.rsplit('/').next().unwrap();
        state.lock().unwrap().entries.retain(|e| e["id"] != id);
        return Json(json!({"success":true,"result":{"id":id}})).into_response();
    }
    if path.ends_with("/dns_records") && method == Method::POST {
        let mut body: Value =
            serde_json::from_slice(&to_bytes(request.into_body(), 16384).await.unwrap()).unwrap();
        let mut state = state.lock().unwrap();
        body["id"] = json!(format!("{:032x}", state.entries.len() + 1));
        state.entries.push(body.clone());
        return Json(json!({"success":true,"result":body})).into_response();
    }
    let mut state = state.lock().unwrap();
    state.calls += 1;
    let mut entries: Vec<_> = state
        .entries
        .iter()
        .filter(|e| Some(e["name"].as_str().unwrap()) == query.get("name").map(String::as_str))
        .cloned()
        .collect();
    if state.calls % 2 == 0 {
        entries.reverse();
    }
    Json(json!({"success":true,"result":entries})).into_response()
}
#[tokio::test]
async fn cloudflare_preserves_other_txt_records_and_detects_conflicts_and_proxies() {
    let state = Arc::new(Mutex::new(Mock::default()));
    state.lock().unwrap().entries.push(json!({"id":"1","type":"TXT","name":"example.test","content":"google-site-verification=test"}));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    let routes = Router::new()
        .route("/{*path}", any(provider))
        .with_state(state.clone());
    let task = tokio::spawn(async move {
        axum::serve(listener, routes).await.unwrap();
    });
    let client = Cloudflare {
        client: Client::builder()
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .unwrap(),
        base: base.clone(),
        token: zeroize::Zeroizing::new(b"opaque-test-token".to_vec()),
    };
    let mut record = Record {
        kind: "TXT".into(),
        name: "example.test".into(),
        content: "v=spf1 mx ~all".into(),
        priority: None,
    };
    assert_eq!(client.inspect(&record).await.unwrap().0.status, "missing");
    let _:Value=client.request(Method::POST,"/zones/0123456789abcdef0123456789abcdef/dns_records",&[],Some(json!({"type":"TXT","name":"example.test","content":"\"v=spf1 mx include:_spf.example.net -all\""}))).await.unwrap();
    let (first, a) = client.inspect(&record).await.unwrap();
    let (_, b) = client.inspect(&record).await.unwrap();
    assert_eq!(first.status, "correct");
    let long = format!("v=DKIM1; p={}", "A".repeat(500));
    assert_eq!(dns::txt(&quoted_txt(&long)), long);
    assert_eq!(a, b, "record order changed a plan fingerprint");
    assert_eq!(state.lock().unwrap().entries.len(), 2);
    state
        .lock()
        .unwrap()
        .entries
        .push(json!({"id":"3","type":"TXT","name":"example.test","content":"v=spf1 -all"}));
    assert_eq!(client.inspect(&record).await.unwrap().0.status, "conflict");
    record.kind = "A".into();
    record.name = "mail.example.test".into();
    record.content = "203.0.113.10".into();
    state.lock().unwrap().entries.push(json!({"id":"4","type":"A","name":"mail.example.test","content":"203.0.113.10","proxied":true}));
    assert_eq!(client.inspect(&record).await.unwrap().0.status, "conflict");
    let srv = Record {
        name: "_imaps._tcp.example.test".into(),
        kind: "SRV".into(),
        content: "0 1 993 mail.example.test".into(),
        priority: None,
    };
    let body = dns_payload(&srv).unwrap();
    assert_eq!(
        body["data"],
        json!({"weight":1,"priority":0,"port":993,"target":"mail.example.test"})
    );
    let _: Value = client
        .request(
            Method::POST,
            "/zones/0123456789abcdef0123456789abcdef/dns_records",
            &[],
            Some(body),
        )
        .await
        .unwrap();
    assert_eq!(client.inspect(&srv).await.unwrap().0.status, "correct");
    let (zone, keep) = client
        .create_txt("_acme-challenge.example.test", "independent", "existing")
        .await
        .unwrap();
    let (_, issued) = client
        .create_txt("_acme-challenge.example.test", "temporary", "validation")
        .await
        .unwrap();
    client.delete_txt(&zone, &issued).await.unwrap();
    assert!(
        state
            .lock()
            .unwrap()
            .entries
            .iter()
            .any(|e| e["id"] == keep)
    );
    assert!(
        !state
            .lock()
            .unwrap()
            .entries
            .iter()
            .any(|e| e["id"] == issued)
    );
    // Existing legacy keys need manual replacement, never a second TXT.
    {
        use base64::{Engine, engine::general_purpose::STANDARD};
        let pair = rcgen::KeyPair::generate_for(&rcgen::PKCS_RSA_SHA256).unwrap();
        let raw = STANDARD.encode(pair.public_key_raw());
        let dkim = dns::dkim_record("example.test", "sm1", &raw);
        let old = format!("v=DKIM1; k=rsa; p={raw}");
        let (zone, id) = client.create_txt(&dkim.name, &old, "legacy").await.unwrap();
        let item = client.inspect(&dkim).await.unwrap().0;
        assert_eq!(item.status, "conflict");
        assert_eq!(item.detail, dns::LEGACY_DKIM);
        assert_ne!(item.record.content, old);
        client.delete_txt(&zone, &id).await.unwrap();
        client
            .create_txt(&dkim.name, &dkim.content, "spki")
            .await
            .unwrap();
        assert_eq!(client.inspect(&dkim).await.unwrap().0.status, "correct");
        client
            .create_txt(&dkim.name, &old, "duplicate")
            .await
            .unwrap();
        assert_eq!(client.inspect(&dkim).await.unwrap().0.status, "conflict");
    }
    let rejected = Cloudflare {
        client: client.client.clone(),
        base,
        token: zeroize::Zeroizing::new(b"invalid-secret-token".to_vec()),
    };
    let error = rejected
        .request::<Vec<Zone>>(Method::GET, "/zones", &[], None)
        .await
        .err()
        .unwrap();
    assert!(
        !error.to_string().contains("sensitive upstream")
            && !error.to_string().contains("invalid-secret")
    );
    task.abort();
    let _ = task.await;
}
