use super::{
    problem,
    types::{current, state},
};
use crate::{
    core::App,
    http::{Actor, HttpState},
};
use axum::{
    extract::{Query, State},
    http::StatusCode,
    response::{
        IntoResponse, Response,
        sse::{Event, Sse},
    },
};
use serde::Deserialize;
use serde_json::{Value, json};
use std::{convert::Infallible, time::Duration};
use tokio::sync::broadcast;
use uuid::Uuid;

const ENTITIES: [&str; 6] = [
    "Email",
    "Mailbox",
    "Thread",
    "Identity",
    "EmailSubmission",
    "EmailDelivery",
];
#[derive(Deserialize)]
pub(super) struct Parameters {
    #[serde(rename = "accountId")]
    account: Option<Uuid>,
    types: Option<String>,
    closeafter: Option<String>,
    ping: Option<u64>,
}
pub(super) async fn events(
    State(http): State<HttpState>,
    actor: Actor,
    Query(parameters): Query<Parameters>,
) -> Response {
    let types = parameters.types.unwrap_or("*".into());
    let types = if types == "*" {
        ENTITIES.to_vec()
    } else {
        let mut selected = Vec::new();
        for name in types.split(',') {
            let Some(name) = ENTITIES.iter().find(|value| **value == name).copied() else {
                return problem(StatusCode::BAD_REQUEST, "invalidArguments");
            };
            if !selected.contains(&name) {
                selected.push(name);
            }
        }
        selected
    };
    let close = parameters.closeafter.unwrap_or("no".into());
    if !matches!(close.as_str(), "no" | "state") {
        return problem(StatusCode::BAD_REQUEST, "invalidArguments");
    }
    let ping = parameters.ping.unwrap_or(30).clamp(30, 300);
    let owner = parameters.account.unwrap_or(actor.user.id);
    if http.app.grant(&actor.user, owner).await.is_err() {
        return problem(StatusCode::NOT_FOUND, "accountNotFound");
    }
    let rx = http.app.changes.subscribe();
    struct Stream {
        http: HttpState,
        owner: Uuid,
        actor: Actor,
        rx: broadcast::Receiver<crate::core::ChangeNotice>,
        types: Vec<&'static str>,
        close: bool,
        closed: bool,
        initial: bool,
        ping: u64,
        authorize_at: tokio::time::Instant,
        previous: Option<Value>,
    }
    impl Stream {
        async fn valid(&self) -> bool {
            if let Some(p) = &self.actor.principal {
                p.valid(&self.http.app.pool).await.unwrap_or(false)
            } else if let Some(secret) = &self.actor.session {
                matches!(self.http.app.session(secret).await,Ok(Some(user)) if user.id==self.actor.user.id)
            } else {
                false
            }
        }
    }
    let initial = Stream {
        http,
        owner,
        actor,
        rx,
        types,
        close: close == "state",
        closed: false,
        initial: true,
        ping,
        authorize_at: tokio::time::Instant::now() + Duration::from_secs(ping),
        previous: None,
    };
    let stream = futures::stream::unfold(initial, |mut stream| async move {
        if stream.closed {
            return None;
        }
        loop {
            if stream.initial {
                stream.initial = false;
                if !stream.valid().await {
                    return None;
                }
                if stream.owner != stream.actor.user.id
                    && stream
                        .http
                        .app
                        .grant(&stream.actor.user, stream.owner)
                        .await
                        .is_err()
                {
                    return None;
                }
                let (changed, seq) =
                    match snapshot(&stream.http.app, stream.owner, &stream.types).await {
                        Ok(value) => value,
                        Err(_) => return None,
                    };
                if stream.previous.as_ref() == Some(&changed) {
                    continue;
                }
                stream.previous = Some(changed.clone());
                stream.closed = stream.close;
                return Some((Ok::<_,Infallible>(Event::default().event("state").id(format!("{}_{}",stream.owner,seq)).data(json!({"@type":"StateChange","changed":{stream.owner.to_string():changed}}).to_string())),stream));
            }
            tokio::select! {
                notice=stream.rx.recv()=>{
                    match notice {
                        Ok(notice) if notice.owner!=stream.owner=>continue,
                        Err(broadcast::error::RecvError::Closed)=>return None,
                        _=>{stream.initial=true;continue;}
                    }
                }
                _=tokio::time::sleep_until(stream.authorize_at)=>{
                    if !stream.valid().await || stream.http.app.grant(&stream.actor.user,stream.owner).await.is_err(){return None}
                    stream.authorize_at=tokio::time::Instant::now()+Duration::from_secs(stream.ping);
                    return Some((Ok::<_,Infallible>(Event::default().event("ping").data(json!({"interval":stream.ping}).to_string())),stream));
                }
            }
        }
    });
    Sse::new(stream).into_response()
}
async fn snapshot(app: &App, owner: Uuid, types: &[&str]) -> anyhow::Result<(Value, i64)> {
    let mut tx = app.pool.begin().await?;
    sqlx::query("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ READ ONLY")
        .execute(&mut *tx)
        .await?;
    let (sequence, sync_id): (i64, Uuid) = sqlx::query_as(
        "SELECT change_seq,COALESCE(sync_identity,id) FROM users WHERE id=$1 AND active",
    )
    .bind(owner)
    .fetch_one(&mut *tx)
    .await?;
    let mut result = serde_json::Map::new();
    for entity in types {
        result.insert(
            entity.to_string(),
            state(sync_id, entity, current(&mut tx, owner, entity).await?).into(),
        );
    }
    tx.commit().await?;
    Ok((Value::Object(result), sequence))
}
