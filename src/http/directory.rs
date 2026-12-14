use super::{Actor, ApiError, HttpState};
use crate::{
    directory::{AliasOptions, DomainOptions},
    filters::Rules,
    forwarding::{Route, Verification},
};
use axum::{
    Json,
    extract::{Path, State},
    http::StatusCode,
};
use serde::Deserialize;
use serde_json::Value;
use uuid::Uuid;

type Done = Result<StatusCode, ApiError>;

#[derive(Deserialize)]
pub(super) struct Rename {
    email: String,
    retain_alias: bool,
}
pub(super) async fn rename(
    State(s): State<HttpState>,
    actor: Actor,
    Path(id): Path<Uuid>,
    Json(data): Json<Rename>,
) -> Done {
    s.app
        .rename_account(&actor.user, id, &data.email, data.retain_alias)
        .await?;
    Ok(StatusCode::NO_CONTENT)
}
#[derive(Deserialize)]
pub(super) struct Confirm {
    confirm: String,
}
pub(super) async fn remove(
    State(s): State<HttpState>,
    actor: Actor,
    Path(id): Path<Uuid>,
    Json(data): Json<Confirm>,
) -> Done {
    s.app.delete_account(&actor.user, id, &data.confirm).await?;
    Ok(StatusCode::NO_CONTENT)
}
#[derive(Deserialize)]
pub(super) struct Delegate {
    owner_id: Uuid,
    grant: bool,
}
pub(super) async fn delegate(
    State(s): State<HttpState>,
    actor: Actor,
    Path(domain): Path<String>,
    Json(data): Json<Delegate>,
) -> Done {
    s.app
        .set_delegate(&actor.user, &domain, data.owner_id, data.grant)
        .await?;
    Ok(StatusCode::NO_CONTENT)
}
pub(super) async fn options(
    State(s): State<HttpState>,
    actor: Actor,
    Path(domain): Path<String>,
    Json(data): Json<DomainOptions>,
) -> Done {
    s.app.domain_options(&actor.user, &domain, data).await?;
    Ok(StatusCode::NO_CONTENT)
}
pub(super) async fn edit_alias(
    State(s): State<HttpState>,
    actor: Actor,
    Path(address): Path<String>,
    Json(data): Json<AliasOptions>,
) -> Done {
    s.app
        .write_alias(&actor.user, &address, Some(data), false)
        .await?;
    Ok(StatusCode::NO_CONTENT)
}
pub(super) async fn forwarders(
    State(s): State<HttpState>,
    actor: Actor,
) -> Result<Json<Vec<Value>>, ApiError> {
    Ok(Json(s.app.forwarders(&actor.user).await?))
}
pub(super) async fn route(
    State(s): State<HttpState>,
    actor: Actor,
    Json(data): Json<Route>,
) -> Done {
    s.app.set_forwarder(&actor.user, data).await?;
    Ok(StatusCode::NO_CONTENT)
}
pub(super) async fn verify(
    State(s): State<HttpState>,
    actor: Actor,
    Json(data): Json<Verification>,
) -> Done {
    s.app.verify_forwarder(&actor.user, data).await?;
    Ok(StatusCode::NO_CONTENT)
}
pub(super) async fn rules(
    State(s): State<HttpState>,
    actor: Actor,
    Path(id): Path<Uuid>,
) -> Result<Json<Rules>, ApiError> {
    Ok(Json(s.app.rules(&actor.user, id).await?))
}
pub(super) async fn update_rules(
    State(s): State<HttpState>,
    actor: Actor,
    Path(id): Path<Uuid>,
    Json(data): Json<Rules>,
) -> Done {
    s.app.set_rules(&actor.user, id, data).await?;
    Ok(StatusCode::NO_CONTENT)
}
#[derive(Deserialize)]
pub(super) struct Sender {
    address: String,
}
pub(super) async fn sender(
    State(s): State<HttpState>,
    actor: Actor,
    Json(data): Json<Sender>,
) -> Done {
    s.app
        .default_sender(&actor.user, actor.user.id, &data.address)
        .await?;
    Ok(StatusCode::NO_CONTENT)
}
pub(super) async fn test_route(
    State(s): State<HttpState>,
    actor: Actor,
    Json(data): Json<Sender>,
) -> Done {
    s.app.test_forwarder(&actor.user, &data.address).await?;
    Ok(StatusCode::NO_CONTENT)
}
