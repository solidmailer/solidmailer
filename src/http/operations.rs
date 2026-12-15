use super::*;
use crate::traffic::{Limit, Policy, Search};
use axum::extract::Query;

pub(super) fn routes() -> Router<HttpState> {
    Router::new()
        .route("/api/admin/traffic", get(settings).put(update))
        .route("/api/admin/traffic/limits", put(limit))
        .route("/api/admin/traffic/stats", get(stats))
        .route("/api/admin/tracking", get(tracking))
        .route("/api/admin/audit", get(audit))
        .layer(DefaultBodyLimit::max(16 * 1024))
}
async fn settings(State(s): State<HttpState>, actor: Actor) -> Result<Json<Value>, ApiError> {
    Ok(Json(s.app.traffic_settings(&actor.user).await?))
}
async fn update(
    State(s): State<HttpState>,
    actor: Actor,
    Json(input): Json<Policy>,
) -> Result<StatusCode, ApiError> {
    s.app.update_traffic_policy(&actor.user, input).await?;
    Ok(StatusCode::NO_CONTENT)
}
async fn limit(
    State(s): State<HttpState>,
    actor: Actor,
    Json(input): Json<Limit>,
) -> Result<StatusCode, ApiError> {
    s.app.set_send_limit(&actor.user, input).await?;
    Ok(StatusCode::NO_CONTENT)
}
async fn stats(State(s): State<HttpState>, actor: Actor) -> Result<Json<Value>, ApiError> {
    Ok(Json(s.app.mail_stats(&actor.user).await?))
}
async fn tracking(
    State(s): State<HttpState>,
    actor: Actor,
    Query(input): Query<Search>,
) -> Result<Json<Vec<Value>>, ApiError> {
    Ok(Json(s.app.track_mail(&actor.user, input).await?))
}
async fn audit(
    State(s): State<HttpState>,
    actor: Actor,
    Query(input): Query<Search>,
) -> Result<Json<Vec<Value>>, ApiError> {
    Ok(Json(s.app.audit_history(&actor.user, input).await?))
}
