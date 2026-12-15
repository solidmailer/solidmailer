use super::*;
use crate::traffic::{Limit, Policy, Search};
use axum::extract::Query;

pub(super) fn routes() -> Router<HttpState> {
    Router::new()
        .route("/api/admin/reputation/{domain}", get(reputation))
        .route("/api/admin/reputation/{domain}/dkim/{action}", post(dkim))
        .route(
            "/api/admin/reputation/{domain}/report",
            post(aggregate).layer(DefaultBodyLimit::max(4 * 1024 * 1024)),
        )
        .route("/api/admin/traffic", get(settings).put(update))
        .route("/api/admin/traffic/limits", put(limit))
        .route("/api/admin/traffic/stats", get(stats))
        .route("/api/admin/tracking", get(tracking))
        .route("/api/admin/audit", get(audit))
        .route("/api/admin/spam", get(spam).put(set_spam))
        .route("/api/admin/spam/reports", get(reports))
        .route("/api/admin/quarantine", get(quarantine))
        .route("/api/admin/quarantine/{id}", post(review))
        .route("/api/mail/spam", get(preferences).put(save_preferences))
        .route("/api/mail/spam/{id}", post(report))
        .layer(DefaultBodyLimit::max(300 * 1024))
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

use crate::screening::{Preferences, Settings};
async fn spam(State(s): State<HttpState>, actor: Actor) -> Result<Json<Settings>, ApiError> {
    Ok(Json(s.app.spam_settings(&actor.user).await?))
}
async fn set_spam(
    State(s): State<HttpState>,
    actor: Actor,
    Json(input): Json<Settings>,
) -> Result<StatusCode, ApiError> {
    s.app.set_spam_settings(&actor.user, input).await?;
    Ok(StatusCode::NO_CONTENT)
}
async fn reports(State(s): State<HttpState>, actor: Actor) -> Result<Json<Vec<Value>>, ApiError> {
    Ok(Json(s.app.spam_reports(&actor.user).await?))
}
async fn preferences(
    State(s): State<HttpState>,
    actor: Actor,
) -> Result<Json<Preferences>, ApiError> {
    Ok(Json(s.app.spam_preferences(&actor.user).await?))
}
async fn save_preferences(
    State(s): State<HttpState>,
    actor: Actor,
    Json(input): Json<Preferences>,
) -> Result<StatusCode, ApiError> {
    s.app.set_spam_preferences(&actor.user, input).await?;
    Ok(StatusCode::NO_CONTENT)
}
#[derive(Deserialize)]
struct Report {
    spam: bool,
}
async fn report(
    State(s): State<HttpState>,
    actor: Actor,
    Path(id): Path<Uuid>,
    Json(input): Json<Report>,
) -> Result<StatusCode, ApiError> {
    s.app.report_spam(&actor.user, id, input.spam).await?;
    Ok(StatusCode::NO_CONTENT)
}
async fn quarantine(
    State(s): State<HttpState>,
    actor: Actor,
    Query(input): Query<Search>,
) -> Result<Json<Vec<Value>>, ApiError> {
    Ok(Json(s.app.quarantine(&actor.user, &input.query).await?))
}
#[derive(Deserialize)]
struct Review {
    release: bool,
}
async fn review(
    State(s): State<HttpState>,
    actor: Actor,
    Path(id): Path<Uuid>,
    Json(input): Json<Review>,
) -> Result<StatusCode, ApiError> {
    s.app.review_spam(&actor.user, id, input.release).await?;
    Ok(StatusCode::NO_CONTENT)
}

async fn reputation(
    State(s): State<HttpState>,
    actor: Actor,
    Path(domain): Path<String>,
) -> Result<Json<Value>, ApiError> {
    Ok(Json(s.app.reputation(&actor.user, &domain).await?))
}
async fn dkim(
    State(s): State<HttpState>,
    actor: Actor,
    Path((domain, action)): Path<(String, String)>,
) -> Result<Json<Value>, ApiError> {
    Ok(Json(
        s.app.rotate_dkim(&actor.user, &domain, &action).await?,
    ))
}
async fn aggregate(
    State(s): State<HttpState>,
    actor: Actor,
    Path(domain): Path<String>,
    body: Bytes,
) -> Result<StatusCode, ApiError> {
    s.app.import_aggregate(&actor.user, &domain, &body).await?;
    Ok(StatusCode::NO_CONTENT)
}
