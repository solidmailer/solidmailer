use super::*;
use crate::traffic::{Limit, Policy, Search};
use axum::extract::Query;

pub(super) fn routes() -> Router<HttpState> {
    Router::new()
        .route("/api/branding", get(branding))
        .route("/metrics", get(metrics))
        .route("/readyz", get(ready))
        .route("/.well-known/mta-sts.txt", get(sts))
}
pub(super) fn panel_actions() -> Router<HttpState> {
    Router::new()
        .route("/admin/hosts", get(hosts))
        .route(
            "/admin/hosts/webmail",
            put(set_site).layer(DefaultBodyLimit::max(2 * 1024 * 1024)),
        )
        .route("/admin/hosts/webmail/{name}", get(site).delete(remove_site))
        .route("/admin/certificates", get(certificates))
        .route("/admin/certificates/{name}", post(certificate_action))
        .route("/admin/diagnostics", post(diagnostic_run))
        .route("/admin/diagnostics/{domain}", get(diagnostic_history))
        .route(
            "/admin/diagnostics/analyze",
            post(diagnostic_analyze).layer(DefaultBodyLimit::max(3 * 1024 * 1024)),
        )
        .route(
            "/admin/antivirus",
            get(antivirus).put(antivirus_set).post(antivirus_action),
        )
        .route("/admin/guard", get(guard).put(guard_set))
        .route("/admin/guard/{id}", post(guard_resolve))
        .route("/admin/migrations/sources", get(sources))
        .route("/admin/migrations/discover", post(discover))
        .route("/admin/migrations/sync", post(sync))
        .route("/admin/migrations", get(migrations))
        .route(
            "/mail/import/{kind}",
            post(organizer).layer(DefaultBodyLimit::max(16 * 1024 * 1024)),
        )
        .route(
            "/admin/backups",
            get(backups).put(set_schedule).post(queue_backup),
        )
        .route("/admin/monitor", get(monitor))
        .route("/admin/analyze", post(analyze))
        .route("/admin/delivery-test", post(test_delivery))
        .route("/admin/updates", get(updates))
        .route(
            "/admin/updates/components",
            get(components).post(component_action),
        )
        .route("/admin/notifications", get(center).put(save_channels))
        .route("/admin/notifications/seen", post(seen))
        .route("/admin/transport", get(transport).put(set_transport))
        .route("/admin/transport/{domain}", put(set_domain_policy))
        .route("/admin/reputation/{domain}", get(reputation))
        .route("/admin/reputation/{domain}/dkim/{action}", post(dkim))
        .route(
            "/admin/reputation/{domain}/report",
            post(aggregate).layer(DefaultBodyLimit::max(4 * 1024 * 1024)),
        )
        .route("/admin/traffic", get(settings).put(update))
        .route("/admin/traffic/limits", put(limit))
        .route("/admin/traffic/stats", get(stats))
        .route("/admin/tracking", get(tracking))
        .route("/admin/audit", get(audit))
        .route("/admin/protection/scanners", post(tune))
        .route("/admin/protection", get(protection))
        .route("/admin/protection/rules", get(rule).put(rule_set))
        .route(
            "/admin/protection/test",
            post(simulate).layer(DefaultBodyLimit::max(3 * 1024 * 1024)),
        )
        .route("/admin/spam", get(spam).put(set_spam))
        .route("/admin/spam/reports", get(reports))
        .route("/admin/quarantine", get(quarantine))
        .route("/admin/quarantine/{id}", post(review))
        .route("/mail/spam", get(preferences).put(save_preferences))
        .route("/admin/learning", get(learning))
        .route("/admin/learning/{id}", delete(reset_learning))
        .route("/mail/spam/{id}", post(report).get(explain))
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
async fn stats(
    State(s): State<HttpState>,
    actor: Actor,
    Query(q): Query<Search>,
) -> Result<Json<Value>, ApiError> {
    Ok(Json(s.app.scoped_stats(&actor.user, &q.domain).await?))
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
async fn learning(State(s): State<HttpState>, actor: Actor) -> Result<Json<Vec<Value>>, ApiError> {
    Ok(Json(s.app.learning_stats(&actor.user).await?))
}
async fn reset_learning(
    State(s): State<HttpState>,
    actor: Actor,
    Path(id): Path<Uuid>,
) -> Result<StatusCode, ApiError> {
    s.app.reset_learning(&actor.user, id).await?;
    Ok(StatusCode::NO_CONTENT)
}
async fn explain(
    State(s): State<HttpState>,
    actor: Actor,
    Path(id): Path<Uuid>,
) -> Result<Json<Value>, ApiError> {
    Ok(Json(s.app.explain_filing(&actor.user, id).await?))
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
    Ok(Json(
        s.app
            .quarantine_scoped(&actor.user, &input.query, &input.domain)
            .await?,
    ))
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

use crate::transport::{DomainPolicy, Transport as Outbound};
async fn sts(State(s): State<HttpState>, headers: HeaderMap) -> Result<String, ApiError> {
    let host = headers
        .get(axum::http::header::HOST)
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.parse::<axum::http::uri::Authority>().ok())
        .ok_or(CoreError::NotFound)?;
    Ok(s.app
        .sts_document(&host.host().trim_end_matches('.').to_ascii_lowercase())
        .await?)
}
async fn transport(State(s): State<HttpState>, actor: Actor) -> Result<Json<Value>, ApiError> {
    Ok(Json(s.app.transport_status(&actor.user).await?))
}
async fn set_transport(
    State(s): State<HttpState>,
    actor: Actor,
    Json(input): Json<Outbound>,
) -> Result<StatusCode, ApiError> {
    s.app.set_transport(&actor.user, input).await?;
    Ok(StatusCode::NO_CONTENT)
}
async fn set_domain_policy(
    State(s): State<HttpState>,
    actor: Actor,
    Path(domain): Path<String>,
    Json(input): Json<DomainPolicy>,
) -> Result<StatusCode, ApiError> {
    s.app.set_domain_policy(&actor.user, &domain, input).await?;
    Ok(StatusCode::NO_CONTENT)
}

async fn metrics(
    State(s): State<HttpState>,
    axum::Extension(t): axum::Extension<super::Transport>,
) -> Result<Response, ApiError> {
    if !t.peer.ip().is_loopback() || t.secure || !s.app.config.http_bind.ip().is_loopback() {
        return Err(CoreError::NotFound.into());
    }
    Ok((
        [(
            axum::http::header::CONTENT_TYPE,
            "text/plain; version=0.0.4; charset=utf-8",
        )],
        s.app.metrics().await?,
    )
        .into_response())
}
async fn ready(State(s): State<HttpState>) -> StatusCode {
    let result = async {
        let mut tx = s.app.pool.begin().await?;
        if !sqlx::query_scalar::<_, bool>("SELECT configured FROM settings")
            .fetch_one(&mut *tx)
            .await?
        {
            return Ok::<_, anyhow::Error>(false);
        }
        s.app.check_space(&mut tx, 1).await?;
        Ok(true)
    };
    if matches!(
        tokio::time::timeout(std::time::Duration::from_secs(3), result).await,
        Ok(Ok(true))
    ) {
        StatusCode::OK
    } else {
        StatusCode::SERVICE_UNAVAILABLE
    }
}
async fn monitor(State(s): State<HttpState>, actor: Actor) -> Result<Json<Value>, ApiError> {
    Ok(Json(s.app.monitor(&actor.user).await?))
}
async fn analyze(State(s): State<HttpState>, actor: Actor) -> Result<StatusCode, ApiError> {
    s.app.maintain_database(&actor.user).await?;
    Ok(StatusCode::NO_CONTENT)
}
async fn components(State(s): State<HttpState>, actor: Actor) -> Result<Json<Value>, ApiError> {
    Ok(Json(s.app.components(&actor.user).await?))
}
async fn component_action(
    State(s): State<HttpState>,
    actor: Actor,
    Json(action): Json<crate::components::Request>,
) -> Result<StatusCode, ApiError> {
    s.app.request_component(&actor.user, action).await?;
    Ok(StatusCode::ACCEPTED)
}
async fn updates(State(s): State<HttpState>, actor: Actor) -> Result<Json<Value>, ApiError> {
    s.app.require_admin(&actor.user).await?;
    let _slot = s
        .app
        .external_api_slots
        .try_acquire()
        .map_err(|_| CoreError::RateLimited)?;
    Ok(Json(crate::update::catalog().await?))
}
async fn center(State(s): State<HttpState>, actor: Actor) -> Result<Json<Value>, ApiError> {
    Ok(Json(s.app.notification_center(&actor.user).await?))
}
async fn seen(State(s): State<HttpState>, actor: Actor) -> Result<StatusCode, ApiError> {
    s.app.mark_notifications(&actor.user).await?;
    Ok(StatusCode::NO_CONTENT)
}
async fn save_channels(
    State(s): State<HttpState>,
    actor: Actor,
    Json(input): Json<crate::operations::Channels>,
) -> Result<StatusCode, ApiError> {
    s.app.set_channels(&actor.user, input).await?;
    Ok(StatusCode::NO_CONTENT)
}
#[derive(Deserialize)]
struct Destination {
    email: String,
}
async fn test_delivery(
    State(s): State<HttpState>,
    actor: Actor,
    Json(input): Json<Destination>,
) -> Result<StatusCode, ApiError> {
    s.app.test_delivery(&actor.user, &input.email).await?;
    Ok(StatusCode::NO_CONTENT)
}

async fn backups(State(s): State<HttpState>, actor: Actor) -> Result<Json<Value>, ApiError> {
    Ok(Json(s.app.backup_status(&actor.user).await?))
}
async fn queue_backup(
    State(s): State<HttpState>,
    actor: Actor,
    Json(input): Json<crate::snapshots::Request>,
) -> Result<Json<Value>, ApiError> {
    Ok(Json(
        json!({"job":s.app.queue_backup(&actor.user,input).await?}),
    ))
}
async fn set_schedule(
    State(s): State<HttpState>,
    actor: Actor,
    Json(input): Json<crate::snapshots::Schedule>,
) -> Result<StatusCode, ApiError> {
    s.app.backup_schedule(&actor.user, input).await?;
    Ok(StatusCode::NO_CONTENT)
}

async fn diagnostic_history(
    State(s): State<HttpState>,
    actor: Actor,
    Path(domain): Path<String>,
) -> Result<Json<Value>, ApiError> {
    Ok(Json(s.app.diagnostic_history(&actor.user, &domain).await?))
}
async fn diagnostic_run(
    State(s): State<HttpState>,
    actor: Actor,
    Json(p): Json<crate::diagnostics::Plan>,
) -> Result<Json<Vec<crate::diagnostics::Check>>, ApiError> {
    Ok(Json(s.app.run_diagnostics(&actor.user, p).await?))
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct AuthProbe {
    ip: std::net::IpAddr,
    helo: String,
    sender: String,
    eml: String,
}
async fn diagnostic_analyze(
    State(s): State<HttpState>,
    actor: Actor,
    Json(p): Json<AuthProbe>,
) -> Result<Json<Value>, ApiError> {
    let bytes = STANDARD
        .decode(&p.eml)
        .map_err(|_| ApiError(crate::core::invalid("Expected base64 EML")))?;
    Ok(Json(
        s.app
            .analyze_authentication(&actor.user, p.ip, &p.helo, &p.sender, &bytes)
            .await?,
    ))
}
async fn antivirus(State(s): State<HttpState>, actor: Actor) -> Result<Json<Value>, ApiError> {
    Ok(Json(s.app.antivirus_status(&actor.user).await?))
}
async fn antivirus_set(
    State(s): State<HttpState>,
    actor: Actor,
    Json(p): Json<crate::antivirus::Policy>,
) -> Result<StatusCode, ApiError> {
    s.app.set_antivirus(&actor.user, p).await?;
    Ok(StatusCode::NO_CONTENT)
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct AntivirusAction {
    action: crate::antivirus::Action,
}
async fn antivirus_action(
    State(s): State<HttpState>,
    actor: Actor,
    Json(p): Json<AntivirusAction>,
) -> Result<StatusCode, ApiError> {
    s.app.antivirus_action(&actor.user, p.action).await?;
    Ok(StatusCode::NO_CONTENT)
}
async fn guard(State(s): State<HttpState>, actor: Actor) -> Result<Json<Value>, ApiError> {
    Ok(Json(s.app.guard_status(&actor.user).await?))
}
async fn guard_set(
    State(s): State<HttpState>,
    actor: Actor,
    Json(p): Json<crate::guard::Policy>,
) -> Result<StatusCode, ApiError> {
    s.app.set_guard_policy(&actor.user, p).await?;
    Ok(StatusCode::NO_CONTENT)
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ResolveGuard {
    cancel: bool,
}
async fn guard_resolve(
    State(s): State<HttpState>,
    actor: Actor,
    Path(id): Path<Uuid>,
    Json(p): Json<ResolveGuard>,
) -> Result<StatusCode, ApiError> {
    s.app.resolve_guard(&actor.user, id, p.cancel).await?;
    Ok(StatusCode::NO_CONTENT)
}
async fn sources(State(s): State<HttpState>, actor: Actor) -> Result<Json<Vec<Value>>, ApiError> {
    Ok(Json(s.app.migration_sources(&actor.user).await?))
}
async fn discover(
    State(s): State<HttpState>,
    actor: Actor,
    Json(p): Json<crate::migration::wizard::Request>,
) -> Result<Json<Value>, ApiError> {
    Ok(Json(s.app.wizard(&actor.user, p, true).await?))
}
async fn sync(
    State(s): State<HttpState>,
    actor: Actor,
    Json(p): Json<crate::migration::wizard::Request>,
) -> Result<Json<Value>, ApiError> {
    Ok(Json(s.app.wizard(&actor.user, p, false).await?))
}
async fn migrations(
    State(s): State<HttpState>,
    actor: Actor,
) -> Result<Json<Vec<Value>>, ApiError> {
    Ok(Json(s.app.migrations(&actor.user).await?))
}
async fn organizer(
    State(s): State<HttpState>,
    actor: Actor,
    Path(kind): Path<String>,
    body: Bytes,
) -> Result<Json<Value>, ApiError> {
    if !matches!(kind.as_str(), "calendar" | "contacts") {
        return Err(CoreError::NotFound.into());
    }
    let count = s
        .app
        .import_organizer(&actor.user, &body, kind == "calendar")
        .await?;
    Ok(Json(json!({"count":count})))
}

async fn branding(State(s): State<HttpState>, headers: HeaderMap) -> Result<Json<Value>, ApiError> {
    Ok(Json(
        s.app
            .branding(&super::management_access::hostname(&headers))
            .await?,
    ))
}
async fn hosts(State(s): State<HttpState>, actor: Actor) -> Result<Json<Value>, ApiError> {
    Ok(Json(s.app.browser_hosts(&actor.user).await?))
}
async fn set_site(
    State(s): State<HttpState>,
    actor: Actor,
    Json(input): Json<crate::hosts::WebHost>,
) -> Result<StatusCode, ApiError> {
    s.app.save_web_host(&actor.user, input).await?;
    Ok(StatusCode::NO_CONTENT)
}
async fn site(
    State(s): State<HttpState>,
    actor: Actor,
    Path(name): Path<String>,
) -> Result<Json<Value>, ApiError> {
    s.app.require_admin(&actor.user).await?;
    Ok(Json(s.app.branding(&name).await?))
}
async fn remove_site(
    State(s): State<HttpState>,
    actor: Actor,
    Path(name): Path<String>,
) -> Result<StatusCode, ApiError> {
    s.app.remove_web_host(&actor.user, &name).await?;
    Ok(StatusCode::NO_CONTENT)
}
async fn certificates(State(s): State<HttpState>, actor: Actor) -> Result<Json<Value>, ApiError> {
    Ok(Json(s.tls.certificates(&s.app, &actor.user).await?))
}
async fn certificate_action(
    State(s): State<HttpState>,
    actor: Actor,
    Path(name): Path<String>,
    Json(input): Json<crate::tls::Action>,
) -> Result<StatusCode, ApiError> {
    s.tls
        .certificate_action(&s.app, &actor.user, &name, input)
        .await?;
    Ok(StatusCode::NO_CONTENT)
}

use crate::screening::policies::{Change as RuleChange, Target};
async fn protection(
    State(s): State<HttpState>,
    actor: Actor,
    Query(q): Query<Search>,
) -> Result<Json<Value>, ApiError> {
    Ok(Json(
        s.app.protection_summary(&actor.user, &q.domain).await?,
    ))
}
async fn rule(
    State(s): State<HttpState>,
    actor: Actor,
    Query(q): Query<Target>,
) -> Result<Json<Value>, ApiError> {
    Ok(Json(s.app.protection_rule(&actor.user, q).await?))
}
async fn rule_set(
    State(s): State<HttpState>,
    actor: Actor,
    Json(q): Json<RuleChange>,
) -> Result<StatusCode, ApiError> {
    s.app.set_protection_rule(&actor.user, q).await?;
    Ok(StatusCode::NO_CONTENT)
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Sample {
    target: Target,
    engine: String,
    content: String,
    name: String,
    mime: String,
}
async fn simulate(
    State(s): State<HttpState>,
    actor: Actor,
    Json(q): Json<Sample>,
) -> Result<Json<Value>, ApiError> {
    let raw = STANDARD
        .decode(q.content)
        .map_err(|_| CoreError::Invalid("Invalid sample".into()))?;
    Ok(Json(
        s.app
            .try_scanner(&actor.user, &q.engine, &raw, &q.name, &q.mime, q.target)
            .await?,
    ))
}

async fn tune(
    State(s): State<HttpState>,
    actor: Actor,
    Json(q): Json<crate::components::Tuning>,
) -> Result<StatusCode, ApiError> {
    s.app.tune_scanner(&actor.user, q).await?;
    Ok(StatusCode::ACCEPTED)
}
