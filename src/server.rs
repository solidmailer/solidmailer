use crate::{
    core::App,
    http::{self, HttpState, Transport},
    net::{BoxConnection, Wire},
    protocols,
    tls::{self, TlsManager},
};
use anyhow::{Context, Result};
use axum::{
    Router,
    body::Body,
    extract::{Path, State},
    http::{Request, StatusCode, header},
    response::{IntoResponse, Response},
    routing::get,
};
use hyper::{body::Incoming, server::conn::http1, service::service_fn};
use hyper_util::rt::{TokioIo, TokioTimer};
use std::{sync::Arc, time::Duration};
use tokio::{net::TcpListener, task::JoinSet};
use tokio_util::sync::CancellationToken;
use tower::ServiceExt;

#[derive(Clone, Copy, Debug)]
enum Protocol {
    Http,
    Https,
    Acme,
    Smtp,
    Submission,
    Smtps,
    Imap,
    Imaps,
    Pop3,
    Pop3s,
}

pub async fn run(app: Arc<App>) -> Result<()> {
    let _logs = crate::logging::Guard(crate::logging::start(app.clone()).await);
    let manager = TlsManager::open(&app.config).await?;
    manager.load_sites(&app).await?;
    let state = HttpState {
        app: app.clone(),
        tls: manager.clone(),
    };
    let http = http::router(state.clone());
    let acme = acme_router(state);
    let config = &app.config;
    let mut listeners = Vec::new();
    for (protocol, address) in [
        (Protocol::Http, Some(config.http_bind)),
        (Protocol::Https, config.https_bind),
        (
            Protocol::Https,
            config
                .management_https_bind
                .filter(|address| Some(*address) != config.https_bind),
        ),
        (Protocol::Acme, config.acme_bind),
        (Protocol::Smtp, config.smtp_bind),
        (Protocol::Submission, config.submission_bind),
        (Protocol::Smtps, config.smtps_bind),
        (Protocol::Imap, config.imap_bind),
        (Protocol::Imaps, config.imaps_bind),
        (Protocol::Pop3, config.pop3_bind),
        (Protocol::Pop3s, config.pop3s_bind),
    ] {
        if let Some(address) = address {
            let listener = TcpListener::bind(address).await.with_context(|| {
                format!(
                    "Cannot bind {protocol:?} listener {address}; another service may be using it"
                )
            })?;
            listeners.push((protocol, listener));
        }
    }
    let cancel = CancellationToken::new();
    let mut tasks = JoinSet::new();
    for (protocol, listener) in listeners {
        tracing::info!(?protocol,address=%listener.local_addr()?,"listener ready");
        let management = matches!(protocol, Protocol::Https)
            && config.management_https_bind != config.https_bind
            && listener.local_addr().ok() == config.management_https_bind;
        tasks.spawn(listen(
            app.clone(),
            manager.clone(),
            if matches!(protocol, Protocol::Acme) {
                acme.clone()
            } else if management {
                http.clone()
                    .layer(axum::Extension(http::management_access::ManagementListener))
            } else {
                http.clone()
            },
            protocol,
            listener,
            cancel.clone(),
        ));
    }
    let renewal = tokio::spawn(tls::maintain(app.clone(), manager));
    let mut delivery = tokio::spawn(crate::delivery::worker(app.clone(), cancel.clone()));
    let rescan = tokio::spawn(app.clone().rescan_worker());
    let cleanup = tokio::spawn(housekeeping(app.clone()));
    let automation = tokio::spawn(crate::automation::worker(app.clone()));
    let scheduled = tokio::spawn(crate::jmap::scheduled_worker(app.clone()));
    let backups = tokio::spawn(crate::snapshots::worker(app.clone()));
    let ai = tokio::spawn(crate::ai::worker(app.clone()));
    let hooks = tokio::spawn(crate::mail_events::worker(app.clone()));
    let monitor = tokio::spawn(provider_loop(app.clone()));
    let outcome = tokio::select! {
        signal=shutdown_signal()=>signal,
        ended=tasks.join_next()=>match ended {Some(Ok(Err(error)))=>Err(error),Some(Err(error))=>Err(error.into()),_=>Err(anyhow::anyhow!("A listener stopped unexpectedly"))},
    };
    tracing::info!("stopping listeners and waiting for active connections");
    let deadline = tokio::time::Instant::now() + Duration::from_secs(30);
    cancel.cancel();
    if tokio::time::timeout_at(deadline, async {
        while tasks.join_next().await.is_some() {}
    })
    .await
    .is_err()
    {
        tasks.abort_all();
        while tasks.join_next().await.is_some() {}
    }
    renewal.abort();
    if tokio::time::timeout_at(deadline, &mut delivery)
        .await
        .is_err()
    {
        tracing::warn!("Outbound delivery exceeded the shutdown deadline");
        delivery.abort();
        let _ = delivery.await;
    }
    rescan.abort();
    cleanup.abort();
    automation.abort();
    scheduled.abort();
    backups.abort();
    monitor.abort();
    ai.abort();
    hooks.abort();
    let _ = tokio::join!(
        renewal, cleanup, rescan, automation, monitor, backups, scheduled, hooks, ai
    );
    app.pool.close().await;
    outcome
}

async fn shutdown_signal() -> Result<()> {
    let mut terminate = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())?;
    tokio::select! {result=tokio::signal::ctrl_c()=>result?,_=terminate.recv()=>{}}
    Ok(())
}

async fn listen(
    app: Arc<App>,
    tls: Arc<TlsManager>,
    router: Router,
    protocol: Protocol,
    listener: TcpListener,
    cancel: CancellationToken,
) -> Result<()> {
    let mut connections = JoinSet::new();
    loop {
        tokio::select! {
            _=cancel.cancelled()=>break,
            accepted=listener.accept()=>{
                let (stream,peer)=accepted?;
                let Ok(permit)=app.connections.clone().try_acquire_owned() else{drop(stream);continue};
                let Some(peer_permit)=app.peer_connections.acquire(peer.ip(),app.config.max_connections_per_ip) else{drop(stream);continue};
                stream.set_nodelay(true)?;
                let app=app.clone();let tls=tls.clone();let router=router.clone();
                connections.spawn(async move {
                    let _permit=permit;
                    let _peer_permit=peer_permit;
                    let outcome=async {
                        let mut wire=Wire::plain(stream,peer);
                        let mut channel_binding=None;
                        if matches!(protocol,Protocol::Https|Protocol::Smtps|Protocol::Imaps|Protocol::Pop3s){let (parameters,binding)=tls.server_parameters(matches!(protocol,Protocol::Https)).await;channel_binding=binding;wire=wire.upgrade(parameters).await?;}
                        match protocol {
                            Protocol::Http|Protocol::Https|Protocol::Acme=>serve_http(wire.reader.into_inner(),router,Transport{peer,secure:matches!(protocol,Protocol::Https),channel_binding}).await,
                            Protocol::Smtp|Protocol::Submission|Protocol::Smtps=>protocols::smtp::connection(app,tls,wire,!matches!(protocol,Protocol::Smtp)).await,
                            Protocol::Imap|Protocol::Imaps=>protocols::imap::connection(app,tls,wire).await,
                            Protocol::Pop3|Protocol::Pop3s=>protocols::pop3::connection(app,tls,wire).await,
                        }
                    }.await;
                    if let Err(error)=outcome{tracing::debug!(?protocol,%peer,error=%error,"connection ended");}
                });
            }
            result=connections.join_next(),if !connections.is_empty()=>{if let Some(Err(error))=result{tracing::error!(error=%error,"connection task failed");}}
        }
    }
    while connections.join_next().await.is_some() {}
    Ok(())
}

pub async fn serve_http(stream: BoxConnection, router: Router, transport: Transport) -> Result<()> {
    #[cfg(feature = "exchange")]
    let authentication = Arc::new(crate::exchange::Connection::default());
    let service = service_fn(move |mut request: Request<Incoming>| {
        request.extensions_mut().insert(transport);
        #[cfg(feature = "exchange")]
        request.extensions_mut().insert(authentication.clone());
        let router = router.clone();
        async move { router.oneshot(request.map(Body::new)).await }
    });
    http1::Builder::new()
        .timer(TokioTimer::new())
        .header_read_timeout(Duration::from_secs(15))
        .max_buf_size(64 * 1024)
        .serve_connection(
            TokioIo::new(crate::net::WriteTimeout::new(
                stream,
                Duration::from_secs(60),
            )),
            service,
        )
        .await?;
    Ok(())
}

pub fn acme_router(state: HttpState) -> Router {
    Router::new()
        .route("/.well-known/acme-challenge/{token}", get(challenge))
        .fallback(get(redirect))
        .with_state(state)
}

async fn challenge(State(state): State<HttpState>, Path(token): Path<String>) -> Response {
    if token.len() > 256
        || !token
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"_-".contains(&b))
    {
        return StatusCode::NOT_FOUND.into_response();
    }
    match state.tls.challenges.read().await.get(&token) {
        Some(value) => ([(header::CONTENT_TYPE, "text/plain")], value.clone()).into_response(),
        None => StatusCode::NOT_FOUND.into_response(),
    }
}

async fn redirect(
    State(state): State<HttpState>,
    headers: axum::http::HeaderMap,
    uri: axum::http::Uri,
) -> Response {
    // The cleartext fallback only points to webmail. Management is HTTPS-only.
    if uri.path() == "/admin"
        || uri.path().starts_with("/admin/")
        || uri.path().starts_with("/api/")
    {
        return StatusCode::NOT_FOUND.into_response();
    }
    match state.app.settings().await {
        Ok(settings) if settings.configured && !settings.webmail_enabled => {
            StatusCode::NOT_FOUND.into_response()
        }
        Ok(settings)
            if settings.configured
                && http::management_access::matches_host(&headers, &settings.webmail_hostname) =>
        {
            (
                StatusCode::TEMPORARY_REDIRECT,
                [(
                    header::LOCATION,
                    state.app.config.webmail_url(&settings.webmail_hostname),
                )],
            )
                .into_response()
        }
        Ok(settings) if settings.configured => (
            StatusCode::PERMANENT_REDIRECT,
            [(header::LOCATION, format!("https://{}/", settings.hostname))],
        )
            .into_response(),
        _ => (
            StatusCode::SERVICE_UNAVAILABLE,
            "Complete solidMailer setup using HTTPS and the server's setup token.",
        )
            .into_response(),
    }
}

async fn housekeeping(app: Arc<App>) {
    let mut interval = tokio::time::interval(Duration::from_secs(60));
    loop {
        interval.tick().await;
        // A failed cleanup must never suppress unrelated alerts or TLS work.
        macro_rules! maintain {
            ($task:expr) => {
                if let Err(error)=$task.await {tracing::warn!(error=%error,task=stringify!($task),"Maintenance failed");}
            }
        }
        maintain!(sqlx::query("UPDATE queue SET original_id=NULL,recovery_blob=NULL,recover_until=NULL WHERE status='failed' AND recover_until<=now()").execute(&app.pool));
        maintain!(sqlx::query("DELETE FROM forward_receipts f WHERE expires_at<now() AND NOT EXISTS(SELECT FROM queue WHERE automation='forward' AND envelope_from=f.address AND (status IN ('local','pending') OR recover_until>now()))").execute(&app.pool));
        maintain!(
            sqlx::query("DELETE FROM vacation_history WHERE replied_at<now()-interval '30 days'")
                .execute(&app.pool)
        );
        maintain!(sqlx::raw_sql("DELETE FROM mail_logins WHERE created_at<now()-interval '90 days'; DELETE FROM mail_factors WHERE pending_until<=now(); DELETE FROM console_sessions WHERE expires_at<=now(); DELETE FROM console_factors WHERE pending_until<=now(); DELETE FROM console_recovery WHERE expires_at<=now()").execute(&app.pool));
        maintain!(sqlx::query("DELETE FROM sessions WHERE expires_at<now()").execute(&app.pool));
        maintain!(
            sqlx::query("DELETE FROM browser_access_sessions WHERE expires_at<now()")
                .execute(&app.pool)
        );
        maintain!(sqlx::query("DELETE FROM sync_states WHERE expires_at<now()").execute(&app.pool));
        maintain!(sqlx::query("DELETE FROM dav_locks WHERE expires_at<now()").execute(&app.pool));
        maintain!(sqlx::query("DELETE FROM uploads WHERE expires_at<now()").execute(&app.pool));
        maintain!(app.expire_aliases());
        maintain!(app.expire_mail());
        maintain!(sqlx::query("DELETE FROM destination_pacing WHERE per_minute=0 AND paused_until<now()-interval '1 day'").execute(&app.pool));
        maintain!(app.collect_exchange_state());
        maintain!(
            sqlx::query(
                "UPDATE queue SET blob_id=NULL WHERE status<>'pending' AND blob_id IS NOT NULL"
            )
            .execute(&app.pool)
        );
        maintain!(sqlx::query("DELETE FROM queue WHERE status IN ('delivered','failed') AND NOT notification_pending AND recover_until IS NULL AND completed_at<now()-make_interval(days=>(SELECT tracking_days FROM traffic_policy))").execute(&app.pool));
        maintain!(app.trim_tracking());
        maintain!(
            sqlx::query(
                "DELETE FROM certificate_history WHERE created_at<now()-interval '365 days'"
            )
            .execute(&app.pool)
        );
        maintain!(app.trim_spam());
        maintain!(
            sqlx::query("DELETE FROM dkim_rotation WHERE retire_at<now()").execute(&app.pool)
        );
        maintain!(
            sqlx::query("DELETE FROM aggregate_reports WHERE received_at<now()-interval '90 days'")
                .execute(&app.pool)
        );
        maintain!(sqlx::raw_sql("DELETE FROM delivery_turns WHERE started_at<now()-interval '7 days'; DELETE FROM api_sends WHERE created_at<now()-interval '90 days' AND NOT EXISTS(SELECT FROM api_send_recipients r WHERE r.send_id=api_sends.id AND r.state IN ('queued','deferred')); DELETE FROM mail_webhook_jobs WHERE created_at<now()-interval '7 days'").execute(&app.pool));
        maintain!(app.server_alerts());

        maintain!(app.tls_maintenance());
        maintain!(sqlx::query("WITH old AS (DELETE FROM imap_removed WHERE removed_at<now()-interval '30 days' RETURNING mailbox_id,revision)
        UPDATE mailboxes m SET imap_floor=greatest(imap_floor,s.revision) FROM (SELECT mailbox_id,max(revision) revision FROM old GROUP BY mailbox_id) s WHERE m.id=s.mailbox_id").execute(&app.pool));
        maintain!(sqlx::query("DELETE FROM calendar_revisions WHERE changed<now()-interval '365 days' AND NOT EXISTS(SELECT FROM dav_nodes d WHERE d.owner_id=calendar_revisions.owner_id AND d.resource_uid=calendar_revisions.uid)").execute(&app.pool));
        maintain!(app.collect_blobs());
        maintain!(app.prune_submissions());
        maintain!(crate::mail_index::refresh_imap(&app.pool));
    }
}

async fn provider_loop(app: Arc<App>) {
    let mut tick = tokio::time::interval(Duration::from_secs(60));
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    loop {
        tick.tick().await;
        if app.notify_providers().await.is_err() {
            tracing::warn!("Notification service unavailable");
        }
        if app.component_notifications().await.is_err() {
            tracing::warn!("Could not check component maintenance");
        }
        if app.release_notifications().await.is_err() {
            tracing::warn!("Could not check signed releases");
        }
    }
}
