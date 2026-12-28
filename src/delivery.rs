use crate::{core::App, net::BoxConnection};
use anyhow::{Context, Result, bail, ensure};
use hickory_resolver::TokioResolver;
use mail_send::{Credentials, SmtpClient, SmtpClientBuilder, smtp::AssertReply};
use sqlx::Row;
use std::{
    net::{IpAddr, SocketAddr},
    sync::Arc,
    time::Duration,
};
use tokio_util::sync::CancellationToken;
use uuid::Uuid;

#[derive(Debug, thiserror::Error)]
#[error("{0}")]
struct Permanent(&'static str);

pub async fn attempt_notice(app: &App) -> Result<bool> {
    let row=sqlx::query("WITH candidate AS (SELECT id FROM queue WHERE status='failed' AND NOT recovery_hold AND notification_pending AND notification_next_at<=now() AND (lease_until IS NULL OR lease_until<now()) ORDER BY notification_next_at,id FOR UPDATE SKIP LOCKED LIMIT 1) UPDATE queue q SET lease_until=now()+interval '5 minutes',lease_token=gen_random_uuid() FROM candidate c WHERE q.id=c.id RETURNING q.id,q.owner_id,q.recipient,q.last_error,q.lease_token").fetch_optional(&app.pool).await?;
    let Some(row) = row else { return Ok(false) };
    let id: Uuid = row.get("id");
    let lease: Uuid = row.get("lease_token");
    let result = if let Some(owner) = row.get::<Option<Uuid>, _>("owner_id") {
        failure_notice(
            app,
            owner,
            id,
            &row.get::<String, _>("recipient"),
            row.get::<Option<String>, _>("last_error")
                .as_deref()
                .unwrap_or("Delivery failed"),
        )
        .await
    } else {
        Ok(())
    };
    if let Err(error) = result {
        sqlx::query("UPDATE queue SET lease_until=NULL,lease_token=NULL,notification_next_at=now()+interval '1 hour' WHERE id=$1 AND lease_token=$2").bind(id).bind(lease).execute(&app.pool).await?;
        return Err(error);
    }
    sqlx::query("UPDATE queue SET notification_pending=false,lease_until=NULL,lease_token=NULL WHERE id=$1 AND lease_token=$2").bind(id).bind(lease).execute(&app.pool).await?;
    Ok(true)
}

pub async fn worker(app: Arc<App>, shutdown: CancellationToken) {
    let resolver = loop {
        match TokioResolver::builder_tokio().and_then(|builder| builder.build()) {
            Ok(resolver) => break resolver,
            Err(error) => {
                tracing::error!(error=%error,"outbound DNS initialization failed, retrying in 30 seconds");
                tokio::select! {
                    _ = shutdown.cancelled() => return,
                    _ = tokio::time::sleep(Duration::from_secs(30)) => {}
                }
            }
        }
    };
    // Keep outbound memory bounded independently of client transfer slots.
    let budget = crate::limits::memory_limit() / 12 / app.config.max_message_bytes.max(1);
    let count = app.config.outbound_workers.min(budget.clamp(2, 16));
    let mut tasks = tokio::task::JoinSet::new();
    for index in 0..count {
        let (app, resolver, shutdown) = (app.clone(), resolver.clone(), shutdown.clone());
        tasks.spawn(async move {
            let mut next_alert = tokio::time::Instant::now();
            while !shutdown.is_cancelled() {
                if index == 0 && tokio::time::Instant::now() >= next_alert {
                    let delay = match app.guard_notices().await {
                        Ok(()) => 2,
                        Err(e) => {
                            tracing::warn!(error=%e,"Outbound alert remains pending");
                            30
                        }
                    };
                    next_alert = tokio::time::Instant::now() + Duration::from_secs(delay);
                }
                if index == 0
                    && let Err(error) = attempt_notice(&app).await
                {
                    tracing::warn!(error=%error,"delivery failure notification remains pending");
                }
                if shutdown.is_cancelled() {
                    break;
                }
                let delay = match attempt_unless_stopping(&app, &resolver, &shutdown).await {
                    Ok(true) => continue,
                    Ok(false) => 2,
                    Err(error) => {
                        tracing::error!(error=%error,"outbound delivery worker error");
                        5
                    }
                };
                tokio::select! {
                    _=shutdown.cancelled()=>break,
                    _=tokio::time::sleep(Duration::from_secs(delay))=>{}
                }
            }
        });
    }
    while let Some(join) = tasks.join_next().await {
        if let Err(error) = join {
            tracing::error!(error=%error,"delivery worker stopped");
        }
    }
}

async fn claim(app: &App, shutdown: &CancellationToken) -> Result<Option<sqlx::postgres::PgRow>> {
    let mut tx = app.pool.begin().await?;
    // Serialize only selection so simultaneous processes observe the same
    // per-domain bound. No lock is held during DNS, SMTP or notice delivery.
    sqlx::query("SELECT pg_advisory_xact_lock(833742956)")
        .execute(&mut *tx)
        .await?;
    let row = sqlx::query(
        "WITH busy AS (
      SELECT lower(split_part(recipient,'@',2)) domain FROM queue
      WHERE status IN ('pending','local') AND NOT recovery_hold AND lease_until>now()
      GROUP BY 1 HAVING count(*) >= $1
    ), candidate AS (
      SELECT q.id, lower(split_part(q.recipient,'@',2)) domain FROM queue q
      LEFT JOIN delivery_turns d ON d.domain=lower(split_part(q.recipient,'@',2))
      LEFT JOIN destination_pacing p ON p.domain=lower(split_part(q.recipient,'@',2))
      WHERE q.status IN ('pending','local') AND NOT q.recovery_hold AND (q.next_attempt<=now() OR
         q.created_at+make_interval(hours=>(SELECT expire_hours FROM traffic_policy))<=now())
        AND (q.status='local' OR q.created_at+make_interval(hours=>(SELECT expire_hours FROM traffic_policy))<=now()
          OR q.outbound_review='cancel' OR ((p.next_slot IS NULL OR p.next_slot<=now()) AND (p.paused_until IS NULL OR p.paused_until<=now())))
        AND (q.status='local' OR q.automation IS NOT NULL OR q.outbound_review='cancel'
          OR q.created_at+make_interval(hours=>(SELECT expire_hours FROM traffic_policy))<=now()
          OR NOT EXISTS(SELECT 1 FROM sender_guard g WHERE g.owner_id=q.owner_id AND g.paused_at IS NOT NULL))
        AND (q.lease_until IS NULL OR q.lease_until<=now())
        AND lower(split_part(q.recipient,'@',2)) NOT IN (SELECT domain FROM busy)
      ORDER BY d.started_at NULLS FIRST,q.next_attempt-CASE WHEN q.transactional THEN interval '5 minutes' ELSE interval '0' END,q.id
      LIMIT 1 FOR UPDATE OF q SKIP LOCKED
    ), turn AS (
      INSERT INTO delivery_turns SELECT domain,clock_timestamp() FROM candidate
      ON CONFLICT(domain) DO UPDATE SET started_at=excluded.started_at
    )
    UPDATE queue q SET lease_until=now()+interval '15 minutes',lease_token=gen_random_uuid(),
      attempts=attempts+CASE WHEN created_at+make_interval(hours=>(SELECT expire_hours FROM traffic_policy))<=now() THEN 0 ELSE 1 END FROM candidate c WHERE q.id=c.id RETURNING q.*",
    )
    .bind(app.config.outbound_per_domain as i64)
    .fetch_optional(&mut *tx)
    .await?;
    if let Some(item) = &row
        && item.get::<&str, _>("status") == "pending"
        && item.get::<Option<&str>, _>("outbound_review") != Some("cancel")
    {
        sqlx::query("UPDATE destination_pacing SET next_slot=clock_timestamp()+interval '60 seconds'/per_minute
          WHERE domain=lower(split_part($1,'@',2)) AND per_minute>0 AND $2::timestamptz+make_interval(hours=>(SELECT expire_hours FROM traffic_policy))>now()")
            .bind(item.get::<&str,_>("recipient")).bind(item.get::<chrono::DateTime<chrono::Utc>,_>("created_at")).execute(&mut *tx).await?;
    }
    // A worker might have been waiting on the pool or the selection lock
    // while another worker began draining. Do not commit any new lease then.
    if shutdown.is_cancelled() {
        tx.rollback().await?;
        return Ok(None);
    }
    tx.commit().await?;
    Ok(row)
}

pub async fn attempt(app: &App, resolver: &TokioResolver) -> Result<bool> {
    attempt_unless_stopping(app, resolver, &CancellationToken::new()).await
}

async fn attempt_unless_stopping(
    app: &App,
    resolver: &TokioResolver,
    shutdown: &CancellationToken,
) -> Result<bool> {
    let Some(row) = claim(app, shutdown).await? else {
        return Ok(false);
    };
    let id: Uuid = row.get("id");
    let lease: Uuid = row.get("lease_token");

    let sender: String = row.get("envelope_from");
    let recipient: String = row.get("recipient");
    let attempts: i32 = row.get("attempts");
    let created: chrono::DateTime<chrono::Utc> = row.get("created_at");
    let policy = app.traffic_policy().await?;
    let lifetime = chrono::Duration::hours(i64::from(policy.expire_hours));
    let remaining = created + lifetime - chrono::Utc::now();
    let owner: Option<Uuid> = row.get("owner_id");
    if remaining <= chrono::Duration::zero() {
        record_outcome(
            app,
            id,
            lease,
            owner,
            &recipient,
            "expired",
            Some("Delivery lifetime expired"),
            0,
        )
        .await?;
        return Ok(true);
    }
    if row.get::<String, _>("status") == "local" {
        if let Some(owner) = owner {
            let result =
                if row.get::<Option<String>, _>("automation").as_deref() == Some("calendar") {
                    crate::dav::scheduling::dispatch(app, id, lease, owner).await
                } else {
                    crate::delivery_store::retry_local(app, id, lease, owner).await
                };
            if let Err(e) = result {
                let reason = match crate::core::classify_error(&e) {
                    Some(crate::core::CoreError::Quota) => "Mailbox capacity exceeded",
                    Some(crate::core::CoreError::RateLimited) => "Waiting for forwarding allowance",
                    _ => "Local delivery unavailable",
                };
                record_outcome(
                    app,
                    id,
                    lease,
                    Some(owner),
                    &recipient,
                    "pending",
                    Some(reason),
                    policy.delay(attempts).min(remaining.num_seconds().max(1)),
                )
                .await?;
            }
        } else {
            record_outcome(
                app,
                id,
                lease,
                None,
                &recipient,
                "failed",
                Some("Mailbox removed"),
                0,
            )
            .await?;
        }
        return Ok(true);
    }
    let blob: Uuid = row.get("blob_id");
    let raw: Vec<u8> = sqlx::query_scalar("SELECT raw FROM blobs WHERE id=$1")
        .bind(blob)
        .fetch_one(&app.pool)
        .await?;
    // Also covers forwards, automated messages, and jobs accepted under an older policy.
    let av = crate::antivirus::scoped(&app.pool, owner).await?;
    if av.outbound
        && let Err(error) = app
            .av_check(
                &av,
                crate::antivirus::Source::Outbound,
                Some(id),
                &raw,
                None,
            )
            .await
    {
        let temporary = error.is::<crate::antivirus::Unavailable>();
        let (status, description, delay) = if temporary {
            (
                "pending",
                "Antivirus unavailable",
                policy.delay(attempts).min(remaining.num_seconds().max(1)),
            )
        } else {
            ("failed", "Blocked by antivirus policy", 0)
        };
        record_outcome(
            app,
            id,
            lease,
            owner,
            &recipient,
            status,
            Some(description),
            delay,
        )
        .await?;
        return Ok(true);
    }
    match crate::guard::inspect(app, &row, &raw).await? {
        crate::guard::Check::Send => (),
        crate::guard::Check::Deferred => return Ok(true),
        crate::guard::Check::Cancel => {
            record_outcome(
                app,
                id,
                lease,
                owner,
                &recipient,
                "failed",
                Some("Cancelled after outbound review"),
                0,
            )
            .await?;
            return Ok(true);
        }
    }
    let delivery = send(
        app,
        resolver,
        &sender,
        &recipient,
        &raw,
        !row.get::<bool, _>("tls_report"),
    );
    tokio::pin!(delivery);
    let outcome = loop {
        tokio::select! {
            result=&mut delivery => break result,
            _=tokio::time::sleep(Duration::from_secs(240))=>{
                let held=sqlx::query("UPDATE queue SET lease_until=now()+interval '15 minutes' WHERE id=$1 AND lease_token=$2 AND status='pending'")
                    .bind(id).bind(lease).execute(&app.pool).await?;
                ensure!(held.rows_affected()==1,"Delivery lease expired");
            }
        }
    };
    match outcome {
        Ok(client) => {
            // The final DATA reply completes delivery. A slow QUIT must never
            // turn an accepted message into a timed-out attempt or hold its lease.
            record_outcome(
                app,
                id,
                lease,
                row.get("owner_id"),
                &recipient,
                "delivered",
                None,
                0,
            )
            .await?;
            if let Err(e)=sqlx::query("UPDATE destination_pacing SET strikes=0 WHERE domain=lower(split_part($1,'@',2)) AND strikes>0 AND paused_until<=now()").bind(&recipient).execute(&app.pool).await{
                tracing::warn!(error=%e,"could not reset destination backoff");
            }
            tracing::info!(queue_id=%id,"outbound delivery completed");
            let _ = tokio::time::timeout(Duration::from_secs(2), client.quit()).await;
        }
        Err(error) => {
            if matches!(error.downcast_ref::<mail_send::Error>(),Some(mail_send::Error::UnexpectedReply(r)) if r.code/100==4)
            {
                sqlx::query("INSERT INTO destination_pacing AS p(domain,strikes,paused_until) VALUES(lower(split_part($1,'@',2)),1,now()+interval '30 seconds')
                   ON CONFLICT(domain) DO UPDATE SET strikes=least(p.strikes+1,7),
                   paused_until=now()+make_interval(secs=>least(1800,30*(1<<p.strikes)))")
                  .bind(&recipient).execute(&app.pool).await?;
            }
            let permanent=error.downcast_ref::<Permanent>().is_some() || error.downcast_ref::<mail_send::Error>().is_some_and(|error|matches!(error,mail_send::Error::UnexpectedReply(response) if response.code/100==5));
            let policy = app.traffic_policy().await?;
            let age = chrono::Utc::now() - created;
            let remaining = chrono::Duration::hours(i64::from(policy.expire_hours)) - age;
            let expired = remaining.num_seconds() <= 0;
            let description = sanitize(&error.to_string());
            if permanent || expired {
                // Retire the delivery independently of mailbox quota. A durable
                // metadata flag retries only its local notification, never the SMTP send.
                record_outcome(
                    app,
                    id,
                    lease,
                    row.get("owner_id"),
                    &recipient,
                    if expired { "expired" } else { "failed" },
                    Some(&description),
                    0,
                )
                .await?;
                tracing::warn!(queue_id=%id,"outbound delivery permanently failed; sender notification scheduled");
            } else {
                let retry = policy.delay(attempts).min(remaining.num_seconds());
                record_outcome(
                    app,
                    id,
                    lease,
                    row.get("owner_id"),
                    &recipient,
                    "pending",
                    Some(&description),
                    retry,
                )
                .await?;
                tracing::info!(queue_id=%id,"temporary delivery failure; retry scheduled");
            }
        }
    }
    Ok(true)
}

#[allow(clippy::too_many_arguments)]
async fn record_outcome(
    app: &App,
    id: Uuid,
    lease: Uuid,
    owner: Option<Uuid>,
    recipient: &str,
    status: &str,
    description: Option<&str>,
    retry: i64,
) -> Result<()> {
    let mut tx = app.pool.begin().await?;
    // Account first: deleting a submission also updates its queue references.
    // Reversing this order could deadlock against EmailSubmission/set.
    if let Some(owner) = owner {
        sqlx::query("SELECT id FROM users WHERE id=$1 FOR UPDATE")
            .bind(owner)
            .fetch_optional(&mut *tx)
            .await?;
    }
    let expired = status == "expired";
    let status = if expired { "failed" } else { status };
    let row = if status == "pending" {
        sqlx::query("UPDATE queue SET lease_until=NULL,lease_token=NULL,last_error=$2,next_attempt=now()+make_interval(secs=>$3::double precision) WHERE id=$1 AND lease_token=$4 AND status IN ('pending','local') RETURNING submission_id").bind(id).bind(description).bind(retry as f64).bind(lease).fetch_optional(&mut *tx).await?
    } else {
        sqlx::query("UPDATE queue SET status=$2,expired=$5,blob_id=NULL,completed_at=now(),lease_until=NULL,lease_token=NULL,last_error=$3,notification_pending=($2='failed' AND owner_id IS NOT NULL),notification_next_at=CASE WHEN $2='failed' THEN now() END WHERE id=$1 AND lease_token=$4 AND status IN ('pending','local') RETURNING submission_id,automation").bind(id).bind(status).bind(description).bind(lease).bind(expired).fetch_optional(&mut *tx).await?
    };
    let mut notice = None;
    if let (Some(row), Some(owner)) = (row, owner) {
        if !expired
            && status != "pending"
            && row.get::<Option<String>, _>("automation").is_none()
            && description != Some("Cancelled after outbound review")
        {
            crate::guard::outcome(&mut tx, owner, status == "failed").await?;
        }
        if let Some(submission) = row.get::<Option<Uuid>, _>("submission_id") {
            let exists: bool = sqlx::query_scalar(
                "SELECT EXISTS(SELECT 1 FROM submissions WHERE id=$1 AND owner_id=$2)",
            )
            .bind(submission)
            .bind(owner)
            .fetch_one(&mut *tx)
            .await?;
            if exists {
                let seq = crate::core::change(
                    &mut tx,
                    owner,
                    "EmailSubmission",
                    &submission.to_string(),
                    "updated",
                )
                .await?;
                let (delivered, reply) = match status {
                    "delivered" => (
                        "unknown",
                        "250 2.0.0 Relayed to the recipient server".to_string(),
                    ),
                    "failed" => (
                        "no",
                        format!("550 5.0.0 {}", description.unwrap_or("Delivery failed")),
                    ),
                    _ => (
                        "queued",
                        format!("451 4.0.0 {}", description.unwrap_or("Retry scheduled")),
                    ),
                };
                let value = serde_json::json!({"smtpReply":reply,"delivered":delivered,"displayed":"unknown"});
                sqlx::query("UPDATE submissions SET delivery_status=jsonb_set(COALESCE(delivery_status,'{}'::jsonb),$3,$4,true),change_seq=$5 WHERE id=$1 AND owner_id=$2").bind(submission).bind(owner).bind(vec![recipient.to_string()]).bind(value).bind(seq).execute(&mut *tx).await?;
                notice = Some((owner, seq));
            }
        }
    }
    tx.commit().await?;
    if let Some((owner, seq)) = notice {
        app.notify(owner, seq, "EmailSubmission");
    }
    Ok(())
}

async fn connect_relay(
    app: &App,
    resolver: &TokioResolver,
    relay: &crate::config::Relay,
    hostname: &str,
    managed: bool,
) -> Result<SmtpClient<BoxConnection>> {
    let mut builder = SmtpClientBuilder::new(relay.host.clone(), relay.port)
        .map_err(anyhow::Error::msg)?
        .implicit_tls(relay.implicit_tls)
        .helo_host(hostname)
        .timeout(Duration::from_secs(300));
    if managed {
        let addresses = crate::transport::public_addresses(resolver, &relay.host).await?;
        builder.addr = SocketAddr::new(addresses[0], relay.port).to_string();
    }
    if let (Some(username), Some(password)) = (&relay.username, &relay.password) {
        builder = builder.credentials(Credentials::Plain {
            username: username.clone(),
            secret: password.clone(),
        });
    }
    let client = match builder.connect().await {
        Ok(client) => boxed(client),
        Err(mail_send::Error::MissingStartTls)
            if app.config.allow_insecure_auth_on_loopback
                && relay
                    .host
                    .parse::<IpAddr>()
                    .is_ok_and(|ip| ip.is_loopback()) =>
        {
            boxed(tokio::time::timeout(Duration::from_secs(600), builder.connect_plain()).await??)
        }
        Err(error) => return Err(error.into()),
    };
    Ok(client)
}

async fn relay_chain<'a, T, F: std::future::Future<Output = Result<T>>>(
    routes: &'a [crate::config::Relay],
    mut connect: impl FnMut(&'a crate::config::Relay) -> F,
) -> Result<T> {
    for relay in routes {
        match connect(relay).await {
            Ok(client) => return Ok(client),
            Err(_) => tracing::warn!(host=%relay.host,"relay connection unavailable"),
        }
    }
    bail!("No configured relay is available for this sender")
}

async fn send(
    app: &App,
    resolver: &TokioResolver,
    sender: &str,
    recipient: &str,
    raw: &[u8],
    record_tls: bool,
) -> Result<SmtpClient<BoxConnection>> {
    let settings = app.settings().await?;
    let transport = app.transport().await?;
    let routes = app.relays_for(sender).await?;
    if !routes.is_empty() {
        let mut client = relay_chain(&routes, |relay| {
            connect_relay(app, resolver, relay, &settings.hostname, true)
        })
        .await?;
        // Never fail over after MAIL. A lost final reply can mean acceptance.
        transmit(&mut client, sender, recipient, raw).await?;
        return Ok(client);
    }
    let mut managed = transport.relay;
    if let Some(r) = &mut managed
        && r.username.is_some()
    {
        // Bind a secret to the exact public configuration read for this job.
        let protected: Vec<u8> = sqlx::query_scalar(
            "SELECT value FROM service_secrets,transport_policy WHERE purpose='relay' AND relay=$1",
        )
        .bind(serde_json::json!(&r))
        .fetch_one(&app.pool)
        .await?;
        let secret = app.credential_key.unprotect("relay", &protected)?;
        r.password = Some(std::str::from_utf8(&secret)?.to_owned());
    }
    if let Some(relay) = managed.as_ref().or(app.config.outbound_relay.as_ref()) {
        let mut client =
            connect_relay(app, resolver, relay, &settings.hostname, managed.is_some()).await?;
        transmit(&mut client, sender, recipient, raw).await?;
        return Ok(client);
    }
    let domain = recipient
        .rsplit_once('@')
        .context("recipient domain is missing")?
        .1;
    let secure_resolver = if transport.dane {
        let mut builder = TokioResolver::builder_tokio()?;
        builder.options_mut().validate = true;
        Some(builder.build()?)
    } else {
        None
    };
    let resolver = secure_resolver.as_ref().unwrap_or(resolver);
    let mut authenticated = false;
    let mut hosts = match resolver.mx_lookup(domain).await {
        Ok(records) => {
            if transport.dane {
                ensure!(
                    !records
                        .answers()
                        .iter()
                        .any(|r| r.proof.is_bogus() || r.proof.is_indeterminate()),
                    "MX DNSSEC validation failed"
                );
                authenticated = records.answers().iter().all(|r| r.proof.is_secure());
            }
            let mut mx: Vec<_> = records
                .answers()
                .iter()
                .filter_map(|record| match &record.data {
                    hickory_resolver::proto::rr::RData::MX(record) => {
                        Some((record.preference, record.exchange.to_utf8()))
                    }
                    _ => None,
                })
                .collect();
            // RFC 7505 null MX explicitly states that a domain accepts no mail.
            ensure!(
                !mx.iter().any(|(_, host)| host == "."),
                Permanent("recipient domain publishes a null MX")
            );
            mx.sort_by_key(|entry| entry.0);
            mx.into_iter()
                .map(|(_, host)| host.trim_end_matches('.').to_string())
                .collect::<Vec<_>>()
        }
        Err(error) if error.is_nx_domain() => {
            return Err(Permanent("recipient domain does not exist").into());
        }
        Err(error) if error.is_no_records_found() => Vec::new(),
        Err(error) => return Err(error.into()),
    };
    if hosts.is_empty() {
        hosts.push(domain.to_string());
    }
    let sts = if transport.sts {
        crate::transport::fetch(app, resolver, domain).await?
    } else {
        Default::default()
    };
    let mut last = None;
    for host in hosts.into_iter().take(10) {
        if crate::config::domain(&host).is_err() {
            continue;
        }
        let route = match crate::transport::Route::check(
            resolver,
            &host,
            authenticated,
            &sts,
            app.config.outbound_require_tls || transport.strict_tls,
        )
        .await
        {
            Ok(v) => v,
            Err(e) => {
                last = Some(e);
                continue;
            }
        };
        if !route.matches && sts.mode == "enforce" {
            if record_tls {
                app.tls_outcome(domain, &host, &route, "validation-failure")
                    .await;
            }
            last = Some(anyhow::anyhow!("MTA-STS MX mismatch"));
            continue;
        }
        let addresses = match resolver.lookup_ip(&host).await {
            Ok(values) => values,
            Err(error) => {
                last = Some(anyhow::anyhow!(error));
                continue;
            }
        };
        for address in addresses
            .iter()
            .filter(|ip| direct_destination(*ip, app.config.outbound_ipv6))
            .take(8)
        {
            let mut builder = SmtpClientBuilder::new(host.clone(), 25)
                .map_err(anyhow::Error::msg)?
                .implicit_tls(false)
                .helo_host(&settings.hostname)
                .timeout(Duration::from_secs(300));
            builder.addr = SocketAddr::new(address, 25).to_string();
            if let Some(connector) = &route.connector {
                builder.tls_connector = connector.clone();
            }
            let connected = builder.connect().await;
            if record_tls {
                let result = match &connected {
                    Ok(_) if !route.matches => "validation-failure",
                    Ok(_) => "success",
                    Err(mail_send::Error::MissingStartTls) => "starttls-not-supported",
                    Err(mail_send::Error::Tls(_)) if route.kind == "tlsa" => "tlsa-invalid",
                    Err(mail_send::Error::Tls(_)) => "certificate-not-trusted",
                    Err(_) => "validation-failure",
                };
                app.tls_outcome(domain, &host, &route, result).await;
            }
            let client = match connected {
                Ok(client) => Ok(boxed(client)),
                Err(mail_send::Error::MissingStartTls) if !route.strict => {
                    tokio::time::timeout(Duration::from_secs(600), builder.connect_plain())
                        .await
                        .unwrap_or(Err(mail_send::Error::Timeout))
                        .map(boxed)
                }
                Err(mail_send::Error::Tls(_)) if !route.strict => builder
                    .clone()
                    .allow_invalid_certs()
                    .connect()
                    .await
                    .map(boxed),
                Err(error) => Err(error),
            };
            match client {
                Ok(mut client) => match transmit(&mut client, sender, recipient, raw).await {
                    Ok(_) => return Ok(client),
                    Err(error) => {
                        let permanent = matches!(&error,mail_send::Error::UnexpectedReply(reply) if reply.code/100==5);
                        if permanent {
                            return Err(error.into());
                        }
                        last = Some(error.into());
                    }
                },
                Err(error) => last = Some(error.into()),
            }
        }
    }
    match last {
        Some(error) => Err(error),
        None => bail!("No permitted public SMTP destination is available for this domain"),
    }
}

// RFC 5321 `4.5.3.2. The final DATA reply can legitimately take
// ten minutes. Do not spend that budget on the upload or on earlier commands.
async fn transmit(
    client: &mut SmtpClient<BoxConnection>,
    sender: &str,
    recipient: &str,
    raw: &[u8],
) -> mail_send::Result<()> {
    use tokio::{io::AsyncWriteExt, time::timeout};
    client.timeout = Duration::from_secs(300);
    client.mail_from(sender, &Default::default()).await?;
    client.rcpt_to(recipient, &Default::default()).await?;
    client.timeout = Duration::from_secs(120);
    client.cmd(b"DATA\r\n").await?.assert_code(354)?;
    let mut start = true;
    let mut buffer = Vec::with_capacity(32770);
    for chunk in raw.chunks(16384) {
        buffer.clear();
        for &b in chunk {
            if start && b == b'.' {
                buffer.push(b'.');
            }
            buffer.push(b);
            start = b == b'\n';
        }
        timeout(Duration::from_secs(180), client.stream.write_all(&buffer))
            .await
            .map_err(|_| mail_send::Error::Timeout)??;
    }
    timeout(Duration::from_secs(180), async {
        if !raw.ends_with(b"\r\n") {
            client.stream.write_all(b"\r\n").await?;
        }
        client.stream.write_all(b".\r\n").await?;
        client.stream.flush().await
    })
    .await
    .map_err(|_| mail_send::Error::Timeout)??;
    timeout(Duration::from_secs(600), client.read())
        .await
        .map_err(|_| mail_send::Error::Timeout)??
        .assert_positive_completion()
}

fn boxed<T: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static>(
    client: SmtpClient<T>,
) -> SmtpClient<BoxConnection> {
    SmtpClient {
        stream: Box::new(client.stream),
        timeout: client.timeout,
    }
}

pub fn public_destination(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(ip) => {
            let octets = ip.octets();
            !ip.is_private()
                && !ip.is_loopback()
                && !ip.is_link_local()
                && !ip.is_multicast()
                && !ip.is_unspecified()
                && !ip.is_broadcast()
                && octets[0] != 0
                && octets[0] < 224
                && !(octets[0] == 100 && (64..=127).contains(&octets[1]))
        }
        IpAddr::V6(ip) => {
            if let Some(ip) = ip.to_ipv4_mapped() {
                return public_destination(IpAddr::V4(ip));
            }
            !ip.is_loopback()
                && !ip.is_unspecified()
                && !ip.is_multicast()
                && !ip.is_unique_local()
                && !ip.is_unicast_link_local()
        }
    }
}

fn direct_destination(ip: IpAddr, ipv6: bool) -> bool {
    public_destination(ip) && (ip.is_ipv4() || ipv6)
}

fn sanitize(value: &str) -> String {
    value
        .chars()
        .filter(|c| !c.is_control() || *c == ' ')
        .take(1000)
        .collect()
}

async fn failure_notice(
    app: &App,
    owner: Uuid,
    id: Uuid,
    recipient: &str,
    reason: &str,
) -> Result<()> {
    let Some(user) = crate::db::user(&app.pool, owner).await? else {
        return Err(crate::core::CoreError::Forbidden.into());
    };
    let settings = app.settings().await?;
    let inbox = app.mailbox_named(owner, "INBOX").await?;
    let (expired,reference,headers):(bool,String,Option<Vec<u8>>)=sqlx::query_as(
        "SELECT expired,message_ref,substring(b.raw FROM 1 FOR 65536) FROM queue q LEFT JOIN blobs b ON b.id=COALESCE(q.original_id,q.recovery_blob) WHERE q.id=$1 AND q.owner_id=$2")
        .bind(id).bind(owner).fetch_one(&app.pool).await?;
    let mut original = String::new();
    if let Some(bytes) = headers {
        for line in String::from_utf8_lossy(&bytes)
            .split("\r\n")
            .take_while(|line| !line.is_empty())
        {
            if let Some((name, _)) = line.split_once(':')
                && ["Message-ID", "From", "Date", "Subject", "To"]
                    .iter()
                    .any(|key| key.eq_ignore_ascii_case(name))
                && original.len() < 6000
            {
                original.push_str(&sanitize(line));
                original.push_str("\r\n");
            }
        }
    }
    if original.is_empty() && !reference.is_empty() {
        original = format!("Message-ID: <{}>\r\n", sanitize(&reference));
    }
    let status = if expired {
        "5.4.7"
    } else {
        reason
            .split_ascii_whitespace()
            .find(|code| {
                let parts: Vec<_> = code.split('.').collect();
                parts.len() == 3
                    && parts[0] == "5"
                    && parts[1..].iter().all(|v| {
                        !v.is_empty() && v.len() <= 3 && v.bytes().all(|c| c.is_ascii_digit())
                    })
            })
            .unwrap_or("5.0.0")
    };
    let reason = sanitize(reason);
    let body = format!(
        "From: Mail Delivery System <postmaster@{}>\r\nTo: {}\r\nSubject: Delivery failed\r\nDate: {}\r\nMessage-ID: <failure-{id}@{}>\r\nMIME-Version: 1.0\r\nContent-Type: multipart/report; report-type=delivery-status; boundary=sm-{id}\r\n\r\n--sm-{id}\r\nContent-Type: text/plain; charset=utf-8\r\n\r\nYour message could not be delivered to {recipient}.\r\n{reason}\r\n\r\n--sm-{id}\r\nContent-Type: message/delivery-status\r\n\r\nReporting-MTA: dns; {}\r\n\r\nFinal-Recipient: rfc822; {recipient}\r\nAction: failed\r\nStatus: {status}\r\nDiagnostic-Code: smtp; {reason}\r\n\r\n--sm-{id}\r\nContent-Type: text/rfc822-headers\r\n\r\n{original}\r\n--sm-{id}--\r\n",
        settings.primary_domain,
        user.email,
        chrono::Utc::now().to_rfc2822(),
        settings.hostname,
        settings.hostname
    );
    app.append_delivery_notice(owner, inbox.id, body.into_bytes(), id)
        .await
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn recipient_mx_cannot_reach_local_services() {
        for address in [
            "127.0.0.1",
            "10.1.2.3",
            "192.168.1.2",
            "169.254.169.254",
            "100.64.0.1",
            "::1",
            "fd00::1",
            "::ffff:127.0.0.1",
            "fe80::1",
        ] {
            assert!(!public_destination(address.parse().unwrap()), "{address}");
        }
        assert!(public_destination("8.8.8.8".parse().unwrap()));
        assert!(public_destination("2606:4700:4700::1111".parse().unwrap()));
    }
    #[test]
    fn direct_mail_uses_only_configured_ip_families_and_keeps_private_routes_blocked() {
        let defaults = crate::config::Config::default();
        assert!(!defaults.outbound_ipv6);
        assert!(direct_destination(
            "8.8.8.8".parse().unwrap(),
            defaults.outbound_ipv6
        ));
        let ipv6 = "2606:4700:4700::1111".parse().unwrap();
        assert!(!direct_destination(ipv6, defaults.outbound_ipv6));
        assert!(direct_destination(ipv6, true));
        for address in [
            "127.0.0.1",
            "10.1.2.3",
            "169.254.169.254",
            "::1",
            "fd00::1",
            "fe80::1",
            "::ffff:127.0.0.1",
        ] {
            for enabled in [false, true] {
                assert!(
                    !direct_destination(address.parse().unwrap(), enabled),
                    "{address}"
                );
            }
        }
        let mut configured = defaults;
        configured.outbound_ipv6 = true;
        let loaded: crate::config::Config =
            toml::from_str(&toml::to_string(&configured).unwrap()).unwrap();
        assert!(
            loaded.outbound_ipv6,
            "IPv6 delivery configuration did not survive serialization"
        );
    }
}

#[tokio::test]
async fn relay_fallback_stops_at_first_success() {
    let routes = [1, 2, 3].map(|port| crate::config::Relay {
        host: "fixture.test".into(),
        port,
        implicit_tls: true,
        username: None,
        password: None,
    });
    let mut attempts = vec![];
    let chosen = relay_chain(&routes, |relay| {
        attempts.push(relay.port);
        async move {
            ensure!(relay.port != 1, "connection not available");
            Ok(relay.port)
        }
    })
    .await
    .unwrap();
    assert_eq!((attempts, chosen), (vec![1, 2], 2));
    assert!(
        relay_chain(&routes, |_| async {
            Err::<(), _>(anyhow::anyhow!("offline"))
        })
        .await
        .is_err()
    );
}
