//! Native Microsoft client interoperability over the shared Rust storage core.
mod auth;
mod discovery;
mod eas;
mod eas_fetch;
mod eas_keys;
mod eas_mutations;
mod eas_ping;
mod eas_sync;
mod eas_tags;
mod ews;
mod flags;
mod folders;
mod ids;
mod items;
mod journal;
mod mapi;
mod ntlm;
mod send;
mod soap;
mod synchronize;
mod wbxml;
pub(crate) use auth::Connection;
pub(crate) use mapi::Registry as MapiSessions;
pub(crate) use ntlm::channel_binding;
pub(crate) async fn collect(app: &crate::core::App) -> anyhow::Result<()> {
    let owners:Vec<uuid::Uuid>=sqlx::query_scalar("SELECT owner_id FROM(SELECT owner_id FROM exchange_objects WHERE deleted AND modified_at<now()-interval '30 days' UNION SELECT owner_id FROM exchange_devices WHERE seen_at<now()-interval '30 days' UNION SELECT owner_id FROM exchange_client_requests WHERE created_at<now()-interval '7 days' UNION SELECT c.owner_id FROM exchange_device_collections c WHERE NOT EXISTS(SELECT 1 FROM mailboxes m WHERE m.owner_id=c.owner_id AND m.id=c.collection_id) AND NOT EXISTS(SELECT 1 FROM dav_nodes d WHERE d.owner_id=c.owner_id AND d.id=c.collection_id AND d.collection)) owners ORDER BY owner_id LIMIT 100").fetch_all(&app.pool).await?;
    for owner in owners {
        let mut tx = app.pool.begin().await?;
        sqlx::query("SELECT id FROM users WHERE id=$1 FOR UPDATE")
            .bind(owner)
            .fetch_optional(&mut *tx)
            .await?;
        sqlx::query("DELETE FROM exchange_objects WHERE id IN(SELECT id FROM exchange_objects WHERE owner_id=$1 AND deleted AND modified_at<now()-interval '30 days' ORDER BY id LIMIT 1000)").bind(owner).execute(&mut *tx).await?;
        sqlx::query("DELETE FROM exchange_client_requests WHERE (owner_id,device_id,command,request_id) IN(SELECT owner_id,device_id,command,request_id FROM exchange_client_requests WHERE owner_id=$1 AND created_at<now()-interval '7 days' LIMIT 1000)").bind(owner).execute(&mut *tx).await?;
        sqlx::query("DELETE FROM exchange_device_collections c WHERE c.owner_id=$1 AND NOT EXISTS(SELECT 1 FROM mailboxes m WHERE m.owner_id=$1 AND m.id=c.collection_id) AND NOT EXISTS(SELECT 1 FROM dav_nodes d WHERE d.owner_id=$1 AND d.id=c.collection_id AND d.collection)").bind(owner).execute(&mut *tx).await?;
        sqlx::query(
            "DELETE FROM exchange_devices WHERE owner_id=$1 AND seen_at<now()-interval '30 days'",
        )
        .bind(owner)
        .execute(&mut *tx)
        .await?;
        tx.commit().await?;
    }
    Ok(())
}
pub fn routes(state: crate::http::HttpState) -> axum::Router<crate::http::HttpState> {
    axum::Router::new()
        .merge(mapi::routes())
        .route(
            "/autodiscover/autodiscover.xml",
            axum::routing::post(discovery::discover),
        )
        .route(
            "/Autodiscover/Autodiscover.xml",
            axum::routing::post(discovery::discover),
        )
        .layer(axum::extract::DefaultBodyLimit::max(64 * 1024))
        .route("/EWS/Exchange.asmx", axum::routing::post(ews::handle))
        .route(
            "/Microsoft-Server-ActiveSync",
            axum::routing::post(eas::handle).options(eas::options),
        )
        .route(
            "/Microsoft-Server-ActiveSync/",
            axum::routing::post(eas::handle).options(eas::options),
        )
        .layer(axum::middleware::from_fn_with_state(
            state,
            auth::preserve_connection,
        ))
}
