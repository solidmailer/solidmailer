//! Native Microsoft client interoperability over the shared Rust storage core.
mod auth;
mod discovery;
mod ews;
mod folders;
mod ids;
mod items;
mod journal;
mod ntlm;
mod send;
mod soap;
mod synchronize;
pub(crate) use auth::Connection;
pub(crate) use ntlm::channel_binding;
pub(crate) async fn collect(app: &crate::core::App) -> anyhow::Result<()> {
    let owners:Vec<uuid::Uuid>=sqlx::query_scalar("SELECT DISTINCT owner_id FROM exchange_objects WHERE deleted AND modified_at<now()-interval '30 days' ORDER BY owner_id LIMIT 100").fetch_all(&app.pool).await?;
    for owner in owners {
        let mut tx = app.pool.begin().await?;
        sqlx::query("SELECT id FROM users WHERE id=$1 FOR UPDATE")
            .bind(owner)
            .fetch_optional(&mut *tx)
            .await?;
        sqlx::query("DELETE FROM exchange_objects WHERE id IN(SELECT id FROM exchange_objects WHERE owner_id=$1 AND deleted AND modified_at<now()-interval '30 days' ORDER BY id LIMIT 1000)").bind(owner).execute(&mut *tx).await?;
        tx.commit().await?;
    }
    Ok(())
}
pub fn routes() -> axum::Router<crate::http::HttpState> {
    axum::Router::new()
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
}
