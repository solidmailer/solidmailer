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
