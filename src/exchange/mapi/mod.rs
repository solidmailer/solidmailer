//! Native MAPI/HTTP implementation, under development before the Outlook gate.
mod attachment_edit;
mod attachment_state;
mod attachments;
mod conflicts;
mod editors;
mod embedded;
mod fast_transfer;
mod fx_wire;
mod identifiers;
mod messages;
mod notifications;
mod nspi;
mod origin;
mod progress;
mod properties;
mod read_flags;
mod recipients;
mod referrals;
mod replicas;
mod rop;
mod rpc;
mod senders;
mod session;
mod store;
mod streams;
mod submission;
mod sync;
mod sync_memory;
mod sync_state;
mod tables;
mod transport;
mod wire;
pub(crate) use session::Registry;

pub(super) fn routes() -> axum::Router<crate::http::HttpState> {
    axum::Router::new()
        .route("/mapi/emsmdb/", axum::routing::post(transport::mail))
        .route("/mapi/emsmdb", axum::routing::post(transport::mail))
        .route("/mapi/nspi/", axum::routing::post(transport::address_book))
        .route("/mapi/nspi", axum::routing::post(transport::address_book))
}
