//! The browser application is built once, then embedded in the server binary.
use crate::http::HttpState;
use axum::{
    Router,
    http::header,
    response::{IntoResponse, Redirect, Response},
    routing::get,
};

fn asset(media: &'static str, bytes: &'static [u8]) -> Response {
    ([(header::CONTENT_TYPE, media)], bytes).into_response()
}
pub fn routes() -> Router<HttpState> {
    Router::new()
        .route("/", get(index))
        .route("/setup", get(index))
        .route("/admin", get(|| async { Redirect::permanent("/admin/") }))
        .route("/admin/", get(index))
        .route(
            "/app.js",
            get(|| async {
                asset(
                    "text/javascript; charset=utf-8",
                    include_bytes!("../web/dist/app.js"),
                )
            }),
        )
        .route(
            "/app.css",
            get(|| async {
                asset(
                    "text/css; charset=utf-8",
                    include_bytes!("../web/dist/app.css"),
                )
            }),
        )
        .route(
            "/assets/mark.svg",
            get(|| async {
                asset(
                    "image/svg+xml",
                    include_bytes!("../web/public/assets/mark.svg"),
                )
            }),
        )
}
async fn index() -> Response {
    asset(
        "text/html; charset=utf-8",
        include_bytes!("../web/dist/index.html"),
    )
}
