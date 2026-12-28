//! Both browser clients are embedded in the binary. The webmail origin uses
//! its own client with no setup wizard or administration workspace.
use crate::http::{HttpState, management_access::WebmailOnly};
use axum::{
    Extension, Router,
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
            "/assets/admin.svg",
            get(|| async {
                asset(
                    "image/svg+xml",
                    include_bytes!("../web/public/assets/admin.svg"),
                )
            }),
        )
        .route("/app.js", get(script))
        .route("/app.css", get(styles))
        .route(
            "/assets/icon512.png",
            get(|| async {
                asset(
                    "image/png",
                    include_bytes!("../web/public/assets/icon512.png"),
                )
            }),
        )
        .route(
            "/assets/icon192.png",
            get(|| async {
                asset(
                    "image/png",
                    include_bytes!("../web/public/assets/icon192.png"),
                )
            }),
        )
        .route(
            "/manifest.webmanifest",
            get(|| async {
                asset(
                    "application/manifest+json",
                    include_bytes!("../web/public/manifest.webmanifest"),
                )
            }),
        )
        .route(
            "/sw.js",
            get(|| async {
                asset(
                    "text/javascript; charset=utf-8",
                    include_bytes!("../web/public/sw.js"),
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

async fn index(webmail: Option<Extension<WebmailOnly>>) -> Response {
    asset(
        "text/html; charset=utf-8",
        if webmail.is_some() {
            include_bytes!("../web/dist/webmail/index.html")
        } else {
            include_bytes!("../web/dist/index.html")
        },
    )
}
async fn script(webmail: Option<Extension<WebmailOnly>>) -> Response {
    asset(
        "text/javascript; charset=utf-8",
        if webmail.is_some() {
            include_bytes!("../web/dist/webmail/app.js")
        } else {
            include_bytes!("../web/dist/app.js")
        },
    )
}
async fn styles(webmail: Option<Extension<WebmailOnly>>) -> Response {
    asset(
        "text/css; charset=utf-8",
        if webmail.is_some() {
            include_bytes!("../web/dist/webmail/app.css")
        } else {
            include_bytes!("../web/dist/app.css")
        },
    )
}
