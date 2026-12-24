//! Static, optional console. State and usage still use the authenticated API.
use axum::{
    Router,
    http::{HeaderName, HeaderValue, header},
    response::{IntoResponse, Response},
    routing::get,
};

const POLICY: &str = "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; base-uri 'none'; frame-ancestors 'none'; form-action 'none'";

fn asset(kind: &'static str, body: &'static str) -> Response {
    (
        [
            (header::CONTENT_TYPE, HeaderValue::from_static(kind)),
            (header::CACHE_CONTROL, HeaderValue::from_static("no-store")),
            (
                header::CONTENT_SECURITY_POLICY,
                HeaderValue::from_static(POLICY),
            ),
            (
                header::REFERRER_POLICY,
                HeaderValue::from_static("no-referrer"),
            ),
            (
                HeaderName::from_static("x-content-type-options"),
                HeaderValue::from_static("nosniff"),
            ),
        ],
        body,
    )
        .into_response()
}

/// Mount the opt-in console without changing authentication on the API.
pub fn mount(app: Router) -> Router {
    app.route(
        "/console",
        get(|| async {
            asset(
                "text/html; charset=utf-8",
                include_str!("../console/index.html"),
            )
        }),
    )
    .route(
        "/console/app.js",
        get(|| async {
            asset(
                "text/javascript; charset=utf-8",
                include_str!("../console/app.js"),
            )
        }),
    )
    .route(
        "/console/style.css",
        get(|| async {
            asset(
                "text/css; charset=utf-8",
                include_str!("../console/style.css"),
            )
        }),
    )
}
