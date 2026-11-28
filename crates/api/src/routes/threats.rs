//! Placeholder routes for future threat intelligence and risk endpoints.

use axum::http::StatusCode;
use axum::routing::get;
use axum::{Json, Router};
use serde::Serialize;

use crate::state::AppState;

/// Structured placeholder response for unimplemented threat endpoints.
#[derive(Debug, Serialize)]
struct PlaceholderResponse {
    error: &'static str,
    message: &'static str,
}

/// Registers placeholder threat routes on the API router.
pub fn router() -> Router<AppState> {
    Router::new().route("/threats", get(threats_placeholder))
}

/// Placeholder handler for `GET /threats` until threat endpoints are implemented.
async fn threats_placeholder() -> (StatusCode, Json<PlaceholderResponse>) {
    (
        StatusCode::NOT_IMPLEMENTED,
        Json(PlaceholderResponse {
            error: "not_implemented",
            message: "threat endpoints are not yet implemented",
        }),
    )
}
