//! Health check endpoint for service liveness monitoring.

use axum::http::StatusCode;
use axum::routing::get;
use axum::{Json, Router};
use serde::Serialize;

use crate::state::AppState;

/// Structured JSON payload returned by `GET /health`.
#[derive(Debug, Serialize, PartialEq, Eq)]
pub struct HealthResponse {
    /// Service health status (`"ok"` when operational).
    pub status: &'static str,
    /// Service identifier.
    pub service: &'static str,
}

/// Registers health-check routes on the API router.
pub fn router() -> Router<AppState> {
    Router::new().route("/health", get(health_check))
}

/// Handles `GET /health` and returns a 200 OK JSON status response.
pub async fn health_check() -> (StatusCode, Json<HealthResponse>) {
    (
        StatusCode::OK,
        Json(HealthResponse {
            status: "ok",
            service: "vaultix",
        }),
    )
}

#[cfg(test)]
mod tests {
    use axum::http::StatusCode;

    use super::health_check;

    // Verifies that the health_check handler returns 200 OK with the expected JSON fields.
    #[tokio::test]
    async fn health_check_returns_ok_payload() {
        let (status, body) = health_check().await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body.0.status, "ok");
        assert_eq!(body.0.service, "vaultix");
    }
}
