//! Vaultix HTTP API library: router wiring, shared state, and safe error responses.

pub mod routes;
pub mod state;

use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::Json;
use serde::Serialize;
use tracing_subscriber::EnvFilter;
use vaultix_core::VaultixError;

use crate::state::AppState;

/// Safe JSON error envelope returned by API handlers.
#[derive(Debug, Serialize)]
pub struct ErrorResponse {
    /// Machine-readable error category.
    pub error: &'static str,
    /// Client-safe error message (never exposes internal secrets or stack traces).
    pub message: String,
}

/// Newtype wrapper around [`VaultixError`] that implements Axum's [`IntoResponse`].
pub struct ApiError(pub VaultixError);

impl From<VaultixError> for ApiError {
    /// Converts a [`VaultixError`] into an [`ApiError`].
    fn from(err: VaultixError) -> Self {
        Self(err)
    }
}

impl IntoResponse for ApiError {
    /// Maps a [`VaultixError`] to an HTTP status code and sanitized JSON body.
    fn into_response(self) -> Response {
        let (status, code) = match &self.0 {
            VaultixError::Validation(_) | VaultixError::Serialization(_) => {
                (StatusCode::BAD_REQUEST, "bad_request")
            }
            VaultixError::Authentication(_) => (StatusCode::UNAUTHORIZED, "unauthorized"),
            VaultixError::BlockchainRpc(_) => (StatusCode::BAD_GATEWAY, "upstream_unavailable"),
            VaultixError::Database(_)
            | VaultixError::Configuration(_)
            | VaultixError::Internal(_) => (StatusCode::INTERNAL_SERVER_ERROR, "internal_error"),
        };

        let body = ErrorResponse {
            error: code,
            message: self.0.public_message().to_string(),
        };

        (status, Json(body)).into_response()
    }
}

/// Initializes structured `tracing` logging using `log_level` as the default filter.
pub fn init_tracing(log_level: &str) {
    let filter = EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new(log_level));
    let _ = tracing_subscriber::fmt().with_env_filter(filter).try_init();
}

/// Builds the Axum application router with shared [`AppState`].
pub fn build_app(state: AppState) -> axum::Router {
    routes::create_router(state)
}
