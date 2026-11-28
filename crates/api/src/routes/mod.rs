//! Top-level HTTP router assembly and optional API key middleware for the Vaultix API.

use axum::body::Body;
use axum::extract::State;
use axum::http::Request;
use axum::middleware::{self, Next};
use axum::response::Response;
use axum::Router;
use vaultix_core::VaultixError;

use crate::state::AppState;
use crate::ApiError;

pub mod assess;
pub mod health;
pub mod intelligence;
pub mod threats;

/// Builds the complete Axum [`Router`] with all route modules, optional API key auth, and shared state.
pub fn create_router(state: AppState) -> Router {
    let protected = Router::new()
        .merge(assess::router())
        .merge(threats::router())
        .nest("/api/v1", intelligence::router())
        .route_layer(middleware::from_fn_with_state(
            state.clone(),
            require_api_key,
        ));

    Router::new()
        .merge(health::router())
        .merge(protected)
        .nest("/api/v1", intelligence::peer_router())
        .with_state(state)
}

/// Enforces `x-api-key` or `Authorization: Bearer <key>` when `VAULTIX_API_KEY` is configured.
async fn require_api_key(
    State(state): State<AppState>,
    req: Request<Body>,
    next: Next,
) -> std::result::Result<Response, ApiError> {
    if let Some(expected) = &state.api_key {
        let header_key = req
            .headers()
            .get("x-api-key")
            .and_then(|v| v.to_str().ok())
            .map(str::trim);

        let bearer_key = req
            .headers()
            .get(axum::http::header::AUTHORIZATION)
            .and_then(|v| v.to_str().ok())
            .and_then(|s| s.strip_prefix("Bearer "))
            .map(str::trim);

        let provided = header_key.or(bearer_key);
        if provided != Some(expected.as_str()) {
            return Err(
                VaultixError::Authentication("invalid or missing API key".to_string()).into(),
            );
        }
    }

    Ok(next.run(req).await)
}
