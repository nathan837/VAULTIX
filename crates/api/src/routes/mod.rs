//! Top-level HTTP router assembly for the Vaultix API.

use axum::Router;

use crate::state::AppState;

pub mod health;
pub mod intelligence;
pub mod threats;

/// Builds the complete Axum [`Router`] with all route modules and shared state.
pub fn create_router(state: AppState) -> Router {
    Router::new()
        .merge(health::router())
        .merge(threats::router())
        .nest("/api/v1", intelligence::router())
        .with_state(state)
}
