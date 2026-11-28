//! Top-level HTTP router assembly for the Vaultix API.

use axum::Router;

use crate::state::AppState;

pub mod assess;
pub mod health;
pub mod threats;

/// Builds the complete Axum [`Router`] with all route modules and shared state.
pub fn create_router(state: AppState) -> Router {
    Router::new()
        .merge(health::router())
        .merge(assess::router())
        .merge(threats::router())
        .with_state(state)
}
