//! Shared application state injected into Axum route handlers.

use vaultix_core::AppConfig;
use vaultix_database::Database;

/// Thread-safe, cheaply cloneable state shared across all HTTP handlers.
#[derive(Debug, Clone)]
pub struct AppState {
    /// Loaded node runtime configuration.
    pub config: AppConfig,
    /// SQLite database pool wrapper.
    pub db: Database,
}

impl AppState {
    /// Creates a new [`AppState`] from validated configuration and an initialized database.
    pub fn new(config: AppConfig, db: Database) -> Self {
        Self { config, db }
    }
}
