//! Executable entry point for the Vaultix HTTP API server.

use std::process::ExitCode;

use tokio::net::TcpListener;
use tracing::{error, info};
use vaultix_api::state::AppState;
use vaultix_api::{build_app, init_tracing};
use vaultix_core::{AppConfig, Result, VaultixError};
use vaultix_database::Database;

/// Process entry point that delegates to [`run`] and reports fatal startup errors cleanly.
#[tokio::main]
async fn main() -> ExitCode {
    match run().await {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            error!(error = %err, "vaultix-api terminated with error");
            ExitCode::FAILURE
        }
    }
}

/// Loads configuration, initializes SQLite + migrations, and serves the Axum HTTP API.
async fn run() -> Result<()> {
    let config = AppConfig::from_env()?;
    init_tracing(&config.log_level);

    info!(node_id = %config.node_id, "starting Vaultix API node");

    let db = Database::initialize(&config.database_url).await?;
    let bind_addr = config.bind_address();
    let state = AppState::new(config, db)?;
    let app = build_app(state);

    let listener = TcpListener::bind(&bind_addr)
        .await
        .map_err(|err| VaultixError::Internal(format!("failed to bind {bind_addr}: {err}")))?;

    info!(address = %bind_addr, "Vaultix HTTP server listening");

    axum::serve(listener, app)
        .with_graceful_shutdown(shutdown_signal())
        .await
        .map_err(|err| VaultixError::Internal(format!("HTTP server error: {err}")))?;

    info!("Vaultix HTTP server shut down cleanly");
    Ok(())
}

/// Waits for Ctrl+C (SIGINT) to trigger graceful server shutdown.
async fn shutdown_signal() {
    if let Err(err) = tokio::signal::ctrl_c().await {
        error!(error = %err, "failed to install Ctrl+C shutdown handler");
    }
    info!("shutdown signal received");
}
