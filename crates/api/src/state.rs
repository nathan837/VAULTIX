//! Shared application state injected into Axum route handlers.

use vaultix_blockchain::SolanaRpcClient;
use vaultix_core::{AppConfig, Result};
use vaultix_database::Database;
use vaultix_detection::{DetectionEngine, ThreatIntelList};

/// Thread-safe, cheaply cloneable state shared across all HTTP handlers.
#[derive(Debug, Clone)]
pub struct AppState {
    /// Loaded node runtime configuration.
    pub config: AppConfig,
    /// SQLite database pool wrapper.
    pub db: Database,
    /// Read-only Solana JSON-RPC client.
    pub rpc: SolanaRpcClient,
    /// Deterministic rule-based fraud detection engine.
    pub detector: DetectionEngine,
}

impl AppState {
    /// Creates a new [`AppState`] with default [`SolanaRpcClient`] and empty [`ThreatIntelList`].
    pub fn new(config: AppConfig, db: Database) -> Result<Self> {
        let rpc = SolanaRpcClient::new(&config.solana_rpc_url)?;
        let detector = DetectionEngine::new(ThreatIntelList::new());
        Ok(Self {
            config,
            db,
            rpc,
            detector,
        })
    }

    /// Creates an [`AppState`] with custom RPC and detection engine instances (useful for tests).
    pub fn with_services(
        config: AppConfig,
        db: Database,
        rpc: SolanaRpcClient,
        detector: DetectionEngine,
    ) -> Self {
        Self {
            config,
            db,
            rpc,
            detector,
        }
    }
}
