//! Shared application state injected into Axum route handlers.

use std::path::Path;

use tracing::info;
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
    /// Optional API key required on `/api/v1/*` endpoints when `VAULTIX_API_KEY` is set.
    pub api_key: Option<String>,
}

impl AppState {
    /// Creates a new [`AppState`], optionally loading `VAULTIX_THREAT_INTEL_PATH`
    /// and `VAULTIX_API_KEY` from environment variables.
    pub fn new(config: AppConfig, db: Database) -> Result<Self> {
        let rpc = SolanaRpcClient::new(&config.solana_rpc_url)?;
        let intel = match std::env::var("VAULTIX_THREAT_INTEL_PATH") {
            Ok(path) if !path.trim().is_empty() => {
                info!(path = %path, "loading local threat intelligence list");
                ThreatIntelList::from_json_file(Path::new(path.trim()))?
            }
            _ => ThreatIntelList::new(),
        };
        let api_key = std::env::var("VAULTIX_API_KEY")
            .ok()
            .map(|k| k.trim().to_string())
            .filter(|k| !k.is_empty());

        Ok(Self {
            config,
            db,
            rpc,
            detector: DetectionEngine::new(intel),
            api_key,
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
            api_key: None,
        }
    }
}
