//! Shared application state injected into Axum route handlers.

use std::path::Path;

use tracing::info;
use vaultix_blockchain::SolanaRpcClient;
use vaultix_core::{AppConfig, Result};
use vaultix_database::Database;
use vaultix_detection::{DetectionEngine, ThreatIntelList};
use vaultix_intelligence::{ObservationValidator, ReportStore, ReportValidator};
use vaultix_networking::{NodeIdentity, PeerClient, PeerRegistry};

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
    /// Optional API key required on `/api/v1/*` assessment/threat endpoints when `VAULTIX_API_KEY` is set.
    pub api_key: Option<String>,
    /// Cryptographic identity of this node.
    pub identity: NodeIdentity,
    /// Incoming report validator (signature, structure, freshness).
    pub validator: ReportValidator,
    /// Incoming observation validator (signature and freshness).
    pub observation_validator: ObservationValidator,
    /// Validated report persistence and provenance store.
    pub store: ReportStore,
    /// Manually configured peers.
    pub peers: PeerRegistry,
    /// HTTP client used to deliver reports to peers.
    pub peer_client: PeerClient,
}

impl AppState {
    /// Creates a new [`AppState`] from validated configuration, an initialized
    /// database, and both blockchain/detection and intelligence/networking services.
    pub fn new(
        config: AppConfig,
        db: Database,
        identity: NodeIdentity,
        validator: ReportValidator,
        observation_validator: ObservationValidator,
        store: ReportStore,
        peers: PeerRegistry,
    ) -> Result<Self> {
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
        let peer_client = PeerClient::new()?;

        Ok(Self {
            config,
            db,
            rpc,
            detector: DetectionEngine::new(intel),
            api_key,
            identity,
            validator,
            observation_validator,
            store,
            peers,
            peer_client,
        })
    }

    /// Creates an [`AppState`] with custom RPC and detection engine instances (useful for tests).
    pub fn with_services(
        config: AppConfig,
        db: Database,
        rpc: SolanaRpcClient,
        detector: DetectionEngine,
    ) -> Result<Self> {
        let identity = NodeIdentity::generate();
        let validator = ReportValidator::from_config(&config)?;
        let observation_validator = ObservationValidator::from_config(&config)?;
        let store = ReportStore::new(db.clone());
        let peers = PeerRegistry::default();
        let peer_client = PeerClient::new()?;

        Ok(Self {
            config,
            db,
            rpc,
            detector,
            api_key: None,
            identity,
            validator,
            observation_validator,
            store,
            peers,
            peer_client,
        })
    }
}
