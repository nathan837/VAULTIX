//! Shared application state injected into Axum route handlers.

use vaultix_core::AppConfig;
use vaultix_database::Database;
use vaultix_intelligence::{ReportStore, ReportValidator};
use vaultix_networking::{NodeIdentity, PeerClient, PeerRegistry};

/// Thread-safe, cheaply cloneable state shared across all HTTP handlers.
#[derive(Debug, Clone)]
pub struct AppState {
    /// Loaded node runtime configuration.
    pub config: AppConfig,
    /// SQLite database pool wrapper.
    pub db: Database,
    /// Cryptographic identity of this node.
    pub identity: NodeIdentity,
    /// Incoming report validator (signature, structure, freshness).
    pub validator: ReportValidator,
    /// Validated report persistence and provenance store.
    pub store: ReportStore,
    /// Manually configured peers.
    pub peers: PeerRegistry,
    /// HTTP client used to deliver reports to peers.
    pub peer_client: PeerClient,
}

impl AppState {
    /// Creates a new [`AppState`] from validated configuration, an initialized
    /// database, and the node's domain services.
    pub fn new(
        config: AppConfig,
        db: Database,
        identity: NodeIdentity,
        validator: ReportValidator,
        store: ReportStore,
        peers: PeerRegistry,
    ) -> vaultix_core::Result<Self> {
        let peer_client = PeerClient::new()?;
        Ok(Self {
            config,
            db,
            identity,
            validator,
            store,
            peers,
            peer_client,
        })
    }
}
