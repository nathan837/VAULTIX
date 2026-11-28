//! Node identity management and peer-to-peer threat exchange for Vaultix.
//!
//! **Owner:** Developer 2
//! **Responsibilities:**
//! - Manage node cryptographic identity and peer discovery.
//! - Broadcast and receive [`vaultix_core::ThreatReport`] messages between Vaultix nodes.
//! - Enforce transport and message-level peer authentication.

use vaultix_core::{Result, ThreatReport};

/// Placeholder boundary for peer-to-peer threat report dissemination.
#[allow(async_fn_in_trait)]
pub trait PeerNetwork {
    /// Broadcasts a signed threat report to connected Vaultix peers.
    async fn broadcast_report(&self, report: &ThreatReport) -> Result<()>;
}

/// Returns the crate's module identifier for diagnostics and wiring checks.
pub fn module_name() -> &'static str {
    "vaultix-networking"
}
