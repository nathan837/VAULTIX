//! Node identity management and peer-to-peer threat exchange for Vaultix.
//!
//! **Owner:** Developer 2
//! **Responsibilities:**
//! - Manage node cryptographic identity and peer configuration.
//! - Define canonical signing bytes and Ed25519 report authentication.
//! - Broadcast and receive [`vaultix_core::ThreatReport`] messages between Vaultix nodes.
//! - Enforce transport and message-level peer authentication.

pub mod identity;
pub mod observation;
pub mod peer;
pub mod protocol;

use vaultix_core::{Result, ThreatReport};

pub use identity::NodeIdentity;
pub use observation::{
    new_observation, sign_observation, validate_observation_submission,
    verify_observation_signature, verify_observation_signature_for, Observation, ObservationAck,
    ObservationKind, ObservationSubmission, OBSERVATION_SUBMIT_PATH,
};
pub use peer::{
    parse_peers, validate_submission, Peer, PeerClient, PeerRegistry, ReportSubmission,
    SubmissionAck, SubmissionOutcome, PEERS_ENV_VAR, SUBMIT_PATH,
};
pub use protocol::{
    sign_report, verify_report_signature, verify_report_signature_for, verifying_key_from_node_id,
    SCHEMA_VERSION_V1,
};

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
