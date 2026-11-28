//! Threat intelligence authentication, verification, and reputation for Vaultix.
//!
//! **Owner:** Developer 2
//! **Responsibilities:**
//! - Convert detections into structured [`vaultix_core::ThreatReport`] payloads.
//! - Cryptographically sign and verify threat reports (via `ed25519-dalek`).
//! - Verify peer reports against independent observations.
//! - Compute and update node reputation scores.

use vaultix_core::{Result, ThreatReport};

/// Placeholder boundary for threat report authentication and verification.
#[allow(async_fn_in_trait)]
pub trait IntelligenceVerifier {
    /// Verifies the authenticity and integrity of an incoming threat report.
    async fn verify_report(&self, report: &ThreatReport) -> Result<bool>;
}

/// Returns the crate's module identifier for diagnostics and wiring checks.
pub fn module_name() -> &'static str {
    "vaultix-intelligence"
}
