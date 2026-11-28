//! Threat intelligence authentication, verification, and reputation for Vaultix.
//!
//! **Owner:** Developer 2
//! **Responsibilities:**
//! - Receive and structurally validate [`vaultix_core::ThreatReport`] payloads.
//! - Verify report signatures via `vaultix-networking`.
//! - Enforce configurable freshness before storage.
//! - Store reports, track provenance and status, and compute node reputation.

pub mod storage;
pub mod validation;

use vaultix_core::{Result, ThreatReport};

pub use storage::{
    IngestOutcome, NodeReputation, ObservationOutcome, ReportDetails, ReportProvenance,
    ReportStatus, ReportStore, StoredObservation, StoredProvenance,
};
pub use validation::{
    current_unix_secs, FreshnessPolicy, ObservationValidator, ReportValidator,
    ValidatedObservation, ValidatedReport, DEFAULT_REPORT_MAX_AGE_SECS,
    DEFAULT_REPORT_MAX_SKEW_SECS,
};

/// Legacy placeholder boundary for report verification.
///
/// New code should use [`ReportValidator::validate_now`] or
/// [`ReportValidator::validate`], which preserve detailed error information.
#[allow(async_fn_in_trait)]
pub trait IntelligenceVerifier {
    /// Returns `true` when the report passes the full validation policy.
    async fn verify_report(&self, report: &ThreatReport) -> Result<bool>;
}

#[allow(async_fn_in_trait)]
impl IntelligenceVerifier for ReportValidator {
    /// Adapts the detailed validator to the legacy boolean interface.
    async fn verify_report(&self, report: &ThreatReport) -> Result<bool> {
        Ok(self.validate_now(report).is_ok())
    }
}

/// Returns the crate's module identifier for diagnostics and wiring checks.
pub fn module_name() -> &'static str {
    "vaultix-intelligence"
}
