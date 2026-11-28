//! Fraud detection engine and risk scoring for Vaultix.
//!
//! **Owner:** Developer 1
//! **Responsibilities:**
//! - Analyze [`vaultix_core::TransactionData`] using deterministic rules and heuristics.
//! - Emit structured [`vaultix_core::DetectionResult`] findings.
//! - Aggregate findings into a [`vaultix_core::RiskAssessment`].

use vaultix_core::{DetectionResult, Result, RiskAssessment, TransactionData};

/// Placeholder boundary for transaction fraud analysis and risk scoring.
#[allow(async_fn_in_trait)]
pub trait FraudDetector {
    /// Analyzes a decoded transaction and returns any triggered detections.
    async fn analyze_transaction(&self, tx: &TransactionData) -> Result<Vec<DetectionResult>>;

    /// Computes an aggregated risk assessment for a subject from detections.
    async fn assess_risk(
        &self,
        subject: &str,
        detections: &[DetectionResult],
    ) -> Result<RiskAssessment>;
}

/// Returns the crate's module identifier for diagnostics and wiring checks.
pub fn module_name() -> &'static str {
    "vaultix-detection"
}
