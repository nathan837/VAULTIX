//! Threat report model shared across detection, intelligence, networking, and persistence.
//!
//! **Production Readiness Note:**
//! This is an initial shared model. Canonical serialization, schema versioning,
//! report expiration, and replay protection must be designed before production use.

use serde::{Deserialize, Serialize};

use crate::errors::{Result, VaultixError};
use crate::models::evidence::ThreatEvidence;

/// Maximum allowed severity value on the 0–100 scale.
pub const MAX_SEVERITY: u8 = 100;

/// Structured threat intelligence report produced or received by a Vaultix node.
///
/// Note: Canonical serialization, schema versioning, expiration, and replay
/// protection are intentionally deferred and must be finalized before production.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ThreatReport {
    /// Unique identifier for this threat report (e.g., UUID or content hash).
    pub id: String,
    /// Target blockchain identifier (e.g., `"solana"`).
    pub chain: String,
    /// Subject under investigation (e.g., wallet address, token mint, program ID, or tx signature).
    pub subject: String,
    /// Normalized threat classification (e.g., `"rug_pull"`, `"wallet_drainer"`).
    pub threat_type: String,
    /// Threat severity score in the inclusive range `0..=100`.
    pub severity: u8,
    /// Reporter confidence score in the inclusive range `0.0..=1.0`.
    pub confidence: f64,
    /// Structured evidence items supporting the report.
    pub evidence: Vec<ThreatEvidence>,
    /// Identifier of the Vaultix node that authored this report.
    pub reporter_id: String,
    /// Unix timestamp (seconds since epoch) when the report was created.
    pub timestamp: i64,
    /// Optional detached cryptographic signature (encoding/format defined by the intelligence layer).
    pub signature: Option<String>,
}

impl ThreatReport {
    /// Validates required fields, severity bounds (`0..=100`), confidence bounds (`0.0..=1.0`),
    /// and each attached [`ThreatEvidence`] item.
    pub fn validate(&self) -> Result<()> {
        if self.id.trim().is_empty() {
            return Err(VaultixError::Validation(
                "threat report id must not be empty".to_string(),
            ));
        }
        if self.chain.trim().is_empty() {
            return Err(VaultixError::Validation(
                "threat report chain must not be empty".to_string(),
            ));
        }
        if self.subject.trim().is_empty() {
            return Err(VaultixError::Validation(
                "threat report subject must not be empty".to_string(),
            ));
        }
        if self.threat_type.trim().is_empty() {
            return Err(VaultixError::Validation(
                "threat report threat_type must not be empty".to_string(),
            ));
        }
        if self.reporter_id.trim().is_empty() {
            return Err(VaultixError::Validation(
                "threat report reporter_id must not be empty".to_string(),
            ));
        }
        if self.severity > MAX_SEVERITY {
            return Err(VaultixError::Validation(format!(
                "threat report severity {} exceeds maximum {}",
                self.severity, MAX_SEVERITY
            )));
        }
        if !self.confidence.is_finite() || !(0.0..=1.0).contains(&self.confidence) {
            return Err(VaultixError::Validation(format!(
                "threat report confidence {} must be between 0.0 and 1.0",
                self.confidence
            )));
        }
        for item in &self.evidence {
            item.validate()?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::ThreatReport;
    use crate::models::evidence::ThreatEvidence;

    // Builds a valid baseline ThreatReport fixture for unit tests.
    fn sample_report() -> ThreatReport {
        ThreatReport {
            id: "rep-001".to_string(),
            chain: "solana".to_string(),
            subject: "11111111111111111111111111111111".to_string(),
            threat_type: "wallet_drainer".to_string(),
            severity: 85,
            confidence: 0.92,
            evidence: vec![ThreatEvidence {
                evidence_type: "suspicious_instruction".to_string(),
                description: "Suspicious approve instruction observed".to_string(),
                subject: "11111111111111111111111111111111".to_string(),
                supporting_data: None,
                observed_at: 1_700_000_000,
                source: "vaultix-detection".to_string(),
            }],
            reporter_id: "node-alpha".to_string(),
            timestamp: 1_700_000_000,
            signature: None,
        }
    }

    // Verifies that a well-formed ThreatReport passes validation.
    #[test]
    fn valid_threat_report_passes() {
        let report = sample_report();
        assert!(report.validate().is_ok());
    }

    // Verifies that out-of-range severity is rejected.
    #[test]
    fn invalid_severity_fails() {
        let mut report = sample_report();
        report.severity = 101;
        assert!(report.validate().is_err());
    }

    // Verifies that out-of-range or NaN confidence is rejected.
    #[test]
    fn invalid_confidence_fails() {
        let mut report = sample_report();
        report.confidence = 1.5;
        assert!(report.validate().is_err());

        report.confidence = f64::NAN;
        assert!(report.validate().is_err());
    }
}
