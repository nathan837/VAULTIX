//! Detection output produced by the Vaultix fraud detection engine.

use serde::{Deserialize, Serialize};

use crate::errors::{Result, VaultixError};
use crate::models::evidence::ThreatEvidence;
use crate::models::threat_report::MAX_SEVERITY;

/// Individual finding emitted by a detection rule or heuristic.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DetectionResult {
    /// Unique identifier for this detection instance.
    pub detection_id: String,
    /// Category of detected threat (e.g., `"phishing_approval"`, `"known_malicious_address"`).
    pub threat_category: String,
    /// Severity score in the inclusive range `0..=100`.
    pub severity: u8,
    /// Heuristic confidence score in the inclusive range `0.0..=1.0` (not a calibrated probability).
    pub confidence: f64,
    /// Human-readable explanation of what triggered the detection.
    pub description: String,
    /// Structured supporting evidence items observed during analysis.
    pub evidence: Vec<ThreatEvidence>,
    /// Associated account address or transaction signature.
    pub subject: String,
    /// Unix timestamp (seconds since epoch) when the detection was produced.
    pub detected_at: i64,
}

impl DetectionResult {
    /// Validates identifiers, severity (`0..=100`), confidence (`0.0..=1.0`), and evidence items.
    pub fn validate(&self) -> Result<()> {
        if self.detection_id.trim().is_empty() {
            return Err(VaultixError::Validation(
                "detection_id must not be empty".to_string(),
            ));
        }
        if self.threat_category.trim().is_empty() {
            return Err(VaultixError::Validation(
                "threat_category must not be empty".to_string(),
            ));
        }
        if self.subject.trim().is_empty() {
            return Err(VaultixError::Validation(
                "detection subject must not be empty".to_string(),
            ));
        }
        if self.severity > MAX_SEVERITY {
            return Err(VaultixError::Validation(format!(
                "detection severity {} exceeds maximum {}",
                self.severity, MAX_SEVERITY
            )));
        }
        if !self.confidence.is_finite() || !(0.0..=1.0).contains(&self.confidence) {
            return Err(VaultixError::Validation(format!(
                "detection confidence {} must be between 0.0 and 1.0",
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
    use super::DetectionResult;
    use crate::models::evidence::ThreatEvidence;

    // Verifies valid and invalid DetectionResult bounds and nested evidence validation.
    #[test]
    fn validates_detection_result_bounds() {
        let valid = DetectionResult {
            detection_id: "det-001".to_string(),
            threat_category: "drainer".to_string(),
            severity: 70,
            confidence: 0.85,
            description: "Unexpected authority transfer".to_string(),
            evidence: vec![ThreatEvidence {
                evidence_type: "authority_change".to_string(),
                description: "SetAuthority instruction observed".to_string(),
                subject: "tx-sig-123".to_string(),
                supporting_data: None,
                observed_at: 1_700_000_000,
                source: "vaultix-detection".to_string(),
            }],
            subject: "tx-sig-123".to_string(),
            detected_at: 1_700_000_000,
        };
        assert!(valid.validate().is_ok());

        let invalid = DetectionResult {
            confidence: -0.1,
            ..valid
        };
        assert!(invalid.validate().is_err());
    }
}
