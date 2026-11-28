//! Structured threat evidence model shared across detection, intelligence, and persistence.

use serde::{Deserialize, Serialize};

use crate::errors::{Result, VaultixError};

/// Structured evidence item supporting a [`crate::DetectionResult`] or [`crate::ThreatReport`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ThreatEvidence {
    /// Classification of the evidence (e.g., `"known_malicious_address"`, `"authority_change"`).
    pub evidence_type: String,
    /// Human-readable explanation of what was observed.
    pub description: String,
    /// Related blockchain account address, program ID, or transaction signature.
    pub subject: String,
    /// Optional structured supporting payload (e.g., instruction fields, matched list metadata).
    pub supporting_data: Option<serde_json::Value>,
    /// Unix timestamp (seconds since epoch) when the evidence was observed.
    pub observed_at: i64,
    /// Origin of the evidence (e.g., `"vaultix-detection"`, `"local-threat-list"`).
    pub source: String,
}

impl ThreatEvidence {
    /// Validates that required identifier and descriptive fields are non-empty.
    pub fn validate(&self) -> Result<()> {
        if self.evidence_type.trim().is_empty() {
            return Err(VaultixError::Validation(
                "threat evidence_type must not be empty".to_string(),
            ));
        }
        if self.description.trim().is_empty() {
            return Err(VaultixError::Validation(
                "threat evidence description must not be empty".to_string(),
            ));
        }
        if self.subject.trim().is_empty() {
            return Err(VaultixError::Validation(
                "threat evidence subject must not be empty".to_string(),
            ));
        }
        if self.source.trim().is_empty() {
            return Err(VaultixError::Validation(
                "threat evidence source must not be empty".to_string(),
            ));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::ThreatEvidence;

    // Verifies that valid ThreatEvidence passes and empty required fields fail validation.
    #[test]
    fn validates_threat_evidence_fields() {
        let valid = ThreatEvidence {
            evidence_type: "known_malicious_address".to_string(),
            description: "Transaction interacted with a flagged drainer address".to_string(),
            subject: "11111111111111111111111111111111".to_string(),
            supporting_data: Some(serde_json::json!({ "list": "local-curated" })),
            observed_at: 1_700_000_000,
            source: "vaultix-detection".to_string(),
        };
        assert!(valid.validate().is_ok());

        let invalid = ThreatEvidence {
            evidence_type: "  ".to_string(),
            ..valid
        };
        assert!(invalid.validate().is_err());
    }
}
