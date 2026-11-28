//! Aggregated risk assessment model for a subject (wallet, token, or program).

use serde::{Deserialize, Serialize};

use crate::errors::{Result, VaultixError};

/// Maximum allowed risk score on the 0–100 scale.
pub const MAX_RISK_SCORE: u8 = 100;

/// Qualitative risk tier derived from or paired with a numeric risk score.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RiskLevel {
    /// Minimal observed risk.
    Low,
    /// Suspicious indicators warranting caution.
    Moderate,
    /// Strong evidence of malicious or high-risk behavior.
    High,
    /// Confirmed or imminent threat requiring immediate blocking/alerting.
    Critical,
}

impl RiskLevel {
    /// Maps a numeric risk score (`0..=100`) to a [`RiskLevel`] tier.
    pub fn from_score(score: u8) -> Self {
        match score {
            0..=24 => Self::Low,
            25..=54 => Self::Moderate,
            55..=79 => Self::High,
            _ => Self::Critical,
        }
    }
}

/// Consolidated risk assessment for a blockchain subject.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RiskAssessment {
    /// Subject evaluated (wallet address, program ID, token mint, or transaction).
    pub subject: String,
    /// Numeric risk score in the inclusive range `0..=100`.
    pub risk_score: u8,
    /// Qualitative risk level classification.
    pub risk_level: RiskLevel,
    /// Concise reasons explaining how the risk score was determined.
    pub reasons: Vec<String>,
    /// Unix timestamp (seconds since epoch) when the assessment was produced.
    pub assessed_at: i64,
}

impl RiskAssessment {
    /// Validates that the subject is non-empty and `risk_score` is within `0..=100`.
    pub fn validate(&self) -> Result<()> {
        if self.subject.trim().is_empty() {
            return Err(VaultixError::Validation(
                "risk assessment subject must not be empty".to_string(),
            ));
        }
        if self.risk_score > MAX_RISK_SCORE {
            return Err(VaultixError::Validation(format!(
                "risk_score {} exceeds maximum {}",
                self.risk_score, MAX_RISK_SCORE
            )));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::{RiskAssessment, RiskLevel};

    // Verifies score-to-level mapping and validation bounds.
    #[test]
    fn validates_risk_assessment_and_level_mapping() {
        assert_eq!(RiskLevel::from_score(10), RiskLevel::Low);
        assert_eq!(RiskLevel::from_score(40), RiskLevel::Moderate);
        assert_eq!(RiskLevel::from_score(65), RiskLevel::High);
        assert_eq!(RiskLevel::from_score(95), RiskLevel::Critical);

        let assessment = RiskAssessment {
            subject: "11111111111111111111111111111111".to_string(),
            risk_score: 90,
            risk_level: RiskLevel::Critical,
            reasons: vec!["Matched known drainer cluster".to_string()],
            assessed_at: 1_700_000_000,
        };
        assert!(assessment.validate().is_ok());

        let invalid = RiskAssessment {
            risk_score: 101,
            ..assessment
        };
        assert!(invalid.validate().is_err());
    }
}
