//! Aggregated risk assessment model for a subject (wallet, token, or program).

use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::errors::{Result, VaultixError};

/// Maximum allowed risk score on the 0–100 scale.
pub const MAX_RISK_SCORE: u8 = 100;

/// Error returned when a numeric risk score falls outside the valid `0..=100` range.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
#[error("risk score {0} is out of range (expected 0..=100)")]
pub struct RiskScoreError(pub u8);

impl From<RiskScoreError> for VaultixError {
    /// Converts a [`RiskScoreError`] into [`VaultixError::Validation`].
    fn from(err: RiskScoreError) -> Self {
        Self::Validation(err.to_string())
    }
}

/// Qualitative risk tier derived from or paired with a numeric risk score.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RiskLevel {
    /// Minimal observed risk (`0–24`).
    Low,
    /// Suspicious indicators warranting caution (`25–49`).
    Moderate,
    /// Strong evidence of malicious or high-risk behavior (`50–74`).
    High,
    /// Confirmed or imminent threat requiring immediate alerting (`75–100`).
    Critical,
}

impl RiskLevel {
    /// Maps a numeric risk score (`0..=100`) to a [`RiskLevel`] tier, rejecting scores above `100`.
    pub fn try_from_score(score: u8) -> std::result::Result<Self, RiskScoreError> {
        match score {
            0..=24 => Ok(Self::Low),
            25..=49 => Ok(Self::Moderate),
            50..=74 => Ok(Self::High),
            75..=100 => Ok(Self::Critical),
            _ => Err(RiskScoreError(score)),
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
        RiskLevel::try_from_score(self.risk_score)?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::{RiskAssessment, RiskLevel, RiskScoreError};

    // Verifies all RiskLevel boundary values (0, 24, 25, 49, 50, 74, 75, 100) and rejection of 101.
    #[test]
    fn try_from_score_handles_all_boundaries_and_rejects_overflow() {
        assert_eq!(RiskLevel::try_from_score(0), Ok(RiskLevel::Low));
        assert_eq!(RiskLevel::try_from_score(24), Ok(RiskLevel::Low));
        assert_eq!(RiskLevel::try_from_score(25), Ok(RiskLevel::Moderate));
        assert_eq!(RiskLevel::try_from_score(49), Ok(RiskLevel::Moderate));
        assert_eq!(RiskLevel::try_from_score(50), Ok(RiskLevel::High));
        assert_eq!(RiskLevel::try_from_score(74), Ok(RiskLevel::High));
        assert_eq!(RiskLevel::try_from_score(75), Ok(RiskLevel::Critical));
        assert_eq!(RiskLevel::try_from_score(100), Ok(RiskLevel::Critical));
        assert_eq!(RiskLevel::try_from_score(101), Err(RiskScoreError(101)));
    }

    // Verifies RiskAssessment validation accepts valid scores and rejects scores > 100.
    #[test]
    fn validates_risk_assessment() {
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
