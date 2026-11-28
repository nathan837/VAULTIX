//! Shared domain models used across Vaultix crates.

pub mod detection;
pub mod evidence;
pub mod risk;
pub mod threat_report;
pub mod transaction;

pub use detection::DetectionResult;
pub use evidence::ThreatEvidence;
pub use risk::{RiskAssessment, RiskLevel, RiskScoreError};
pub use threat_report::ThreatReport;
pub use transaction::TransactionData;
