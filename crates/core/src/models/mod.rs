//! Shared domain models used across Vaultix crates.

pub mod detection;
pub mod risk;
pub mod threat_report;
pub mod transaction;

pub use detection::DetectionResult;
pub use risk::{RiskAssessment, RiskLevel};
pub use threat_report::ThreatReport;
pub use transaction::TransactionData;
