//! Shared foundational types for the Vaultix platform.
//!
//! This crate is the single source of truth for domain models, application
//! configuration, and error types shared across all Vaultix crates.

pub mod config;
pub mod errors;
pub mod models;

pub use config::AppConfig;
pub use errors::{Result, VaultixError};
pub use models::{
    DetectionResult, RiskAssessment, RiskLevel, RiskScoreError, ThreatEvidence, ThreatReport,
    TransactionData,
};
