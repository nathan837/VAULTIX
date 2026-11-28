//! Internal analysis models and configurable threat intelligence list for `vaultix-detection`.
//!
//! `TransactionAnalysis` intentionally stays internal to this crate rather than
//! `vaultix-core` until another module genuinely requires it.

use std::collections::HashMap;
use std::path::Path;

use serde::{Deserialize, Serialize};
use vaultix_blockchain::{AuthorityChange, SolTransfer, SplTokenTransfer, TokenDelegation};
use vaultix_core::{DetectionResult, Result, RiskAssessment, VaultixError};

/// Internal output of analyzing a single Solana transaction.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct TransactionAnalysis {
    /// Analyzed transaction signature.
    pub signature: String,
    /// Extracted native SOL transfers.
    pub sol_transfers: Vec<SolTransfer>,
    /// Extracted SPL Token transfers.
    pub spl_transfers: Vec<SplTokenTransfer>,
    /// Extracted SPL Token authority changes.
    pub authority_changes: Vec<AuthorityChange>,
    /// Extracted SPL Token delegations.
    pub delegations: Vec<TokenDelegation>,
    /// Individual rule-based detections triggered.
    pub detections: Vec<DetectionResult>,
    /// Explainable risk assessment (`0..=100`).
    pub risk_assessment: RiskAssessment,
}

/// Entry in a configurable local threat intelligence list.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ThreatIntelEntry {
    /// Base58 address or program ID.
    pub address: String,
    /// Threat label (e.g., `"drainer"`, `"phishing_program"`).
    pub label: String,
    /// Provenance/source of the intelligence entry (e.g., `"local-config"`, `"verified-peer"`).
    pub source: String,
}

/// Configurable local threat intelligence store for Priority 1 detection.
///
/// Starts empty by default; callers load entries from configuration or verified intelligence.
#[derive(Debug, Clone, Default)]
pub struct ThreatIntelList {
    malicious_addresses: HashMap<String, ThreatIntelEntry>,
    malicious_programs: HashMap<String, ThreatIntelEntry>,
}

impl ThreatIntelList {
    /// Creates an empty [`ThreatIntelList`].
    pub fn new() -> Self {
        Self::default()
    }

    /// Registers a known malicious account/wallet address with its label and source.
    pub fn add_malicious_address(
        &mut self,
        address: impl Into<String>,
        label: impl Into<String>,
        source: impl Into<String>,
    ) {
        let addr = address.into();
        self.malicious_addresses.insert(
            addr.clone(),
            ThreatIntelEntry {
                address: addr,
                label: label.into(),
                source: source.into(),
            },
        );
    }

    /// Registers a known malicious Solana program ID with its label and source.
    pub fn add_malicious_program(
        &mut self,
        program_id: impl Into<String>,
        label: impl Into<String>,
        source: impl Into<String>,
    ) {
        let pid = program_id.into();
        self.malicious_programs.insert(
            pid.clone(),
            ThreatIntelEntry {
                address: pid,
                label: label.into(),
                source: source.into(),
            },
        );
    }

    /// Looks up a flagged account address, returning its intelligence entry if present.
    pub fn get_address(&self, address: &str) -> Option<&ThreatIntelEntry> {
        self.malicious_addresses.get(address)
    }

    /// Looks up a flagged program ID, returning its intelligence entry if present.
    pub fn get_program(&self, program_id: &str) -> Option<&ThreatIntelEntry> {
        self.malicious_programs.get(program_id)
    }

    /// Loads a [`ThreatIntelList`] from a JSON string containing `malicious_addresses` and `malicious_programs`.
    pub fn from_json_str(raw: &str) -> Result<Self> {
        #[derive(Deserialize)]
        struct ThreatIntelFile {
            #[serde(default)]
            malicious_addresses: Vec<ThreatIntelEntry>,
            #[serde(default)]
            malicious_programs: Vec<ThreatIntelEntry>,
        }

        let parsed: ThreatIntelFile = serde_json::from_str(raw)?;
        let mut list = Self::new();
        for entry in parsed.malicious_addresses {
            list.add_malicious_address(entry.address, entry.label, entry.source);
        }
        for entry in parsed.malicious_programs {
            list.add_malicious_program(entry.address, entry.label, entry.source);
        }
        Ok(list)
    }

    /// Loads a [`ThreatIntelList`] from a JSON file on disk.
    pub fn from_json_file(path: &Path) -> Result<Self> {
        let content = std::fs::read_to_string(path).map_err(|err| {
            VaultixError::Configuration(format!(
                "failed to read threat intel file '{}': {err}",
                path.display()
            ))
        })?;
        Self::from_json_str(&content)
    }
}

/// Internal output of analyzing a Solana wallet's recent activity and account state.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct WalletAnalysis {
    /// Evaluated wallet or account address.
    pub address: String,
    /// Current SOL balance in lamports, if `getAccountInfo` was available.
    pub lamports: Option<u64>,
    /// Number of recent signatures inspected.
    pub recent_tx_count: usize,
    /// Number of failed transactions among the inspected signatures.
    pub failed_tx_count: usize,
    /// Individual rule-based detections triggered across wallet history.
    pub detections: Vec<DetectionResult>,
    /// Explainable risk assessment (`0..=100`).
    pub risk_assessment: RiskAssessment,
}
