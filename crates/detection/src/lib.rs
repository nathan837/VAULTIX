//! Fraud detection engine and risk scoring for Vaultix.
//!
//! **Owner:** Developer 1
//! **Responsibilities:**
//! - Analyze decoded Solana transactions using deterministic, rule-based heuristics.
//! - Emit structured [`vaultix_core::DetectionResult`] and [`vaultix_core::ThreatEvidence`].
//! - Compute explainable [`vaultix_core::RiskAssessment`] (`0..=100`).
//! - Build validated [`vaultix_core::ThreatReport`] payloads for the application orchestrator.

pub mod analysis;
pub mod report;
pub mod rules;
pub mod scoring;

pub use analysis::{ThreatIntelEntry, ThreatIntelList, TransactionAnalysis};
pub use report::build_threat_report;
pub use scoring::score_detections;

use vaultix_blockchain::{
    extract_authority_changes, extract_sol_transfers, extract_spl_transfers,
    extract_token_delegations, DecodedTransaction,
};
use vaultix_core::{DetectionResult, Result, RiskAssessment, ThreatReport, TransactionData};

/// Boundary trait for transaction fraud analysis and risk scoring.
#[allow(async_fn_in_trait)]
pub trait FraudDetector {
    /// Analyzes a lightweight transaction and returns any triggered detections.
    async fn analyze_transaction(&self, tx: &TransactionData) -> Result<Vec<DetectionResult>>;

    /// Computes an aggregated risk assessment for a subject from detections.
    async fn assess_risk(
        &self,
        subject: &str,
        detections: &[DetectionResult],
    ) -> Result<RiskAssessment>;
}

/// Deterministic, rule-based fraud detection engine for Solana transactions.
#[derive(Debug, Clone, Default)]
pub struct DetectionEngine {
    intel: ThreatIntelList,
}

impl DetectionEngine {
    /// Creates a new [`DetectionEngine`] backed by the provided [`ThreatIntelList`].
    pub fn new(intel: ThreatIntelList) -> Self {
        Self { intel }
    }

    /// Analyzes a rich [`DecodedTransaction`] across Priority 1–3 rules and returns
    /// an internal [`TransactionAnalysis`] with explainable risk scoring.
    pub fn analyze_decoded_transaction(
        &self,
        decoded: &DecodedTransaction,
        now: i64,
    ) -> Result<TransactionAnalysis> {
        decoded.transaction.validate()?;

        let sol_transfers = extract_sol_transfers(decoded);
        let spl_transfers = extract_spl_transfers(decoded);
        let authority_changes = extract_authority_changes(decoded);
        let delegations = extract_token_delegations(decoded);

        let mut detections = rules::detect_known_malicious(
            decoded,
            &sol_transfers,
            &spl_transfers,
            &self.intel,
            now,
        );
        detections.extend(rules::detect_authority_and_delegation(
            decoded,
            &authority_changes,
            &delegations,
            &self.intel,
            now,
        ));
        detections.extend(rules::detect_drain_patterns(
            decoded,
            &sol_transfers,
            &spl_transfers,
            &authority_changes,
            &delegations,
            now,
        ));

        for det in &detections {
            det.validate()?;
        }

        let risk_assessment = score_detections(&decoded.transaction.signature, &detections, now)?;

        Ok(TransactionAnalysis {
            signature: decoded.transaction.signature.clone(),
            sol_transfers,
            spl_transfers,
            authority_changes,
            delegations,
            detections,
            risk_assessment,
        })
    }

    /// Generates a validated shared [`ThreatReport`] when findings meet `min_severity`.
    pub fn generate_threat_report(
        &self,
        analysis: &TransactionAnalysis,
        reporter_id: &str,
        report_id: &str,
        min_severity: u8,
    ) -> Result<Option<ThreatReport>> {
        build_threat_report(analysis, reporter_id, report_id, min_severity)
    }
}

impl FraudDetector for DetectionEngine {
    /// Runs Priority 1 address/program checks on a lightweight [`TransactionData`] summary.
    async fn analyze_transaction(&self, tx: &TransactionData) -> Result<Vec<DetectionResult>> {
        tx.validate()?;
        let synthetic = DecodedTransaction {
            transaction: tx.clone(),
            instructions: vec![],
            inner_instructions: vec![],
            log_messages: vec![],
            fee_lamports: None,
            version: None,
        };
        let now = tx.timestamp.unwrap_or(0);
        Ok(rules::detect_known_malicious(
            &synthetic,
            &[],
            &[],
            &self.intel,
            now,
        ))
    }

    /// Computes an aggregated [`RiskAssessment`] from existing detections.
    async fn assess_risk(
        &self,
        subject: &str,
        detections: &[DetectionResult],
    ) -> Result<RiskAssessment> {
        let now = detections.iter().map(|d| d.detected_at).max().unwrap_or(0);
        score_detections(subject, detections, now)
    }
}

/// Returns the crate's module identifier for diagnostics and wiring checks.
pub fn module_name() -> &'static str {
    "vaultix-detection"
}

#[cfg(test)]
mod tests {
    use serde_json::json;
    use vaultix_blockchain::{
        DecodedInstruction, DecodedTransaction, SPL_TOKEN_PROGRAM_ID, SYSTEM_PROGRAM_ID,
    };
    use vaultix_core::{RiskLevel, TransactionData};

    use super::{DetectionEngine, ThreatIntelList};

    // Builds a minimal DecodedTransaction fixture with custom instructions.
    fn make_tx(
        signature: &str,
        accounts: Vec<&str>,
        programs: Vec<&str>,
        instructions: Vec<DecodedInstruction>,
    ) -> DecodedTransaction {
        DecodedTransaction {
            transaction: TransactionData {
                signature: signature.to_string(),
                slot: 12345,
                success: true,
                account_addresses: accounts.into_iter().map(ToString::to_string).collect(),
                program_ids: programs.into_iter().map(ToString::to_string).collect(),
                timestamp: Some(1_700_000_000),
            },
            instructions,
            inner_instructions: vec![],
            log_messages: vec![],
            fee_lamports: Some(5000),
            version: None,
        }
    }

    // Verifies normal single SOL transfer is not falsely flagged as malicious.
    #[test]
    fn normal_payment_has_low_risk_and_no_report() {
        let engine = DetectionEngine::new(ThreatIntelList::new());
        let tx = make_tx(
            "sig-normal",
            vec!["Alice", "Bob"],
            vec![SYSTEM_PROGRAM_ID],
            vec![DecodedInstruction {
                program_id: SYSTEM_PROGRAM_ID.to_string(),
                program: Some("system".to_string()),
                parsed: Some(json!({
                    "type": "transfer",
                    "info": { "source": "Alice", "destination": "Bob", "lamports": 5_000_000_000u64 }
                })),
                raw_data: None,
                accounts: vec![],
            }],
        );

        let analysis = engine
            .analyze_decoded_transaction(&tx, 1_700_000_000)
            .expect("analysis should succeed");
        assert!(analysis.detections.is_empty());
        assert_eq!(analysis.risk_assessment.risk_level, RiskLevel::Low);

        let report = engine
            .generate_threat_report(&analysis, "node-1", "rep-1", 50)
            .expect("report generation should succeed");
        assert!(report.is_none());
    }

    // Verifies Priority 1 + Priority 2 + ThreatReport generation for a flagged drainer.
    #[test]
    fn flagged_drainer_triggers_critical_risk_and_valid_threat_report() {
        let mut intel = ThreatIntelList::new();
        intel.add_malicious_address("BadDrainer", "known_drainer", "local-curated");

        let engine = DetectionEngine::new(intel);
        let tx = make_tx(
            "sig-drain",
            vec!["Victim", "BadDrainer"],
            vec![SPL_TOKEN_PROGRAM_ID],
            vec![DecodedInstruction {
                program_id: SPL_TOKEN_PROGRAM_ID.to_string(),
                program: Some("spl-token".to_string()),
                parsed: Some(json!({
                    "type": "approve",
                    "info": {
                        "source": "VictimAta",
                        "delegate": "BadDrainer",
                        "owner": "Victim",
                        "amount": "18446744073709551615"
                    }
                })),
                raw_data: None,
                accounts: vec![],
            }],
        );

        let analysis = engine
            .analyze_decoded_transaction(&tx, 1_700_000_000)
            .expect("analysis should succeed");
        assert_eq!(analysis.detections.len(), 2);
        assert_eq!(analysis.risk_assessment.risk_level, RiskLevel::Critical);

        let report = engine
            .generate_threat_report(&analysis, "node-1", "rep-drain", 50)
            .expect("report build should succeed")
            .expect("report should be emitted");
        assert_eq!(report.chain, "solana");
        assert!(!report.evidence.is_empty());
    }
}
