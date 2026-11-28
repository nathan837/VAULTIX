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

pub use analysis::{ThreatIntelEntry, ThreatIntelList, TransactionAnalysis, WalletAnalysis};
pub use report::build_threat_report;
pub use scoring::score_detections;

use serde_json::json;
use vaultix_blockchain::{
    extract_authority_changes, extract_sol_transfers, extract_spl_transfers,
    extract_token_delegations, AccountInfo, DecodedTransaction, SignatureInfo,
};
use vaultix_core::{
    DetectionResult, Result, RiskAssessment, ThreatEvidence, ThreatReport, TransactionData,
    VaultixError,
};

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

    /// Evaluates a Solana wallet's recent signature history, decoded transactions,
    /// and optional account info into an explainable [`WalletAnalysis`].
    pub fn analyze_wallet_history(
        &self,
        address: &str,
        signatures: &[SignatureInfo],
        decoded_txs: &[DecodedTransaction],
        account_info: Option<&AccountInfo>,
        now: i64,
    ) -> Result<WalletAnalysis> {
        if address.trim().is_empty() {
            return Err(VaultixError::Validation(
                "wallet address must not be empty".to_string(),
            ));
        }

        let mut detections = Vec::new();

        if let Some(entry) = self.intel.get_address(address) {
            detections.push(DetectionResult {
                detection_id: format!("p1-wallet-{address}"),
                threat_category: "known_malicious_address".to_string(),
                severity: 90,
                confidence: 0.90,
                description: format!("Wallet {address} matched threat list ({})", entry.label),
                evidence: vec![ThreatEvidence {
                    evidence_type: "known_malicious_address".to_string(),
                    description: format!("Wallet {address} matched threat list"),
                    subject: address.to_string(),
                    supporting_data: Some(json!({ "label": entry.label })),
                    observed_at: now,
                    source: entry.source.clone(),
                }],
                subject: address.to_string(),
                detected_at: now,
            });
        }

        for decoded in decoded_txs {
            let tx_analysis = self.analyze_decoded_transaction(decoded, now)?;
            detections.extend(tx_analysis.detections);
        }

        detections.extend(rules::detect_unusual_behavior(address, signatures, now));

        for det in &detections {
            det.validate()?;
        }

        let failed_tx_count = signatures.iter().filter(|s| s.err.is_some()).count();
        let risk_assessment = score_detections(address, &detections, now)?;

        Ok(WalletAnalysis {
            address: address.to_string(),
            lamports: account_info.map(|a| a.lamports),
            recent_tx_count: signatures.len(),
            failed_tx_count,
            detections,
            risk_assessment,
        })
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
            pre_balances: vec![],
            post_balances: vec![],
            pre_token_balances: vec![],
            post_token_balances: vec![],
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
            pre_balances: vec![],
            post_balances: vec![],
            pre_token_balances: vec![],
            post_token_balances: vec![],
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

    // Verifies ThreatIntelList JSON loading and Priority 4 wallet failure heuristic.
    #[test]
    fn loads_json_intel_and_analyzes_wallet_history() {
        let json_intel = r#"{
            "malicious_addresses": [
                { "address": "FlaggedWallet", "label": "scam", "source": "curated-json" }
            ],
            "malicious_programs": []
        }"#;
        let intel = ThreatIntelList::from_json_str(json_intel).expect("json intel should parse");
        let engine = DetectionEngine::new(intel);

        let sigs = vec![
            vaultix_blockchain::SignatureInfo {
                signature: "s1".to_string(),
                slot: 1,
                err: Some(json!("Err")),
                block_time: Some(100),
                confirmation_status: None,
            },
            vaultix_blockchain::SignatureInfo {
                signature: "s2".to_string(),
                slot: 2,
                err: Some(json!("Err")),
                block_time: Some(105),
                confirmation_status: None,
            },
            vaultix_blockchain::SignatureInfo {
                signature: "s3".to_string(),
                slot: 3,
                err: Some(json!("Err")),
                block_time: Some(110),
                confirmation_status: None,
            },
        ];

        let wallet = engine
            .analyze_wallet_history("CleanWallet", &sigs, &[], None, 1_700_000_000)
            .expect("wallet analysis should succeed");
        assert_eq!(wallet.failed_tx_count, 3);
        assert_eq!(wallet.detections.len(), 1);
        assert_eq!(wallet.risk_assessment.risk_level, RiskLevel::Low);

        let flagged = engine
            .analyze_wallet_history("FlaggedWallet", &[], &[], None, 1_700_000_000)
            .expect("flagged wallet analysis should succeed");
        assert_eq!(flagged.risk_assessment.risk_level, RiskLevel::Critical);
    }

    // Verifies SOL balance-ratio sweep detection when paired with suspicious instruction context.
    #[test]
    fn detects_sol_balance_sweep_with_authority_change() {
        let engine = DetectionEngine::new(ThreatIntelList::new());
        let mut tx = make_tx(
            "sig-sweep",
            vec!["Victim", "Attacker"],
            vec![SPL_TOKEN_PROGRAM_ID, SYSTEM_PROGRAM_ID],
            vec![DecodedInstruction {
                program_id: SPL_TOKEN_PROGRAM_ID.to_string(),
                program: Some("spl-token".to_string()),
                parsed: Some(json!({
                    "type": "setAuthority",
                    "info": {
                        "account": "VictimAta",
                        "authorityType": "accountOwner",
                        "authority": "Victim",
                        "newAuthority": "Attacker"
                    }
                })),
                raw_data: None,
                accounts: vec![],
            }],
        );
        tx.pre_balances = vec![1_000_000_000, 0];
        tx.post_balances = vec![50_000_000, 950_000_000];

        let analysis = engine
            .analyze_decoded_transaction(&tx, 1_700_000_000)
            .expect("analysis should succeed");
        assert!(analysis
            .detections
            .iter()
            .any(|d| d.threat_category == "sol_balance_sweep"));
    }

    // Verifies SPL token balance-ratio sweep detection using preTokenBalances and postTokenBalances.
    #[test]
    fn detects_spl_balance_sweep_with_delegation() {
        let engine = DetectionEngine::new(ThreatIntelList::new());
        let mut tx = make_tx(
            "sig-spl-sweep",
            vec!["Victim", "VictimAta", "Attacker"],
            vec![SPL_TOKEN_PROGRAM_ID],
            vec![DecodedInstruction {
                program_id: SPL_TOKEN_PROGRAM_ID.to_string(),
                program: Some("spl-token".to_string()),
                parsed: Some(json!({
                    "type": "approve",
                    "info": {
                        "source": "VictimAta",
                        "delegate": "Attacker",
                        "owner": "Victim",
                        "amount": "18446744073709551615"
                    }
                })),
                raw_data: None,
                accounts: vec![],
            }],
        );
        tx.pre_token_balances = vec![vaultix_blockchain::TokenBalanceEntry {
            account_index: 1,
            mint: "UsdcMint".to_string(),
            owner: Some("Victim".to_string()),
            ui_token_amount: vaultix_blockchain::UiTokenAmount {
                amount: "10000000".to_string(),
                decimals: 6,
            },
        }];
        tx.post_token_balances = vec![vaultix_blockchain::TokenBalanceEntry {
            account_index: 1,
            mint: "UsdcMint".to_string(),
            owner: Some("Victim".to_string()),
            ui_token_amount: vaultix_blockchain::UiTokenAmount {
                amount: "0".to_string(),
                decimals: 6,
            },
        }];

        let analysis = engine
            .analyze_decoded_transaction(&tx, 1_700_000_000)
            .expect("analysis should succeed");
        assert!(analysis
            .detections
            .iter()
            .any(|d| d.threat_category == "spl_balance_sweep"));
    }
}
