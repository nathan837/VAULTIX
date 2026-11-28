//! Transaction and wallet risk assessment API endpoints (PRD §5.6).

use std::time::{SystemTime, UNIX_EPOCH};

use axum::extract::State;
use axum::http::StatusCode;
use axum::routing::post;
use axum::{Json, Router};
use serde::{Deserialize, Serialize};
use vaultix_blockchain::{
    AuthorityChange, SimulationResult, SolTransfer, SplTokenTransfer, TokenDelegation,
};
use vaultix_core::{DetectionResult, RiskAssessment, ThreatReport, VaultixError};
use vaultix_database::repositories::{SqliteThreatReportRepository, ThreatReportRepository};

use crate::state::AppState;
use crate::ApiError;

/// Request payload for `POST /api/v1/assess/transaction`.
#[derive(Debug, Deserialize)]
pub struct AssessTransactionRequest {
    /// Base58-encoded Solana transaction signature to inspect.
    pub signature: String,
}

/// Response payload for `POST /api/v1/assess/transaction`.
#[derive(Debug, Serialize)]
pub struct AssessTransactionResponse {
    pub signature: String,
    pub risk_assessment: RiskAssessment,
    pub detections: Vec<DetectionResult>,
    pub sol_transfers: Vec<SolTransfer>,
    pub spl_transfers: Vec<SplTokenTransfer>,
    pub authority_changes: Vec<AuthorityChange>,
    pub delegations: Vec<TokenDelegation>,
    pub threat_report: Option<ThreatReport>,
    pub peers_notified: usize,
    pub prior_threat_reports: Vec<ThreatReport>,
}

/// Request payload for `POST /api/v1/assess/wallet`.
#[derive(Debug, Deserialize)]
pub struct AssessWalletRequest {
    /// Base58-encoded Solana wallet or account address.
    pub address: String,
    /// Maximum recent signatures to inspect (defaults to `10`, capped at `25`).
    pub limit: Option<usize>,
}

/// Response payload for `POST /api/v1/assess/wallet`.
#[derive(Debug, Serialize)]
pub struct AssessWalletResponse {
    pub address: String,
    pub lamports: Option<u64>,
    pub recent_tx_count: usize,
    pub failed_tx_count: usize,
    pub risk_assessment: RiskAssessment,
    pub detections: Vec<DetectionResult>,
    pub prior_threat_reports: Vec<ThreatReport>,
}

/// Request payload for `POST /api/v1/assess/simulate`.
#[derive(Debug, Deserialize)]
pub struct SimulateTransactionRequest {
    /// Base64-encoded serialized Solana transaction to simulate without submitting.
    pub encoded_transaction: String,
}

/// Advisory outcome for a simulated transaction.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum PreTransactionDecision {
    Allow,
    Warn,
    Block,
}

/// Additive advisory fields returned with every simulation response.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
pub struct SimulationDecision {
    /// `allow`, `warn`, or `block`. Advisory only until a signer enforces it.
    pub decision: PreTransactionDecision,
    /// Heuristic risk score in `0..=100`.
    pub risk_score: u8,
    /// Convenience flag for clients that only need a boolean gate.
    pub blocked: bool,
    /// Human-readable reasons behind the risk score.
    pub reasons: Vec<String>,
}

/// Response payload for `POST /api/v1/assess/simulate`.
#[derive(Debug, Serialize)]
pub struct SimulateTransactionResponse {
    pub simulation: SimulationResult,
    pub warnings: Vec<String>,
    #[serde(flatten)]
    pub decision: SimulationDecision,
}

/// Registers assessment routes under `/api/v1/assess/*`.
pub fn router() -> Router<AppState> {
    Router::new()
        .route("/api/v1/assess/transaction", post(assess_transaction))
        .route("/api/v1/assess/wallet", post(assess_wallet))
        .route("/api/v1/assess/simulate", post(simulate_transaction))
}

/// Handles `POST /api/v1/assess/transaction`: fetches via RPC, analyzes, signs/stores high-severity reports, and broadcasts to peers.
async fn assess_transaction(
    State(state): State<AppState>,
    Json(req): Json<AssessTransactionRequest>,
) -> std::result::Result<(StatusCode, Json<AssessTransactionResponse>), ApiError> {
    let sig = req.signature.trim();
    if sig.is_empty() {
        return Err(VaultixError::Validation("signature must not be empty".to_string()).into());
    }

    let decoded = state
        .rpc
        .get_transaction(sig)
        .await?
        .ok_or_else(|| VaultixError::Validation(format!("transaction '{sig}' not found")))?;

    let now = current_unix_timestamp();
    let analysis = state.detector.analyze_decoded_transaction(&decoded, now)?;
    let report_id = format!("rep-tx-{sig}-{now}");
    let unsigned_report = state.detector.generate_threat_report(
        &analysis,
        state.identity.node_id(),
        &report_id,
        50,
    )?;

    let repo = SqliteThreatReportRepository::new(state.db.pool().clone());
    let mut prior_threat_reports = repo.find_by_subject(sig).await?;
    for addr in decoded.transaction.account_addresses.iter().take(10) {
        prior_threat_reports.extend(repo.find_by_subject(addr).await?);
    }

    let (threat_report, peers_notified) = if let Some(report) = unsigned_report {
        let (signed, _outcome, notified) =
            crate::routes::intelligence::publish_local_report(&state, &report).await?;
        (Some(signed), notified)
    } else {
        (None, 0)
    };

    Ok((
        StatusCode::OK,
        Json(AssessTransactionResponse {
            signature: analysis.signature,
            risk_assessment: analysis.risk_assessment,
            detections: analysis.detections,
            sol_transfers: analysis.sol_transfers,
            spl_transfers: analysis.spl_transfers,
            authority_changes: analysis.authority_changes,
            delegations: analysis.delegations,
            threat_report,
            peers_notified,
            prior_threat_reports,
        }),
    ))
}

/// Handles `POST /api/v1/assess/wallet`: inspects recent wallet signatures and account state.
async fn assess_wallet(
    State(state): State<AppState>,
    Json(req): Json<AssessWalletRequest>,
) -> std::result::Result<(StatusCode, Json<AssessWalletResponse>), ApiError> {
    let address = req.address.trim();
    if address.is_empty() {
        return Err(VaultixError::Validation("address must not be empty".to_string()).into());
    }

    let limit = req.limit.unwrap_or(10).clamp(1, 25);
    let account_info = state.rpc.get_account_info(address).await?;
    let signatures = state.rpc.get_signatures_for_address(address, limit).await?;

    // Decode up to 5 recent transactions to bound RPC latency per request.
    let mut decoded_txs = Vec::new();
    for sig_info in signatures.iter().take(5) {
        if let Some(tx) = state.rpc.get_transaction(&sig_info.signature).await? {
            decoded_txs.push(tx);
        }
    }

    let now = current_unix_timestamp();
    let analysis = state.detector.analyze_wallet_history(
        address,
        &signatures,
        &decoded_txs,
        account_info.as_ref(),
        now,
    )?;

    let repo = SqliteThreatReportRepository::new(state.db.pool().clone());
    let prior_threat_reports = repo.find_by_subject(address).await?;

    Ok((
        StatusCode::OK,
        Json(AssessWalletResponse {
            address: analysis.address,
            lamports: analysis.lamports,
            recent_tx_count: analysis.recent_tx_count,
            failed_tx_count: analysis.failed_tx_count,
            risk_assessment: analysis.risk_assessment,
            detections: analysis.detections,
            prior_threat_reports,
        }),
    ))
}

/// Handles `POST /api/v1/assess/simulate` for pre-transaction simulation and log-based risk warnings (PRD FR-16).
async fn simulate_transaction(
    State(state): State<AppState>,
    Json(req): Json<SimulateTransactionRequest>,
) -> std::result::Result<(StatusCode, Json<SimulateTransactionResponse>), ApiError> {
    let encoded = req.encoded_transaction.trim();
    if encoded.is_empty() {
        return Err(
            VaultixError::Validation("encoded_transaction must not be empty".to_string()).into(),
        );
    }

    let simulation = state.rpc.simulate_transaction(encoded).await?;
    let (warnings, decision) = evaluate_simulation(&simulation);

    Ok((
        StatusCode::OK,
        Json(SimulateTransactionResponse {
            simulation,
            warnings,
            decision,
        }),
    ))
}

/// A log-based warning plus the heuristic weight it contributes to the risk score.
#[derive(Debug, Clone, PartialEq, Eq)]
struct SimulationWarning {
    message: String,
    risk_weight: u8,
}

/// Decision thresholds. These are deliberately conservative for the MVP and can
/// be tuned later without changing the response schema.
const WARN_THRESHOLD: u8 = 40;
const BLOCK_THRESHOLD: u8 = 75;

/// Converts simulation output into existing warnings plus the advisory decision.
fn evaluate_simulation(simulation: &SimulationResult) -> (Vec<String>, SimulationDecision) {
    let mut warnings = Vec::new();
    let mut reasons = Vec::new();
    let mut weights = Vec::new();

    if simulation.err.is_some() {
        let message = "Simulated transaction returned an on-chain execution error".to_string();
        warnings.push(message.clone());
        reasons.push(message);
        weights.push(100);
    }

    if let Some(logs) = &simulation.logs {
        for warning in analyze_simulation_logs(logs) {
            warnings.push(warning.message.clone());
            reasons.push(warning.message);
            weights.push(warning.risk_weight);
        }
    }

    let risk_score = aggregate_risk_score(&weights);
    let decision = if risk_score >= BLOCK_THRESHOLD {
        PreTransactionDecision::Block
    } else if risk_score >= WARN_THRESHOLD {
        PreTransactionDecision::Warn
    } else {
        PreTransactionDecision::Allow
    };

    (
        warnings,
        SimulationDecision {
            decision,
            risk_score,
            blocked: decision == PreTransactionDecision::Block,
            reasons,
        },
    )
}

/// Scans simulated Solana program logs for high-risk instructions or failure indicators.
fn analyze_simulation_logs(logs: &[String]) -> Vec<SimulationWarning> {
    const RISK_PATTERNS: &[(&str, &str, u8)] = &[
        (
            "Instruction: Upgrade",
            "Simulation invokes program Upgrade: verify program upgrade authority change",
            90,
        ),
        (
            "Instruction: SetAuthority",
            "Simulation invokes SetAuthority: verify account/mint ownership transfer is intentional",
            80,
        ),
        (
            "Instruction: Approve",
            "Simulation invokes Approve/ApproveChecked: verify token delegation target and amount",
            65,
        ),
        (
            "Instruction: CloseAccount",
            "Simulation invokes CloseAccount: verify closing account and rent destination",
            45,
        ),
    ];

    let mut warnings = Vec::new();
    for (pattern, message, risk_weight) in RISK_PATTERNS {
        if logs.iter().any(|line| line.contains(pattern)) {
            warnings.push(SimulationWarning {
                message: (*message).to_string(),
                risk_weight: *risk_weight,
            });
        }
    }
    warnings
}

/// Uses the strongest signal plus a small bonus for distinct corroborating signals.
fn aggregate_risk_score(weights: &[u8]) -> u8 {
    let Some(max_weight) = weights.iter().copied().max() else {
        return 0;
    };
    let corroboration_bonus = (weights.len().saturating_sub(1) * 8).min(20) as u16;
    (u16::from(max_weight) + corroboration_bonus).min(100) as u8
}

/// Returns the current Unix timestamp in seconds.
fn current_unix_timestamp() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX))
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use serde_json::{json, Value};

    use super::{
        aggregate_risk_score, evaluate_simulation, PreTransactionDecision, SimulationResult,
    };

    fn simulation(err: Option<Value>, logs: &[&str]) -> SimulationResult {
        SimulationResult {
            err,
            logs: Some(logs.iter().map(|line| (*line).to_string()).collect()),
            units_consumed: Some(300),
        }
    }

    #[test]
    fn clean_simulation_is_allowed() {
        let (warnings, decision) = evaluate_simulation(&simulation(None, &[]));
        assert!(warnings.is_empty());
        assert_eq!(decision.decision, PreTransactionDecision::Allow);
        assert_eq!(decision.risk_score, 0);
        assert!(!decision.blocked);
        assert!(decision.reasons.is_empty());
    }

    #[test]
    fn token_delegation_warns_without_blocking() {
        let (warnings, decision) =
            evaluate_simulation(&simulation(None, &["Program log: Instruction: Approve"]));
        assert_eq!(warnings.len(), 1);
        assert_eq!(decision.decision, PreTransactionDecision::Warn);
        assert_eq!(decision.risk_score, 65);
        assert!(!decision.blocked);
        assert_eq!(decision.reasons.len(), 1);
    }

    #[test]
    fn authority_change_and_delegation_block() {
        let (warnings, decision) = evaluate_simulation(&simulation(
            None,
            &[
                "Program log: Instruction: SetAuthority",
                "Program log: Instruction: Approve",
            ],
        ));
        assert_eq!(warnings.len(), 2);
        assert_eq!(decision.decision, PreTransactionDecision::Block);
        assert_eq!(decision.risk_score, 88);
        assert!(decision.blocked);
    }

    #[test]
    fn execution_error_blocks_at_maximum_risk() {
        let (warnings, decision) = evaluate_simulation(&simulation(
            Some(json!({ "InstructionError": [0, "Custom"] })),
            &["Program failed"],
        ));
        assert_eq!(warnings.len(), 1);
        assert_eq!(decision.decision, PreTransactionDecision::Block);
        assert_eq!(decision.risk_score, 100);
        assert!(decision.blocked);
    }

    #[test]
    fn risk_score_is_capped_at_one_hundred() {
        assert_eq!(aggregate_risk_score(&[90, 80, 70, 65, 45]), 100);
    }
}
