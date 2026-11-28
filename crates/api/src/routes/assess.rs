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

/// Response payload for `POST /api/v1/assess/simulate`.
#[derive(Debug, Serialize)]
pub struct SimulateTransactionResponse {
    pub simulation: SimulationResult,
    pub warnings: Vec<String>,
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
    let mut warnings = Vec::new();
    if simulation.err.is_some() {
        warnings.push("Simulated transaction returned an on-chain execution error".to_string());
    }
    if let Some(logs) = &simulation.logs {
        warnings.extend(analyze_simulation_logs(logs));
    }

    Ok((
        StatusCode::OK,
        Json(SimulateTransactionResponse {
            simulation,
            warnings,
        }),
    ))
}

/// Scans simulated Solana program logs for high-risk instructions or failure indicators.
fn analyze_simulation_logs(logs: &[String]) -> Vec<String> {
    const RISK_PATTERNS: &[(&str, &str)] = &[
        (
            "Instruction: SetAuthority",
            "Simulation invokes SetAuthority: verify account/mint ownership transfer is intentional",
        ),
        (
            "Instruction: Approve",
            "Simulation invokes Approve/ApproveChecked: verify token delegation target and amount",
        ),
        (
            "Instruction: CloseAccount",
            "Simulation invokes CloseAccount: verify closing account and rent destination",
        ),
        (
            "Instruction: Upgrade",
            "Simulation invokes program Upgrade: verify program upgrade authority change",
        ),
    ];

    let mut warnings = Vec::new();
    for (pattern, message) in RISK_PATTERNS {
        if logs.iter().any(|line| line.contains(pattern)) {
            warnings.push((*message).to_string());
        }
    }
    warnings
}

/// Returns the current Unix timestamp in seconds.
fn current_unix_timestamp() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX))
        .unwrap_or(0)
}
