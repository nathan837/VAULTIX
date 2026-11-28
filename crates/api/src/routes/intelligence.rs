//! Shared HTTP routes for threat submission, peer exchange, and node status.
//!
//! Request/response schemas are documented in `crates/networking/PROTOCOL.md`.

use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use serde::Serialize;
use tracing::{info, warn};
use vaultix_core::ThreatReport;
use vaultix_intelligence::{current_unix_secs, IngestOutcome, ReportDetails, ReportProvenance};
use vaultix_networking::{
    sign_report, validate_submission, ReportSubmission, SubmissionAck, SubmissionOutcome,
    SCHEMA_VERSION_V1,
};

use crate::state::AppState;
use crate::{ApiError, ErrorResponse};

/// Response for a locally submitted report.
#[derive(Debug, Serialize)]
pub struct LocalReportAck {
    /// ID of the submitted report.
    pub report_id: String,
    /// `stored` for a new report or `duplicate` for a known ID.
    pub outcome: &'static str,
    /// Number of configured peers that accepted the report.
    pub peers_notified: usize,
}

/// Response for a stored report with provenance.
#[derive(Debug, Serialize)]
pub struct ReportDetailsResponse {
    /// Stored threat report payload.
    pub report: ThreatReport,
    /// Current lifecycle status.
    pub status: String,
    /// Author node ID from the first accepted delivery.
    pub origin_node_id: String,
    /// Peer that delivered the report, if different from the author.
    pub received_from: Option<String>,
    /// Whether signature verification succeeded on ingestion.
    pub signature_valid: bool,
    /// Unix seconds when the report was first seen.
    pub first_seen_at: i64,
    /// Unix seconds when the report was last redelivered.
    pub last_seen_at: i64,
}

/// Basic node status information for peers and monitoring.
#[derive(Debug, Serialize)]
pub struct NodeStatusResponse {
    /// Cryptographic node ID derived from the Ed25519 public key.
    pub node_id: String,
    /// Human-readable display label from configuration.
    pub display_name: String,
    /// Supported report signing schema version.
    pub schema_version: u16,
    /// Number of manually configured peers.
    pub peer_count: usize,
    /// Service status string.
    pub status: &'static str,
}

/// Registers intelligence routes under the `/api/v1` prefix.
pub fn router() -> Router<AppState> {
    Router::new()
        .route("/reports", post(submit_report))
        .route("/reports/:id", get(get_report))
        .route("/peers/reports", post(receive_peer_report))
        .route("/node/status", get(node_status))
}

/// Signs, validates, stores, and broadcasts a locally produced report.
async fn submit_report(
    State(state): State<AppState>,
    Json(report): Json<ThreatReport>,
) -> Result<Json<LocalReportAck>, ApiError> {
    let signed = sign_report(&state.identity, &report)?;
    let validated = state.validator.validate_now(&signed)?;
    let observed_at = current_unix_secs()?;
    let provenance = ReportProvenance {
        origin_node_id: state.identity.node_id().to_string(),
        received_from: None,
        observed_at,
    };
    let outcome = state.store.ingest(&validated, &provenance).await?;

    let submission = ReportSubmission {
        sender_node_id: state.identity.node_id().to_string(),
        report: signed.clone(),
    };
    let mut peers_notified = 0;
    for peer in state.peers.all() {
        match state.peer_client.send_report(peer, &submission).await {
            Ok(_) => {
                peers_notified += 1;
                info!(peer_id = %peer.node_id, "delivered threat report");
            }
            Err(err) => {
                warn!(peer_id = %peer.node_id, error = %err, "failed to deliver threat report");
            }
        }
    }

    Ok(Json(LocalReportAck {
        report_id: signed.id,
        outcome: match outcome {
            IngestOutcome::Stored => "stored",
            IngestOutcome::Duplicate => "duplicate",
        },
        peers_notified,
    }))
}

/// Validates and stores a report received from a configured peer.
async fn receive_peer_report(
    State(state): State<AppState>,
    Json(submission): Json<ReportSubmission>,
) -> Result<Json<SubmissionAck>, ApiError> {
    validate_submission(&submission, &state.peers)?;
    let validated = state.validator.validate_now(&submission.report)?;
    let provenance = ReportProvenance {
        origin_node_id: submission.report.reporter_id.clone(),
        received_from: Some(submission.sender_node_id.clone()),
        observed_at: current_unix_secs()?,
    };
    let outcome = state.store.ingest(&validated, &provenance).await?;

    Ok(Json(SubmissionAck {
        report_id: validated.report().id.clone(),
        outcome: match outcome {
            IngestOutcome::Stored => SubmissionOutcome::Accepted,
            IngestOutcome::Duplicate => SubmissionOutcome::Duplicate,
        },
    }))
}

/// Retrieves a stored report and its provenance.
async fn get_report(State(state): State<AppState>, Path(id): Path<String>) -> Response {
    match state.store.details(&id).await {
        Ok(Some(details)) => Json(to_details_response(details)).into_response(),
        Ok(None) => (
            StatusCode::NOT_FOUND,
            Json(ErrorResponse {
                error: "not_found",
                message: "threat report not found".to_string(),
            }),
        )
            .into_response(),
        Err(err) => ApiError::from(err).into_response(),
    }
}

/// Returns status information that does not expose key material.
async fn node_status(State(state): State<AppState>) -> Json<NodeStatusResponse> {
    Json(NodeStatusResponse {
        node_id: state.identity.node_id().to_string(),
        display_name: state.config.node_id.clone(),
        schema_version: SCHEMA_VERSION_V1,
        peer_count: state.peers.all().len(),
        status: "ok",
    })
}

/// Converts store details into the public response DTO.
fn to_details_response(details: ReportDetails) -> ReportDetailsResponse {
    ReportDetailsResponse {
        report: details.report,
        status: details.status.to_string(),
        origin_node_id: details.provenance.origin_node_id,
        received_from: details.provenance.received_from,
        signature_valid: details.provenance.signature_valid,
        first_seen_at: details.provenance.first_seen_at,
        last_seen_at: details.provenance.last_seen_at,
    }
}
