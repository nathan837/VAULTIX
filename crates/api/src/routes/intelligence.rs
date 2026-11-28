//! Shared HTTP routes for threat submission, peer exchange, and node status.
//!
//! Request/response schemas are documented in `crates/networking/PROTOCOL.md`.

use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use serde::{Deserialize, Serialize};
use tracing::{info, warn};
use vaultix_core::ThreatReport;
use vaultix_intelligence::{
    current_unix_secs, IngestOutcome, NodeReputation, ObservationOutcome, ReportDetails,
    ReportProvenance, StoredObservation,
};
use vaultix_networking::{
    new_observation, sign_observation, sign_report, validate_observation_submission,
    validate_submission, Observation, ObservationAck, ObservationKind, ObservationSubmission,
    ReportSubmission, SubmissionAck, SubmissionOutcome, SCHEMA_VERSION_V1,
};

use crate::state::AppState;
use crate::{ApiError, ErrorResponse};

/// Response for a locally submitted report.
#[derive(Debug, Serialize)]
pub struct LocalReportAck {
    /// ID of the scompare/main...feature/solana-detectionubmitted report.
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

/// Request body for a locally signed confirmation or dispute.
#[derive(Debug, Default, Deserialize)]
pub struct ObservationRequest {
    /// Evidence references supplied by this observer.
    #[serde(default)]
    pub evidence: Vec<String>,
    /// Optional observer timestamp; the server clock is used when omitted.
    pub created_at: Option<i64>,
}

/// Response listing the independent observations on a report.
#[derive(Debug, Serialize)]
pub struct ObservationListResponse {
    /// Report ID the observations refer to.
    pub report_id: String,
    /// Independent observations, oldest first.
    pub observations: Vec<StoredObservationResponse>,
}

/// Public representation of one stored independent observation.
#[derive(Debug, Serialize)]
pub struct StoredObservationResponse {
    /// Cryptographic node ID of the independent observer.
    pub observer_node_id: String,
    /// `confirm` or `dispute`.
    pub kind: ObservationKind,
    /// Evidence references supplied by the observer.
    pub evidence: Vec<String>,
    /// Unix seconds when the observation was created.
    pub created_at: i64,
}

/// Public deterministic reputation snapshot for a node.
#[derive(Debug, Serialize)]
pub struct ReputationResponse {
    /// Cryptographic node ID being scored.
    pub node_id: String,
    /// Number of distinct reports authored by this node.
    pub reports_submitted: i64,
    /// Reports authored by this node that are currently confirmed.
    pub corroborated: i64,
    /// Reports authored by this node that are currently disputed.
    pub contradicted: i64,
    /// Duplicate deliveries attributed to this node.
    pub duplicates: i64,
    /// Bounded reliability score in the range `[0.0, 2.0]`.
    pub score: f64,
    /// Unix seconds when this snapshot was computed.
    pub updated_at: i64,
}

/// Registers operator-facing intelligence routes under the `/api/v1` prefix.
pub fn router() -> Router<AppState> {
    Router::new()
        .route("/reports", post(submit_report))
        .route("/reports/:id", get(get_report))
        .route("/reports/:id/confirm", post(confirm_report))
        .route("/reports/:id/dispute", post(dispute_report))
        .route("/reports/:id/observations", get(list_observations))
        .route("/reputation/:address", get(get_reputation))
}

/// Registers peer-to-peer and node-status routes under the `/api/v1` prefix.
///
/// Peer endpoints authenticate requests using Ed25519 signatures and `PeerRegistry`
/// membership rather than the operator `VAULTIX_API_KEY`.
pub fn peer_router() -> Router<AppState> {
    Router::new()
        .route("/peers/reports", post(receive_peer_report))
        .route("/peers/observations", post(receive_peer_observation))
        .route("/node/status", get(node_status))
}

/// Signs a locally generated `ThreatReport` with this node's Ed25519 identity,
/// validates and stores it in `ReportStore`, and broadcasts it to all configured peers.
pub(crate) async fn publish_local_report(
    state: &AppState,
    report: &ThreatReport,
) -> Result<(ThreatReport, IngestOutcome, usize), ApiError> {
    let signed = sign_report(&state.identity, report)?;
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

    Ok((signed, outcome, peers_notified))
}

/// Signs, validates, stores, and broadcasts a locally produced report.
async fn submit_report(
    State(state): State<AppState>,
    Json(report): Json<ThreatReport>,
) -> Result<Json<LocalReportAck>, ApiError> {
    let (signed, outcome, peers_notified) = publish_local_report(&state, &report).await?;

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

/// Signs and records a local confirmation of a stored report.
async fn confirm_report(
    State(state): State<AppState>,
    Path(report_id): Path<String>,
    Json(request): Json<ObservationRequest>,
) -> Result<Json<ObservationAck>, ApiError> {
    record_local_observation(&state, report_id, ObservationKind::Confirm, request).await
}

/// Signs and records a local dispute of a stored report.
async fn dispute_report(
    State(state): State<AppState>,
    Path(report_id): Path<String>,
    Json(request): Json<ObservationRequest>,
) -> Result<Json<ObservationAck>, ApiError> {
    record_local_observation(&state, report_id, ObservationKind::Dispute, request).await
}

/// Validates and records a signed observation received from a configured peer.
async fn receive_peer_observation(
    State(state): State<AppState>,
    Json(submission): Json<ObservationSubmission>,
) -> Result<Json<ObservationAck>, ApiError> {
    validate_observation_submission(&submission, &state.peers)?;
    let validated = state
        .observation_validator
        .validate_now(&submission.observation)?;
    let outcome = state
        .store
        .record_observation(&validated, current_unix_secs()?)
        .await?;

    Ok(Json(to_observation_ack(&submission.observation, outcome)))
}

/// Returns all independent observations recorded for a report.
async fn list_observations(State(state): State<AppState>, Path(id): Path<String>) -> Response {
    match state.store.details(&id).await {
        Ok(None) => (
            StatusCode::NOT_FOUND,
            Json(ErrorResponse {
                error: "not_found",
                message: "threat report not found".to_string(),
            }),
        )
            .into_response(),
        Ok(Some(_)) => match state.store.observations(&id).await {
            Ok(observations) => Json(ObservationListResponse {
                report_id: id,
                observations: observations
                    .into_iter()
                    .map(to_stored_observation)
                    .collect(),
            })
            .into_response(),
            Err(err) => ApiError::from(err).into_response(),
        },
        Err(err) => ApiError::from(err).into_response(),
    }
}

/// Returns the deterministic reputation snapshot for a node identity.
async fn get_reputation(
    State(state): State<AppState>,
    Path(address): Path<String>,
) -> Result<Json<ReputationResponse>, ApiError> {
    let reputation = state.store.reputation(&address).await?;
    Ok(Json(to_reputation_response(reputation)))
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

/// Builds the wire acknowledgement from the signed observation and store outcome.
fn to_observation_ack(observation: &Observation, outcome: ObservationOutcome) -> ObservationAck {
    ObservationAck {
        report_id: observation.report_id.clone(),
        observer_node_id: observation.observer_node_id.clone(),
        kind: observation.kind,
        status: outcome.resulting_status.to_string(),
        replaced_previous: outcome.replaced_previous,
    }
}

/// Converts a stored observation into its public response DTO.
fn to_stored_observation(observation: StoredObservation) -> StoredObservationResponse {
    StoredObservationResponse {
        observer_node_id: observation.observer_node_id,
        kind: observation.kind,
        evidence: observation.evidence,
        created_at: observation.created_at,
    }
}

/// Converts a reputation snapshot into its public response DTO.
fn to_reputation_response(reputation: NodeReputation) -> ReputationResponse {
    ReputationResponse {
        node_id: reputation.node_id,
        reports_submitted: reputation.reports_submitted,
        corroborated: reputation.corroborated,
        contradicted: reputation.contradicted,
        duplicates: reputation.duplicates,
        score: reputation.score,
        updated_at: reputation.updated_at,
    }
}

/// Signs an observation with this node's identity and records it.
async fn record_local_observation(
    state: &AppState,
    report_id: String,
    kind: ObservationKind,
    request: ObservationRequest,
) -> Result<Json<ObservationAck>, ApiError> {
    let created_at = match request.created_at {
        Some(created_at) => created_at,
        None => current_unix_secs()?,
    };
    let unsigned = new_observation(
        report_id,
        state.identity.node_id(),
        kind,
        request.evidence,
        created_at,
    );
    let signed = sign_observation(&state.identity, &unsigned)?;
    let validated = state.observation_validator.validate_now(&signed)?;
    let outcome = state
        .store
        .record_observation(&validated, current_unix_secs()?)
        .await?;

    let submission = ObservationSubmission {
        sender_node_id: state.identity.node_id().to_string(),
        observation: signed.clone(),
    };
    for peer in state.peers.all() {
        match state.peer_client.send_observation(peer, &submission).await {
            Ok(_) => {
                info!(peer_id = %peer.node_id, "delivered independent observation");
            }
            Err(err) => {
                warn!(peer_id = %peer.node_id, error = %err, "failed to deliver independent observation");
            }
        }
    }

    Ok(Json(to_observation_ack(&signed, outcome)))
}
