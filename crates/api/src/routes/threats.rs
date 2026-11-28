//! Threat intelligence query endpoints.

use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::routing::get;
use axum::{Json, Router};
use serde::Serialize;
use vaultix_core::{ThreatReport, VaultixError};
use vaultix_database::repositories::{SqliteThreatReportRepository, ThreatReportRepository};

use crate::state::AppState;
use crate::ApiError;

/// Response payload for `GET /api/v1/threats/{address}`.
#[derive(Debug, Serialize)]
pub struct ThreatsByAddressResponse {
    /// Queried subject address or transaction signature.
    pub address: String,
    /// Stored threat reports matching `address`.
    pub reports: Vec<ThreatReport>,
}

/// Registers threat query routes on the API router.
pub fn router() -> Router<AppState> {
    Router::new().route("/api/v1/threats/:address", get(get_threats_by_address))
}

/// Handles `GET /api/v1/threats/:address` by querying local SQLite threat reports.
async fn get_threats_by_address(
    State(state): State<AppState>,
    Path(address): Path<String>,
) -> std::result::Result<(StatusCode, Json<ThreatsByAddressResponse>), ApiError> {
    let trimmed = address.trim();
    if trimmed.is_empty() {
        return Err(VaultixError::Validation("address must not be empty".to_string()).into());
    }

    let repo = SqliteThreatReportRepository::new(state.db.pool().clone());
    let reports = repo.find_by_subject(trimmed).await?;

    Ok((
        StatusCode::OK,
        Json(ThreatsByAddressResponse {
            address: trimmed.to_string(),
            reports,
        }),
    ))
}
