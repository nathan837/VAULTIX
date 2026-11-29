//! Health check and node status endpoints.

use axum::extract::State;
use axum::http::StatusCode;
use axum::routing::get;
use axum::{Json, Router};
use serde::Serialize;
use serde_json::{json, Value};

use crate::state::AppState;

/// Structured JSON payload returned by `GET /health`.
#[derive(Debug, Serialize, PartialEq, Eq)]
pub struct HealthResponse {
    /// Service health status (`"ok"` when operational).
    pub status: &'static str,
    /// Service identifier.
    pub service: &'static str,
}

/// Structured JSON payload returned by `GET /api/v1/node/status`.
#[derive(Debug, Serialize, PartialEq, Eq)]
pub struct NodeStatusResponse {
    pub status: &'static str,
    pub service: &'static str,
    pub node_id: String,
    pub solana_rpc_url: String,
    pub database: &'static str,
}

/// Registers public health-check and OpenAPI spec routes on the API router.
pub fn router() -> Router<AppState> {
    Router::new()
        .route("/health", get(health_check))
        .route("/api/v1/openapi.json", get(openapi_spec))
}

/// Handles `GET /api/v1/openapi.json` and returns the OpenAPI 3.0.3 specification.
pub async fn openapi_spec() -> (StatusCode, Json<Value>) {
    (
        StatusCode::OK,
        Json(json!({
            "openapi": "3.0.3",
            "info": {
                "title": "Vaultix Security Assessment API",
                "version": "0.1.0",
                "description": "Decentralized Web3 fraud intelligence and Solana transaction protection API."
            },
            "paths": {
                "/health": {
                    "get": { "summary": "Service liveness check", "responses": { "200": { "description": "Service is healthy" } } }
                },
                "/api/v1/node/status": {
                    "get": { "summary": "Node configuration and DB health status", "responses": { "200": { "description": "Node status" } } }
                },
                "/api/v1/assess/transaction": {
                    "post": { "summary": "Assess risk of a confirmed Solana transaction by signature", "responses": { "200": { "description": "Transaction risk assessment" } } }
                },
                "/api/v1/assess/wallet": {
                    "post": { "summary": "Assess risk of a Solana wallet from recent history", "responses": { "200": { "description": "Wallet risk assessment" } } }
                },
                "/api/v1/assess/simulate": {
                    "post": { "summary": "Simulate an unsigned Base64 Solana transaction", "responses": { "200": { "description": "Simulation result, warnings, and advisory allow/warn/block decision" } } }
                },
                "/api/v1/threats/{address}": {
                    "get": { "summary": "Query stored threat reports for an address or signature", "responses": { "200": { "description": "Matching threat reports" } } }
                }
            }
        })),
    )
}

/// Registers protected node-status routes on the API router.
pub fn status_router() -> Router<AppState> {
    Router::new().route("/api/v1/node/status", get(node_status))
}

/// Handles `GET /health` and returns a 200 OK JSON status response.
pub async fn health_check() -> (StatusCode, Json<HealthResponse>) {
    (
        StatusCode::OK,
        Json(HealthResponse {
            status: "ok",
            service: "vaultix",
        }),
    )
}

/// Handles `GET /api/v1/node/status` and reports node configuration and DB connectivity.
pub async fn node_status(State(state): State<AppState>) -> (StatusCode, Json<NodeStatusResponse>) {
    let db_ok = state.db.ping().await.is_ok();
    let status = if db_ok { "ok" } else { "degraded" };

    (
        StatusCode::OK,
        Json(NodeStatusResponse {
            status,
            service: "vaultix",
            node_id: state.config.node_id.clone(),
            solana_rpc_url: state.config.solana_rpc_url.clone(),
            database: if db_ok { "connected" } else { "error" },
        }),
    )
}

#[cfg(test)]
mod tests {
    use axum::http::StatusCode;

    use super::health_check;

    // Verifies that the health_check handler returns 200 OK with the expected JSON fields.
    #[tokio::test]
    async fn health_check_returns_ok_payload() {
        let (status, body) = health_check().await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body.0.status, "ok");
        assert_eq!(body.0.service, "vaultix");
    }
}
