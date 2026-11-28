//! Manually configured peers and authenticated HTTP report submission.
//!
//! # Request / response schema
//!
//! `POST /api/v1/peers/reports`:
//!
//! ```json
//! { "sender_node_id": "ed25519:<hex>", "report": { ...signed ThreatReport... } }
//! ```
//!
//! Success returns:
//!
//! ```json
//! { "report_id": "...", "outcome": "accepted" | "duplicate" }
//! ```
//!
//! For MVP, forwarding is not supported: `sender_node_id` must equal
//! `report.reporter_id`, and the sender must be a configured peer. This keeps
//! transport authentication tied to the report's own Ed25519 signature.

use std::collections::HashMap;
use std::env;
use std::time::Duration;

use reqwest::{Client, StatusCode, Url};
use serde::{de::DeserializeOwned, Deserialize, Serialize};
use vaultix_core::{Result, ThreatReport, VaultixError};

use crate::observation::{ObservationAck, ObservationSubmission, OBSERVATION_SUBMIT_PATH};
use crate::protocol::verify_report_signature_for;
use crate::verifying_key_from_node_id;

/// Environment variable holding manually configured peers.
pub const PEERS_ENV_VAR: &str = "VAULTIX_PEERS";
/// HTTP path used for peer report submission.
pub const SUBMIT_PATH: &str = "/api/v1/peers/reports";
/// Default HTTP request timeout.
const DEFAULT_TIMEOUT: Duration = Duration::from_secs(10);
/// Default number of attempts for transient peer failures.
const DEFAULT_MAX_ATTEMPTS: u32 = 3;
/// Base delay used for exponential retry backoff.
const DEFAULT_RETRY_BACKOFF: Duration = Duration::from_millis(100);

/// A manually configured Vaultix peer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Peer {
    /// Cryptographic node ID of the peer.
    pub node_id: String,
    /// Base HTTP(S) URL of the peer's API server.
    pub base_url: String,
}

impl Peer {
    /// Creates a peer after validating its node ID and base URL.
    pub fn new(node_id: impl Into<String>, base_url: impl Into<String>) -> Result<Self> {
        let node_id = node_id.into();
        verifying_key_from_node_id(&node_id)?;

        let base_url = base_url.into().trim_end_matches('/').to_string();
        let parsed = Url::parse(&base_url).map_err(|err| {
            VaultixError::Configuration(format!("invalid peer URL '{base_url}': {err}"))
        })?;
        if !matches!(parsed.scheme(), "http" | "https") {
            return Err(VaultixError::Configuration(format!(
                "peer URL '{base_url}' must use http or https"
            )));
        }

        Ok(Self { node_id, base_url })
    }

    /// Returns the full URL for report submission to this peer.
    pub fn submit_url(&self) -> String {
        format!("{}{}", self.base_url, SUBMIT_PATH)
    }

    /// Returns the full URL for observation submission to this peer.
    pub fn observation_submit_url(&self) -> String {
        format!("{}{}", self.base_url, OBSERVATION_SUBMIT_PATH)
    }
}

/// Registry of manually configured peers, keyed by node ID.
#[derive(Debug, Clone, Default)]
pub struct PeerRegistry {
    peers: HashMap<String, Peer>,
}

impl PeerRegistry {
    /// Builds a registry from a list of peers.
    pub fn new(peers: Vec<Peer>) -> Self {
        let peers = peers
            .into_iter()
            .map(|peer| (peer.node_id.clone(), peer))
            .collect();
        Self { peers }
    }

    /// Loads peers from `VAULTIX_PEERS`, treating an unset value as no peers.
    pub fn from_env() -> Result<Self> {
        let raw = match env::var(PEERS_ENV_VAR) {
            Ok(value) => value,
            Err(env::VarError::NotPresent) => return Ok(Self::default()),
            Err(env::VarError::NotUnicode(_)) => {
                return Err(VaultixError::Configuration(format!(
                    "{PEERS_ENV_VAR} contains invalid UTF-8"
                )))
            }
        };
        Ok(Self::new(parse_peers(&raw)?))
    }

    /// Returns a configured peer by node ID.
    pub fn get(&self, node_id: &str) -> Option<&Peer> {
        self.peers.get(node_id)
    }

    /// Returns true when `node_id` is configured.
    pub fn contains(&self, node_id: &str) -> bool {
        self.peers.contains_key(node_id)
    }

    /// Returns all configured peers.
    pub fn all(&self) -> Vec<&Peer> {
        self.peers.values().collect()
    }

    /// Returns true when no peers are configured.
    pub fn is_empty(&self) -> bool {
        self.peers.is_empty()
    }
}

/// Parses `node_id=url,node_id=url` into validated peers.
pub fn parse_peers(raw: &str) -> Result<Vec<Peer>> {
    let mut peers = Vec::new();
    for entry in raw.split(',') {
        let entry = entry.trim();
        if entry.is_empty() {
            continue;
        }
        let (node_id, url) = entry.split_once('=').ok_or_else(|| {
            VaultixError::Configuration(format!(
                "peer entry '{entry}' must use the format <node_id>=<url>"
            ))
        })?;
        peers.push(Peer::new(node_id.trim(), url.trim())?);
    }
    Ok(peers)
}

/// HTTP body for submitting one signed report to a peer.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct ReportSubmission {
    /// Node ID of the submitting peer (must match the report author in MVP).
    pub sender_node_id: String,
    /// Signed threat report being delivered.
    pub report: ThreatReport,
}

/// Result of a peer submission.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum SubmissionOutcome {
    /// Report was newly stored.
    Accepted,
    /// Report ID was already known.
    Duplicate,
}

/// HTTP response body for a peer submission.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SubmissionAck {
    /// ID of the submitted report.
    pub report_id: String,
    /// Whether the report was newly stored or already known.
    pub outcome: SubmissionOutcome,
}

/// Validates an incoming submission before it reaches the intelligence store.
pub fn validate_submission(submission: &ReportSubmission, peers: &PeerRegistry) -> Result<()> {
    if !peers.contains(&submission.sender_node_id) {
        return Err(VaultixError::Authentication(
            "sender is not a configured peer".to_string(),
        ));
    }

    // MVP does not support forwarding: the transport peer must also be the author.
    verify_report_signature_for(&submission.report, &submission.sender_node_id)
}

/// HTTP client for delivering reports to configured peers.
#[derive(Debug, Clone)]
pub struct PeerClient {
    http: Client,
    max_attempts: u32,
    retry_backoff: Duration,
}

impl Default for PeerClient {
    fn default() -> Self {
        Self::new().expect("default peer client should build")
    }
}

impl PeerClient {
    /// Creates a client with the default timeout and retry policy.
    pub fn new() -> Result<Self> {
        Self::with_settings(DEFAULT_TIMEOUT, DEFAULT_MAX_ATTEMPTS, DEFAULT_RETRY_BACKOFF)
    }

    /// Creates a client with explicit timeout and retry settings.
    pub fn with_settings(
        timeout: Duration,
        max_attempts: u32,
        retry_backoff: Duration,
    ) -> Result<Self> {
        if max_attempts == 0 {
            return Err(VaultixError::Configuration(
                "peer client max attempts must be greater than zero".to_string(),
            ));
        }
        let http = Client::builder()
            .timeout(timeout)
            .build()
            .map_err(|err| VaultixError::Internal(format!("failed to build HTTP client: {err}")))?;

        Ok(Self {
            http,
            max_attempts,
            retry_backoff,
        })
    }

    /// Sends a signed report to `peer`, retrying transient failures.
    pub async fn send_report(
        &self,
        peer: &Peer,
        submission: &ReportSubmission,
    ) -> Result<SubmissionAck> {
        self.send_json(&peer.submit_url(), peer, submission).await
    }

    /// Sends a signed independent observation to `peer`, retrying transient failures.
    pub async fn send_observation(
        &self,
        peer: &Peer,
        submission: &ObservationSubmission,
    ) -> Result<ObservationAck> {
        self.send_json(&peer.observation_submit_url(), peer, submission)
            .await
    }

    /// Posts one JSON body with the shared retry and error-mapping policy.
    async fn send_json<T, R>(&self, url: &str, peer: &Peer, body: &T) -> Result<R>
    where
        T: Serialize + ?Sized,
        R: DeserializeOwned,
    {
        let mut last_error = None;

        for attempt in 1..=self.max_attempts {
            match self.http.post(url).json(body).send().await {
                Ok(response) => {
                    let status = response.status();
                    if status.is_success() {
                        return response.json::<R>().await.map_err(|err| {
                            VaultixError::Serialization(format!(
                                "invalid peer acknowledgement from {}: {err}",
                                peer.node_id
                            ))
                        });
                    }

                    let retryable =
                        status == StatusCode::TOO_MANY_REQUESTS || status.is_server_error();
                    let error = self.response_error(peer, status);
                    if retryable && attempt < self.max_attempts {
                        last_error = Some(error);
                        tokio::time::sleep(self.retry_backoff * attempt).await;
                        continue;
                    }
                    return Err(error);
                }
                Err(err) => {
                    let error = VaultixError::Internal(format!(
                        "peer {} request failed: {err}",
                        peer.node_id
                    ));
                    if attempt < self.max_attempts {
                        last_error = Some(error);
                        tokio::time::sleep(self.retry_backoff * attempt).await;
                        continue;
                    }
                    return Err(error);
                }
            }
        }

        Err(last_error.unwrap_or_else(|| {
            VaultixError::Internal(format!("peer {} request failed", peer.node_id))
        }))
    }

    /// Maps a failed HTTP status to a structured error.
    fn response_error(&self, peer: &Peer, status: StatusCode) -> VaultixError {
        match status {
            StatusCode::UNAUTHORIZED | StatusCode::FORBIDDEN => {
                VaultixError::Authentication(format!(
                    "peer {} rejected the submission as unauthorized",
                    peer.node_id
                ))
            }
            StatusCode::BAD_REQUEST => VaultixError::Validation(format!(
                "peer {} rejected the submission as malformed",
                peer.node_id
            )),
            _ => VaultixError::Internal(format!(
                "peer {} returned HTTP status {status}",
                peer.node_id
            )),
        }
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use self::vaultix_networking_tests_support::signed_sample;
    use axum::extract::Json;
    use axum::http::StatusCode;
    use axum::routing::post;
    use axum::Router;
    use tokio::net::TcpListener;

    use super::{
        parse_peers, validate_submission, Peer, PeerClient, PeerRegistry, ReportSubmission,
        SubmissionAck, SubmissionOutcome, SUBMIT_PATH,
    };
    use crate::identity::NodeIdentity;

    // Local test support avoids exposing signing fixtures in the public API.
    mod vaultix_networking_tests_support {
        use vaultix_core::{ThreatEvidence, ThreatReport};

        use crate::{sign_report, NodeIdentity};

        pub fn signed_sample() -> (NodeIdentity, ThreatReport) {
            let identity = NodeIdentity::generate();
            let report = ThreatReport {
                id: "rep-peer-001".to_string(),
                chain: "solana".to_string(),
                subject: "11111111111111111111111111111111".to_string(),
                threat_type: "wallet_drainer".to_string(),
                severity: 75,
                confidence: 0.88,
                evidence: vec![ThreatEvidence {
                    evidence_type: "suspicious_instruction".to_string(),
                    description: "suspicious instruction".to_string(),
                    subject: "11111111111111111111111111111111".to_string(),
                    supporting_data: None,
                    observed_at: 1_800_000_000,
                    source: "test".to_string(),
                }],
                reporter_id: "display-label".to_string(),
                timestamp: 1_800_000_000,
                signature: None,
            };
            let signed = sign_report(&identity, &report).expect("fixture signing should succeed");
            (identity, signed)
        }
    }

    #[test]
    fn peer_validates_node_id_and_url() {
        let identity = NodeIdentity::generate();
        assert!(Peer::new("not-a-node", "http://127.0.0.1:8080").is_err());
        assert!(Peer::new(identity.node_id(), "ftp://127.0.0.1").is_err());
        let peer = Peer::new(identity.node_id(), "http://127.0.0.1:8080/")
            .expect("valid peer should build");
        assert_eq!(
            peer.submit_url(),
            format!("http://127.0.0.1:8080{SUBMIT_PATH}")
        );
    }

    #[test]
    fn parse_peers_accepts_multiple_entries_and_rejects_malformed_ones() {
        let first = NodeIdentity::generate();
        let second = NodeIdentity::generate();
        let raw = format!(
            "{}=http://127.0.0.1:8080, {}=https://example.invalid/",
            first.node_id(),
            second.node_id()
        );
        let peers = parse_peers(&raw).expect("valid peer list should parse");
        assert_eq!(peers.len(), 2);

        let registry = PeerRegistry::new(peers);
        assert!(registry.contains(first.node_id()));
        assert!(registry.get(second.node_id()).is_some());
        assert!(parse_peers("broken-entry").is_err());
    }

    #[test]
    fn submission_validation_rejects_unknown_sender_and_wrong_signature() {
        let (identity, report) = signed_sample();
        let registry =
            PeerRegistry::new(vec![
                Peer::new(identity.node_id(), "http://127.0.0.1:8080").expect("valid peer")
            ]);
        let submission = ReportSubmission {
            sender_node_id: identity.node_id().to_string(),
            report,
        };
        assert!(validate_submission(&submission, &registry).is_ok());

        let stranger = NodeIdentity::generate();
        let mut wrong_sender = submission.clone();
        wrong_sender.sender_node_id = stranger.node_id().to_string();
        assert!(validate_submission(&wrong_sender, &registry).is_err());
    }

    async fn handle_submission(
        Json(submitted): Json<ReportSubmission>,
        registry: PeerRegistry,
    ) -> Result<Json<SubmissionAck>, StatusCode> {
        validate_submission(&submitted, &registry).map_err(|_| StatusCode::BAD_REQUEST)?;
        Ok(Json(SubmissionAck {
            report_id: submitted.report.id,
            outcome: SubmissionOutcome::Accepted,
        }))
    }

    #[tokio::test]
    async fn peer_client_submits_report_over_http() {
        let (identity, report) = signed_sample();
        let sender = identity.node_id().to_string();
        let registry = PeerRegistry::new(vec![
            Peer::new(&sender, "http://127.0.0.1:1").expect("valid peer")
        ]);
        let report_id = report.id.clone();

        let app = Router::new().route(
            SUBMIT_PATH,
            post(move |body: Json<ReportSubmission>| {
                let registry = registry.clone();
                async move { handle_submission(body, registry).await }
            }),
        );

        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("test listener should bind");
        let address = listener.local_addr().expect("local address should exist");
        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let peer = Peer::new(&sender, format!("http://{address}")).expect("valid peer");
        let submission = ReportSubmission {
            sender_node_id: sender,
            report,
        };
        let ack = PeerClient::new()
            .expect("client should build")
            .send_report(&peer, &submission)
            .await
            .expect("submission should succeed");

        assert_eq!(ack.report_id, report_id);
        assert_eq!(ack.outcome, SubmissionOutcome::Accepted);
    }

    #[tokio::test]
    async fn peer_client_retries_then_reports_unavailable_peer() {
        let identity = NodeIdentity::generate();
        let peer = Peer::new(identity.node_id(), "http://127.0.0.1:1").expect("valid peer");
        let (_, report) = signed_sample();
        let submission = ReportSubmission {
            sender_node_id: identity.node_id().to_string(),
            report,
        };
        let client =
            PeerClient::with_settings(Duration::from_millis(200), 2, Duration::from_millis(1))
                .expect("client should build");

        assert!(client.send_report(&peer, &submission).await.is_err());
    }
}
