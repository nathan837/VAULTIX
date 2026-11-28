//! End-to-end test: two Vaultix nodes exchange a signed threat report over HTTP.

use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use reqwest::StatusCode;
use serde::Deserialize;
use tokio::net::TcpListener;
use vaultix_api::{build_app, state::AppState};
use vaultix_core::{AppConfig, ThreatReport};
use vaultix_database::Database;
use vaultix_intelligence::{ObservationValidator, ReportStore, ReportValidator};
use vaultix_networking::{
    new_observation, sign_observation, sign_report, NodeIdentity, Observation, ObservationKind,
    ObservationSubmission, Peer, PeerRegistry, ReportSubmission, SubmissionAck, SubmissionOutcome,
    OBSERVATION_SUBMIT_PATH, SUBMIT_PATH,
};

static TEST_COUNTER: AtomicU64 = AtomicU64::new(0);

#[derive(Debug, Deserialize)]
struct LocalReportAck {
    report_id: String,
    outcome: String,
    peers_notified: usize,
}

#[derive(Debug, Deserialize)]
struct ReportDetails {
    report: ThreatReport,
    status: String,
    origin_node_id: String,
    received_from: Option<String>,
    signature_valid: bool,
}

#[derive(Debug, Deserialize)]
struct NodeStatus {
    node_id: String,
    display_name: String,
    peer_count: usize,
}

#[derive(Debug, Deserialize)]
struct ObservationAckResponse {
    report_id: String,
    observer_node_id: String,
    kind: ObservationKind,
    status: String,
    replaced_previous: bool,
}

#[derive(Debug, Deserialize)]
struct ObservationList {
    report_id: String,
    observations: Vec<StoredObservationDto>,
}

#[derive(Debug, Deserialize)]
struct StoredObservationDto {
    observer_node_id: String,
    kind: ObservationKind,
    evidence: Vec<String>,
    created_at: i64,
}

#[derive(Debug, Deserialize)]
struct Reputation {
    node_id: String,
    reports_submitted: i64,
    corroborated: i64,
    contradicted: i64,
    duplicates: i64,
    score: f64,
}

fn unique_path(label: &str) -> PathBuf {
    let suffix = TEST_COUNTER.fetch_add(1, Ordering::Relaxed);
    std::env::temp_dir().join(format!(
        "vaultix-two-node-{}-{}-{suffix}",
        std::process::id(),
        label
    ))
}

fn now_secs() -> i64 {
    i64::try_from(
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("system clock should be valid")
            .as_secs(),
    )
    .expect("timestamp should fit in i64")
}

fn config(label: &str, database_path: &PathBuf) -> AppConfig {
    AppConfig {
        host: "127.0.0.1".to_string(),
        port: 8080,
        database_url: format!("sqlite://{}?mode=rwc", database_path.display()),
        solana_rpc_url: "https://api.devnet.solana.com".to_string(),
        solana_ws_url: "wss://api.devnet.solana.com".to_string(),
        node_id: label.to_string(),
        node_key_file: unique_path("key").display().to_string(),
        log_level: "info".to_string(),
        report_max_age_secs: 86_400,
        report_max_skew_secs: 300,
    }
}

fn unsigned_report(id: &str) -> ThreatReport {
    ThreatReport {
        id: id.to_string(),
        chain: "solana".to_string(),
        subject: "11111111111111111111111111111111".to_string(),
        threat_type: "wallet_drainer".to_string(),
        severity: 90,
        confidence: 0.95,
        evidence: vec![vaultix_core::ThreatEvidence {
            evidence_type: "suspicious_instruction".to_string(),
            description: "suspicious drain instruction".to_string(),
            subject: "11111111111111111111111111111111".to_string(),
            supporting_data: None,
            observed_at: now_secs(),
            source: "test".to_string(),
        }],
        reporter_id: "detector-label".to_string(),
        timestamp: now_secs(),
        signature: None,
    }
}

fn signed_observation(
    identity: &NodeIdentity,
    report_id: &str,
    kind: ObservationKind,
    evidence: Vec<String>,
) -> Observation {
    let unsigned = new_observation(report_id, "observer-label", kind, evidence, now_secs());
    sign_observation(identity, &unsigned).expect("observation signing should succeed")
}

#[tokio::test]
async fn two_nodes_exchange_verify_and_store_a_report() {
    let identity_a = NodeIdentity::generate();
    let identity_b = NodeIdentity::generate();
    let db_path_a = unique_path("db-a");
    let db_path_b = unique_path("db-b");

    // Bind first so peer URLs can reference the real listening addresses.
    let listener_a = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("listener A should bind");
    let listener_b = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("listener B should bind");
    let url_a = format!("http://{}", listener_a.local_addr().expect("address A"));
    let url_b = format!("http://{}", listener_b.local_addr().expect("address B"));

    let config_a = config("node-a-display", &db_path_a);
    let config_b = config("node-b-display", &db_path_b);
    let db_a = Database::initialize(&config_a.database_url)
        .await
        .expect("database A should initialize");
    let db_b = Database::initialize(&config_b.database_url)
        .await
        .expect("database B should initialize");

    let peers_a = PeerRegistry::new(vec![
        Peer::new(identity_b.node_id(), &url_b).expect("peer B should build")
    ]);
    let peers_b = PeerRegistry::new(vec![
        Peer::new(identity_a.node_id(), &url_a).expect("peer A should build")
    ]);

    let validator_a = ReportValidator::from_config(&config_a).expect("validator A should build");
    let validator_b = ReportValidator::from_config(&config_b).expect("validator B should build");
    let observation_validator_a =
        ObservationValidator::from_config(&config_a).expect("observation validator A should build");
    let observation_validator_b =
        ObservationValidator::from_config(&config_b).expect("observation validator B should build");
    let state_a = AppState::new(
        config_a.clone(),
        db_a.clone(),
        identity_a.clone(),
        validator_a,
        observation_validator_a,
        ReportStore::new(db_a.clone()),
        peers_a,
    )
    .expect("state A should build");
    let state_b = AppState::new(
        config_b.clone(),
        db_b.clone(),
        identity_b.clone(),
        validator_b,
        observation_validator_b,
        ReportStore::new(db_b.clone()),
        peers_b,
    )
    .expect("state B should build");

    tokio::spawn(async move {
        let _ = axum::serve(listener_a, build_app(state_a)).await;
    });
    tokio::spawn(async move {
        let _ = axum::serve(listener_b, build_app(state_b)).await;
    });

    let http = reqwest::Client::new();
    let report = unsigned_report("rep-e2e-001");

    let ack = http
        .post(format!("{url_a}/api/v1/reports"))
        .json(&report)
        .send()
        .await
        .expect("submission should reach node A")
        .error_for_status()
        .expect("node A should accept submission")
        .json::<LocalReportAck>()
        .await
        .expect("acknowledgement should deserialize");

    assert_eq!(ack.report_id, report.id);
    assert_eq!(ack.outcome, "stored");
    assert_eq!(ack.peers_notified, 1);

    let details = http
        .get(format!("{url_b}/api/v1/reports/{}", report.id))
        .send()
        .await
        .expect("details request should reach node B")
        .error_for_status()
        .expect("node B should have the report")
        .json::<ReportDetails>()
        .await
        .expect("details should deserialize");

    assert_eq!(details.report.id, report.id);
    assert!(details.report.signature.is_some());
    assert_eq!(details.report.reporter_id, identity_a.node_id());
    assert_eq!(details.status, "pending");
    assert!(details.signature_valid);
    assert_eq!(details.origin_node_id, identity_a.node_id());
    assert_eq!(details.received_from.as_deref(), Some(identity_a.node_id()));

    let status = http
        .get(format!("{url_b}/api/v1/node/status"))
        .send()
        .await
        .expect("status request should reach node B")
        .error_for_status()
        .expect("status should succeed")
        .json::<NodeStatus>()
        .await
        .expect("status should deserialize");

    assert_eq!(status.node_id, identity_b.node_id());
    assert_eq!(status.display_name, "node-b-display");
    assert_eq!(status.peer_count, 1);

    // A forged report claiming to come from peer A must be rejected by node B.
    let attacker = NodeIdentity::generate();
    let forged = sign_report(&attacker, &report).expect("attacker can sign its own report");
    let forged_submission = ReportSubmission {
        sender_node_id: identity_a.node_id().to_string(),
        report: forged,
    };
    let forged_response = http
        .post(format!("{url_b}{SUBMIT_PATH}"))
        .json(&forged_submission)
        .send()
        .await
        .expect("forged submission should reach node B");
    assert_eq!(forged_response.status(), StatusCode::UNAUTHORIZED);

    let _ = std::fs::remove_file(db_path_a);
    let _ = std::fs::remove_file(db_path_b);
}

#[tokio::test]
async fn independent_observations_change_status_across_nodes() {
    let author_identity = NodeIdentity::generate();
    let observer_b = NodeIdentity::generate();
    let observer_c = NodeIdentity::generate();
    let db_path_a = unique_path("obs-db-a");
    let db_path_b = unique_path("obs-db-b");

    let listener_a = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("listener A should bind");
    let listener_b = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("listener B should bind");
    let listener_c = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("listener C should bind");
    let url_a = format!("http://{}", listener_a.local_addr().expect("address A"));
    let url_b = format!("http://{}", listener_b.local_addr().expect("address B"));
    let url_c = format!("http://{}", listener_c.local_addr().expect("address C"));

    // Third node is only an observation source; a minimal stub accepts the
    // initial report broadcast so peer delivery is deterministic.
    let stub_app = axum::Router::new().route(
        SUBMIT_PATH,
        axum::routing::post(|| async {
            axum::Json(SubmissionAck {
                report_id: "stub".to_string(),
                outcome: SubmissionOutcome::Accepted,
            })
        }),
    );
    tokio::spawn(async move {
        let _ = axum::serve(listener_c, stub_app).await;
    });

    let config_a = config("obs-node-a", &db_path_a);
    let config_b = config("obs-node-b", &db_path_b);
    let db_a = Database::initialize(&config_a.database_url)
        .await
        .expect("database A should initialize");
    let db_b = Database::initialize(&config_b.database_url)
        .await
        .expect("database B should initialize");

    let peers_a = PeerRegistry::new(vec![
        Peer::new(observer_b.node_id(), &url_b).expect("peer B should build"),
        Peer::new(observer_c.node_id(), &url_c).expect("peer C should build"),
    ]);
    let peers_b = PeerRegistry::new(vec![
        Peer::new(author_identity.node_id(), &url_a).expect("peer A should build")
    ]);

    let state_a = AppState::new(
        config_a.clone(),
        db_a.clone(),
        author_identity.clone(),
        ReportValidator::from_config(&config_a).expect("validator A should build"),
        ObservationValidator::from_config(&config_a).expect("observation validator A should build"),
        ReportStore::new(db_a.clone()),
        peers_a,
    )
    .expect("state A should build");
    let state_b = AppState::new(
        config_b.clone(),
        db_b.clone(),
        observer_b.clone(),
        ReportValidator::from_config(&config_b).expect("validator B should build"),
        ObservationValidator::from_config(&config_b).expect("observation validator B should build"),
        ReportStore::new(db_b.clone()),
        peers_b,
    )
    .expect("state B should build");

    tokio::spawn(async move {
        let _ = axum::serve(listener_a, build_app(state_a)).await;
    });
    tokio::spawn(async move {
        let _ = axum::serve(listener_b, build_app(state_b)).await;
    });

    let http = reqwest::Client::new();
    let report = unsigned_report("rep-e2e-obs-001");
    let ack = http
        .post(format!("{url_a}/api/v1/reports"))
        .json(&report)
        .send()
        .await
        .expect("submission should reach node A")
        .error_for_status()
        .expect("node A should accept submission")
        .json::<LocalReportAck>()
        .await
        .expect("acknowledgement should deserialize");
    assert_eq!(ack.peers_notified, 2);

    let details_b = http
        .get(format!("{url_b}/api/v1/reports/{}", report.id))
        .send()
        .await
        .expect("details request should reach node B")
        .error_for_status()
        .expect("node B should have the report")
        .json::<ReportDetails>()
        .await
        .expect("details should deserialize");
    assert_eq!(details_b.status, "pending");

    // Node B confirms locally with its own cryptographic identity.
    let local_ack = http
        .post(format!("{url_b}/api/v1/reports/{}/confirm", report.id))
        .json(&serde_json::json!({"evidence": ["independent recheck"]}))
        .send()
        .await
        .expect("local confirmation should reach node B")
        .error_for_status()
        .expect("node B should accept confirmation")
        .json::<ObservationAckResponse>()
        .await
        .expect("observation ack should deserialize");
    assert_eq!(local_ack.report_id, report.id);
    assert_eq!(local_ack.observer_node_id, observer_b.node_id());
    assert_eq!(local_ack.kind, ObservationKind::Confirm);
    assert_eq!(local_ack.status, "pending");

    // Node B broadcasts its signed observation to configured peers.
    let broadcast_observations = http
        .get(format!("{url_a}/api/v1/reports/{}/observations", report.id))
        .send()
        .await
        .expect("broadcast observation list should reach node A")
        .error_for_status()
        .expect("broadcast observation list should succeed")
        .json::<ObservationList>()
        .await
        .expect("broadcast observation list should deserialize");
    assert_eq!(broadcast_observations.observations.len(), 1);
    assert_eq!(
        broadcast_observations.observations[0].observer_node_id,
        observer_b.node_id()
    );
    let details_a = http
        .get(format!("{url_a}/api/v1/reports/{}", report.id))
        .send()
        .await
        .expect("details request should reach node A")
        .error_for_status()
        .expect("details request should succeed")
        .json::<ReportDetails>()
        .await
        .expect("details should deserialize");
    assert_eq!(details_a.status, "pending");

    // Redelivery replaces the same observer's record and adds no new vote.
    let observation_b = signed_observation(
        &observer_b,
        &report.id,
        ObservationKind::Confirm,
        vec!["independent recheck".to_string()],
    );
    let submission_b = ObservationSubmission {
        sender_node_id: observer_b.node_id().to_string(),
        observation: observation_b,
    };
    let duplicate_ack = http
        .post(format!("{url_a}{OBSERVATION_SUBMIT_PATH}"))
        .json(&submission_b)
        .send()
        .await
        .expect("duplicate observation should reach node A")
        .error_for_status()
        .expect("node A should accept duplicate observation")
        .json::<ObservationAckResponse>()
        .await
        .expect("observation ack should deserialize");
    assert!(duplicate_ack.replaced_previous);
    assert_eq!(duplicate_ack.status, "pending");

    // A second independent observer crosses the deterministic threshold.
    let observation_c = signed_observation(
        &observer_c,
        &report.id,
        ObservationKind::Confirm,
        vec!["second independent source".to_string()],
    );
    let submission_c = ObservationSubmission {
        sender_node_id: observer_c.node_id().to_string(),
        observation: observation_c,
    };
    let confirmed_ack = http
        .post(format!("{url_a}{OBSERVATION_SUBMIT_PATH}"))
        .json(&submission_c)
        .send()
        .await
        .expect("second observation should reach node A")
        .error_for_status()
        .expect("node A should accept second observation")
        .json::<ObservationAckResponse>()
        .await
        .expect("observation ack should deserialize");
    assert_eq!(confirmed_ack.status, "confirmed");

    let observations = http
        .get(format!("{url_a}/api/v1/reports/{}/observations", report.id))
        .send()
        .await
        .expect("observation list should reach node A")
        .error_for_status()
        .expect("observation list should succeed")
        .json::<ObservationList>()
        .await
        .expect("observation list should deserialize");
    assert_eq!(observations.report_id, report.id);
    assert_eq!(observations.observations.len(), 2);
    let observed_by: Vec<&str> = observations
        .observations
        .iter()
        .map(|item| item.observer_node_id.as_str())
        .collect();
    assert!(observed_by.contains(&observer_b.node_id()));
    assert!(observed_by.contains(&observer_c.node_id()));
    assert!(observations
        .observations
        .iter()
        .all(|item| item.kind == ObservationKind::Confirm
            && !item.evidence.is_empty()
            && item.created_at > 0));

    let reputation = http
        .get(format!(
            "{url_a}/api/v1/reputation/{}",
            author_identity.node_id()
        ))
        .send()
        .await
        .expect("reputation request should reach node A")
        .error_for_status()
        .expect("reputation request should succeed")
        .json::<Reputation>()
        .await
        .expect("reputation should deserialize");
    assert_eq!(reputation.node_id, author_identity.node_id());
    assert_eq!(reputation.reports_submitted, 1);
    assert_eq!(reputation.corroborated, 1);
    assert_eq!(reputation.contradicted, 0);
    assert_eq!(reputation.duplicates, 0);
    assert!(reputation.score > 1.0 && reputation.score <= 2.0);

    // Forging an observer ID does not pass peer authentication.
    let attacker = NodeIdentity::generate();
    let mut forged = signed_observation(
        &attacker,
        &report.id,
        ObservationKind::Confirm,
        vec!["forged".to_string()],
    );
    forged.observer_node_id = observer_b.node_id().to_string();
    let forged_response = http
        .post(format!("{url_a}{OBSERVATION_SUBMIT_PATH}"))
        .json(&ObservationSubmission {
            sender_node_id: observer_b.node_id().to_string(),
            observation: forged,
        })
        .send()
        .await
        .expect("forged observation should reach node A");
    assert_eq!(forged_response.status(), StatusCode::UNAUTHORIZED);

    // The report author cannot corroborate its own report.
    let self_confirm = http
        .post(format!("{url_a}/api/v1/reports/{}/confirm", report.id))
        .json(&serde_json::json!({"evidence": []}))
        .send()
        .await
        .expect("self-confirmation should reach node A");
    assert_eq!(self_confirm.status(), StatusCode::BAD_REQUEST);

    let _ = std::fs::remove_file(db_path_a);
    let _ = std::fs::remove_file(db_path_b);
}
