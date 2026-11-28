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
use vaultix_intelligence::ReportStore;
use vaultix_intelligence::ReportValidator;
use vaultix_networking::{
    sign_report, NodeIdentity, Peer, PeerRegistry, ReportSubmission, SUBMIT_PATH,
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
        evidence: vec!["suspicious drain instruction".to_string()],
        reporter_id: "detector-label".to_string(),
        timestamp: now_secs(),
        signature: None,
    }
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
    let state_a = AppState::new(
        config_a.clone(),
        db_a.clone(),
        identity_a.clone(),
        validator_a,
        ReportStore::new(db_a.clone()),
        peers_a,
    )
    .expect("state A should build");
    let state_b = AppState::new(
        config_b.clone(),
        db_b.clone(),
        identity_b.clone(),
        validator_b,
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

    std::fs::remove_file(db_path_a).expect("cleanup A should succeed");
    std::fs::remove_file(db_path_b).expect("cleanup B should succeed");
}
