//! End-to-end HTTP API integration tests using an ephemeral Axum server,
//! in-memory SQLite, and a mocked Solana JSON-RPC server.

use serde_json::{json, Value};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use vaultix_api::build_app;
use vaultix_api::state::AppState;
use vaultix_blockchain::SolanaRpcClient;
use vaultix_core::AppConfig;
use vaultix_database::Database;
use vaultix_detection::{DetectionEngine, ThreatIntelList};

// Spawns a multi-request mock Solana JSON-RPC server dispatching on method name.
async fn spawn_mock_rpc() -> String {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("mock rpc should bind ephemeral port");
    let addr = listener.local_addr().expect("mock rpc local_addr");

    tokio::spawn(async move {
        while let Ok((mut socket, _)) = listener.accept().await {
            let mut buf = [0u8; 4096];
            let n = socket.read(&mut buf).await.unwrap_or(0);
            let req_text = String::from_utf8_lossy(&buf[..n]);

            let body = if req_text.contains("simulateTransaction") {
                r#"{"jsonrpc":"2.0","id":1,"result":{"context":{"slot":100},"value":{"err":{"InstructionError":[0,"Custom"]},"logs":["Program log: Instruction: Approve","Program failed"],"unitsConsumed":300}}}"#
            } else {
                r#"{
                    "jsonrpc":"2.0",
                    "id":1,
                    "result":{
                        "slot":310000500,
                        "blockTime":1700001000,
                        "version":0,
                        "meta":{"err":null,"fee":5000,"logMessages":[],"innerInstructions":[]},
                        "transaction":{
                            "signatures":["ApiTxSig111"],
                            "message":{
                                "accountKeys":[
                                    {"pubkey":"VictimWalletApi"},
                                    {"pubkey":"FlaggedDrainerApi"}
                                ],
                                "instructions":[
                                    {
                                        "program":"spl-token",
                                        "programId":"TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA",
                                        "parsed":{
                                            "type":"approve",
                                            "info":{
                                                "source":"VictimAtaApi",
                                                "delegate":"FlaggedDrainerApi",
                                                "owner":"VictimWalletApi",
                                                "amount":"18446744073709551615"
                                            }
                                        }
                                    }
                                ]
                            }
                        }
                    }
                }"#
            };

            let response = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            let _ = socket.write_all(response.as_bytes()).await;
        }
    });

    format!("http://{addr}")
}

// Spawns an ephemeral Axum API server and returns its base URL.
async fn spawn_api(state: AppState) -> String {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("api server should bind ephemeral port");
    let addr = listener.local_addr().expect("api local_addr");
    let app = build_app(state);

    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    format!("http://{addr}")
}

// Verifies /health, /api/v1/node/status, /api/v1/assess/transaction, /api/v1/threats/:address,
// /api/v1/assess/simulate, and optional API key enforcement.
#[tokio::test]
async fn api_endpoints_and_optional_auth_work_end_to_end() {
    let rpc_url = spawn_mock_rpc().await;
    let db = Database::initialize("sqlite::memory:")
        .await
        .expect("sqlite::memory: init");

    let config = AppConfig {
        host: "127.0.0.1".to_string(),
        port: 0,
        database_url: "sqlite::memory:".to_string(),
        solana_rpc_url: rpc_url.clone(),
        solana_ws_url: "wss://api.devnet.solana.com".to_string(),
        node_id: "test-node-01".to_string(),
        node_key_file: std::env::temp_dir()
            .join(format!("vaultix-api-test-{}.key", std::process::id()))
            .display()
            .to_string(),
        log_level: "info".to_string(),
        report_max_age_secs: 86_400,
        report_max_skew_secs: 300,
    };

    let mut intel = ThreatIntelList::new();
    intel.add_malicious_address("FlaggedDrainerApi", "drainer", "test-intel");

    let rpc = SolanaRpcClient::new(rpc_url).expect("rpc client");
    let detector = DetectionEngine::new(intel);
    let mut state = AppState::with_services(config, db, rpc, detector).expect("app state");
    state.api_key = Some("secret-test-key".to_string());

    let base = spawn_api(state).await;
    let http = reqwest::Client::new();

    // 1. /health is public even when API key is enabled.
    let health = http
        .get(format!("{base}/health"))
        .send()
        .await
        .expect("health request");
    assert_eq!(health.status(), 200);

    // 2. Protected route without API key returns 401.
    let unauth = http
        .get(format!("{base}/api/v1/threats/ApiTxSig111"))
        .send()
        .await
        .expect("unauth threats request");
    assert_eq!(unauth.status(), 401);

    // 3. Node status route (owned by intelligence router) returns 200.
    let status = http
        .get(format!("{base}/api/v1/node/status"))
        .send()
        .await
        .expect("status request");
    assert_eq!(status.status(), 200);

    // 4. Assess transaction -> signs, persists in ReportStore, and returns ThreatReport.
    let assess: Value = http
        .post(format!("{base}/api/v1/assess/transaction"))
        .header("x-api-key", "secret-test-key")
        .json(&json!({ "signature": "ApiTxSig111" }))
        .send()
        .await
        .expect("assess tx request")
        .json()
        .await
        .expect("assess tx json");
    assert_eq!(assess["risk_assessment"]["risk_level"], "critical");
    assert!(assess["threat_report"].is_object());
    let report_id = assess["threat_report"]["id"]
        .as_str()
        .expect("report id")
        .to_string();
    assert!(assess["threat_report"]["reporter_id"]
        .as_str()
        .unwrap_or("")
        .starts_with("ed25519:"));
    assert!(assess["threat_report"]["signature"]
        .as_str()
        .unwrap_or("")
        .starts_with("v1:"));

    // 4b. Operator intelligence route is protected by API key and exposes provenance.
    let unauth_report = http
        .get(format!("{base}/api/v1/reports/{report_id}"))
        .send()
        .await
        .expect("unauth report request");
    assert_eq!(unauth_report.status(), 401);

    let report_details: Value = http
        .get(format!("{base}/api/v1/reports/{report_id}"))
        .header("x-api-key", "secret-test-key")
        .send()
        .await
        .expect("report details request")
        .json()
        .await
        .expect("report details json");
    assert_eq!(report_details["status"], "pending");
    assert_eq!(report_details["signature_valid"], true);

    // 5. Query persisted threat report by subject.
    let threats: Value = http
        .get(format!("{base}/api/v1/threats/ApiTxSig111"))
        .header("x-api-key", "secret-test-key")
        .send()
        .await
        .expect("threats request")
        .json()
        .await
        .expect("threats json");
    assert_eq!(threats["reports"].as_array().map(Vec::len), Some(1));

    // 6. Simulate transaction endpoint returns simulation, warnings, and an advisory decision.
    let sim: Value = http
        .post(format!("{base}/api/v1/assess/simulate"))
        .header("x-api-key", "secret-test-key")
        .json(&json!({ "encoded_transaction": "AQAAAAAAAA==" }))
        .send()
        .await
        .expect("simulate request")
        .json()
        .await
        .expect("simulate json");
    assert_eq!(sim["warnings"].as_array().map(Vec::len), Some(2));
    assert_eq!(sim["decision"], "block");
    assert_eq!(sim["blocked"], true);
    assert_eq!(sim["risk_score"], 100);
    assert_eq!(sim["reasons"].as_array().map(Vec::len), Some(2));
}
