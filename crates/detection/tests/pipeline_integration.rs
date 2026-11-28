//! Offline end-to-end integration test for Developer 1's pipeline:
//! Mocked Solana JSON-RPC -> SolanaRpcClient -> DetectionEngine -> RiskAssessment + ThreatReport.

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use vaultix_blockchain::SolanaRpcClient;
use vaultix_core::RiskLevel;
use vaultix_detection::{DetectionEngine, ThreatIntelList};

// Spawns a single-request mock Solana JSON-RPC server returning a fixture payload.
async fn spawn_mock_rpc(body: &str) -> String {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("mock server should bind ephemeral port");
    let addr = listener
        .local_addr()
        .expect("mock server should have local_addr");
    let body = body.to_string();

    tokio::spawn(async move {
        if let Ok((mut socket, _)) = listener.accept().await {
            let mut buf = [0u8; 2048];
            let _ = socket.read(&mut buf).await;
            let response = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            let _ = socket.write_all(response.as_bytes()).await;
        }
    });

    format!("http://{addr}")
}

// Verifies the full mocked RPC -> decode -> detect -> score -> ThreatReport pipeline.
#[tokio::test]
async fn end_to_end_mock_rpc_to_threat_report() {
    let rpc_fixture = r#"{
        "jsonrpc": "2.0",
        "id": 1,
        "result": {
            "slot": 310000500,
            "blockTime": 1700001000,
            "version": 0,
            "meta": {
                "err": null,
                "fee": 5000,
                "logMessages": ["Program TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA invoke [1]"],
                "innerInstructions": []
            },
            "transaction": {
                "signatures": ["DrainTxSig1111111111111111111111111111111111"],
                "message": {
                    "accountKeys": [
                        { "pubkey": "VictimWallet1111111111111111111111111111111" },
                        { "pubkey": "MaliciousDrainer111111111111111111111111111" }
                    ],
                    "instructions": [
                        {
                            "program": "spl-token",
                            "programId": "TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA",
                            "parsed": {
                                "type": "setAuthority",
                                "info": {
                                    "account": "VictimTokenAcct11111111111111111111111111",
                                    "authorityType": "accountOwner",
                                    "authority": "VictimWallet1111111111111111111111111111111",
                                    "newAuthority": "MaliciousDrainer111111111111111111111111111"
                                }
                            }
                        },
                        {
                            "program": "system",
                            "programId": "11111111111111111111111111111111",
                            "parsed": {
                                "type": "transfer",
                                "info": {
                                    "source": "VictimWallet1111111111111111111111111111111",
                                    "destination": "MaliciousDrainer111111111111111111111111111",
                                    "lamports": 2000000000
                                }
                            }
                        }
                    ]
                }
            }
        }
    }"#;

    let rpc_url = spawn_mock_rpc(rpc_fixture).await;
    let client = SolanaRpcClient::new(rpc_url).expect("rpc client init");
    let decoded = client
        .get_transaction("DrainTxSig1111111111111111111111111111111111")
        .await
        .expect("rpc call should succeed")
        .expect("transaction should exist");

    let mut intel = ThreatIntelList::new();
    intel.add_malicious_address(
        "MaliciousDrainer111111111111111111111111111",
        "wallet_drainer",
        "local-test-intel",
    );

    let engine = DetectionEngine::new(intel);
    let analysis = engine
        .analyze_decoded_transaction(&decoded, 1_700_001_005)
        .expect("analysis should succeed");

    assert_eq!(analysis.sol_transfers.len(), 1);
    assert_eq!(analysis.authority_changes.len(), 1);
    assert!(!analysis.detections.is_empty());
    assert_eq!(analysis.risk_assessment.risk_level, RiskLevel::Critical);

    let report = engine
        .generate_threat_report(&analysis, "vaultix-node-local-01", "rep-e2e-001", 50)
        .expect("report generation should succeed")
        .expect("report should be generated");

    assert!(report.validate().is_ok());
    assert_eq!(report.chain, "solana");
    assert_eq!(
        report.subject,
        "DrainTxSig1111111111111111111111111111111111"
    );
    assert!(!report.evidence.is_empty());
}
