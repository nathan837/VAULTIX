//! Asynchronous Solana JSON-RPC client using `reqwest`, `serde`, and `tokio`.

use std::collections::BTreeSet;
use std::time::Duration;

use reqwest::{Client, StatusCode};
use serde::{Deserialize, Serialize};
use serde_json::json;
use tracing::{debug, warn};
use vaultix_core::{Result, TransactionData, VaultixError};

use crate::types::{
    DecodedInstruction, DecodedTransaction, GetTransactionResult, InnerInstructionGroup,
    RpcInstruction,
};

/// Default HTTP request timeout for Solana JSON-RPC calls.
const DEFAULT_RPC_TIMEOUT: Duration = Duration::from_secs(15);

/// Asynchronous client for read-only Solana JSON-RPC queries.
#[derive(Debug, Clone)]
pub struct SolanaRpcClient {
    rpc_url: String,
    http: Client,
}

#[derive(Debug, Serialize)]
struct JsonRpcRequest<T> {
    jsonrpc: &'static str,
    id: u64,
    method: &'static str,
    params: T,
}

#[derive(Debug, Deserialize)]
struct JsonRpcResponse<T> {
    result: Option<T>,
    error: Option<JsonRpcError>,
}

#[derive(Debug, Deserialize)]
struct JsonRpcError {
    code: i64,
    message: String,
}

impl SolanaRpcClient {
    /// Creates a new [`SolanaRpcClient`] targeting `rpc_url` with the default 15-second timeout.
    pub fn new(rpc_url: impl Into<String>) -> Result<Self> {
        Self::with_timeout(rpc_url, DEFAULT_RPC_TIMEOUT)
    }

    /// Creates a new [`SolanaRpcClient`] targeting `rpc_url` with a custom request timeout.
    pub fn with_timeout(rpc_url: impl Into<String>, timeout: Duration) -> Result<Self> {
        let rpc_url = rpc_url.into();
        if rpc_url.trim().is_empty() {
            return Err(VaultixError::Configuration(
                "solana RPC URL must not be empty".to_string(),
            ));
        }

        let http = Client::builder().timeout(timeout).build().map_err(|err| {
            VaultixError::BlockchainRpc(format!("failed to build HTTP client: {err}"))
        })?;

        Ok(Self { rpc_url, http })
    }

    /// Returns the configured Solana RPC endpoint URL.
    pub fn rpc_url(&self) -> &str {
        &self.rpc_url
    }

    /// Retrieves and normalizes a Solana transaction by signature using `jsonParsed` encoding.
    ///
    /// Returns `Ok(None)` if the transaction is not found or not yet confirmed on the RPC node.
    pub async fn get_transaction(&self, signature: &str) -> Result<Option<DecodedTransaction>> {
        let raw = self.fetch_raw_transaction(signature).await?;
        Ok(raw.map(|tx| normalize_transaction(signature, tx)))
    }

    /// Executes a `getTransaction` JSON-RPC call and returns the typed RPC result, or `None` if missing.
    pub async fn fetch_raw_transaction(
        &self,
        signature: &str,
    ) -> Result<Option<GetTransactionResult>> {
        if signature.trim().is_empty() {
            return Err(VaultixError::Validation(
                "transaction signature must not be empty".to_string(),
            ));
        }

        let payload = JsonRpcRequest {
            jsonrpc: "2.0",
            id: 1,
            method: "getTransaction",
            params: json!([
                signature,
                {
                    "encoding": "jsonParsed",
                    "commitment": "confirmed",
                    "maxSupportedTransactionVersion": 0
                }
            ]),
        };

        debug!(signature = %signature, rpc_url = %self.rpc_url, "requesting Solana transaction");

        let response = self
            .http
            .post(&self.rpc_url)
            .json(&payload)
            .send()
            .await
            .map_err(|err| {
                if err.is_timeout() {
                    VaultixError::BlockchainRpc(format!("Solana RPC request timed out: {err}"))
                } else {
                    VaultixError::BlockchainRpc(format!("Solana RPC transport error: {err}"))
                }
            })?;

        let status = response.status();
        if status == StatusCode::TOO_MANY_REQUESTS {
            warn!(rpc_url = %self.rpc_url, "Solana RPC rate limit (HTTP 429)");
            return Err(VaultixError::BlockchainRpc(
                "Solana RPC rate limit exceeded (HTTP 429)".to_string(),
            ));
        }
        if !status.is_success() {
            return Err(VaultixError::BlockchainRpc(format!(
                "Solana RPC returned HTTP status {status}"
            )));
        }

        let rpc_response: JsonRpcResponse<GetTransactionResult> =
            response.json().await.map_err(|err| {
                VaultixError::Serialization(format!("failed to decode Solana RPC response: {err}"))
            })?;

        if let Some(err) = rpc_response.error {
            return Err(VaultixError::BlockchainRpc(format!(
                "Solana RPC error ({}): {}",
                err.code, err.message
            )));
        }

        Ok(rpc_response.result)
    }
}

/// Converts a typed Solana `getTransaction` RPC result into [`DecodedTransaction`] and [`TransactionData`].
pub fn normalize_transaction(
    requested_signature: &str,
    raw: GetTransactionResult,
) -> DecodedTransaction {
    let signature = raw
        .transaction
        .signatures
        .first()
        .cloned()
        .unwrap_or_else(|| requested_signature.to_string());

    let mut accounts: Vec<String> = raw
        .transaction
        .message
        .account_keys
        .iter()
        .map(|k| k.pubkey().to_string())
        .collect();

    if let Some(loaded) = raw
        .meta
        .as_ref()
        .and_then(|meta| meta.loaded_addresses.as_ref())
    {
        accounts.extend(loaded.writable.iter().cloned());
        accounts.extend(loaded.readonly.iter().cloned());
    }

    let instructions: Vec<DecodedInstruction> = raw
        .transaction
        .message
        .instructions
        .into_iter()
        .map(map_instruction)
        .collect();

    let inner_instructions: Vec<InnerInstructionGroup> = raw
        .meta
        .as_ref()
        .and_then(|meta| meta.inner_instructions.as_ref())
        .map(|groups| {
            groups
                .iter()
                .map(|group| InnerInstructionGroup {
                    index: group.index,
                    instructions: group
                        .instructions
                        .iter()
                        .cloned()
                        .map(map_instruction)
                        .collect(),
                })
                .collect()
        })
        .unwrap_or_default();

    let mut program_set = BTreeSet::new();
    for ix in &instructions {
        program_set.insert(ix.program_id.clone());
    }
    for group in &inner_instructions {
        for ix in &group.instructions {
            program_set.insert(ix.program_id.clone());
        }
    }

    let success = raw
        .meta
        .as_ref()
        .map(|meta| meta.err.is_none())
        .unwrap_or(false);

    let log_messages = raw
        .meta
        .as_ref()
        .and_then(|meta| meta.log_messages.clone())
        .unwrap_or_default();

    let fee_lamports = raw.meta.as_ref().and_then(|meta| meta.fee);

    let transaction = TransactionData {
        signature,
        slot: raw.slot,
        success,
        account_addresses: accounts,
        program_ids: program_set.into_iter().collect(),
        timestamp: raw.block_time,
    };

    DecodedTransaction {
        transaction,
        instructions,
        inner_instructions,
        log_messages,
        fee_lamports,
        version: raw.version,
    }
}

/// Maps an RPC `RpcInstruction` into a [`DecodedInstruction`].
fn map_instruction(ix: RpcInstruction) -> DecodedInstruction {
    DecodedInstruction {
        program_id: ix.program_id,
        program: ix.program,
        parsed: ix.parsed,
        raw_data: ix.data,
        accounts: ix.accounts,
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;
    use vaultix_core::VaultixError;

    use super::SolanaRpcClient;
    use crate::types::TransactionVersion;

    // Spawns a single-request mock HTTP server returning the given status line and JSON body.
    async fn spawn_mock_rpc(status_line: &str, body: &str, delay: Option<Duration>) -> String {
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("mock server should bind ephemeral port");
        let addr = listener
            .local_addr()
            .expect("mock server should have local_addr");
        let status_line = status_line.to_string();
        let body = body.to_string();

        tokio::spawn(async move {
            if let Ok((mut socket, _)) = listener.accept().await {
                let mut buf = [0u8; 2048];
                let _ = socket.read(&mut buf).await;
                if let Some(d) = delay {
                    tokio::time::sleep(d).await;
                }
                let response = format!(
                    "HTTP/1.1 {status_line}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = socket.write_all(response.as_bytes()).await;
            }
        });

        format!("http://{addr}")
    }

    // Verifies successful retrieval and normalization of a legacy jsonParsed transaction.
    #[tokio::test]
    async fn get_transaction_decodes_legacy_json_parsed_fixture() {
        let body = r#"{
            "jsonrpc": "2.0",
            "id": 1,
            "result": {
                "slot": 250000123,
                "blockTime": 1700000100,
                "version": "legacy",
                "meta": {
                    "err": null,
                    "fee": 5000,
                    "logMessages": ["Program 11111111111111111111111111111111 invoke [1]"],
                    "innerInstructions": []
                },
                "transaction": {
                    "signatures": ["5VERv8NMvzbJMEkV8xnrLkEaWRtSz9CosKDYjCJjBRnb"],
                    "message": {
                        "accountKeys": [
                            { "pubkey": "Sender11111111111111111111111111111111111" },
                            { "pubkey": "Receiver111111111111111111111111111111111" }
                        ],
                        "instructions": [
                            {
                                "program": "system",
                                "programId": "11111111111111111111111111111111",
                                "parsed": { "type": "transfer", "info": { "lamports": 1000000 } }
                            }
                        ]
                    }
                }
            }
        }"#;

        let url = spawn_mock_rpc("200 OK", body, None).await;
        let client = SolanaRpcClient::new(url).expect("client init");
        let decoded = client
            .get_transaction("5VERv8NMvzbJMEkV8xnrLkEaWRtSz9CosKDYjCJjBRnb")
            .await
            .expect("rpc call should succeed")
            .expect("transaction should be present");

        assert_eq!(decoded.transaction.slot, 250_000_123);
        assert!(decoded.transaction.success);
        assert_eq!(decoded.transaction.timestamp, Some(1_700_000_100));
        assert_eq!(decoded.transaction.account_addresses.len(), 2);
        assert_eq!(
            decoded.transaction.program_ids,
            vec!["11111111111111111111111111111111".to_string()]
        );
        assert_eq!(decoded.fee_lamports, Some(5000));
        assert_eq!(
            decoded.version,
            Some(TransactionVersion::Legacy("legacy".to_string()))
        );
    }

    // Verifies versioned v0 transaction with failed status, loaded addresses, and null blockTime.
    #[tokio::test]
    async fn get_transaction_handles_versioned_failed_tx_without_timestamp() {
        let body = r#"{
            "jsonrpc": "2.0",
            "id": 1,
            "result": {
                "slot": 300000000,
                "blockTime": null,
                "version": 0,
                "meta": {
                    "err": { "InstructionError": [0, "Custom"] },
                    "fee": 10000,
                    "loadedAddresses": {
                        "writable": ["AltWritable111111111111111111111111111111"],
                        "readonly": []
                    }
                },
                "transaction": {
                    "signatures": ["sigV0"],
                    "message": {
                        "accountKeys": ["Signer11111111111111111111111111111111111"],
                        "instructions": [
                            {
                                "programId": "TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA",
                                "data": "3Bxs4",
                                "accounts": ["Signer11111111111111111111111111111111111"]
                            }
                        ]
                    }
                }
            }
        }"#;

        let url = spawn_mock_rpc("200 OK", body, None).await;
        let client = SolanaRpcClient::new(url).expect("client init");
        let decoded = client
            .get_transaction("sigV0")
            .await
            .expect("rpc call should succeed")
            .expect("transaction should be present");

        assert!(!decoded.transaction.success);
        assert_eq!(decoded.transaction.timestamp, None);
        assert_eq!(decoded.version, Some(TransactionVersion::Number(0)));
        assert_eq!(decoded.transaction.account_addresses.len(), 2);
    }

    // Verifies that missing transactions (result: null) return Ok(None).
    #[tokio::test]
    async fn get_transaction_returns_none_when_missing() {
        let body = r#"{"jsonrpc":"2.0","id":1,"result":null}"#;
        let url = spawn_mock_rpc("200 OK", body, None).await;
        let client = SolanaRpcClient::new(url).expect("client init");
        let res = client
            .get_transaction("missingSig")
            .await
            .expect("missing tx should not error");
        assert!(res.is_none());
    }

    // Verifies HTTP 429 rate-limit and JSON-RPC error responses map to VaultixError::BlockchainRpc.
    #[tokio::test]
    async fn get_transaction_handles_rate_limit_and_rpc_errors() {
        let rate_url = spawn_mock_rpc("429 Too Many Requests", "{}", None).await;
        let client = SolanaRpcClient::new(rate_url).expect("client init");
        let err = client
            .get_transaction("sig")
            .await
            .expect_err("429 should return error");
        assert!(matches!(err, VaultixError::BlockchainRpc(_)));

        let rpc_err_body =
            r#"{"jsonrpc":"2.0","id":1,"error":{"code":-32602,"message":"Invalid param"}}"#;
        let err_url = spawn_mock_rpc("200 OK", rpc_err_body, None).await;
        let client = SolanaRpcClient::new(err_url).expect("client init");
        let err = client
            .get_transaction("sig")
            .await
            .expect_err("json-rpc error should return error");
        assert!(matches!(err, VaultixError::BlockchainRpc(_)));
    }

    // Verifies that slow RPC responses trigger a clean timeout error.
    #[tokio::test]
    async fn get_transaction_handles_timeout() {
        let body = r#"{"jsonrpc":"2.0","id":1,"result":null}"#;
        let url = spawn_mock_rpc("200 OK", body, Some(Duration::from_millis(200))).await;
        let client =
            SolanaRpcClient::with_timeout(url, Duration::from_millis(30)).expect("client init");
        let err = client
            .get_transaction("sig")
            .await
            .expect_err("slow rpc should time out");
        assert!(matches!(err, VaultixError::BlockchainRpc(_)));
    }
}
