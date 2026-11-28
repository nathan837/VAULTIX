//! Asynchronous Solana JSON-RPC client using `reqwest`, `serde`, and `tokio`.

use std::collections::BTreeSet;
use std::time::Duration;

use reqwest::{Client, StatusCode};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use serde_json::json;
use tracing::{debug, warn};
use vaultix_core::{Result, TransactionData, VaultixError};

use crate::types::{
    AccountInfo, DecodedInstruction, DecodedTransaction, GetTransactionResult,
    InnerInstructionGroup, RpcContextValue, RpcInstruction, SignatureInfo, SimulationResult,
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

        debug!(signature = %signature, rpc_url = %self.rpc_url, "requesting Solana transaction");

        self.rpc_call(
            "getTransaction",
            json!([
                signature,
                {
                    "encoding": "jsonParsed",
                    "commitment": "confirmed",
                    "maxSupportedTransactionVersion": 0
                }
            ]),
        )
        .await
    }

    /// Retrieves recent transaction signatures for `address` (`getSignaturesForAddress`).
    pub async fn get_signatures_for_address(
        &self,
        address: &str,
        limit: usize,
    ) -> Result<Vec<SignatureInfo>> {
        if address.trim().is_empty() {
            return Err(VaultixError::Validation(
                "account address must not be empty".to_string(),
            ));
        }
        let capped_limit = limit.clamp(1, 100);
        debug!(address = %address, limit = capped_limit, "requesting Solana signatures for address");

        let res: Option<Vec<SignatureInfo>> = self
            .rpc_call(
                "getSignaturesForAddress",
                json!([
                    address,
                    {
                        "limit": capped_limit,
                        "commitment": "confirmed"
                    }
                ]),
            )
            .await?;

        Ok(res.unwrap_or_default())
    }

    /// Retrieves on-chain account state (`getAccountInfo` with `jsonParsed` encoding), or `None` if not found.
    pub async fn get_account_info(&self, address: &str) -> Result<Option<AccountInfo>> {
        if address.trim().is_empty() {
            return Err(VaultixError::Validation(
                "account address must not be empty".to_string(),
            ));
        }
        debug!(address = %address, "requesting Solana account info");

        let res: Option<RpcContextValue<Option<AccountInfo>>> = self
            .rpc_call(
                "getAccountInfo",
                json!([
                    address,
                    {
                        "encoding": "jsonParsed",
                        "commitment": "confirmed"
                    }
                ]),
            )
            .await?;

        Ok(res.and_then(|ctx| ctx.value))
    }

    /// Simulates a serialized Base64 transaction without submitting it (`simulateTransaction`).
    pub async fn simulate_transaction(&self, encoded_tx_base64: &str) -> Result<SimulationResult> {
        if encoded_tx_base64.trim().is_empty() {
            return Err(VaultixError::Validation(
                "encoded transaction must not be empty".to_string(),
            ));
        }
        debug!("simulating Solana transaction");

        let res: Option<RpcContextValue<SimulationResult>> = self
            .rpc_call(
                "simulateTransaction",
                json!([
                    encoded_tx_base64,
                    {
                        "encoding": "base64",
                        "commitment": "confirmed"
                    }
                ]),
            )
            .await?;

        res.map(|ctx| ctx.value).ok_or_else(|| {
            VaultixError::BlockchainRpc("simulateTransaction returned empty result".to_string())
        })
    }

    /// Shared JSON-RPC POST helper handling timeouts, HTTP 429 rate limits, and RPC errors.
    async fn rpc_call<T: DeserializeOwned>(
        &self,
        method: &'static str,
        params: serde_json::Value,
    ) -> Result<Option<T>> {
        let payload = JsonRpcRequest {
            jsonrpc: "2.0",
            id: 1,
            method,
            params,
        };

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
            warn!(rpc_url = %self.rpc_url, method = %method, "Solana RPC rate limit (HTTP 429)");
            return Err(VaultixError::BlockchainRpc(
                "Solana RPC rate limit exceeded (HTTP 429)".to_string(),
            ));
        }
        if !status.is_success() {
            return Err(VaultixError::BlockchainRpc(format!(
                "Solana RPC returned HTTP status {status}"
            )));
        }

        let rpc_response: JsonRpcResponse<T> = response.json().await.map_err(|err| {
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
    let pre_balances = raw
        .meta
        .as_ref()
        .map(|meta| meta.pre_balances.clone())
        .unwrap_or_default();
    let post_balances = raw
        .meta
        .as_ref()
        .map(|meta| meta.post_balances.clone())
        .unwrap_or_default();
    let pre_token_balances = raw
        .meta
        .as_ref()
        .map(|meta| meta.pre_token_balances.clone())
        .unwrap_or_default();
    let post_token_balances = raw
        .meta
        .as_ref()
        .map(|meta| meta.post_token_balances.clone())
        .unwrap_or_default();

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
        pre_balances,
        post_balances,
        pre_token_balances,
        post_token_balances,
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

    // Verifies getSignaturesForAddress, getAccountInfo, and simulateTransaction decoding.
    #[tokio::test]
    async fn fetches_signatures_account_info_and_simulation() {
        let sigs_body = r#"{
            "jsonrpc": "2.0",
            "id": 1,
            "result": [
                { "signature": "sig1", "slot": 100, "err": null, "blockTime": 1700000000, "confirmationStatus": "finalized" },
                { "signature": "sig2", "slot": 99, "err": { "InstructionError": [0, "Custom"] }, "blockTime": 1699999990 }
            ]
        }"#;
        let sigs_url = spawn_mock_rpc("200 OK", sigs_body, None).await;
        let sigs_client = SolanaRpcClient::new(sigs_url).expect("client init");
        let sigs = sigs_client
            .get_signatures_for_address("Wallet111", 10)
            .await
            .expect("signatures should decode");
        assert_eq!(sigs.len(), 2);
        assert!(sigs[1].err.is_some());

        let acct_body = r#"{
            "jsonrpc": "2.0",
            "id": 1,
            "result": {
                "context": { "slot": 100 },
                "value": {
                    "lamports": 1500000000,
                    "owner": "11111111111111111111111111111111",
                    "executable": false,
                    "data": ["", "base64"]
                }
            }
        }"#;
        let acct_url = spawn_mock_rpc("200 OK", acct_body, None).await;
        let acct_client = SolanaRpcClient::new(acct_url).expect("client init");
        let acct = acct_client
            .get_account_info("Wallet111")
            .await
            .expect("account info should decode")
            .expect("account should exist");
        assert_eq!(acct.lamports, 1_500_000_000);

        let sim_body = r#"{
            "jsonrpc": "2.0",
            "id": 1,
            "result": {
                "context": { "slot": 100 },
                "value": {
                    "err": null,
                    "logs": ["Program 11111111111111111111111111111111 success"],
                    "unitsConsumed": 450
                }
            }
        }"#;
        let sim_url = spawn_mock_rpc("200 OK", sim_body, None).await;
        let sim_client = SolanaRpcClient::new(sim_url).expect("client init");
        let sim = sim_client
            .simulate_transaction("AQAAAAAAAA==")
            .await
            .expect("simulation should decode");
        assert!(sim.err.is_none());
        assert_eq!(sim.units_consumed, Some(450));
    }
}
