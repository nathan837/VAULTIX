//! Solana-specific decoded transaction types and JSON-RPC response models.
//!
//! These types stay inside `vaultix-blockchain` so `vaultix-core::TransactionData`
//! remains lightweight and chain-agnostic.

use serde::{Deserialize, Serialize};
use serde_json::Value;
use vaultix_core::TransactionData;

/// Solana transaction version reported by RPC (`"legacy"` or numeric version such as `0`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum TransactionVersion {
    /// Legacy Solana transaction format.
    Legacy(String),
    /// Versioned transaction format (e.g., `0` for address lookup tables).
    Number(u8),
}

/// Normalized instruction extracted from a Solana `jsonParsed` transaction.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DecodedInstruction {
    /// Program ID invoked by this instruction.
    pub program_id: String,
    /// Optional human-readable program name (e.g., `"system"`, `"spl-token"`).
    pub program: Option<String>,
    /// Parsed instruction payload when RPC `jsonParsed` decoding succeeded.
    pub parsed: Option<Value>,
    /// Raw Base58 instruction data when RPC could not parse the instruction.
    pub raw_data: Option<String>,
    /// Account public keys referenced by this instruction, when available.
    pub accounts: Vec<String>,
}

/// Inner instructions executed via CPI during a top-level instruction.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct InnerInstructionGroup {
    /// Zero-based index of the parent top-level instruction.
    pub index: u8,
    /// Instructions invoked via cross-program invocation.
    pub instructions: Vec<DecodedInstruction>,
}

/// Rich Solana-specific transaction representation returned by [`crate::SolanaRpcClient`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DecodedTransaction {
    /// Lightweight shared transaction summary used across Vaultix crates.
    pub transaction: TransactionData,
    /// Top-level decoded instructions.
    pub instructions: Vec<DecodedInstruction>,
    /// Cross-program invocation (inner) instruction groups.
    pub inner_instructions: Vec<InnerInstructionGroup>,
    /// Runtime log messages emitted during execution.
    pub log_messages: Vec<String>,
    /// Transaction fee paid in lamports, if reported by RPC.
    pub fee_lamports: Option<u64>,
    /// Transaction version (`legacy` or `0`), if reported by RPC.
    pub version: Option<TransactionVersion>,
    /// Pre-transaction lamport balances aligned with `transaction.account_addresses`.
    #[serde(default)]
    pub pre_balances: Vec<u64>,
    /// Post-transaction lamport balances aligned with `transaction.account_addresses`.
    #[serde(default)]
    pub post_balances: Vec<u64>,
    /// Pre-transaction SPL token account balances reported by RPC.
    #[serde(default)]
    pub pre_token_balances: Vec<TokenBalanceEntry>,
    /// Post-transaction SPL token account balances reported by RPC.
    #[serde(default)]
    pub post_token_balances: Vec<TokenBalanceEntry>,
}

/// SPL token balance entry from `meta.preTokenBalances` / `meta.postTokenBalances`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TokenBalanceEntry {
    /// Index into `transaction.account_addresses`.
    pub account_index: usize,
    /// Token mint address.
    pub mint: String,
    /// Optional owner wallet address.
    pub owner: Option<String>,
    /// Raw token amount string and decimals.
    pub ui_token_amount: UiTokenAmount,
}

/// Token amount representation inside [`TokenBalanceEntry`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct UiTokenAmount {
    pub amount: String,
    pub decimals: u8,
}

// --- Typed Solana JSON-RPC (`getTransaction` with `encoding: "jsonParsed"`) DTOs ---

/// Top-level `result` payload from Solana `getTransaction`.
#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct GetTransactionResult {
    /// Slot in which the transaction was processed.
    pub slot: u64,
    /// Optional block timestamp (Unix seconds).
    pub block_time: Option<i64>,
    /// Execution metadata (status, fees, logs, inner instructions).
    pub meta: Option<RpcTransactionMeta>,
    /// Transaction body (message + signatures).
    pub transaction: RpcTransactionBody,
    /// Transaction version (`"legacy"` or `0`).
    pub version: Option<TransactionVersion>,
}

/// Execution metadata returned inside `getTransaction.result.meta`.
#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RpcTransactionMeta {
    /// `None` when the transaction succeeded, or `Some(Value)` when it failed on-chain.
    pub err: Option<Value>,
    /// Fee charged in lamports.
    pub fee: Option<u64>,
    /// Program log messages.
    #[serde(default)]
    pub log_messages: Option<Vec<String>>,
    /// Inner instructions grouped by parent instruction index.
    #[serde(default)]
    pub inner_instructions: Option<Vec<RpcInnerInstructionGroup>>,
    /// Addresses loaded from v0 Address Lookup Tables.
    #[serde(default)]
    pub loaded_addresses: Option<RpcLoadedAddresses>,
    /// Pre-transaction lamport balances.
    #[serde(default)]
    pub pre_balances: Vec<u64>,
    /// Post-transaction lamport balances.
    #[serde(default)]
    pub post_balances: Vec<u64>,
    /// Pre-transaction SPL token balances.
    #[serde(default)]
    pub pre_token_balances: Vec<TokenBalanceEntry>,
    /// Post-transaction SPL token balances.
    #[serde(default)]
    pub post_token_balances: Vec<TokenBalanceEntry>,
}

/// Addresses resolved from v0 Address Lookup Tables.
#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RpcLoadedAddresses {
    #[serde(default)]
    pub writable: Vec<String>,
    #[serde(default)]
    pub readonly: Vec<String>,
}

/// Inner instruction group in RPC `meta.innerInstructions`.
#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RpcInnerInstructionGroup {
    pub index: u8,
    #[serde(default)]
    pub instructions: Vec<RpcInstruction>,
}

/// Transaction body in `getTransaction.result.transaction`.
#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RpcTransactionBody {
    #[serde(default)]
    pub signatures: Vec<String>,
    pub message: RpcTransactionMessage,
}

/// Transaction message in `getTransaction.result.transaction.message`.
#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RpcTransactionMessage {
    #[serde(default)]
    pub account_keys: Vec<RpcAccountKey>,
    #[serde(default)]
    pub instructions: Vec<RpcInstruction>,
}

/// Account key entry in `jsonParsed` format (either an object with `pubkey` or a plain string).
#[derive(Debug, Clone, Deserialize)]
#[serde(untagged)]
pub enum RpcAccountKey {
    /// Object form returned by `jsonParsed` encoding.
    Detailed { pubkey: String },
    /// Plain Base58 string form.
    Plain(String),
}

impl RpcAccountKey {
    /// Extracts the Base58 public key string regardless of RPC representation.
    pub fn pubkey(&self) -> &str {
        match self {
            Self::Detailed { pubkey } => pubkey.as_str(),
            Self::Plain(pubkey) => pubkey.as_str(),
        }
    }
}

/// Instruction entry in `jsonParsed` encoding (parsed or partially decoded).
#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RpcInstruction {
    pub program_id: String,
    pub program: Option<String>,
    pub parsed: Option<Value>,
    pub data: Option<String>,
    #[serde(default)]
    pub accounts: Vec<String>,
}

/// Summary of a historical transaction signature returned by `getSignaturesForAddress`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SignatureInfo {
    /// Base58-encoded transaction signature.
    pub signature: String,
    /// Slot in which the transaction was processed.
    pub slot: u64,
    /// `None` when the transaction succeeded, or `Some(Value)` when it failed.
    pub err: Option<Value>,
    /// Optional block timestamp (Unix seconds).
    pub block_time: Option<i64>,
    /// Optional confirmation status (e.g., `"finalized"`, `"confirmed"`).
    pub confirmation_status: Option<String>,
}

/// RPC wrapper `{ context, value }` for account/simulation responses.
#[derive(Debug, Clone, Deserialize)]
pub struct RpcContextValue<T> {
    pub value: T,
}

/// On-chain account state returned by `getAccountInfo` (`jsonParsed`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AccountInfo {
    /// Account balance in lamports.
    pub lamports: u64,
    /// Owning Solana program ID.
    pub owner: String,
    /// Whether the account contains an executable program.
    pub executable: bool,
    /// Account data (parsed JSON object or raw Base64 tuple).
    pub data: Value,
}

/// Result returned by `simulateTransaction` for pre-transaction assessment.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SimulationResult {
    /// `None` if simulation succeeded, or `Some(Value)` if execution failed.
    pub err: Option<Value>,
    /// Program log lines emitted during simulation.
    #[serde(default)]
    pub logs: Option<Vec<String>>,
    /// Compute units consumed during simulation, if reported.
    pub units_consumed: Option<u64>,
}
