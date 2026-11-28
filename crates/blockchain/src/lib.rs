//! Solana RPC integration and transaction decoding for Vaultix.
//!
//! **Owner:** Developer 1
//! **Responsibilities:**
//! - Connect to Solana JSON-RPC endpoints via [`SolanaRpcClient`].
//! - Retrieve transactions (`getTransaction` with `jsonParsed` encoding).
//! - Normalize transactions into [`vaultix_core::TransactionData`] and [`DecodedTransaction`].
//! - Extract SOL transfers, SPL Token transfers, and SPL Token authority/delegation changes.
//!
//! **Current Limitations:**
//! - Uses `jsonParsed` RPC encoding; custom-program instructions without RPC parsers
//!   are preserved as raw Base58 `raw_data`.
//! - Targets the original SPL Token Program; Token-2022 (`TokenzQd...`) is deferred.

pub mod authority;
pub mod rpc;
pub mod transfers;
pub mod types;

pub use authority::{
    extract_authority_changes, extract_token_delegations, parse_mint_authority_info,
    parse_program_upgrade_info, AuthorityChange, MintAuthorityInfo, ProgramUpgradeInfo,
    TokenDelegation,
};
pub use rpc::{normalize_transaction, SolanaRpcClient};
pub use transfers::{
    extract_sol_transfers, extract_spl_transfers, SolTransfer, SplTokenTransfer,
    SPL_TOKEN_PROGRAM_ID, SYSTEM_PROGRAM_ID, TOKEN_2022_PROGRAM_ID,
};
pub use types::{
    AccountInfo, DecodedInstruction, DecodedTransaction, GetTransactionResult,
    InnerInstructionGroup, SignatureInfo, SimulationResult, TokenBalanceEntry, TransactionVersion,
    UiTokenAmount,
};

use vaultix_core::{Result, TransactionData, VaultixError};

/// Boundary trait for Solana transaction retrieval and normalization.
#[allow(async_fn_in_trait)]
pub trait BlockchainMonitor {
    /// Fetches and normalizes a transaction by its Base58 signature.
    async fn fetch_transaction(&self, signature: &str) -> Result<TransactionData>;

    /// Fetches a rich [`DecodedTransaction`] by its Base58 signature, returning `None` if absent.
    async fn fetch_decoded_transaction(
        &self,
        signature: &str,
    ) -> Result<Option<DecodedTransaction>>;
}

impl BlockchainMonitor for SolanaRpcClient {
    /// Fetches a transaction via RPC and returns its lightweight [`TransactionData`] summary.
    async fn fetch_transaction(&self, signature: &str) -> Result<TransactionData> {
        let decoded = self.get_transaction(signature).await?.ok_or_else(|| {
            VaultixError::BlockchainRpc(format!("transaction '{signature}' not found"))
        })?;
        Ok(decoded.transaction)
    }

    /// Fetches a transaction via RPC and returns [`DecodedTransaction`], or `None` if missing.
    async fn fetch_decoded_transaction(
        &self,
        signature: &str,
    ) -> Result<Option<DecodedTransaction>> {
        self.get_transaction(signature).await
    }
}

/// Returns the crate's module identifier for diagnostics and wiring checks.
pub fn module_name() -> &'static str {
    "vaultix-blockchain"
}
