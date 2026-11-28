//! Solana RPC integration and transaction decoding for Vaultix.
//!
//! **Owner:** Developer 1
//! **Responsibilities:**
//! - Connect to Solana JSON-RPC and WebSocket endpoints.
//! - Stream or fetch raw transactions and account metadata.
//! - Decode transactions into [`vaultix_core::TransactionData`].

use vaultix_core::{Result, TransactionData};

/// Placeholder boundary for Solana transaction ingestion and decoding.
#[allow(async_fn_in_trait)]
pub trait BlockchainMonitor {
    /// Fetches and decodes a transaction by its Base58 signature.
    async fn fetch_transaction(&self, signature: &str) -> Result<TransactionData>;
}

/// Returns the crate's module identifier for diagnostics and wiring checks.
pub fn module_name() -> &'static str {
    "vaultix-blockchain"
}
