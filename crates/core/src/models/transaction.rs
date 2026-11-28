//! Normalized Solana transaction representation for fraud analysis.

use serde::{Deserialize, Serialize};

use crate::errors::{Result, VaultixError};

/// Minimal decoded information required to analyze a Solana transaction.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TransactionData {
    /// Base58-encoded transaction signature.
    pub signature: String,
    /// Ledger slot in which the transaction was processed.
    pub slot: u64,
    /// Whether the transaction executed without an on-chain error.
    pub success: bool,
    /// Account public keys referenced by the transaction.
    pub account_addresses: Vec<String>,
    /// Program IDs invoked by the transaction's instructions.
    pub program_ids: Vec<String>,
    /// Optional block time (Unix timestamp in seconds), when available from RPC.
    pub timestamp: Option<i64>,
}

impl TransactionData {
    /// Validates that the transaction carries a non-empty signature.
    pub fn validate(&self) -> Result<()> {
        if self.signature.trim().is_empty() {
            return Err(VaultixError::Validation(
                "transaction signature must not be empty".to_string(),
            ));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::TransactionData;

    // Verifies that TransactionData allows missing timestamps and validates signature presence.
    #[test]
    fn validates_transaction_signature_and_optional_timestamp() {
        let tx = TransactionData {
            signature: "5VERv8NMvzbJMEkV8xnrLkEaWRtSz9CosKDYjCJjBRnb".to_string(),
            slot: 250_000_000,
            success: true,
            account_addresses: vec!["11111111111111111111111111111111".to_string()],
            program_ids: vec!["11111111111111111111111111111111".to_string()],
            timestamp: None,
        };
        assert!(tx.validate().is_ok());

        let invalid = TransactionData {
            signature: "   ".to_string(),
            ..tx
        };
        assert!(invalid.validate().is_err());
    }
}
