//! Central error definitions for the Vaultix workspace.

use thiserror::Error;

/// Convenience result alias using [`VaultixError`].
pub type Result<T> = std::result::Result<T, VaultixError>;

/// Application-wide error type shared across all Vaultix crates.
#[derive(Debug, Error)]
pub enum VaultixError {
    /// Input or domain model validation failed.
    #[error("validation error: {0}")]
    Validation(String),

    /// Database connection, query, or migration error.
    #[error("database error: {0}")]
    Database(String),

    /// Solana RPC or blockchain transport/decoding error.
    #[error("blockchain rpc error: {0}")]
    BlockchainRpc(String),

    /// Authentication, signature verification, or node identity error.
    #[error("authentication error: {0}")]
    Authentication(String),

    /// JSON or binary serialization/deserialization error.
    #[error("serialization error: {0}")]
    Serialization(String),

    /// Missing or invalid environment configuration.
    #[error("configuration error: {0}")]
    Configuration(String),

    /// Unexpected internal error.
    #[error("internal error: {0}")]
    Internal(String),
}

impl VaultixError {
    /// Returns a client-safe error message that omits internal implementation
    /// details, database schemas, or sensitive configuration values.
    pub fn public_message(&self) -> &str {
        match self {
            Self::Validation(msg) => msg.as_str(),
            Self::Authentication(_) => "authentication failed",
            Self::Database(_) => "a persistence error occurred",
            Self::BlockchainRpc(_) => "upstream blockchain service unavailable",
            Self::Serialization(_) => "invalid payload format",
            Self::Configuration(_) | Self::Internal(_) => "internal server error",
        }
    }
}

impl From<serde_json::Error> for VaultixError {
    /// Converts a `serde_json::Error` into [`VaultixError::Serialization`].
    fn from(err: serde_json::Error) -> Self {
        Self::Serialization(err.to_string())
    }
}

#[cfg(test)]
mod tests {
    use super::VaultixError;

    // Verifies that internal database details are masked by public_message.
    #[test]
    fn public_message_hides_internal_details() {
        let db_err = VaultixError::Database("sqlite syntax error near secret_table".to_string());
        assert_eq!(db_err.public_message(), "a persistence error occurred");

        let val_err = VaultixError::Validation("severity out of range".to_string());
        assert_eq!(val_err.public_message(), "severity out of range");
    }
}
