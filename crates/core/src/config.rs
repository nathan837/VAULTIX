//! Environment-driven configuration for a Vaultix node.

use std::env;

use crate::errors::{Result, VaultixError};

/// Runtime configuration loaded from environment variables.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AppConfig {
    /// Host interface address for the HTTP API server.
    pub host: String,
    /// TCP port for the HTTP API server.
    pub port: u16,
    /// SQLite database connection URL.
    pub database_url: String,
    /// Solana JSON-RPC endpoint URL.
    pub solana_rpc_url: String,
    /// Solana WebSocket PubSub endpoint URL.
    pub solana_ws_url: String,
    /// Unique identifier for this Vaultix node instance (display label only).
    pub node_id: String,
    /// Path to the Ed25519 private key file for this node.
    pub node_key_file: String,
    /// Log filter directive (e.g., `info` or `info,vaultix=debug`).
    pub log_level: String,
    /// Maximum accepted age of an incoming threat report, in seconds.
    pub report_max_age_secs: i64,
    /// Allowed future clock skew for an incoming threat report, in seconds.
    pub report_max_skew_secs: i64,
}

impl AppConfig {
    /// Loads configuration from process environment variables, falling back to
    /// safe local development defaults where appropriate.
    pub fn from_env() -> Result<Self> {
        let host = read_env_or("VAULTIX_HOST", "127.0.0.1")?;
        let port_raw = read_env_or("VAULTIX_PORT", "8080")?;
        let port = port_raw.parse::<u16>().map_err(|err| {
            VaultixError::Configuration(format!("invalid VAULTIX_PORT '{port_raw}': {err}"))
        })?;

        let database_url = read_env_or("DATABASE_URL", "sqlite://vaultix.db?mode=rwc")?;
        let solana_rpc_url = read_env_or("SOLANA_RPC_URL", "https://api.devnet.solana.com")?;
        let solana_ws_url = read_env_or("SOLANA_WS_URL", "wss://api.devnet.solana.com")?;
        let node_id = read_env_or("VAULTIX_NODE_ID", "vaultix-node-local-01")?;
        let node_key_file = read_env_or("VAULTIX_NODE_KEY_FILE", "keys/vaultix-node.key")?;
        let log_level = read_env_or("RUST_LOG", "info,vaultix=debug")?;
        let report_max_age_secs = read_positive_i64_env_or("VAULTIX_REPORT_MAX_AGE_SECS", 86_400)?;
        let report_max_skew_secs = read_positive_i64_env_or("VAULTIX_REPORT_MAX_SKEW_SECS", 300)?;

        Ok(Self {
            host,
            port,
            database_url,
            solana_rpc_url,
            solana_ws_url,
            node_id,
            node_key_file,
            log_level,
            report_max_age_secs,
            report_max_skew_secs,
        })
    }

    /// Formats the socket address (`host:port`) used to bind the HTTP server.
    pub fn bind_address(&self) -> String {
        format!("{}:{}", self.host, self.port)
    }
}

/// Reads a strictly positive `i64` environment variable or uses `default`.
fn read_positive_i64_env_or(key: &str, default: i64) -> Result<i64> {
    let raw = read_env_or(key, &default.to_string())?;
    let value = raw.parse::<i64>().map_err(|err| {
        VaultixError::Configuration(format!(
            "invalid {key} '{raw}': expected a positive integer ({err})"
        ))
    })?;

    if value <= 0 {
        return Err(VaultixError::Configuration(format!(
            "{key} must be greater than zero"
        )));
    }
    Ok(value)
}

/// Reads an environment variable or returns `default` if unset, rejecting empty values.
fn read_env_or(key: &str, default: &str) -> Result<String> {
    match env::var(key) {
        Ok(val) => {
            let trimmed = val.trim();
            if trimmed.is_empty() {
                return Err(VaultixError::Configuration(format!(
                    "environment variable {key} must not be empty"
                )));
            }
            Ok(trimmed.to_string())
        }
        Err(env::VarError::NotPresent) => Ok(default.to_string()),
        Err(env::VarError::NotUnicode(_)) => Err(VaultixError::Configuration(format!(
            "environment variable {key} contains invalid UTF-8"
        ))),
    }
}

#[cfg(test)]
mod tests {
    use super::AppConfig;

    // Ensures bind_address formats host and port cleanly.
    #[test]
    fn bind_address_formats_host_and_port() {
        let cfg = AppConfig {
            host: "0.0.0.0".to_string(),
            port: 9090,
            database_url: "sqlite::memory:".to_string(),
            solana_rpc_url: "https://api.devnet.solana.com".to_string(),
            solana_ws_url: "wss://api.devnet.solana.com".to_string(),
            node_id: "node-1".to_string(),
            node_key_file: "keys/node-1.key".to_string(),
            log_level: "info".to_string(),
            report_max_age_secs: 86_400,
            report_max_skew_secs: 300,
        };

        assert_eq!(cfg.bind_address(), "0.0.0.0:9090");
    }
}
