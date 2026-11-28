//! Ed25519 node identity generation and private key storage.
//!
//! A Vaultix node identity is deliberately independent from any Solana wallet:
//! the node ID is derived from the Ed25519 public key, so `reporter_id` on a
//! threat report can be checked against the key that signed it without a
//! separate out-of-band key mapping.
//!
//! The private seed is stored in a single file with owner-only permissions on
//! Unix. Private key material is never logged and is redacted from `Debug`.

use std::path::Path;
#[cfg(test)]
use std::path::PathBuf;
#[cfg(test)]
use std::sync::atomic::{AtomicU64, Ordering};

use ed25519_dalek::SigningKey;
use rand_core::OsRng;
use tokio::fs;
use tokio::io::AsyncWriteExt;
use vaultix_core::{Result, VaultixError};

/// Number of bytes in an Ed25519 signing seed.
const SEED_LEN: usize = 32;
/// Prefix used to distinguish a node ID from a Solana address or arbitrary label.
pub const NODE_ID_PREFIX: &str = "ed25519:";
/// Default file name used when no identity path is configured.
pub const DEFAULT_KEY_FILE_NAME: &str = "vaultix-node.key";
/// Permission bits applied to a newly created identity file on Unix.
#[cfg(unix)]
const KEY_FILE_MODE: u32 = 0o600;

/// Unique suffix generator for isolated temporary directories in tests.
#[cfg(test)]
static TEST_DIR_COUNTER: AtomicU64 = AtomicU64::new(0);

/// Ed25519 identity belonging to one Vaultix node.
///
/// Clone is cheap because [`SigningKey`] is internally reference counted by
/// `ed25519-dalek`; the secret bytes are zeroized on drop of the last clone.
#[derive(Clone)]
pub struct NodeIdentity {
    node_id: String,
    signing_key: SigningKey,
}

impl std::fmt::Debug for NodeIdentity {
    /// Formats identity metadata while redacting private key material.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("NodeIdentity")
            .field("node_id", &self.node_id)
            .field("signing_key", &"<redacted>")
            .finish()
    }
}

impl NodeIdentity {
    /// Generates a fresh random Ed25519 identity using the OS CSPRNG.
    pub fn generate() -> Self {
        let signing_key = SigningKey::generate(&mut OsRng);
        Self::from_signing_key(signing_key)
    }

    /// Builds an identity from a previously loaded signing key.
    fn from_signing_key(signing_key: SigningKey) -> Self {
        let node_id = format!(
            "{}{}",
            NODE_ID_PREFIX,
            hex::encode(signing_key.verifying_key().to_bytes())
        );
        Self {
            node_id,
            signing_key,
        }
    }

    /// Returns the stable node ID derived from this node's public key.
    pub fn node_id(&self) -> &str {
        &self.node_id
    }

    /// Returns the hex-encoded 32-byte Ed25519 public key.
    pub fn public_key_hex(&self) -> String {
        hex::encode(self.signing_key.verifying_key().to_bytes())
    }

    /// Returns the signing key for in-crate canonical signing.
    pub(crate) fn signing_key(&self) -> &SigningKey {
        &self.signing_key
    }

    /// Loads an identity from `path`, generating and persisting a new one when
    /// the file does not yet exist.
    ///
    /// Existing files are validated for length and, on Unix, for restrictive
    /// permissions before their seed is used.
    pub async fn load_or_generate(path: impl AsRef<Path>) -> Result<Self> {
        let path = path.as_ref();

        match fs::read(path).await {
            Ok(seed) => Self::from_seed_bytes(path, &seed).await,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                let identity = Self::generate();
                identity.persist_seed(path).await?;
                Ok(identity)
            }
            Err(err) => Err(VaultixError::Configuration(format!(
                "failed to read node identity file {}: {err}",
                path.display()
            ))),
        }
    }

    /// Reconstructs an identity from raw seed bytes stored in `path`.
    async fn from_seed_bytes(path: &Path, seed: &[u8]) -> Result<Self> {
        Self::check_private_key_file(path).await?;

        let seed_array: [u8; SEED_LEN] = seed.try_into().map_err(|_| {
            VaultixError::Authentication(format!(
                "node identity file {} must contain exactly {SEED_LEN} bytes, found {}",
                path.display(),
                seed.len()
            ))
        })?;

        Ok(Self::from_signing_key(SigningKey::from_bytes(&seed_array)))
    }

    /// Writes this identity's private seed to `path` without overwriting an
    /// existing file. On Unix the file is created with `0600` permissions.
    async fn persist_seed(&self, path: &Path) -> Result<()> {
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent).await.map_err(|err| {
                    VaultixError::Configuration(format!(
                        "failed to create node identity directory {}: {err}",
                        parent.display()
                    ))
                })?;
            }
        }

        let mut options = fs::OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        options.mode(KEY_FILE_MODE);

        let mut file = options.open(path).await.map_err(|err| {
            VaultixError::Configuration(format!(
                "failed to create node identity file {}: {err}",
                path.display()
            ))
        })?;

        file.write_all(self.signing_key.as_bytes())
            .await
            .map_err(|err| {
                VaultixError::Configuration(format!(
                    "failed to write node identity file {}: {err}",
                    path.display()
                ))
            })?;
        file.flush().await.map_err(|err| {
            VaultixError::Configuration(format!(
                "failed to flush node identity file {}: {err}",
                path.display()
            ))
        })?;

        Ok(())
    }

    /// Rejects key files that are accessible by group or other users on Unix.
    #[cfg(unix)]
    async fn check_private_key_file(path: &Path) -> Result<()> {
        use std::os::unix::fs::PermissionsExt;

        let metadata = fs::metadata(path).await.map_err(|err| {
            VaultixError::Configuration(format!(
                "failed to inspect node identity file {}: {err}",
                path.display()
            ))
        })?;
        let mode = metadata.permissions().mode();
        if mode & 0o077 != 0 {
            return Err(VaultixError::Configuration(format!(
                "node identity file {} must not be accessible by group or others",
                path.display()
            )));
        }
        Ok(())
    }

    /// Non-Unix platforms have no equivalent POSIX permission bits to check.
    #[cfg(not(unix))]
    async fn check_private_key_file(_path: &Path) -> Result<()> {
        Ok(())
    }
}

/// Returns a platform path for an isolated test key file.
#[cfg(test)]
fn test_key_path(label: &str) -> PathBuf {
    let suffix = TEST_DIR_COUNTER.fetch_add(1, Ordering::Relaxed);
    std::env::temp_dir().join(format!(
        "vaultix-identity-test-{}-{}-{suffix}",
        std::process::id(),
        label
    ))
}

#[cfg(test)]
mod tests {
    use super::{test_key_path, NodeIdentity, DEFAULT_KEY_FILE_NAME, NODE_ID_PREFIX, SEED_LEN};
    use tokio::fs;

    #[test]
    fn generated_identity_has_public_key_derived_node_id() {
        let identity = NodeIdentity::generate();
        let public_key = identity.public_key_hex();

        assert!(identity.node_id().starts_with(NODE_ID_PREFIX));
        assert_eq!(identity.node_id(), format!("{NODE_ID_PREFIX}{public_key}"));
        assert_eq!(public_key.len(), 64);
        assert!(public_key.chars().all(|c| c.is_ascii_hexdigit()));
    }

    #[test]
    fn debug_output_does_not_contain_private_seed() {
        let identity = NodeIdentity::generate();
        let rendered = format!("{identity:?}");

        assert!(rendered.contains("<redacted>"));
        assert!(rendered.contains(identity.node_id()));
        assert!(!rendered.contains(&hex::encode(identity.signing_key.as_bytes())));
    }

    #[test]
    fn default_key_file_name_is_stable() {
        assert_eq!(DEFAULT_KEY_FILE_NAME, "vaultix-node.key");
    }

    #[tokio::test]
    async fn load_or_generate_creates_then_reuses_the_same_identity() {
        let path = test_key_path("roundtrip");

        let first = NodeIdentity::load_or_generate(&path)
            .await
            .expect("identity generation should succeed");
        let second = NodeIdentity::load_or_generate(&path)
            .await
            .expect("identity reload should succeed");

        assert_eq!(first.node_id(), second.node_id());
        assert_eq!(first.public_key_hex(), second.public_key_hex());
        let stored = fs::read(&path).await.expect("seed file should exist");
        assert_eq!(stored.len(), SEED_LEN);

        fs::remove_file(&path)
            .await
            .expect("test cleanup should succeed");
    }

    #[tokio::test]
    async fn load_or_generate_creates_parent_directories() {
        let base = test_key_path("nested");
        let path = base.join("nested").join(DEFAULT_KEY_FILE_NAME);

        let identity = NodeIdentity::load_or_generate(&path)
            .await
            .expect("nested identity generation should succeed");
        assert!(fs::metadata(&path).await.is_ok());
        assert_eq!(identity.node_id().len(), NODE_ID_PREFIX.len() + 64);

        fs::remove_dir_all(&base)
            .await
            .expect("test cleanup should succeed");
    }

    #[tokio::test]
    async fn malformed_seed_file_is_rejected() {
        let path = test_key_path("malformed");
        fs::write(&path, b"not-a-32-byte-seed")
            .await
            .expect("fixture write should succeed");

        let result = NodeIdentity::load_or_generate(&path).await;
        assert!(result.is_err(), "malformed seed files must be rejected");

        fs::remove_file(&path)
            .await
            .expect("test cleanup should succeed");
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn overly_permissive_key_file_is_rejected() {
        use std::os::unix::fs::PermissionsExt;

        let path = test_key_path("permissions");
        let identity = NodeIdentity::generate();
        fs::write(&path, identity.signing_key.as_bytes())
            .await
            .expect("fixture write should succeed");
        fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644))
            .await
            .expect("fixture chmod should succeed");

        let result = NodeIdentity::load_or_generate(&path).await;
        assert!(result.is_err(), "world-readable key files must be rejected");

        fs::remove_file(&path)
            .await
            .expect("test cleanup should succeed");
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn generated_key_file_is_owner_only() {
        use std::os::unix::fs::PermissionsExt;

        let path = test_key_path("mode");
        let _identity = NodeIdentity::load_or_generate(&path)
            .await
            .expect("identity generation should succeed");

        let mode = fs::metadata(&path)
            .await
            .expect("seed file should exist")
            .permissions()
            .mode();
        assert_eq!(mode & 0o777, 0o600);

        fs::remove_file(&path)
            .await
            .expect("test cleanup should succeed");
    }
}
