//! Signed independent confirmations and disputes for threat reports.
//!
//! Like report signatures, observation signatures use the `v1:<hex>` envelope
//! and a domain-separated canonical payload. Observers are distinct Ed25519
//! node identities; repeated forwarding does not create new observations.

use ed25519_dalek::{Signer, Verifier};
use serde::Serialize;
use vaultix_core::{Result, VaultixError};

use crate::identity::NodeIdentity;
use crate::peer::PeerRegistry;
use crate::protocol::{
    format_signature, parse_signature, verifying_key_from_node_id, SCHEMA_VERSION_V1,
};

/// HTTP path used for peer observation submission.
pub const OBSERVATION_SUBMIT_PATH: &str = "/api/v1/peers/observations";

/// Canonical domain separator for observation signatures.
const DOMAIN_V1: &[u8] = b"vaultix-observation-v1\0";

/// Kind of independent observation about a report.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ObservationKind {
    /// Observer independently supports the report.
    Confirm,
    /// Observer independently contradicts the report.
    Dispute,
}

impl ObservationKind {
    /// Returns the stable wire/database representation.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Confirm => "confirm",
            Self::Dispute => "dispute",
        }
    }

    /// Parses a wire/database representation.
    pub fn parse(raw: &str) -> Result<Self> {
        match raw {
            "confirm" => Ok(Self::Confirm),
            "dispute" => Ok(Self::Dispute),
            other => Err(VaultixError::Validation(format!(
                "unknown observation kind '{other}'"
            ))),
        }
    }
}

/// A signed independent observation of a threat report.
#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
pub struct Observation {
    /// ID of the report being observed.
    pub report_id: String,
    /// Cryptographic node ID of the observer.
    pub observer_node_id: String,
    /// Confirmation or dispute.
    pub kind: ObservationKind,
    /// Evidence references supplied by the observer.
    pub evidence: Vec<String>,
    /// Unix seconds when the observation was created.
    pub created_at: i64,
    /// Optional versioned Ed25519 signature.
    pub signature: Option<String>,
}

/// HTTP body for delivering a signed observation to a peer.
#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
pub struct ObservationSubmission {
    /// Node ID of the submitting peer (must match the signing observer in MVP).
    pub sender_node_id: String,
    /// Signed independent observation being delivered.
    pub observation: Observation,
}

/// Acknowledgement returned after an observation is recorded.
#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
pub struct ObservationAck {
    /// ID of the observed report.
    pub report_id: String,
    /// Cryptographic node ID of the independent observer.
    pub observer_node_id: String,
    /// Confirmation or dispute that was recorded.
    pub kind: ObservationKind,
    /// Report status after applying deterministic transitions.
    pub status: String,
    /// Whether this replaced an earlier observation from the same observer.
    pub replaced_previous: bool,
}

/// Validates a peer observation submission before it reaches intelligence storage.
pub fn validate_observation_submission(
    submission: &ObservationSubmission,
    peers: &PeerRegistry,
) -> Result<()> {
    if !peers.contains(&submission.sender_node_id) {
        return Err(VaultixError::Authentication(
            "sender is not a configured peer".to_string(),
        ));
    }

    // Forwarding is not supported: the transport peer must also be the observer.
    verify_observation_signature_for(&submission.observation, &submission.sender_node_id)
}

/// Explicit set of fields covered by an observation signature.
#[derive(Debug, Serialize)]
struct SignedObservationPayloadV1<'a> {
    schema_version: u16,
    report_id: &'a str,
    observer_node_id: &'a str,
    kind: &'a str,
    evidence: &'a [String],
    created_at: i64,
}

/// Builds canonical bytes for an observation.
fn canonical_bytes(observation: &Observation) -> Result<Vec<u8>> {
    let payload = SignedObservationPayloadV1 {
        schema_version: SCHEMA_VERSION_V1,
        report_id: &observation.report_id,
        observer_node_id: &observation.observer_node_id,
        kind: observation.kind.as_str(),
        evidence: &observation.evidence,
        created_at: observation.created_at,
    };
    let json = serde_json::to_vec(&payload).map_err(|err| {
        VaultixError::Serialization(format!("observation canonical encoding failed: {err}"))
    })?;

    let mut bytes = DOMAIN_V1.to_vec();
    bytes.extend_from_slice(&json);
    Ok(bytes)
}

/// Creates an unsigned observation with the supplied observer label.
pub fn new_observation(
    report_id: impl Into<String>,
    observer_node_id: impl Into<String>,
    kind: ObservationKind,
    evidence: Vec<String>,
    created_at: i64,
) -> Observation {
    Observation {
        report_id: report_id.into(),
        observer_node_id: observer_node_id.into(),
        kind,
        evidence,
        created_at,
        signature: None,
    }
}

/// Signs an observation, forcing `observer_node_id` to the signing identity.
pub fn sign_observation(identity: &NodeIdentity, observation: &Observation) -> Result<Observation> {
    let mut signed = observation.clone();
    signed.observer_node_id = identity.node_id().to_string();
    signed.signature = None;

    let bytes = canonical_bytes(&signed)?;
    let signature = identity.signing_key().sign(&bytes);
    signed.signature = Some(format_signature(SCHEMA_VERSION_V1, &signature));
    Ok(signed)
}

/// Verifies an observation's structure, signature version, and identity binding.
pub fn verify_observation_signature(observation: &Observation) -> Result<()> {
    if observation.report_id.trim().is_empty() {
        return Err(VaultixError::Validation(
            "observation report_id must not be empty".to_string(),
        ));
    }
    if observation.created_at <= 0 {
        return Err(VaultixError::Validation(
            "observation created_at must be positive".to_string(),
        ));
    }

    let raw = observation.signature.as_deref().ok_or_else(|| {
        VaultixError::Authentication("observation is missing a signature".to_string())
    })?;
    let envelope = parse_signature(raw)?;
    if envelope.version != SCHEMA_VERSION_V1 {
        return Err(VaultixError::Authentication(format!(
            "unsupported observation schema version {}",
            envelope.version
        )));
    }

    let verifying_key = verifying_key_from_node_id(&observation.observer_node_id)?;
    let bytes = canonical_bytes(observation)?;
    verifying_key
        .verify(&bytes, &envelope.signature)
        .map_err(|_| {
            VaultixError::Authentication(
                "observation signature does not match its signed fields".to_string(),
            )
        })
}

/// Verifies an observation and requires a specific observer node ID.
pub fn verify_observation_signature_for(
    observation: &Observation,
    expected_observer: &str,
) -> Result<()> {
    if observation.observer_node_id != expected_observer {
        return Err(VaultixError::Authentication(
            "observation observer_node_id does not match the expected node".to_string(),
        ));
    }
    verify_observation_signature(observation)
}

#[cfg(test)]
mod tests {
    use super::{
        new_observation, sign_observation, validate_observation_submission,
        verify_observation_signature, ObservationKind, ObservationSubmission,
    };
    use crate::identity::NodeIdentity;
    use crate::peer::{Peer, PeerRegistry};

    fn signed_observation() -> (NodeIdentity, super::Observation) {
        let identity = NodeIdentity::generate();
        let unsigned = new_observation(
            "rep-obs-001",
            "display-label",
            ObservationKind::Confirm,
            vec!["independent check".to_string()],
            1_800_000_000,
        );
        let signed = sign_observation(&identity, &unsigned).expect("signing should succeed");
        (identity, signed)
    }

    #[test]
    fn signed_observation_verifies_and_binds_observer_id() {
        let (identity, observation) = signed_observation();
        assert_eq!(observation.observer_node_id, identity.node_id());
        assert!(verify_observation_signature(&observation).is_ok());
    }

    #[test]
    fn modifying_signed_fields_invalidates_observation_signature() {
        let (_identity, original) = signed_observation();
        let mutations: Vec<Box<dyn FnOnce(&mut super::Observation)>> = vec![
            Box::new(|o| o.report_id.push('x')),
            Box::new(|o| o.observer_node_id.push('x')),
            Box::new(|o| o.kind = ObservationKind::Dispute),
            Box::new(|o| o.evidence.push("extra".to_string())),
            Box::new(|o| o.created_at += 1),
            Box::new(|o| {
                let mut signature = o.signature.clone().expect("signature present");
                let first = signature.as_bytes()[3];
                signature.replace_range(3..4, &(if first == b'0' { '1' } else { '0' }).to_string());
                o.signature = Some(signature);
            }),
        ];

        for mutate in mutations {
            let mut modified = original.clone();
            mutate(&mut modified);
            assert!(verify_observation_signature(&modified).is_err());
        }
    }

    #[test]
    fn forged_and_malformed_observations_are_rejected() {
        let (identity, observation) = signed_observation();
        let attacker = NodeIdentity::generate();
        let forged = sign_observation(&attacker, &observation).expect("attacker can sign");

        let mut wrong_key = forged.clone();
        wrong_key.observer_node_id = identity.node_id().to_string();
        assert!(verify_observation_signature(&wrong_key).is_err());

        let mut malformed = observation;
        malformed.signature = Some("v2:00".to_string());
        assert!(verify_observation_signature(&malformed).is_err());

        let mut unsigned = malformed;
        unsigned.signature = None;
        assert!(verify_observation_signature(&unsigned).is_err());
    }

    #[test]
    fn peer_observation_validation_requires_a_configured_matching_observer() {
        let (_identity, observation) = signed_observation();
        let observer = observation.observer_node_id.clone();
        let peers = PeerRegistry::new(vec![
            Peer::new(&observer, "http://127.0.0.1:8080").expect("valid peer")
        ]);
        let submission = ObservationSubmission {
            sender_node_id: observer.clone(),
            observation,
        };
        assert!(validate_observation_submission(&submission, &peers).is_ok());

        let stranger = NodeIdentity::generate();
        let mut wrong_sender = submission.clone();
        wrong_sender.sender_node_id = stranger.node_id().to_string();
        assert!(validate_observation_submission(&wrong_sender, &peers).is_err());

        let empty = PeerRegistry::default();
        assert!(validate_observation_submission(&submission, &empty).is_err());
    }
}
