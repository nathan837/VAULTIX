//! Canonical Ed25519 signing and verification for threat reports (protocol v1).
//!
//! # Wire format
//!
//! The `ThreatReport.signature` field carries `<version>:<hex signature>`, for
//! example `v1:3a4f...`. The version tag is part of the wire envelope; the
//! signature itself is the raw 64-byte Ed25519 signature encoded as 128
//! lowercase hex characters. An unversioned or malformed envelope is rejected.
//!
//! # Canonical signed bytes (v1)
//!
//! Signature input is the concatenation of:
//!
//! 1. The ASCII domain separator `vaultix-threat-report-v1\0`.
//! 2. Compact JSON (no whitespace, struct field declaration order) of an
//!    explicit payload with exactly these fields, in this order:
//!    `schema_version`, `id`, `chain`, `subject`, `threat_type`, `severity`,
//!    `confidence`, `evidence`, `reporter_id`, `timestamp`.
//!
//! The `signature` field is excluded. Strings are UTF-8, evidence array order
//! is preserved, `severity` is an unsigned byte, `confidence` uses serde_json's
//! deterministic shortest round-trip float representation, and `timestamp` is
//! a signed 64-bit integer. Unknown fields in a future `ThreatReport` version
//! are never signed unless the protocol version is bumped.
//!
//! # Identity binding
//!
//! `reporter_id` must be `ed25519:<64 lowercase hex chars>` and must match the
//! public key that verifies the signature. A valid signature does **not** imply
//! the report is truthful; it only proves which node authored these exact
//! bytes. Freshness and deduplication are enforced before storage by the
//! intelligence layer, not by signature verification.

use ed25519_dalek::{Signature, Signer, Verifier, VerifyingKey};
use serde::Serialize;
use vaultix_core::{Result, VaultixError};

use crate::identity::NodeIdentity;

/// Schema version implemented by this module.
pub const SCHEMA_VERSION_V1: u16 = 1;
/// Version tag used in the signature wire envelope.
pub(crate) const SIGNATURE_TAG_V1: &str = "v1";
/// Length of a raw Ed25519 signature in bytes.
const SIGNATURE_LEN: usize = 64;
/// Length of a raw Ed25519 public key in bytes.
const PUBLIC_KEY_LEN: usize = 32;
/// Prefix used by node IDs derived from Ed25519 public keys.
const NODE_ID_PREFIX: &str = "ed25519:";

/// Explicit set of fields covered by a v1 signature.
///
/// Field order here defines the canonical JSON key order; do not reorder.
#[derive(Debug, Serialize)]
struct SignedPayloadV1<'a> {
    schema_version: u16,
    id: &'a str,
    chain: &'a str,
    subject: &'a str,
    threat_type: &'a str,
    severity: u8,
    confidence: f64,
    evidence: &'a [vaultix_core::ThreatEvidence],
    reporter_id: &'a str,
    timestamp: i64,
}

/// Parsed signature envelope containing its schema version and raw signature.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct SignatureEnvelope {
    pub(crate) version: u16,
    pub(crate) signature: Signature,
}

/// Builds the domain-separated canonical byte string for a schema version.
///
/// Only version 1 is accepted by signing and verification; other versions are
/// constructible here so tests can prove the version changes signed bytes.
fn canonical_bytes(report: &vaultix_core::ThreatReport, schema_version: u16) -> Result<Vec<u8>> {
    let payload = SignedPayloadV1 {
        schema_version,
        id: &report.id,
        chain: &report.chain,
        subject: &report.subject,
        threat_type: &report.threat_type,
        severity: report.severity,
        confidence: report.confidence,
        evidence: &report.evidence,
        reporter_id: &report.reporter_id,
        timestamp: report.timestamp,
    };

    let json = serde_json::to_vec(&payload).map_err(|err| {
        VaultixError::Serialization(format!("canonical payload encoding failed: {err}"))
    })?;

    let mut bytes = format!("vaultix-threat-report-v{schema_version}\0").into_bytes();
    bytes.extend_from_slice(&json);
    Ok(bytes)
}

/// Encodes a raw signature into the versioned wire format.
pub(crate) fn format_signature(version: u16, signature: &Signature) -> String {
    format!("v{version}:{}", hex::encode(signature.to_bytes()))
}

/// Parses and validates a versioned signature envelope.
pub(crate) fn parse_signature(raw: &str) -> Result<SignatureEnvelope> {
    let (tag, encoded) = raw.split_once(':').ok_or_else(|| {
        VaultixError::Authentication(
            "signature must use the format <version>:<hex signature>".to_string(),
        )
    })?;

    let version = match tag {
        SIGNATURE_TAG_V1 => SCHEMA_VERSION_V1,
        other => {
            return Err(VaultixError::Authentication(format!(
                "unsupported signature schema version '{other}'"
            )))
        }
    };

    if encoded.is_empty()
        || !encoded
            .chars()
            .all(|c| c.is_ascii_digit() || ('a'..='f').contains(&c))
    {
        return Err(VaultixError::Authentication(
            "signature must contain lowercase hex characters".to_string(),
        ));
    }

    let bytes = hex::decode(encoded).map_err(|_| {
        VaultixError::Authentication("signature hex encoding is invalid".to_string())
    })?;
    let byte_len = bytes.len();
    let array: [u8; SIGNATURE_LEN] = bytes.try_into().map_err(|_| {
        VaultixError::Authentication(format!(
            "signature must be exactly {SIGNATURE_LEN} bytes, found {byte_len}"
        ))
    })?;

    Ok(SignatureEnvelope {
        version,
        signature: Signature::from_bytes(&array),
    })
}

/// Derives an Ed25519 verifying key from a node ID.
///
/// This makes `reporter_id` self-authenticating: it must be the same public key
/// that produced the signature. It is not a trust or truthfulness claim.
pub fn verifying_key_from_node_id(node_id: &str) -> Result<VerifyingKey> {
    let encoded = node_id.strip_prefix(NODE_ID_PREFIX).ok_or_else(|| {
        VaultixError::Authentication(
            "reporter_id must be an ed25519 public-key node ID".to_string(),
        )
    })?;

    let bytes = hex::decode(encoded).map_err(|_| {
        VaultixError::Authentication("reporter_id contains an invalid public key".to_string())
    })?;
    let array: [u8; PUBLIC_KEY_LEN] = bytes.try_into().map_err(|_| {
        VaultixError::Authentication(format!(
            "reporter_id public key must be {PUBLIC_KEY_LEN} bytes"
        ))
    })?;

    VerifyingKey::from_bytes(&array).map_err(|err| {
        VaultixError::Authentication(format!("reporter_id is not a valid Ed25519 key: {err}"))
    })
}

/// Signs a structurally valid report with `identity`.
///
/// `reporter_id` is always set to the cryptographic node ID so a display label
/// cannot override it. The input report is not mutated; a signed clone is
/// returned. Any previous signature is discarded before signing.
pub fn sign_report(
    identity: &NodeIdentity,
    report: &vaultix_core::ThreatReport,
) -> Result<vaultix_core::ThreatReport> {
    report.validate()?;

    let mut signed = report.clone();
    signed.reporter_id = identity.node_id().to_string();
    signed.signature = None;

    let bytes = canonical_bytes(&signed, SCHEMA_VERSION_V1)?;
    let signature = identity.signing_key().sign(&bytes);
    signed.signature = Some(format_signature(SCHEMA_VERSION_V1, &signature));

    Ok(signed)
}

/// Verifies report structure, signature format, schema version, identity
/// binding, and the Ed25519 signature itself.
///
/// This deliberately does not check timestamp freshness, deduplication, or
/// truthfulness; those are intelligence-layer concerns enforced before storage.
pub fn verify_report_signature(report: &vaultix_core::ThreatReport) -> Result<()> {
    report.validate()?;

    let raw = report.signature.as_deref().ok_or_else(|| {
        VaultixError::Authentication("threat report is missing a signature".to_string())
    })?;
    let envelope = parse_signature(raw)?;

    if envelope.version != SCHEMA_VERSION_V1 {
        return Err(VaultixError::Authentication(format!(
            "unsupported signature schema version {}",
            envelope.version
        )));
    }

    let verifying_key = verifying_key_from_node_id(&report.reporter_id)?;
    let bytes = canonical_bytes(report, envelope.version)?;

    verifying_key
        .verify(&bytes, &envelope.signature)
        .map_err(|_| {
            VaultixError::Authentication(
                "threat report signature does not match its signed fields".to_string(),
            )
        })
}

/// Verifies a report and additionally requires `reporter_id` to equal the
/// expected peer node ID.
pub fn verify_report_signature_for(
    report: &vaultix_core::ThreatReport,
    expected_node_id: &str,
) -> Result<()> {
    if report.reporter_id != expected_node_id {
        return Err(VaultixError::Authentication(
            "threat report reporter_id does not match the expected node".to_string(),
        ));
    }
    verify_report_signature(report)
}

#[cfg(test)]
mod tests {
    use vaultix_core::{ThreatEvidence, ThreatReport};

    use super::{
        canonical_bytes, sign_report, verify_report_signature, verify_report_signature_for,
        SCHEMA_VERSION_V1,
    };
    use crate::identity::NodeIdentity;

    fn sample_report() -> ThreatReport {
        ThreatReport {
            id: "rep-001".to_string(),
            chain: "solana".to_string(),
            subject: "11111111111111111111111111111111".to_string(),
            threat_type: "wallet_drainer".to_string(),
            severity: 85,
            confidence: 0.92,
            evidence: vec![
                ThreatEvidence {
                    evidence_type: "suspicious_instruction".to_string(),
                    description: "suspicious approve instruction".to_string(),
                    subject: "11111111111111111111111111111111".to_string(),
                    supporting_data: None,
                    observed_at: 1_700_000_000,
                    source: "test".to_string(),
                },
                ThreatEvidence {
                    evidence_type: "fund_movement".to_string(),
                    description: "funds moved to fresh account".to_string(),
                    subject: "11111111111111111111111111111111".to_string(),
                    supporting_data: None,
                    observed_at: 1_700_000_000,
                    source: "test".to_string(),
                },
            ],
            reporter_id: "placeholder".to_string(),
            timestamp: 1_700_000_000,
            signature: None,
        }
    }

    fn signed_sample() -> (NodeIdentity, ThreatReport) {
        let identity = NodeIdentity::generate();
        let report = sign_report(&identity, &sample_report()).expect("signing should succeed");
        (identity, report)
    }

    #[test]
    fn signed_report_verifies_and_binds_reporter_id_to_identity() {
        let (identity, report) = signed_sample();

        assert_eq!(report.reporter_id, identity.node_id());
        assert!(report
            .signature
            .as_deref()
            .is_some_and(|s| s.starts_with("v1:")));
        assert!(verify_report_signature(&report).is_ok());
    }

    #[test]
    fn signing_overwrites_attempted_display_label_reporter_id() {
        let identity = NodeIdentity::generate();
        let mut report = sample_report();
        report.reporter_id = "human-readable-node-label".to_string();

        let signed = sign_report(&identity, &report).expect("signing should succeed");
        assert_eq!(signed.reporter_id, identity.node_id());
        assert!(verify_report_signature(&signed).is_ok());
    }

    #[test]
    fn modifying_any_signed_field_invalidates_the_signature() {
        let (_identity, original) = signed_sample();
        let mut mutations: Vec<(&str, Box<dyn FnOnce(&mut ThreatReport)>)> = vec![
            ("id", Box::new(|r| r.id.push('x'))),
            ("chain", Box::new(|r| r.chain.push('x'))),
            ("subject", Box::new(|r| r.subject.push('x'))),
            ("threat_type", Box::new(|r| r.threat_type.push('x'))),
            ("severity", Box::new(|r| r.severity += 1)),
            ("confidence", Box::new(|r| r.confidence += 0.01)),
            (
                "evidence",
                Box::new(|r| {
                    r.evidence.push(ThreatEvidence {
                        evidence_type: "extra".to_string(),
                        description: "extra".to_string(),
                        subject: "11111111111111111111111111111111".to_string(),
                        supporting_data: None,
                        observed_at: 1_700_000_000,
                        source: "test".to_string(),
                    });
                }),
            ),
            ("reporter_id", Box::new(|r| r.reporter_id.push('x'))),
            ("timestamp", Box::new(|r| r.timestamp += 1)),
            (
                "signature",
                Box::new(|r| {
                    let mut signature = r.signature.clone().expect("signature present");
                    let first_hex = signature.as_bytes()[3];
                    let flipped = if first_hex == b'0' { '1' } else { '0' };
                    signature.replace_range(3..4, &flipped.to_string());
                    r.signature = Some(signature);
                }),
            ),
        ];

        for (field, mutate) in mutations.drain(..) {
            let mut modified = original.clone();
            mutate(&mut modified);
            assert!(
                verify_report_signature(&modified).is_err(),
                "modifying {field} must invalidate verification"
            );
        }
    }

    #[test]
    fn wrong_public_key_is_rejected() {
        let (_origin, report) = signed_sample();
        let other = NodeIdentity::generate();

        let mut forged = report.clone();
        forged.reporter_id = other.node_id().to_string();

        assert!(verify_report_signature(&forged).is_err());
    }

    #[test]
    fn forged_signature_from_another_identity_is_rejected() {
        let (origin, report) = signed_sample();
        let attacker = NodeIdentity::generate();
        let forged_signature = sign_report(&attacker, &report)
            .expect("attacker can sign its own view of the report")
            .signature;

        let mut forged = report.clone();
        forged.reporter_id = origin.node_id().to_string();
        forged.signature = forged_signature;

        assert!(verify_report_signature(&forged).is_err());
    }

    #[test]
    fn wrong_reporter_id_format_is_rejected() {
        let (_identity, report) = signed_sample();
        let mut forged = report;
        forged.reporter_id = "not-a-node-id".to_string();

        assert!(verify_report_signature(&forged).is_err());
    }

    #[test]
    fn missing_and_malformed_signatures_are_rejected() {
        let (_identity, report) = signed_sample();
        let valid_hex = report
            .signature
            .as_deref()
            .expect("signature present")
            .split_once(':')
            .expect("versioned envelope")
            .1
            .to_string();

        let mut missing = report.clone();
        missing.signature = None;
        assert!(verify_report_signature(&missing).is_err());

        for malformed in [
            String::new(),
            "deadbeef".to_string(),
            format!("v1:"),
            format!("v1:zz{valid_hex}"),
            format!("v1:{}", &valid_hex[..126]),
            format!("v1:{valid_hex}00"),
            format!("v1:{}", valid_hex.to_uppercase()),
        ] {
            let mut candidate = report.clone();
            candidate.signature = Some(malformed);
            assert!(
                verify_report_signature(&candidate).is_err(),
                "malformed signature must be rejected"
            );
        }
    }

    #[test]
    fn unsupported_schema_version_is_rejected() {
        let (_identity, report) = signed_sample();
        let signature_hex = report
            .signature
            .as_deref()
            .expect("signature present")
            .split_once(':')
            .expect("versioned envelope")
            .1
            .to_string();

        let mut candidate = report;
        candidate.signature = Some(format!("v2:{signature_hex}"));

        let error = verify_report_signature(&candidate).expect_err("v2 must be rejected");
        assert!(
            error
                .to_string()
                .contains("unsupported signature schema version"),
            "unexpected error: {error}"
        );
    }

    #[test]
    fn schema_version_is_part_of_the_canonical_bytes() {
        let (_identity, report) = signed_sample();
        let v1 = canonical_bytes(&report, SCHEMA_VERSION_V1).expect("v1 encoding succeeds");
        let v2 = canonical_bytes(&report, 2).expect("test version encoding succeeds");

        assert_ne!(v1, v2, "schema version must change signed bytes");
        assert!(v1.starts_with(b"vaultix-threat-report-v1\0"));

        let signature_bytes = v1.clone();
        let mut with_other_signature = report.clone();
        with_other_signature.signature = Some("v1:aaaa".to_string());
        let v1_again =
            canonical_bytes(&with_other_signature, SCHEMA_VERSION_V1).expect("encoding succeeds");
        assert_eq!(
            signature_bytes, v1_again,
            "signature field must not be signed"
        );
    }

    #[test]
    fn expected_node_id_check_rejects_mismatches() {
        let (identity, report) = signed_sample();
        let other = NodeIdentity::generate();

        assert!(verify_report_signature_for(&report, identity.node_id()).is_ok());
        assert!(verify_report_signature_for(&report, other.node_id()).is_err());
    }
}
