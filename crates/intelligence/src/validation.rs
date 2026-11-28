//! Structural, cryptographic, and freshness validation of incoming reports.
//!
//! This module enforces policy before any report reaches storage. Signature
//! verification is delegated to `vaultix-networking`; freshness and structural
//! checks are intelligence-layer concerns. Passing validation proves the
//! report is well formed, authentic, and recent — not that it is truthful.

use std::time::{SystemTime, UNIX_EPOCH};

use vaultix_core::{AppConfig, Result, ThreatReport, VaultixError};
use vaultix_networking::{verify_observation_signature, verify_report_signature, Observation};

/// Default maximum accepted age of an incoming report (24 hours).
pub const DEFAULT_REPORT_MAX_AGE_SECS: i64 = 86_400;
/// Default allowed future clock skew for an incoming report (5 minutes).
pub const DEFAULT_REPORT_MAX_SKEW_SECS: i64 = 300;

/// Configurable timestamp freshness policy for incoming threat reports.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FreshnessPolicy {
    /// Maximum accepted age relative to the receiving node's clock.
    pub max_age_secs: i64,
    /// Maximum accepted timestamp in the future relative to this node's clock.
    pub max_clock_skew_secs: i64,
}

impl FreshnessPolicy {
    /// Creates a policy, rejecting non-positive limits.
    pub fn new(max_age_secs: i64, max_clock_skew_secs: i64) -> Result<Self> {
        if max_age_secs <= 0 {
            return Err(VaultixError::Validation(
                "report max age must be greater than zero".to_string(),
            ));
        }
        if max_clock_skew_secs <= 0 {
            return Err(VaultixError::Validation(
                "report max clock skew must be greater than zero".to_string(),
            ));
        }

        Ok(Self {
            max_age_secs,
            max_clock_skew_secs,
        })
    }

    /// Builds a policy from the shared node configuration.
    pub fn from_config(config: &AppConfig) -> Result<Self> {
        Self::new(config.report_max_age_secs, config.report_max_skew_secs)
    }

    /// Checks that `report.timestamp` is within this policy at time `now_secs`.
    pub fn validate_timestamp(&self, report: &ThreatReport, now_secs: i64) -> Result<()> {
        self.validate_timestamp_secs(report.timestamp, now_secs, "report")
    }

    /// Checks a generic signed-payload timestamp against this policy.
    ///
    /// `label` is used only in error messages so reports and observations can
    /// share the same deterministic freshness rule without duplicating it.
    pub fn validate_timestamp_secs(
        &self,
        timestamp: i64,
        now_secs: i64,
        label: &str,
    ) -> Result<()> {
        let future_delta = timestamp
            .checked_sub(now_secs)
            .ok_or_else(|| VaultixError::Validation(format!("{label} timestamp overflows")))?;
        if future_delta > self.max_clock_skew_secs {
            return Err(VaultixError::Validation(format!(
                "{label} timestamp is {future_delta}s in the future; allowed skew is {}s",
                self.max_clock_skew_secs
            )));
        }

        let age_secs = now_secs
            .checked_sub(timestamp)
            .ok_or_else(|| VaultixError::Validation(format!("{label} timestamp overflows")))?;
        if age_secs > self.max_age_secs {
            return Err(VaultixError::Validation(format!(
                "{label} timestamp is {age_secs}s old; maximum accepted age is {}s",
                self.max_age_secs
            )));
        }

        Ok(())
    }
}

/// A report that passed structural, signature, and freshness validation.
///
/// The inner value is private so storage can require this type and thereby
/// guarantee that no unvalidated report is ever persisted.
#[derive(Debug, Clone)]
pub struct ValidatedReport(ThreatReport);

impl ValidatedReport {
    /// Returns a reference to the validated report payload.
    pub fn report(&self) -> &ThreatReport {
        &self.0
    }

    /// Consumes the wrapper and returns the underlying report.
    pub fn into_inner(self) -> ThreatReport {
        self.0
    }
}

/// An observation that passed signature and freshness validation.
///
/// Storage accepts this type so unsigned or stale observations cannot affect
/// report status or node reputation.
#[derive(Debug, Clone)]
pub struct ValidatedObservation(Observation);

impl ValidatedObservation {
    /// Returns a reference to the validated observation payload.
    pub fn observation(&self) -> &Observation {
        &self.0
    }

    /// Consumes the wrapper and returns the underlying observation.
    pub fn into_inner(self) -> Observation {
        self.0
    }
}

/// Validates reports before they are stored, forwarded, or used for reputation.
#[derive(Debug, Clone)]
pub struct ReportValidator {
    freshness: FreshnessPolicy,
}

impl ReportValidator {
    /// Creates a validator using an explicit freshness policy.
    pub fn new(freshness: FreshnessPolicy) -> Self {
        Self { freshness }
    }

    /// Creates a validator using the shared node configuration.
    pub fn from_config(config: &AppConfig) -> Result<Self> {
        Ok(Self::new(FreshnessPolicy::from_config(config)?))
    }

    /// Returns the configured freshness policy.
    pub fn freshness(&self) -> &FreshnessPolicy {
        &self.freshness
    }

    /// Runs structural validation, signature verification, and freshness checks
    /// against the supplied `now_secs` value for deterministic testing.
    pub fn validate(&self, report: &ThreatReport, now_secs: i64) -> Result<ValidatedReport> {
        report.validate()?;
        verify_report_signature(report)?;
        self.freshness.validate_timestamp(report, now_secs)?;
        Ok(ValidatedReport(report.clone()))
    }

    /// Runs [`ReportValidator::validate`] against the current system clock.
    pub fn validate_now(&self, report: &ThreatReport) -> Result<ValidatedReport> {
        self.validate(report, current_unix_secs()?)
    }
}

/// Validates signed independent observations before they affect reputation.
#[derive(Debug, Clone)]
pub struct ObservationValidator {
    freshness: FreshnessPolicy,
}

impl ObservationValidator {
    /// Creates an observation validator using an explicit freshness policy.
    pub fn new(freshness: FreshnessPolicy) -> Self {
        Self { freshness }
    }

    /// Builds an observation validator from shared node configuration.
    pub fn from_config(config: &AppConfig) -> Result<Self> {
        Ok(Self::new(FreshnessPolicy::from_config(config)?))
    }

    /// Returns the configured freshness policy.
    pub fn freshness(&self) -> &FreshnessPolicy {
        &self.freshness
    }

    /// Verifies the observation signature and checks its timestamp.
    pub fn validate(
        &self,
        observation: &Observation,
        now_secs: i64,
    ) -> Result<ValidatedObservation> {
        verify_observation_signature(observation)?;
        self.freshness
            .validate_timestamp_secs(observation.created_at, now_secs, "observation")?;
        Ok(ValidatedObservation(observation.clone()))
    }

    /// Runs [`ObservationValidator::validate`] against the current system clock.
    pub fn validate_now(&self, observation: &Observation) -> Result<ValidatedObservation> {
        self.validate(observation, current_unix_secs()?)
    }
}

/// Returns the current Unix time in seconds as a signed integer.
pub fn current_unix_secs() -> Result<i64> {
    let duration = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| VaultixError::Internal("system clock precedes Unix epoch".to_string()))?;
    i64::try_from(duration.as_secs()).map_err(|_| {
        VaultixError::Internal("system clock exceeds supported timestamp range".to_string())
    })
}

#[cfg(test)]
mod tests {
    use vaultix_core::{AppConfig, ThreatReport};
    use vaultix_networking::{
        new_observation, sign_observation, sign_report, NodeIdentity, ObservationKind,
    };

    use super::{
        current_unix_secs, FreshnessPolicy, ObservationValidator, ReportValidator, ValidatedReport,
        DEFAULT_REPORT_MAX_AGE_SECS, DEFAULT_REPORT_MAX_SKEW_SECS,
    };

    const NOW: i64 = 1_800_000_000;

    fn signed_report(timestamp: i64) -> ThreatReport {
        let identity = NodeIdentity::generate();
        let report = ThreatReport {
            id: "rep-validate-001".to_string(),
            chain: "solana".to_string(),
            subject: "11111111111111111111111111111111".to_string(),
            threat_type: "wallet_drainer".to_string(),
            severity: 80,
            confidence: 0.9,
            evidence: vec![vaultix_core::ThreatEvidence {
                evidence_type: "suspicious_instruction".to_string(),
                description: "suspicious instruction".to_string(),
                subject: "11111111111111111111111111111111".to_string(),
                supporting_data: None,
                observed_at: timestamp,
                source: "test".to_string(),
            }],
            reporter_id: "placeholder-label".to_string(),
            timestamp,
            signature: None,
        };
        sign_report(&identity, &report).expect("fixture signing should succeed")
    }

    fn validator() -> ReportValidator {
        ReportValidator::new(
            FreshnessPolicy::new(DEFAULT_REPORT_MAX_AGE_SECS, DEFAULT_REPORT_MAX_SKEW_SECS)
                .expect("default policy should be valid"),
        )
    }

    #[test]
    fn fresh_signed_report_passes_validation() {
        let report = signed_report(NOW);
        assert!(validator().validate(&report, NOW).is_ok());
    }

    #[test]
    fn validated_report_exposes_the_original_payload() {
        let report = signed_report(NOW);
        let validated: ValidatedReport = validator()
            .validate(&report, NOW)
            .expect("validation should succeed");

        assert_eq!(validated.report(), &report);
        assert_eq!(validated.into_inner(), report);
    }

    #[test]
    fn expired_report_is_rejected() {
        let report = signed_report(NOW - DEFAULT_REPORT_MAX_AGE_SECS - 1);
        assert!(validator().validate(&report, NOW).is_err());
    }

    #[test]
    fn report_too_far_in_the_future_is_rejected() {
        let report = signed_report(NOW + DEFAULT_REPORT_MAX_SKEW_SECS + 1);
        assert!(validator().validate(&report, NOW).is_err());
    }

    #[test]
    fn freshness_boundaries_are_accepted() {
        let validator = validator();
        let oldest = signed_report(NOW - DEFAULT_REPORT_MAX_AGE_SECS);
        let newest = signed_report(NOW + DEFAULT_REPORT_MAX_SKEW_SECS);

        assert!(validator.validate(&oldest, NOW).is_ok());
        assert!(validator.validate(&newest, NOW).is_ok());
    }

    #[test]
    fn structurally_invalid_report_is_rejected_before_signature_checks() {
        let mut report = signed_report(NOW);
        report.id = String::new();

        let error = validator()
            .validate(&report, NOW)
            .expect_err("empty id must be rejected");
        assert!(error.to_string().contains("validation error"));
    }

    #[test]
    fn tampered_signature_is_rejected_during_validation() {
        let mut report = signed_report(NOW);
        let signature = report.signature.as_mut().expect("signature present");
        let first = signature.as_bytes()[3];
        signature.replace_range(3..4, &(if first == b'0' { '1' } else { '0' }).to_string());

        assert!(validator().validate(&report, NOW).is_err());
    }

    #[test]
    fn freshness_policy_rejects_non_positive_limits() {
        assert!(FreshnessPolicy::new(0, 300).is_err());
        assert!(FreshnessPolicy::new(300, 0).is_err());
        assert!(FreshnessPolicy::new(-1, 300).is_err());
    }

    #[test]
    fn validator_can_be_built_from_shared_config() {
        let config = AppConfig {
            host: "127.0.0.1".to_string(),
            port: 8080,
            database_url: "sqlite::memory:".to_string(),
            solana_rpc_url: "https://api.devnet.solana.com".to_string(),
            solana_ws_url: "wss://api.devnet.solana.com".to_string(),
            node_id: "node-1".to_string(),
            node_key_file: "keys/node-1.key".to_string(),
            log_level: "info".to_string(),
            report_max_age_secs: 60,
            report_max_skew_secs: 10,
        };

        let validator = ReportValidator::from_config(&config).expect("config should be valid");
        assert_eq!(validator.freshness().max_age_secs, 60);
        assert_eq!(validator.freshness().max_clock_skew_secs, 10);
        assert!(validator.validate(&signed_report(NOW - 61), NOW).is_err());
    }

    #[test]
    fn validate_now_accepts_a_currently_signed_report() {
        let now = current_unix_secs().expect("system clock should be valid");
        let report = signed_report(now);
        assert!(validator().validate_now(&report).is_ok());
    }

    fn signed_observation(created_at: i64) -> vaultix_networking::Observation {
        let identity = NodeIdentity::generate();
        let unsigned = new_observation(
            "rep-validate-002",
            "observer-label",
            ObservationKind::Confirm,
            vec!["independent check".to_string()],
            created_at,
        );
        sign_observation(&identity, &unsigned).expect("fixture signing should succeed")
    }

    #[test]
    fn observation_validator_accepts_fresh_signed_observations() {
        let validator = ObservationValidator::new(
            FreshnessPolicy::new(DEFAULT_REPORT_MAX_AGE_SECS, DEFAULT_REPORT_MAX_SKEW_SECS)
                .expect("policy should build"),
        );
        let observation = signed_observation(NOW);
        let validated = validator
            .validate(&observation, NOW)
            .expect("observation should validate");
        assert_eq!(validated.observation(), &observation);
    }

    #[test]
    fn observation_validator_rejects_stale_and_unsigned_observations() {
        let validator = ObservationValidator::new(
            FreshnessPolicy::new(DEFAULT_REPORT_MAX_AGE_SECS, DEFAULT_REPORT_MAX_SKEW_SECS)
                .expect("policy should build"),
        );
        assert!(validator
            .validate(
                &signed_observation(NOW - DEFAULT_REPORT_MAX_AGE_SECS - 1),
                NOW
            )
            .is_err());

        let mut unsigned = signed_observation(NOW);
        unsigned.signature = None;
        assert!(validator.validate(&unsigned, NOW).is_err());
    }
}
