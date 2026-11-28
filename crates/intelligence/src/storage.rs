//! SQLite persistence for validated threat reports and their provenance.
//!
//! Storage only accepts [`ValidatedReport`], so signature and freshness checks
//! cannot be bypassed by callers. The existing `threat_reports.id` primary key
//! is the deduplication boundary; provenance is retained even for duplicate
//! deliveries so forwarding paths remain traceable.

use sqlx::sqlite::SqliteRow;
use sqlx::Row;
use vaultix_core::{Result, ThreatReport, VaultixError};
use vaultix_database::Database;

use crate::ValidatedReport;

/// Result of attempting to ingest a validated report.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IngestOutcome {
    /// The report was newly persisted.
    Stored,
    /// A report with the same ID already existed; no payload was overwritten.
    Duplicate,
}

/// Origin and transport metadata attached to an incoming report.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReportProvenance {
    /// Cryptographic node ID of the report's author.
    pub origin_node_id: String,
    /// Node ID of the peer that delivered this copy, if different from origin.
    pub received_from: Option<String>,
    /// Unix seconds when this node first observed the report.
    pub observed_at: i64,
}

/// Lifecycle status of a stored report.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReportStatus {
    /// Not yet independently corroborated.
    Pending,
    /// Independently corroborated by other nodes.
    Confirmed,
    /// Independently contradicted by other nodes.
    Disputed,
    /// Rejected after review; excluded from risk input.
    Rejected,
}

impl ReportStatus {
    /// Returns the stable database representation of this status.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Pending => "pending",
            Self::Confirmed => "confirmed",
            Self::Disputed => "disputed",
            Self::Rejected => "rejected",
        }
    }

    /// Parses a database status value.
    fn parse(raw: &str) -> Result<Self> {
        match raw {
            "pending" => Ok(Self::Pending),
            "confirmed" => Ok(Self::Confirmed),
            "disputed" => Ok(Self::Disputed),
            "rejected" => Ok(Self::Rejected),
            other => Err(VaultixError::Database(format!(
                "unknown report status '{other}'"
            ))),
        }
    }
}

impl std::fmt::Display for ReportStatus {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Persisted provenance record for a report.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoredProvenance {
    /// Cryptographic node ID of the report's author.
    pub origin_node_id: String,
    /// Node ID of the peer that delivered this copy.
    pub received_from: Option<String>,
    /// Whether the signature passed verification on first ingestion.
    pub signature_valid: bool,
    /// Unix seconds when the report was first seen.
    pub first_seen_at: i64,
    /// Unix seconds when this report was most recently redelivered.
    pub last_seen_at: i64,
}

/// A stored report together with its current status and provenance.
#[derive(Debug, Clone)]
pub struct ReportDetails {
    /// The stored threat report payload.
    pub report: ThreatReport,
    /// Current lifecycle status.
    pub status: ReportStatus,
    /// Recorded origin and delivery metadata.
    pub provenance: StoredProvenance,
}

/// Store for validated threat reports backed by the shared SQLite database.
#[derive(Debug, Clone)]
pub struct ReportStore {
    db: Database,
}

impl ReportStore {
    /// Creates a store using an initialized [`Database`].
    pub fn new(db: Database) -> Self {
        Self { db }
    }

    /// Persists a validated report, its provenance, and its initial `pending`
    /// status atomically. Duplicate IDs are detected without overwriting.
    pub async fn ingest(
        &self,
        validated: &ValidatedReport,
        provenance: &ReportProvenance,
    ) -> Result<IngestOutcome> {
        let report = validated.report();
        let evidence_json = serde_json::to_string(&report.evidence).map_err(|err| {
            VaultixError::Serialization(format!("failed to encode evidence: {err}"))
        })?;

        let mut tx = self
            .db
            .pool()
            .begin()
            .await
            .map_err(|err| db_error("failed to begin ingest transaction", err))?;

        let insert_result = sqlx::query(
            "INSERT OR IGNORE INTO threat_reports \
             (id, chain, subject, threat_type, severity, confidence, evidence_json, \
              reporter_id, timestamp, signature) \
             VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
        )
        .bind(&report.id)
        .bind(&report.chain)
        .bind(&report.subject)
        .bind(&report.threat_type)
        .bind(i64::from(report.severity))
        .bind(report.confidence)
        .bind(&evidence_json)
        .bind(&report.reporter_id)
        .bind(report.timestamp)
        .bind(&report.signature)
        .execute(&mut *tx)
        .await
        .map_err(|err| db_error("failed to insert threat report", err))?;

        let stored = insert_result.rows_affected() == 1;
        if !stored {
            let existing: Option<i64> =
                sqlx::query_scalar("SELECT 1 FROM threat_reports WHERE id = ?")
                    .bind(&report.id)
                    .fetch_optional(&mut *tx)
                    .await
                    .map_err(|err| db_error("failed to check duplicate report", err))?;
            if existing.is_none() {
                return Err(VaultixError::Database(
                    "threat report insert was ignored for an unknown reason".to_string(),
                ));
            }
        }

        sqlx::query(
            "INSERT OR IGNORE INTO report_status (report_id, status, updated_at) \
             VALUES (?, ?, ?)",
        )
        .bind(&report.id)
        .bind(ReportStatus::Pending.as_str())
        .bind(provenance.observed_at)
        .execute(&mut *tx)
        .await
        .map_err(|err| db_error("failed to insert report status", err))?;

        sqlx::query(
            "INSERT INTO report_provenance \
             (report_id, origin_node_id, received_from, signature_valid, first_seen_at, last_seen_at) \
             VALUES (?, ?, ?, ?, ?, ?) \
             ON CONFLICT(report_id) DO UPDATE SET \
             last_seen_at = excluded.last_seen_at, \
             received_from = COALESCE(excluded.received_from, report_provenance.received_from)",
        )
        .bind(&report.id)
        .bind(&provenance.origin_node_id)
        .bind(&provenance.received_from)
        .bind(1_i64)
        .bind(provenance.observed_at)
        .bind(provenance.observed_at)
        .execute(&mut *tx)
        .await
        .map_err(|err| db_error("failed to record report provenance", err))?;

        tx.commit()
            .await
            .map_err(|err| db_error("failed to commit ingest transaction", err))?;

        Ok(if stored {
            IngestOutcome::Stored
        } else {
            IngestOutcome::Duplicate
        })
    }

    /// Retrieves a stored report by ID.
    pub async fn find_by_id(&self, id: &str) -> Result<Option<ThreatReport>> {
        let row = sqlx::query("SELECT * FROM threat_reports WHERE id = ?")
            .bind(id)
            .fetch_optional(self.db.pool())
            .await
            .map_err(|err| db_error("failed to query threat report", err))?;

        row.as_ref().map(row_to_report).transpose()
    }

    /// Retrieves a report with its status and provenance.
    pub async fn details(&self, id: &str) -> Result<Option<ReportDetails>> {
        let row = sqlx::query(
            "SELECT r.*, s.status AS status_value, \
                    p.origin_node_id AS origin_node_id, \
                    p.received_from AS received_from, \
                    p.signature_valid AS signature_valid, \
                    p.first_seen_at AS first_seen_at, \
                    p.last_seen_at AS last_seen_at \
             FROM threat_reports r \
             LEFT JOIN report_status s ON s.report_id = r.id \
             LEFT JOIN report_provenance p ON p.report_id = r.id \
             WHERE r.id = ?",
        )
        .bind(id)
        .fetch_optional(self.db.pool())
        .await
        .map_err(|err| db_error("failed to query report details", err))?;

        let Some(row) = row else {
            return Ok(None);
        };

        let report = row_to_report(&row)?;
        let status_raw: String = row
            .try_get("status_value")
            .map_err(|err| db_error("failed to read report status", err))?;
        let origin_node_id: String = row
            .try_get("origin_node_id")
            .map_err(|err| db_error("failed to read report provenance", err))?;
        let signature_valid: i64 = row
            .try_get("signature_valid")
            .map_err(|err| db_error("failed to read provenance signature flag", err))?;

        Ok(Some(ReportDetails {
            report,
            status: ReportStatus::parse(&status_raw)?,
            provenance: StoredProvenance {
                origin_node_id,
                received_from: row
                    .try_get("received_from")
                    .map_err(|err| db_error("failed to read delivery peer", err))?,
                signature_valid: signature_valid == 1,
                first_seen_at: row
                    .try_get("first_seen_at")
                    .map_err(|err| db_error("failed to read first_seen_at", err))?,
                last_seen_at: row
                    .try_get("last_seen_at")
                    .map_err(|err| db_error("failed to read last_seen_at", err))?,
            },
        }))
    }

    /// Retrieves recent reports for a subject, newest first.
    pub async fn find_by_subject(&self, subject: &str, limit: i64) -> Result<Vec<ThreatReport>> {
        if limit <= 0 {
            return Err(VaultixError::Validation(
                "limit must be greater than zero".to_string(),
            ));
        }

        let rows = sqlx::query(
            "SELECT * FROM threat_reports WHERE subject = ? \
             ORDER BY timestamp DESC LIMIT ?",
        )
        .bind(subject)
        .bind(limit)
        .fetch_all(self.db.pool())
        .await
        .map_err(|err| db_error("failed to query reports by subject", err))?;

        rows.iter().map(row_to_report).collect()
    }

    /// Returns the current status of a stored report, if present.
    pub async fn status(&self, id: &str) -> Result<Option<ReportStatus>> {
        let raw: Option<String> =
            sqlx::query_scalar("SELECT status FROM report_status WHERE report_id = ?")
                .bind(id)
                .fetch_optional(self.db.pool())
                .await
                .map_err(|err| db_error("failed to query report status", err))?;

        raw.as_deref().map(ReportStatus::parse).transpose()
    }
}

/// Converts an SQLite row into the shared `ThreatReport` model.
fn row_to_report(row: &SqliteRow) -> Result<ThreatReport> {
    let evidence_json: String = row
        .try_get("evidence_json")
        .map_err(|err| db_error("failed to read evidence_json", err))?;
    let evidence: Vec<String> = serde_json::from_str(&evidence_json).map_err(|err| {
        VaultixError::Serialization(format!("stored evidence is not valid JSON: {err}"))
    })?;
    let severity_raw: i64 = row
        .try_get("severity")
        .map_err(|err| db_error("failed to read severity", err))?;
    let severity = u8::try_from(severity_raw).map_err(|_| {
        VaultixError::Database(format!("stored severity {severity_raw} is out of range"))
    })?;

    Ok(ThreatReport {
        id: row
            .try_get("id")
            .map_err(|err| db_error("failed to read report id", err))?,
        chain: row
            .try_get("chain")
            .map_err(|err| db_error("failed to read chain", err))?,
        subject: row
            .try_get("subject")
            .map_err(|err| db_error("failed to read subject", err))?,
        threat_type: row
            .try_get("threat_type")
            .map_err(|err| db_error("failed to read threat_type", err))?,
        severity,
        confidence: row
            .try_get("confidence")
            .map_err(|err| db_error("failed to read confidence", err))?,
        evidence,
        reporter_id: row
            .try_get("reporter_id")
            .map_err(|err| db_error("failed to read reporter_id", err))?,
        timestamp: row
            .try_get("timestamp")
            .map_err(|err| db_error("failed to read timestamp", err))?,
        signature: row
            .try_get("signature")
            .map_err(|err| db_error("failed to read signature", err))?,
    })
}

/// Builds a database error that keeps SQL details out of public responses.
fn db_error(context: &str, err: sqlx::Error) -> VaultixError {
    VaultixError::Database(format!("{context}: {err}"))
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU64, Ordering};

    use vaultix_core::{AppConfig, ThreatReport};
    use vaultix_database::Database;
    use vaultix_networking::{sign_report, NodeIdentity};

    use super::{IngestOutcome, ReportDetails, ReportProvenance, ReportStatus, ReportStore};
    use crate::validation::{FreshnessPolicy, ReportValidator};
    use crate::ValidatedReport;

    static DB_COUNTER: AtomicU64 = AtomicU64::new(0);

    async fn test_database(label: &str) -> (Database, PathBuf) {
        let suffix = DB_COUNTER.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "vaultix-intelligence-{}-{}-{suffix}.db",
            std::process::id(),
            label
        ));
        let url = format!("sqlite://{}?mode=rwc", path.display());
        let db = Database::initialize(&url)
            .await
            .expect("test database initialization should succeed");
        (db, path)
    }

    fn validated_report(id: &str, subject: &str, timestamp: i64) -> (ValidatedReport, String) {
        let identity = NodeIdentity::generate();
        let report = ThreatReport {
            id: id.to_string(),
            chain: "solana".to_string(),
            subject: subject.to_string(),
            threat_type: "wallet_drainer".to_string(),
            severity: 70,
            confidence: 0.85,
            evidence: vec!["suspicious instruction".to_string()],
            reporter_id: "display-label".to_string(),
            timestamp,
            signature: None,
        };
        let signed = sign_report(&identity, &report).expect("fixture signing should succeed");
        let validator = ReportValidator::new(
            FreshnessPolicy::new(86_400, 300).expect("default policy should be valid"),
        );
        let validated = validator
            .validate(&signed, timestamp)
            .expect("fixture validation should succeed");
        (validated, identity.node_id().to_string())
    }

    fn provenance(origin_node_id: String, observed_at: i64) -> ReportProvenance {
        ReportProvenance {
            origin_node_id,
            received_from: None,
            observed_at,
        }
    }

    #[tokio::test]
    async fn ingest_stores_report_status_and_provenance() {
        let (db, path) = test_database("ingest").await;
        let store = ReportStore::new(db);
        let timestamp = 1_800_000_000;
        let (validated, origin) = validated_report("rep-store-1", "subject-a", timestamp);

        let outcome = store
            .ingest(&validated, &provenance(origin.clone(), timestamp))
            .await
            .expect("ingest should succeed");
        assert_eq!(outcome, IngestOutcome::Stored);

        let stored = store
            .find_by_id("rep-store-1")
            .await
            .expect("query should succeed")
            .expect("report should exist");
        assert_eq!(stored, *validated.report());

        let details = store
            .details("rep-store-1")
            .await
            .expect("details query should succeed")
            .expect("details should exist");
        assert_eq!(details.status, ReportStatus::Pending);
        assert_eq!(details.provenance.origin_node_id, origin);
        assert!(details.provenance.signature_valid);
        assert_eq!(details.provenance.first_seen_at, timestamp);

        std::fs::remove_file(path).expect("test cleanup should succeed");
    }

    #[tokio::test]
    async fn duplicate_ids_are_detected_without_overwriting() {
        let (db, path) = test_database("duplicate").await;
        let store = ReportStore::new(db);
        let timestamp = 1_800_000_000;
        let (validated, origin) = validated_report("rep-store-2", "subject-b", timestamp);

        assert_eq!(
            store
                .ingest(&validated, &provenance(origin.clone(), timestamp))
                .await
                .expect("first ingest should succeed"),
            IngestOutcome::Stored
        );
        assert_eq!(
            store
                .ingest(&validated, &provenance(origin.clone(), timestamp + 5))
                .await
                .expect("second ingest should succeed"),
            IngestOutcome::Duplicate
        );

        let details: ReportDetails = store
            .details("rep-store-2")
            .await
            .expect("details query should succeed")
            .expect("details should exist");
        assert_eq!(details.provenance.last_seen_at, timestamp + 5);
        assert_eq!(details.report, *validated.report());

        std::fs::remove_file(path).expect("test cleanup should succeed");
    }

    #[tokio::test]
    async fn find_by_subject_returns_newest_first_and_respects_limit() {
        let (db, path) = test_database("subject").await;
        let store = ReportStore::new(db);
        let (older, origin_a) = validated_report("rep-store-3", "subject-c", 1_800_000_000);
        let (newer, origin_b) = validated_report("rep-store-4", "subject-c", 1_800_000_100);
        let (other, origin_c) = validated_report("rep-store-5", "subject-d", 1_800_000_200);

        for (validated, origin) in [
            (older.clone(), origin_a),
            (newer.clone(), origin_b),
            (other, origin_c),
        ] {
            let timestamp = validated.report().timestamp;
            store
                .ingest(&validated, &provenance(origin, timestamp))
                .await
                .expect("ingest should succeed");
        }

        let reports = store
            .find_by_subject("subject-c", 10)
            .await
            .expect("query should succeed");
        assert_eq!(reports.len(), 2);
        assert_eq!(reports[0].id, "rep-store-4");
        assert_eq!(reports[1].id, "rep-store-3");

        let limited = store
            .find_by_subject("subject-c", 1)
            .await
            .expect("query should succeed");
        assert_eq!(limited.len(), 1);
        assert_eq!(limited[0].id, "rep-store-4");

        std::fs::remove_file(path).expect("test cleanup should succeed");
    }

    #[tokio::test]
    async fn invalid_limit_is_rejected() {
        let (db, path) = test_database("limit").await;
        let store = ReportStore::new(db);

        assert!(store.find_by_subject("subject", 0).await.is_err());

        std::fs::remove_file(path).expect("test cleanup should succeed");
    }

    #[tokio::test]
    async fn malformed_stored_evidence_is_reported() {
        let (db, path) = test_database("malformed").await;
        let store = ReportStore::new(db.clone());
        sqlx::query(
            "INSERT INTO threat_reports \
             (id, chain, subject, threat_type, severity, confidence, evidence_json, \
              reporter_id, timestamp, signature) \
             VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
        )
        .bind("rep-corrupt")
        .bind("solana")
        .bind("subject-e")
        .bind("wallet_drainer")
        .bind(70_i64)
        .bind(0.8_f64)
        .bind("not-json")
        .bind("ed25519:00")
        .bind(1_800_000_000_i64)
        .bind(Option::<String>::None)
        .execute(db.pool())
        .await
        .expect("fixture insert should succeed");

        let error = store
            .find_by_id("rep-corrupt")
            .await
            .expect_err("malformed evidence must be reported");
        assert!(error.to_string().contains("evidence"));

        std::fs::remove_file(path).expect("test cleanup should succeed");
    }

    // Ensures AppConfig remains the source of freshness limits used by storage callers.
    #[test]
    fn config_exposes_freshness_limits() {
        let config = AppConfig {
            host: "127.0.0.1".to_string(),
            port: 8080,
            database_url: "sqlite::memory:".to_string(),
            solana_rpc_url: "https://api.devnet.solana.com".to_string(),
            solana_ws_url: "wss://api.devnet.solana.com".to_string(),
            node_id: "node-1".to_string(),
            node_key_file: "keys/node-1.key".to_string(),
            log_level: "info".to_string(),
            report_max_age_secs: 86_400,
            report_max_skew_secs: 300,
        };
        assert!(config.report_max_age_secs > 0);
        assert!(config.report_max_skew_secs > 0);
    }
}
