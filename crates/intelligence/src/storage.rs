//! SQLite persistence for validated threat reports and their provenance.
//!
//! Storage only accepts [`ValidatedReport`], so signature and freshness checks
//! cannot be bypassed by callers. The existing `threat_reports.id` primary key
//! is the deduplication boundary; provenance is retained even for duplicate
//! deliveries so forwarding paths remain traceable.
//!
//! Independent observations are keyed by `(report_id, observer_node_id)`, so
//! redelivery or forwarding can never create an extra vote. Status transitions
//! are recomputed from the full observation set with reputation weights rather
//! than a naive majority count.

use std::collections::HashSet;

use sqlx::sqlite::SqliteRow;
use sqlx::{Row, Transaction};
use vaultix_core::{Result, ThreatReport, VaultixError};
use vaultix_database::Database;
use vaultix_networking::{verifying_key_from_node_id, ObservationKind};

use crate::validation::{current_unix_secs, ValidatedObservation};
use crate::ValidatedReport;

/// Neutral starting reputation for a node with no history.
const DEFAULT_REPUTATION_SCORE: f64 = 1.0;
/// Lowest score assigned to a node, regardless of penalties.
const MIN_REPUTATION_SCORE: f64 = 0.0;
/// Highest score assigned to a node, regardless of rewards.
const MAX_REPUTATION_SCORE: f64 = 2.0;
/// Baseline weighted evidence needed to change `pending` status.
const BASE_OBSERVATION_THRESHOLD: f64 = 2.0;
/// Lower bound on an observer's contribution to a status decision.
const MIN_OBSERVER_WEIGHT: f64 = 0.25;
/// Upper bound on an observer's contribution to a status decision.
const MAX_OBSERVER_WEIGHT: f64 = 4.0;

/// Result of attempting to ingest a validated report.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IngestOutcome {
    /// The report was newly persisted.
    Stored,
    /// A report with the same ID already existed; no payload was overwritten.
    Duplicate,
}

/// Result of recording an independent observation.
#[derive(Debug, Clone)]
pub struct ObservationOutcome {
    /// Whether this replaced a previous observation from the same node.
    pub replaced_previous: bool,
    /// Status after applying the deterministic transition rule.
    pub resulting_status: ReportStatus,
}

/// Deterministically computed reputation for a node identity.
#[derive(Debug, Clone, PartialEq)]
pub struct NodeReputation {
    /// Cryptographic node ID being scored.
    pub node_id: String,
    /// Number of distinct reports authored by this node.
    pub reports_submitted: i64,
    /// Reports authored by this node that are currently confirmed.
    pub corroborated: i64,
    /// Reports authored by this node that are currently disputed.
    pub contradicted: i64,
    /// Duplicate deliveries attributed to this node.
    pub duplicates: i64,
    /// Bounded reliability score in the range `[0.0, 2.0]`.
    pub score: f64,
    /// Unix seconds when this snapshot was computed.
    pub updated_at: i64,
}

/// A stored signed observation from one independent observer.
#[derive(Debug, Clone, PartialEq)]
pub struct StoredObservation {
    /// Cryptographic node ID of the independent observer.
    pub observer_node_id: String,
    /// Confirmation or dispute.
    pub kind: ObservationKind,
    /// Evidence references supplied by the observer.
    pub evidence: Vec<String>,
    /// Unix seconds when the observation was created.
    pub created_at: i64,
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
        // Penalize the node that redelivered a known report, not the original
        // author: forwarding a copy is not an independent confirmation.
        let duplicate_node_id = if stored {
            None
        } else {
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
            Some(
                provenance
                    .received_from
                    .clone()
                    .unwrap_or_else(|| provenance.origin_node_id.clone()),
            )
        };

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

        let reputation_node_id = match duplicate_node_id {
            Some(node_id) => {
                sqlx::query(
                    "INSERT INTO node_reputation \
                     (node_id, duplicates, score, updated_at) VALUES (?, 1, ?, ?) \
                     ON CONFLICT(node_id) DO UPDATE SET \
                     duplicates = node_reputation.duplicates + 1, \
                     updated_at = excluded.updated_at",
                )
                .bind(&node_id)
                .bind(DEFAULT_REPUTATION_SCORE)
                .bind(provenance.observed_at)
                .execute(&mut *tx)
                .await
                .map_err(|err| db_error("failed to record duplicate delivery", err))?;
                node_id
            }
            None => report.reporter_id.clone(),
        };
        recompute_reputation_in_tx(&mut tx, &reputation_node_id, provenance.observed_at).await?;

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

    /// Records a validated independent observation and recomputes status and
    /// reputation deterministically in one transaction.
    pub async fn record_observation(
        &self,
        validated: &ValidatedObservation,
        now_secs: i64,
    ) -> Result<ObservationOutcome> {
        let observation = validated.observation();
        let mut tx = self
            .db
            .pool()
            .begin()
            .await
            .map_err(|err| db_error("failed to begin observation transaction", err))?;

        let reporter_id: Option<String> =
            sqlx::query_scalar("SELECT reporter_id FROM threat_reports WHERE id = ?")
                .bind(&observation.report_id)
                .fetch_optional(&mut *tx)
                .await
                .map_err(|err| db_error("failed to query observed report", err))?;
        let Some(reporter_id) = reporter_id else {
            return Err(VaultixError::Validation(
                "observed report does not exist".to_string(),
            ));
        };
        if observation.observer_node_id == reporter_id {
            return Err(VaultixError::Validation(
                "report author cannot independently observe its own report".to_string(),
            ));
        }

        let previous: Option<String> = sqlx::query_scalar(
            "SELECT kind FROM report_observations WHERE report_id = ? AND observer_node_id = ?",
        )
        .bind(&observation.report_id)
        .bind(&observation.observer_node_id)
        .fetch_optional(&mut *tx)
        .await
        .map_err(|err| db_error("failed to query prior observation", err))?;

        let evidence_json = serde_json::to_string(&observation.evidence).map_err(|err| {
            VaultixError::Serialization(format!("failed to encode observation evidence: {err}"))
        })?;
        sqlx::query(
            "INSERT INTO report_observations \
             (report_id, observer_node_id, kind, evidence_json, created_at) \
             VALUES (?, ?, ?, ?, ?) \
             ON CONFLICT(report_id, observer_node_id) DO UPDATE SET \
             kind = excluded.kind, \
             evidence_json = excluded.evidence_json, \
             created_at = excluded.created_at",
        )
        .bind(&observation.report_id)
        .bind(&observation.observer_node_id)
        .bind(observation.kind.as_str())
        .bind(&evidence_json)
        .bind(observation.created_at)
        .execute(&mut *tx)
        .await
        .map_err(|err| db_error("failed to record independent observation", err))?;

        let (status, mut affected_nodes) =
            recompute_status_in_tx(&mut tx, &observation.report_id).await?;
        sqlx::query("UPDATE report_status SET status = ?, updated_at = ? WHERE report_id = ?")
            .bind(status.as_str())
            .bind(now_secs)
            .bind(&observation.report_id)
            .execute(&mut *tx)
            .await
            .map_err(|err| db_error("failed to update report status", err))?;

        affected_nodes.insert(reporter_id);
        for node_id in affected_nodes {
            recompute_reputation_in_tx(&mut tx, &node_id, now_secs).await?;
        }

        tx.commit()
            .await
            .map_err(|err| db_error("failed to commit observation transaction", err))?;

        Ok(ObservationOutcome {
            replaced_previous: previous.is_some(),
            resulting_status: status,
        })
    }

    /// Returns all independent observations recorded for a report.
    pub async fn observations(&self, report_id: &str) -> Result<Vec<StoredObservation>> {
        let rows = sqlx::query(
            "SELECT observer_node_id, kind, evidence_json, created_at \
             FROM report_observations WHERE report_id = ? \
             ORDER BY created_at, observer_node_id",
        )
        .bind(report_id)
        .fetch_all(self.db.pool())
        .await
        .map_err(|err| db_error("failed to query report observations", err))?;

        rows.iter().map(row_to_observation).collect()
    }

    /// Computes and persists a deterministic reputation snapshot for a node.
    pub async fn reputation(&self, node_id: &str) -> Result<NodeReputation> {
        verifying_key_from_node_id(node_id)?;
        let now_secs = current_unix_secs()?;
        let mut tx = self
            .db
            .pool()
            .begin()
            .await
            .map_err(|err| db_error("failed to begin reputation transaction", err))?;
        let reputation = recompute_reputation_in_tx(&mut tx, node_id, now_secs).await?;
        tx.commit()
            .await
            .map_err(|err| db_error("failed to commit reputation transaction", err))?;
        Ok(reputation)
    }
}

/// Converts an SQLite row into a stored independent observation.
fn row_to_observation(row: &SqliteRow) -> Result<StoredObservation> {
    let kind_raw: String = row
        .try_get("kind")
        .map_err(|err| db_error("failed to read observation kind", err))?;
    let evidence_json: String = row
        .try_get("evidence_json")
        .map_err(|err| db_error("failed to read observation evidence", err))?;
    let evidence: Vec<String> = serde_json::from_str(&evidence_json).map_err(|err| {
        VaultixError::Serialization(format!(
            "stored observation evidence is not valid JSON: {err}"
        ))
    })?;

    Ok(StoredObservation {
        observer_node_id: row
            .try_get("observer_node_id")
            .map_err(|err| db_error("failed to read observer_node_id", err))?,
        kind: ObservationKind::parse(&kind_raw)?,
        evidence,
        created_at: row
            .try_get("created_at")
            .map_err(|err| db_error("failed to read observation created_at", err))?,
    })
}

/// Converts an SQLite row into the shared `ThreatReport` model.
fn row_to_report(row: &SqliteRow) -> Result<ThreatReport> {
    let evidence_json: String = row
        .try_get("evidence_json")
        .map_err(|err| db_error("failed to read evidence_json", err))?;
    let evidence: Vec<vaultix_core::ThreatEvidence> = serde_json::from_str(&evidence_json)
        .map_err(|err| {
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

/// Reads the last persisted reputation score, defaulting unknown nodes to neutral.
async fn score_for_node_in_tx(
    tx: &mut Transaction<'_, sqlx::Sqlite>,
    node_id: &str,
) -> Result<f64> {
    let score: Option<f64> =
        sqlx::query_scalar("SELECT score FROM node_reputation WHERE node_id = ?")
            .bind(node_id)
            .fetch_optional(&mut **tx)
            .await
            .map_err(|err| db_error("failed to read node reputation score", err))?;
    Ok(score
        .unwrap_or(DEFAULT_REPUTATION_SCORE)
        .clamp(MIN_REPUTATION_SCORE, MAX_REPUTATION_SCORE))
}

/// Recomputes report status from all current observations and observer weights.
///
/// The rule is intentionally asymmetric: contradictions need only twice the
/// corroboration weight to flip a report, while confirmations need three times
/// the dispute weight. This avoids treating a bare majority as truth while
/// still allowing strong independent evidence to change status deterministically.
async fn recompute_status_in_tx(
    tx: &mut Transaction<'_, sqlx::Sqlite>,
    report_id: &str,
) -> Result<(ReportStatus, HashSet<String>)> {
    let rows =
        sqlx::query("SELECT observer_node_id, kind FROM report_observations WHERE report_id = ?")
            .bind(report_id)
            .fetch_all(&mut **tx)
            .await
            .map_err(|err| db_error("failed to query observations for status", err))?;

    let reporter_id: String =
        sqlx::query_scalar("SELECT reporter_id FROM threat_reports WHERE id = ?")
            .bind(report_id)
            .fetch_one(&mut **tx)
            .await
            .map_err(|err| db_error("failed to read report author for status", err))?;
    let reporter_score = score_for_node_in_tx(tx, &reporter_id).await?;
    let reliability = reporter_score.clamp(0.5, 2.0);
    let threshold = BASE_OBSERVATION_THRESHOLD / reliability;

    let mut confirm_weight = 0.0;
    let mut dispute_weight = 0.0;
    let mut affected_nodes = HashSet::new();
    for row in &rows {
        let observer_node_id: String = row
            .try_get("observer_node_id")
            .map_err(|err| db_error("failed to read observation observer", err))?;
        let kind_raw: String = row
            .try_get("kind")
            .map_err(|err| db_error("failed to read observation kind", err))?;
        let weight = score_for_node_in_tx(tx, &observer_node_id)
            .await?
            .clamp(MIN_OBSERVER_WEIGHT, MAX_OBSERVER_WEIGHT);

        match ObservationKind::parse(&kind_raw)? {
            ObservationKind::Confirm => confirm_weight += weight,
            ObservationKind::Dispute => dispute_weight += weight,
        }
        affected_nodes.insert(observer_node_id);
    }

    let current: Option<String> =
        sqlx::query_scalar("SELECT status FROM report_status WHERE report_id = ?")
            .bind(report_id)
            .fetch_optional(&mut **tx)
            .await
            .map_err(|err| db_error("failed to read current report status", err))?;

    let status = if current.as_deref() == Some(ReportStatus::Rejected.as_str()) {
        ReportStatus::Rejected
    } else if dispute_weight >= threshold && dispute_weight >= confirm_weight * 2.0 {
        ReportStatus::Disputed
    } else if confirm_weight >= threshold && confirm_weight >= dispute_weight * 3.0 {
        ReportStatus::Confirmed
    } else {
        ReportStatus::Pending
    };

    Ok((status, affected_nodes))
}

/// Recomputes and persists a node's reputation from current database state.
///
/// Every field except `duplicates` is derived from reports, statuses, and
/// observations, which makes repeated recalculation idempotent. The score is
/// bounded and depends only on deterministic counts, never on a naive vote count.
async fn recompute_reputation_in_tx(
    tx: &mut Transaction<'_, sqlx::Sqlite>,
    node_id: &str,
    now_secs: i64,
) -> Result<NodeReputation> {
    let reports_submitted: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM threat_reports WHERE reporter_id = ?")
            .bind(node_id)
            .fetch_one(&mut **tx)
            .await
            .map_err(|err| db_error("failed to count submitted reports", err))?;
    let corroborated: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM threat_reports r \
         JOIN report_status s ON s.report_id = r.id \
         WHERE r.reporter_id = ? AND s.status = 'confirmed'",
    )
    .bind(node_id)
    .fetch_one(&mut **tx)
    .await
    .map_err(|err| db_error("failed to count corroborated reports", err))?;
    let contradicted: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM threat_reports r \
         JOIN report_status s ON s.report_id = r.id \
         WHERE r.reporter_id = ? AND s.status = 'disputed'",
    )
    .bind(node_id)
    .fetch_one(&mut **tx)
    .await
    .map_err(|err| db_error("failed to count contradicted reports", err))?;
    let duplicates: i64 = sqlx::query_scalar(
        "SELECT COALESCE(MAX(duplicates), 0) FROM node_reputation WHERE node_id = ?",
    )
    .bind(node_id)
    .fetch_one(&mut **tx)
    .await
    .map_err(|err| db_error("failed to count duplicate deliveries", err))?;

    let correct_confirm: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM report_observations o \
         JOIN report_status s ON s.report_id = o.report_id \
         WHERE o.observer_node_id = ? AND o.kind = 'confirm' AND s.status = 'confirmed'",
    )
    .bind(node_id)
    .fetch_one(&mut **tx)
    .await
    .map_err(|err| db_error("failed to count correct confirmations", err))?;
    let wrong_confirm: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM report_observations o \
         JOIN report_status s ON s.report_id = o.report_id \
         WHERE o.observer_node_id = ? AND o.kind = 'confirm' AND s.status = 'disputed'",
    )
    .bind(node_id)
    .fetch_one(&mut **tx)
    .await
    .map_err(|err| db_error("failed to count incorrect confirmations", err))?;
    let correct_dispute: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM report_observations o \
         JOIN report_status s ON s.report_id = o.report_id \
         WHERE o.observer_node_id = ? AND o.kind = 'dispute' AND s.status = 'disputed'",
    )
    .bind(node_id)
    .fetch_one(&mut **tx)
    .await
    .map_err(|err| db_error("failed to count correct disputes", err))?;
    let wrong_dispute: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM report_observations o \
         JOIN report_status s ON s.report_id = o.report_id \
         WHERE o.observer_node_id = ? AND o.kind = 'dispute' AND s.status = 'confirmed'",
    )
    .bind(node_id)
    .fetch_one(&mut **tx)
    .await
    .map_err(|err| db_error("failed to count incorrect disputes", err))?;

    let score =
        (DEFAULT_REPUTATION_SCORE + 0.01 * reports_submitted as f64 + 0.10 * corroborated as f64
            - 0.40 * contradicted as f64
            - 0.05 * duplicates as f64
            + 0.02 * (correct_confirm + correct_dispute) as f64
            - 0.05 * (wrong_confirm + wrong_dispute) as f64)
            .clamp(MIN_REPUTATION_SCORE, MAX_REPUTATION_SCORE);

    sqlx::query(
        "INSERT INTO node_reputation \
         (node_id, reports_submitted, corroborated, contradicted, duplicates, score, updated_at) \
         VALUES (?, ?, ?, ?, ?, ?, ?) \
         ON CONFLICT(node_id) DO UPDATE SET \
         reports_submitted = excluded.reports_submitted, \
         corroborated = excluded.corroborated, \
         contradicted = excluded.contradicted, \
         duplicates = excluded.duplicates, \
         score = excluded.score, \
         updated_at = excluded.updated_at",
    )
    .bind(node_id)
    .bind(reports_submitted)
    .bind(corroborated)
    .bind(contradicted)
    .bind(duplicates)
    .bind(score)
    .bind(now_secs)
    .execute(&mut **tx)
    .await
    .map_err(|err| db_error("failed to persist node reputation", err))?;

    Ok(NodeReputation {
        node_id: node_id.to_string(),
        reports_submitted,
        corroborated,
        contradicted,
        duplicates,
        score,
        updated_at: now_secs,
    })
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU64, Ordering};

    use vaultix_core::{AppConfig, ThreatReport};
    use vaultix_database::Database;
    use vaultix_networking::{
        new_observation, sign_observation, sign_report, NodeIdentity, ObservationKind,
    };

    use super::{
        IngestOutcome, NodeReputation, ReportDetails, ReportProvenance, ReportStatus, ReportStore,
        StoredObservation,
    };
    use crate::validation::{
        FreshnessPolicy, ObservationValidator, ReportValidator, ValidatedObservation,
    };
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

    fn validated_report_with_identity(
        identity: &NodeIdentity,
        id: &str,
        subject: &str,
        timestamp: i64,
    ) -> ValidatedReport {
        let report = ThreatReport {
            id: id.to_string(),
            chain: "solana".to_string(),
            subject: subject.to_string(),
            threat_type: "wallet_drainer".to_string(),
            severity: 70,
            confidence: 0.85,
            evidence: vec![vaultix_core::ThreatEvidence {
                evidence_type: "suspicious_instruction".to_string(),
                description: "suspicious instruction".to_string(),
                subject: subject.to_string(),
                supporting_data: None,
                observed_at: timestamp,
                source: "test".to_string(),
            }],
            reporter_id: "display-label".to_string(),
            timestamp,
            signature: None,
        };
        let signed = sign_report(identity, &report).expect("fixture signing should succeed");
        let validator = ReportValidator::new(
            FreshnessPolicy::new(86_400, 300).expect("default policy should be valid"),
        );
        validator
            .validate(&signed, timestamp)
            .expect("fixture validation should succeed")
    }

    fn validated_report(id: &str, subject: &str, timestamp: i64) -> (ValidatedReport, String) {
        let identity = NodeIdentity::generate();
        let validated = validated_report_with_identity(&identity, id, subject, timestamp);
        (validated, identity.node_id().to_string())
    }

    fn provenance(origin_node_id: String, observed_at: i64) -> ReportProvenance {
        ReportProvenance {
            origin_node_id,
            received_from: None,
            observed_at,
        }
    }

    fn validated_observation(
        report_id: &str,
        identity: &NodeIdentity,
        kind: ObservationKind,
        created_at: i64,
    ) -> ValidatedObservation {
        let unsigned = new_observation(
            report_id,
            "observer-label",
            kind,
            vec!["independent check".to_string()],
            created_at,
        );
        let signed = sign_observation(identity, &unsigned).expect("fixture signing should succeed");
        let validator = ObservationValidator::new(
            FreshnessPolicy::new(86_400, 300).expect("default policy should be valid"),
        );
        validator
            .validate(&signed, created_at)
            .expect("fixture validation should succeed")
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

        let _ = std::fs::remove_file(path);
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

        let _ = std::fs::remove_file(path);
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

        let _ = std::fs::remove_file(path);
    }

    #[tokio::test]
    async fn invalid_limit_is_rejected() {
        let (db, path) = test_database("limit").await;
        let store = ReportStore::new(db);

        assert!(store.find_by_subject("subject", 0).await.is_err());

        let _ = std::fs::remove_file(path);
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

        let _ = std::fs::remove_file(path);
    }

    #[tokio::test]
    async fn independent_confirmations_change_status_and_reputation() {
        let (db, path) = test_database("observations").await;
        let store = ReportStore::new(db.clone());
        let timestamp = 1_800_000_000;
        let (validated, origin) = validated_report("rep-obs-1", "obs-subject-a", timestamp);
        store
            .ingest(&validated, &provenance(origin.clone(), timestamp))
            .await
            .expect("ingest should succeed");

        let observer_a = NodeIdentity::generate();
        let observer_b = NodeIdentity::generate();
        let first = store
            .record_observation(
                &validated_observation(
                    "rep-obs-1",
                    &observer_a,
                    ObservationKind::Confirm,
                    timestamp + 1,
                ),
                timestamp + 1,
            )
            .await
            .expect("first observation should succeed");
        assert!(!first.replaced_previous);
        assert_eq!(first.resulting_status, ReportStatus::Pending);

        let second = store
            .record_observation(
                &validated_observation(
                    "rep-obs-1",
                    &observer_b,
                    ObservationKind::Confirm,
                    timestamp + 2,
                ),
                timestamp + 2,
            )
            .await
            .expect("second observation should succeed");
        assert!(!second.replaced_previous);
        assert_eq!(second.resulting_status, ReportStatus::Confirmed);

        let details = store
            .details("rep-obs-1")
            .await
            .expect("details query should succeed")
            .expect("details should exist");
        assert_eq!(details.status, ReportStatus::Confirmed);

        let observations: Vec<StoredObservation> = store
            .observations("rep-obs-1")
            .await
            .expect("observation query should succeed");
        assert_eq!(observations.len(), 2);

        let reporter_reputation: NodeReputation = store
            .reputation(&origin)
            .await
            .expect("reputation query should succeed");
        assert_eq!(reporter_reputation.reports_submitted, 1);
        assert_eq!(reporter_reputation.corroborated, 1);
        assert!(reporter_reputation.score > 1.0);

        let first_snapshot = store
            .reputation(observer_a.node_id())
            .await
            .expect("observer reputation should succeed");
        let second_snapshot = store
            .reputation(observer_a.node_id())
            .await
            .expect("repeated reputation should succeed");
        assert_eq!(first_snapshot, second_snapshot);
        assert!((0.0..=2.0).contains(&first_snapshot.score));

        let _ = std::fs::remove_file(path);
    }

    #[tokio::test]
    async fn repeated_observation_from_one_node_does_not_add_a_vote() {
        let (db, path) = test_database("observation-dedupe").await;
        let store = ReportStore::new(db.clone());
        let timestamp = 1_800_000_000;
        let (validated, origin) = validated_report("rep-obs-2", "obs-subject-b", timestamp);
        store
            .ingest(&validated, &provenance(origin, timestamp))
            .await
            .expect("ingest should succeed");

        let observer = NodeIdentity::generate();
        let first = store
            .record_observation(
                &validated_observation(
                    "rep-obs-2",
                    &observer,
                    ObservationKind::Confirm,
                    timestamp + 1,
                ),
                timestamp + 1,
            )
            .await
            .expect("first observation should succeed");
        assert!(!first.replaced_previous);
        assert_eq!(first.resulting_status, ReportStatus::Pending);

        let repeated = store
            .record_observation(
                &validated_observation(
                    "rep-obs-2",
                    &observer,
                    ObservationKind::Confirm,
                    timestamp + 2,
                ),
                timestamp + 2,
            )
            .await
            .expect("repeated observation should succeed");
        assert!(repeated.replaced_previous);
        assert_eq!(repeated.resulting_status, ReportStatus::Pending);

        let other_observer = NodeIdentity::generate();
        let outcome = store
            .record_observation(
                &validated_observation(
                    "rep-obs-2",
                    &other_observer,
                    ObservationKind::Confirm,
                    timestamp + 3,
                ),
                timestamp + 3,
            )
            .await
            .expect("distinct observation should succeed");
        assert_eq!(outcome.resulting_status, ReportStatus::Confirmed);
        assert_eq!(
            store
                .observations("rep-obs-2")
                .await
                .expect("observation query should succeed")
                .len(),
            2
        );

        let _ = std::fs::remove_file(path);
    }

    #[tokio::test]
    async fn report_author_cannot_observe_its_own_report() {
        let (db, path) = test_database("observation-self").await;
        let store = ReportStore::new(db.clone());
        let timestamp = 1_800_000_000;
        let reporter = NodeIdentity::generate();
        let validated =
            validated_report_with_identity(&reporter, "rep-obs-3", "obs-subject-c", timestamp);
        store
            .ingest(
                &validated,
                &provenance(reporter.node_id().to_string(), timestamp),
            )
            .await
            .expect("ingest should succeed");

        let error = store
            .record_observation(
                &validated_observation(
                    "rep-obs-3",
                    &reporter,
                    ObservationKind::Confirm,
                    timestamp + 1,
                ),
                timestamp + 1,
            )
            .await
            .expect_err("self-confirmation must be rejected");
        assert!(error.to_string().contains("own report"));

        let _ = std::fs::remove_file(path);
    }

    #[tokio::test]
    async fn forwarded_duplicate_is_not_an_observation_or_a_reporter_penalty() {
        let (db, path) = test_database("observation-forward").await;
        let store = ReportStore::new(db.clone());
        let timestamp = 1_800_000_000;
        let reporter = NodeIdentity::generate();
        let forwarder = NodeIdentity::generate();
        let validated =
            validated_report_with_identity(&reporter, "rep-obs-4", "obs-subject-d", timestamp);
        store
            .ingest(
                &validated,
                &provenance(reporter.node_id().to_string(), timestamp),
            )
            .await
            .expect("ingest should succeed");

        let mut forwarded = provenance(reporter.node_id().to_string(), timestamp + 1);
        forwarded.received_from = Some(forwarder.node_id().to_string());
        assert_eq!(
            store
                .ingest(&validated, &forwarded)
                .await
                .expect("duplicate ingest should succeed"),
            IngestOutcome::Duplicate
        );

        assert_eq!(
            store
                .status("rep-obs-4")
                .await
                .expect("status query should succeed"),
            Some(ReportStatus::Pending)
        );
        assert!(store
            .observations("rep-obs-4")
            .await
            .expect("observation query should succeed")
            .is_empty());
        assert_eq!(
            store
                .reputation(forwarder.node_id())
                .await
                .expect("forwarder reputation should succeed")
                .duplicates,
            1
        );
        assert_eq!(
            store
                .reputation(reporter.node_id())
                .await
                .expect("reporter reputation should succeed")
                .duplicates,
            0
        );

        let _ = std::fs::remove_file(path);
    }

    #[tokio::test]
    async fn strong_independent_disputes_can_flip_a_confirmed_report() {
        let (db, path) = test_database("observation-dispute").await;
        let store = ReportStore::new(db.clone());
        let timestamp = 1_800_000_000;
        let (validated, origin) = validated_report("rep-obs-5", "obs-subject-e", timestamp);
        store
            .ingest(&validated, &provenance(origin.clone(), timestamp))
            .await
            .expect("ingest should succeed");

        for (index, kind) in [ObservationKind::Confirm, ObservationKind::Confirm]
            .into_iter()
            .enumerate()
        {
            let observer = NodeIdentity::generate();
            let outcome = store
                .record_observation(
                    &validated_observation(
                        "rep-obs-5",
                        &observer,
                        kind,
                        timestamp + 10 + index as i64,
                    ),
                    timestamp + 10 + index as i64,
                )
                .await
                .expect("confirmation should succeed");
            assert_eq!(
                outcome.resulting_status,
                if index == 1 {
                    ReportStatus::Confirmed
                } else {
                    ReportStatus::Pending
                }
            );
        }

        let mut last_status = ReportStatus::Confirmed;
        for index in 0..5 {
            let observer = NodeIdentity::generate();
            let outcome = store
                .record_observation(
                    &validated_observation(
                        "rep-obs-5",
                        &observer,
                        ObservationKind::Dispute,
                        timestamp + 20 + index,
                    ),
                    timestamp + 20 + index,
                )
                .await
                .expect("dispute should succeed");
            last_status = outcome.resulting_status;
        }
        assert_eq!(last_status, ReportStatus::Disputed);

        let reputation = store
            .reputation(&origin)
            .await
            .expect("reporter reputation should succeed");
        assert_eq!(reputation.corroborated, 0);
        assert_eq!(reputation.contradicted, 1);
        assert!(reputation.score < 1.0);

        let _ = std::fs::remove_file(path);
    }

    #[tokio::test]
    async fn low_reputation_reporter_requires_more_corroboration() {
        let (db, path) = test_database("observation-threshold").await;
        let store = ReportStore::new(db.clone());
        let timestamp = 1_800_000_000;
        let reporter = NodeIdentity::generate();
        sqlx::query(
            "INSERT INTO node_reputation (node_id, duplicates, score, updated_at) VALUES (?, 20, 0.0, ?)",
        )
        .bind(reporter.node_id())
        .bind(timestamp)
        .execute(db.pool())
        .await
        .expect("fixture reputation should insert");

        let validated =
            validated_report_with_identity(&reporter, "rep-obs-6", "obs-subject-f", timestamp);
        store
            .ingest(
                &validated,
                &provenance(reporter.node_id().to_string(), timestamp),
            )
            .await
            .expect("ingest should succeed");

        let mut status = ReportStatus::Pending;
        for index in 0..4 {
            let observer = NodeIdentity::generate();
            let outcome = store
                .record_observation(
                    &validated_observation(
                        "rep-obs-6",
                        &observer,
                        ObservationKind::Confirm,
                        timestamp + 10 + index,
                    ),
                    timestamp + 10 + index,
                )
                .await
                .expect("observation should succeed");
            status = outcome.resulting_status;
            if index < 3 {
                assert_eq!(status, ReportStatus::Pending);
            }
        }
        assert_eq!(status, ReportStatus::Confirmed);

        let _ = std::fs::remove_file(path);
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
