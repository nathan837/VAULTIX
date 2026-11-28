//! Database connection management, migrations, and repository interfaces for Vaultix.
//!
//! This crate owns SQLite persistence via SQLx. Future repositories (e.g., for
//! threat reports and node reputation) should be added as submodules here.

use sqlx::sqlite::SqlitePoolOptions;
use sqlx::SqlitePool;
use tracing::info;
use vaultix_core::{Result, VaultixError};

/// Maximum number of concurrent SQLite connections in the default pool.
const DEFAULT_MAX_CONNECTIONS: u32 = 5;

/// Wrapper around the SQLx SQLite connection pool.
#[derive(Debug, Clone)]
pub struct Database {
    pool: SqlitePool,
}

impl Database {
    /// Connects to SQLite using `database_url` and runs embedded migrations.
    pub async fn initialize(database_url: &str) -> Result<Self> {
        let db = Self::connect(database_url).await?;
        db.run_migrations().await?;
        Ok(db)
    }

    /// Establishes a SQLite connection pool without running migrations.
    pub async fn connect(database_url: &str) -> Result<Self> {
        let pool = SqlitePoolOptions::new()
            .max_connections(DEFAULT_MAX_CONNECTIONS)
            .connect(database_url)
            .await
            .map_err(|err| VaultixError::Database(format!("failed to connect to sqlite: {err}")))?;

        info!("connected to SQLite database");
        Ok(Self { pool })
    }

    /// Executes all pending SQLx migrations from the workspace `migrations/` directory.
    pub async fn run_migrations(&self) -> Result<()> {
        sqlx::migrate!("../../migrations")
            .run(&self.pool)
            .await
            .map_err(|err| VaultixError::Database(format!("migration failed: {err}")))?;

        info!("database migrations applied successfully");
        Ok(())
    }

    /// Performs a lightweight `SELECT 1` query to verify database connectivity.
    pub async fn ping(&self) -> Result<()> {
        sqlx::query("SELECT 1")
            .execute(&self.pool)
            .await
            .map_err(|err| VaultixError::Database(format!("database ping failed: {err}")))?;
        Ok(())
    }

    /// Returns a reference to the underlying [`SqlitePool`] for repository queries.
    pub fn pool(&self) -> &SqlitePool {
        &self.pool
    }
}

/// Concrete SQLite repository implementations backed by SQLx.
pub mod repositories {
    use sqlx::{Row, SqlitePool};
    use vaultix_core::{Result, ThreatEvidence, ThreatReport, VaultixError};

    /// Interface for persisting and querying [`ThreatReport`] records.
    #[allow(async_fn_in_trait)]
    pub trait ThreatReportRepository {
        /// Stores a validated threat report in the database (idempotent on duplicate ID).
        async fn insert(&self, report: &ThreatReport) -> Result<()>;

        /// Retrieves a threat report by its unique ID, if present.
        async fn find_by_id(&self, id: &str) -> Result<Option<ThreatReport>>;

        /// Retrieves all threat reports associated with a given subject address/signature.
        async fn find_by_subject(&self, subject: &str) -> Result<Vec<ThreatReport>>;

        /// Retrieves all threat reports matching a given `threat_type`.
        async fn find_by_threat_type(&self, threat_type: &str) -> Result<Vec<ThreatReport>>;
    }

    /// SQLite-backed implementation of [`ThreatReportRepository`].
    #[derive(Debug, Clone)]
    pub struct SqliteThreatReportRepository {
        pool: SqlitePool,
    }

    impl SqliteThreatReportRepository {
        /// Creates a new [`SqliteThreatReportRepository`] using the provided [`SqlitePool`].
        pub fn new(pool: SqlitePool) -> Self {
            Self { pool }
        }
    }

    impl ThreatReportRepository for SqliteThreatReportRepository {
        /// Validates and inserts a [`ThreatReport`] into `threat_reports` (ignoring duplicate IDs).
        async fn insert(&self, report: &ThreatReport) -> Result<()> {
            report.validate()?;
            let evidence_json = serde_json::to_string(&report.evidence)?;

            sqlx::query(
                r#"
                INSERT OR IGNORE INTO threat_reports
                    (id, chain, subject, threat_type, severity, confidence, evidence_json, reporter_id, timestamp, signature)
                VALUES
                    (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)
                "#,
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
            .execute(&self.pool)
            .await
            .map_err(|err| VaultixError::Database(format!("failed to insert threat report: {err}")))?;

            Ok(())
        }

        /// Queries a single [`ThreatReport`] by primary key `id`.
        async fn find_by_id(&self, id: &str) -> Result<Option<ThreatReport>> {
            let row = sqlx::query(
                r#"
                SELECT id, chain, subject, threat_type, severity, confidence, evidence_json, reporter_id, timestamp, signature
                FROM threat_reports
                WHERE id = ?1
                "#,
            )
            .bind(id)
            .fetch_optional(&self.pool)
            .await
            .map_err(|err| VaultixError::Database(format!("failed to query threat report by id: {err}")))?;

            row.as_ref().map(row_to_threat_report).transpose()
        }

        /// Queries all [`ThreatReport`]s for `subject`, ordered newest-first.
        async fn find_by_subject(&self, subject: &str) -> Result<Vec<ThreatReport>> {
            let rows = sqlx::query(
                r#"
                SELECT id, chain, subject, threat_type, severity, confidence, evidence_json, reporter_id, timestamp, signature
                FROM threat_reports
                WHERE subject = ?1
                ORDER BY timestamp DESC
                "#,
            )
            .bind(subject)
            .fetch_all(&self.pool)
            .await
            .map_err(|err| VaultixError::Database(format!("failed to query threat reports by subject: {err}")))?;

            rows.iter().map(row_to_threat_report).collect()
        }

        /// Queries all [`ThreatReport`]s for `threat_type`, ordered newest-first.
        async fn find_by_threat_type(&self, threat_type: &str) -> Result<Vec<ThreatReport>> {
            let rows = sqlx::query(
                r#"
                SELECT id, chain, subject, threat_type, severity, confidence, evidence_json, reporter_id, timestamp, signature
                FROM threat_reports
                WHERE threat_type = ?1
                ORDER BY timestamp DESC
                "#,
            )
            .bind(threat_type)
            .fetch_all(&self.pool)
            .await
            .map_err(|err| VaultixError::Database(format!("failed to query threat reports by threat_type: {err}")))?;

            rows.iter().map(row_to_threat_report).collect()
        }
    }

    /// Maps a SQLx SQLite row into a validated [`ThreatReport`].
    fn row_to_threat_report(row: &sqlx::sqlite::SqliteRow) -> Result<ThreatReport> {
        let severity_raw: i64 = row
            .try_get("severity")
            .map_err(|err| VaultixError::Database(format!("invalid severity column: {err}")))?;
        let severity = u8::try_from(severity_raw).map_err(|_| {
            VaultixError::Database(format!("severity {severity_raw} out of u8 range"))
        })?;

        let evidence_json: String = row.try_get("evidence_json").map_err(|err| {
            VaultixError::Database(format!("invalid evidence_json column: {err}"))
        })?;
        let evidence: Vec<ThreatEvidence> = serde_json::from_str(&evidence_json)?;

        Ok(ThreatReport {
            id: row
                .try_get("id")
                .map_err(|err| VaultixError::Database(err.to_string()))?,
            chain: row
                .try_get("chain")
                .map_err(|err| VaultixError::Database(err.to_string()))?,
            subject: row
                .try_get("subject")
                .map_err(|err| VaultixError::Database(err.to_string()))?,
            threat_type: row
                .try_get("threat_type")
                .map_err(|err| VaultixError::Database(err.to_string()))?,
            severity,
            confidence: row
                .try_get("confidence")
                .map_err(|err| VaultixError::Database(err.to_string()))?,
            evidence,
            reporter_id: row
                .try_get("reporter_id")
                .map_err(|err| VaultixError::Database(err.to_string()))?,
            timestamp: row
                .try_get("timestamp")
                .map_err(|err| VaultixError::Database(err.to_string()))?,
            signature: row
                .try_get("signature")
                .map_err(|err| VaultixError::Database(err.to_string()))?,
        })
    }
}

#[cfg(test)]
mod tests {
    use vaultix_core::{ThreatEvidence, ThreatReport};

    use super::repositories::{SqliteThreatReportRepository, ThreatReportRepository};
    use super::Database;

    // Verifies that an in-memory SQLite database initializes, runs migrations, and responds to ping.
    #[tokio::test]
    async fn initializes_in_memory_database_and_runs_migrations() {
        let db = Database::initialize("sqlite::memory:")
            .await
            .expect("in-memory sqlite initialization should succeed in test");

        assert!(db.ping().await.is_ok());
    }

    // Verifies insert (including duplicate idempotency) and queries by id, subject, and threat_type.
    #[tokio::test]
    async fn threat_report_repository_round_trips_records() {
        let db = Database::initialize("sqlite::memory:")
            .await
            .expect("in-memory sqlite initialization should succeed");
        let repo = SqliteThreatReportRepository::new(db.pool().clone());

        let report = ThreatReport {
            id: "rep-db-001".to_string(),
            chain: "solana".to_string(),
            subject: "WalletDb111".to_string(),
            threat_type: "wallet_drainer".to_string(),
            severity: 85,
            confidence: 0.90,
            evidence: vec![ThreatEvidence {
                evidence_type: "known_malicious_address".to_string(),
                description: "Matched curated list".to_string(),
                subject: "WalletDb111".to_string(),
                supporting_data: None,
                observed_at: 1_700_000_000,
                source: "local-test".to_string(),
            }],
            reporter_id: "node-1".to_string(),
            timestamp: 1_700_000_000,
            signature: None,
        };

        repo.insert(&report).await.expect("insert should succeed");
        // Duplicate insert should be ignored cleanly.
        repo.insert(&report)
            .await
            .expect("duplicate insert should be idempotent");

        let by_id = repo
            .find_by_id("rep-db-001")
            .await
            .expect("find_by_id should succeed")
            .expect("record should exist");
        assert_eq!(by_id, report);

        let by_subject = repo
            .find_by_subject("WalletDb111")
            .await
            .expect("find_by_subject should succeed");
        assert_eq!(by_subject.len(), 1);

        let by_type = repo
            .find_by_threat_type("wallet_drainer")
            .await
            .expect("find_by_threat_type should succeed");
        assert_eq!(by_type.len(), 1);
    }
}
