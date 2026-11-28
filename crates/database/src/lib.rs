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

/// Placeholder module for future database repositories (e.g., `ThreatReportRepository`).
pub mod repositories {
    use vaultix_core::{Result, ThreatReport};

    /// Interface for persisting and querying [`ThreatReport`] records.
    ///
    /// Concrete SQLx implementations will be added once API/intelligence workflows
    /// are finalized by both developers.
    #[allow(async_fn_in_trait)]
    pub trait ThreatReportRepository {
        /// Stores a validated threat report in the database.
        async fn insert(&self, report: &ThreatReport) -> Result<()>;

        /// Retrieves a threat report by its unique ID, if present.
        async fn find_by_id(&self, id: &str) -> Result<Option<ThreatReport>>;
    }
}

#[cfg(test)]
mod tests {
    use super::Database;

    // Verifies that an in-memory SQLite database initializes, runs migrations, and responds to ping.
    #[tokio::test]
    async fn initializes_in_memory_database_and_runs_migrations() {
        let db = Database::initialize("sqlite::memory:")
            .await
            .expect("in-memory sqlite initialization should succeed in test");

        assert!(db.ping().await.is_ok());
    }
}
