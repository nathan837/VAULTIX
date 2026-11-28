-- Intelligence-layer state: provenance, status, independent observations, and
-- node reputation. Threat report payloads remain in the existing
-- threat_reports table; its primary key is the deduplication boundary.

CREATE TABLE IF NOT EXISTS report_provenance (
    report_id       TEXT PRIMARY KEY NOT NULL,
    origin_node_id  TEXT NOT NULL,
    received_from   TEXT,
    signature_valid INTEGER NOT NULL CHECK (signature_valid IN (0, 1)),
    first_seen_at   INTEGER NOT NULL,
    last_seen_at    INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS report_status (
    report_id  TEXT PRIMARY KEY NOT NULL,
    status     TEXT NOT NULL CHECK (status IN ('pending','confirmed','disputed','rejected')),
    updated_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS report_observations (
    id               INTEGER PRIMARY KEY AUTOINCREMENT,
    report_id        TEXT NOT NULL,
    observer_node_id TEXT NOT NULL,
    kind             TEXT NOT NULL CHECK (kind IN ('confirm','dispute')),
    evidence_json    TEXT NOT NULL DEFAULT '[]',
    created_at       INTEGER NOT NULL,
    UNIQUE (report_id, observer_node_id)
);

CREATE TABLE IF NOT EXISTS node_reputation (
    node_id           TEXT PRIMARY KEY NOT NULL,
    reports_submitted INTEGER NOT NULL DEFAULT 0,
    corroborated      INTEGER NOT NULL DEFAULT 0,
    contradicted      INTEGER NOT NULL DEFAULT 0,
    duplicates        INTEGER NOT NULL DEFAULT 0,
    score             REAL NOT NULL DEFAULT 1.0,
    updated_at        INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_report_observations_report
    ON report_observations (report_id);

CREATE INDEX IF NOT EXISTS idx_report_observations_observer
    ON report_observations (observer_node_id);
