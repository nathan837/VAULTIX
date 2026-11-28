-- Initial schema for storing Vaultix threat intelligence reports.
-- `evidence_json` stores a JSON-encoded array of structured `ThreatEvidence` objects
-- (`evidence_type`, `description`, `subject`, `supporting_data`, `observed_at`, `source`)
-- while keeping the relational schema normalized for subject and threat_type lookups.

CREATE TABLE IF NOT EXISTS threat_reports (
    id TEXT PRIMARY KEY NOT NULL,
    chain TEXT NOT NULL,
    subject TEXT NOT NULL,
    threat_type TEXT NOT NULL,
    severity INTEGER NOT NULL CHECK (severity >= 0 AND severity <= 100),
    confidence REAL NOT NULL CHECK (confidence >= 0.0 AND confidence <= 1.0),
    evidence_json TEXT NOT NULL,
    reporter_id TEXT NOT NULL,
    timestamp INTEGER NOT NULL,
    signature TEXT,
    created_at INTEGER NOT NULL DEFAULT (unixepoch())
);

CREATE INDEX IF NOT EXISTS idx_threat_reports_subject
    ON threat_reports (subject);

CREATE INDEX IF NOT EXISTS idx_threat_reports_threat_type
    ON threat_reports (threat_type);

CREATE INDEX IF NOT EXISTS idx_threat_reports_timestamp
    ON threat_reports (timestamp DESC);
