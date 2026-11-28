# Vaultix — Project Context & Architecture

## 1. What Vaultix Does

Vaultix is a decentralized Web3 fraud intelligence and transaction protection platform (initially targeting **Solana**). Its core capabilities are:

- Monitoring Solana blockchain activity via RPC and WebSocket streams.
- Analyzing transactions to identify suspicious behavior.
- Detecting malicious wallets, programs, and token interactions.
- Generating structured threat intelligence reports.
- Cryptographically authenticating threat reports.
- Exchanging threat intelligence across independent Vaultix nodes.
- Verifying reports against independent on-chain observations.
- Calculating node reputation based on report accuracy.

## 2. Technology Stack

| Component | Technology |
|---|---|
| Language | Rust (stable, Edition 2021) |
| Workspace | Cargo Workspace |
| API Framework | Axum (`0.7`) |
| Async Runtime | Tokio (`1.x`) |
| Blockchain Integration | Solana RPC (planned in `vaultix-blockchain`) |
| Serialization | Serde / `serde_json` |
| Database | SQLite |
| Database Access | SQLx (`0.8`, async runtime + migrations) |
| Cryptography | `ed25519-dalek` (`2.x`, reserved for `intelligence` / `networking`) |
| Logging | `tracing` + `tracing-subscriber` |
| Configuration | Environment variables (`AppConfig`) |
| Testing | Rust built-in test framework (`cargo test`) |

## 3. Architecture & Crate Responsibilities

The repository is structured as a Cargo workspace with strict dependency boundaries to prevent circular dependencies and enable parallel development:

| Crate | Package Name | Responsibility |
|---|---|---|
| `crates/core` | `vaultix-core` | Shared domain models, central `VaultixError`, and `AppConfig` |
| `crates/blockchain` | `vaultix-blockchain` | Solana RPC/WS integration and transaction decoding into `TransactionData` |
| `crates/detection` | `vaultix-detection` | Fraud detection heuristics and `RiskAssessment` scoring |
| `crates/intelligence` | `vaultix-intelligence` | `ThreatReport` creation, cryptographic signing/verification, and node reputation |
| `crates/networking` | `vaultix-networking` | Node identity management and peer-to-peer threat intelligence exchange |
| `crates/database` | `vaultix-database` | SQLite connection pooling, SQLx migrations, and repository implementations |
| `crates/api` | `vaultix-api` | Axum HTTP server, shared `AppState`, route handlers, and application startup |

Dependency flow:
- `vaultix-core` has **no** internal workspace dependencies.
- `blockchain`, `detection`, `intelligence`, `networking`, and `database` depend on `vaultix-core`.
- `vaultix-api` wires together `vaultix-core` and `vaultix-database` (and will wire domain crates as features are implemented).

## 4. Developer Ownership

- **Developer 1:** `crates/blockchain`, `crates/detection`
- **Developer 2:** `crates/intelligence`, `crates/networking`
- **Shared (Coordinate Changes):** `crates/core`, `crates/database`, `crates/api`, `migrations/`

## 5. Shared Data Models (`crates/core`)

- **`ThreatEvidence`**: Structured evidence item (`evidence_type`, `description`, `subject`, `supporting_data: Option<serde_json::Value>`, `observed_at`, `source`).
- **`ThreatReport`**: Shared threat intelligence payload (`id`, `chain`, `subject`, `threat_type`, `severity` `0..=100`, `confidence` `0.0..=1.0`, `evidence: Vec<ThreatEvidence>`, `reporter_id`, `timestamp`, `signature`).
  - *Note:* Canonical serialization, schema versioning, expiration, and replay protection must be designed before production use. Protocol v1 is documented in `crates/networking/PROTOCOL.md`; `reporter_id` must be `ed25519:<hex public key>` and match the signing key.
- **Report validation policy:** `vaultix-intelligence` verifies signatures via `vaultix-networking` and enforces configurable freshness before storage. Defaults are `VAULTIX_REPORT_MAX_AGE_SECS=86400` and `VAULTIX_REPORT_MAX_SKEW_SECS=300`. Report-ID deduplication is added with persistence.
- **`TransactionData`**: Normalized Solana transaction (`signature`, `slot`, `success`, `account_addresses`, `program_ids`, `timestamp: Option<i64>`).
- **`DetectionResult`**: Individual finding from the detection engine (`detection_id`, `threat_category`, `severity`, `confidence`, `description`, `evidence: Vec<ThreatEvidence>`, `subject`, `detected_at`).
- **`RiskAssessment`**: Aggregated subject risk (`subject`, `risk_score` `0..=100`, `risk_level: RiskLevel`, `reasons`, `assessed_at`). `RiskLevel::try_from_score` maps `0–24: Low`, `25–49: Moderate`, `50–74: High`, `75–100: Critical` and rejects scores above `100`.

## 6. Coding Conventions

1. Keep modules independent; avoid circular dependencies.
2. Prefer explicit, strongly typed structs/enums over untyped JSON.
3. Use `async` functions for all I/O.
4. Return `vaultix_core::Result<T>` (`VaultixError`) for recoverable errors; never use `unwrap()` or `expect()` in application code.
5. Never expose internal errors, SQL details, or secrets in HTTP responses (use `VaultixError::public_message()` / `ApiError`).
6. Document all public types and add a descriptive comment above every function.
7. Write unit tests for validation and core business logic.
8. Do not implement ML, deploy Solana programs, or build frontend code in this backend workspace.

## 7. Running the Application

```bash
# Copy environment template
cp .env.example .env

# Start the API server (runs SQLite migrations automatically on startup)
cargo run -p vaultix-api
```

Default endpoint: `http://127.0.0.1:8080/health`. Domain endpoints are documented in `crates/api/API.md` and mounted at `/api/v1`.

## 8. Running Tests

```bash
# Format check
cargo fmt --all -- --check

# Compile check across all crates
cargo check --workspace

# Run all unit and integration tests
cargo test --workspace
```

## 9. Git Branching & Integration Rules

- Protect `main`; all work happens on short-lived feature branches (`feat/<crate>-<topic>`, `fix/<crate>-<topic>`).
- Changes to shared crates (`core`, `database`, `api`, `migrations/`) require review from **both** developers before merging.
- Every PR must pass `cargo fmt --all -- --check`, `cargo check --workspace`, and `cargo test --workspace`.
- Never commit `.env`, private keys, or local `.db` files.
