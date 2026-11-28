# Vaultix Networking / Signing Protocol v1

This document defines the MVP contract implemented by `vaultix-networking`.
It intentionally avoids changing the shared `ThreatReport` struct.

## 1. Node identity

- Cryptographic identity: an Ed25519 key pair generated with the OS CSPRNG.
- Node ID: `ed25519:<lowercase-hex-32-byte-public-key>`.
- `ThreatReport.reporter_id` **must** equal the signing node's derived node ID.
- `VAULTIX_NODE_ID` may be used as a human-readable display label, but it must
  never override or substitute for the cryptographic identity.
- Node identity is separate from any Solana wallet.

### Key storage

- Private seeds are stored outside the repository, in a local key file.
- On Unix, key files are created with mode `0600`; existing files with group or
  world access are rejected.
- Private key bytes are never logged and are redacted from `Debug` output.
- Keys are **not encrypted at rest**. Filesystem permissions are the only
  protection in MVP.
- Key rotation, revocation, and hardware-backed storage are out of scope.

Local key paths and files are ignored via `.gitignore` (`keys/`, `.vaultix/`,
`vaultix-node.key`, `*.key`).

## 2. Signature wire format

`ThreatReport.signature` uses:

```text
<version-tag>:<128 lowercase hex chars>
```

For schema version 1 the tag is `v1`. The hex decodes to a raw 64-byte Ed25519
signature. Envelopes without a version tag, with an unknown tag, with uppercase
or non-hex characters, or with the wrong byte length are rejected.

## 3. Canonical signed bytes (schema version 1)

Signature input is:

```text
b"vaultix-threat-report-v1\0" || compact_json(signed_payload_v1)
```

`compact_json` is Serde JSON with no whitespace, serialized from an explicit
struct whose field order is fixed:

| Order | Field | Encoding |
| --- | --- | --- |
| 1 | `schema_version` | u16 (`1`) |
| 2 | `id` | UTF-8 string |
| 3 | `chain` | UTF-8 string |
| 4 | `subject` | UTF-8 string |
| 5 | `threat_type` | UTF-8 string |
| 6 | `severity` | u8 |
| 7 | `confidence` | f64, serde_json shortest round-trip representation |
| 8 | `evidence` | JSON array of strings, original order preserved |
| 9 | `reporter_id` | UTF-8 string (node ID) |
| 10 | `timestamp` | i64 Unix seconds |

`signature` is excluded. Future fields added to `ThreatReport` are not signed
until a new schema version is defined. Each schema version uses its own domain
separator and explicit field list.

## 4. Verification rules

A report is accepted by `verify_report_signature` only if:

1. Core structural validation passes.
2. A signature envelope is present and well formed.
3. The version is supported (currently only `v1`).
4. `reporter_id` parses as `ed25519:<32-byte public key>`.
5. Ed25519 verification succeeds over the canonical bytes with that key.

`verify_report_signature_for` additionally requires `reporter_id` to equal an
expected peer node ID.

A valid signature proves **authorship of these exact bytes**, not truthfulness,
freshness, uniqueness, or independence.

## 5. Replay protection (MVP policy)

Signature verification alone does not prevent replay. The intelligence layer
must enforce the following before storing a report:

- Reject `timestamp > now + clock_skew`.
- Reject `timestamp < now - max_age`.
- Reject any report whose `id` has already been seen (deduplication).

MVP defaults, exposed through shared configuration:

| Setting | Default | Meaning |
| --- | --- | --- |
| `VAULTIX_REPORT_MAX_AGE_SECS` | `86400` | Maximum accepted report age (24 hours) |
| `VAULTIX_REPORT_MAX_SKEW_SECS` | `300` | Allowed future clock skew (5 minutes) |

Nonce and explicit `expires_at` fields are deferred to a later protocol version
because they require a coordinated change to the shared `ThreatReport` model.

## 6. Peer communication (MVP)

Peers are manually configured via `VAULTIX_PEERS`, a comma-separated list of
`<node_id>=<http(s)://host:port>` entries.

### Submission endpoint

`POST /api/v1/peers/reports`

Request body:

```json
{
  "sender_node_id": "ed25519:<hex public key>",
  "report": { "...signed ThreatReport...": "..." }
}
```

Response body:

```json
{
  "report_id": "rep-001",
  "outcome": "accepted"
}
```

`outcome` is `accepted` or `duplicate`. The receiving node must:

1. Confirm `sender_node_id` is a configured peer.
2. Confirm `sender_node_id == report.reporter_id` (no forwarding in MVP).
3. Verify the report signature with `verify_report_signature_for`.
4. Run intelligence validation and deduplication before storage.

Transient failures (network errors, HTTP 429, HTTP 5xx) are retried up to three
times with exponential backoff starting at 100ms. The HTTP client timeout is
10 seconds. Other 4xx responses are surfaced immediately.

Limitations: no peer discovery, no relay/forwarding, no transport encryption
beyond optional HTTPS, and no distinct sender signature for forwarded reports.

## 7. Independent observations

Confirmations and disputes are signed by the observing node, not merely copied
along with a report. Canonical bytes are:

```text
b"vaultix-observation-v1\0" || compact_json({
  schema_version: 1,
  report_id, observer_node_id, kind, evidence, created_at
})
```

`kind` is `confirm` or `dispute`; `signature` is excluded and uses the same
`v1:<hex>` envelope as report signatures. The observer node ID is forced to the
signing identity and must match the key that verifies the signature.

Observations are keyed by `(report_id, observer_node_id)` so repeated delivery
or forwarding cannot create additional independent votes. The report author is
never eligible to observe its own report.

### Observation submission endpoint

`POST /api/v1/peers/observations`

```json
{
  "sender_node_id": "ed25519:<hex public key>",
  "observation": {
    "report_id": "rep-001",
    "observer_node_id": "ed25519:<hex public key>",
    "kind": "confirm",
    "evidence": ["independent recheck"],
    "created_at": 1800000001,
    "signature": "v1:<128 hex chars>"
  }
}
```

The receiver requires `sender_node_id` to be a configured peer and equal to
`observation.observer_node_id`, verifies the observation signature, and checks
the same freshness window used for reports. The response is:

```json
{
  "report_id": "rep-001",
  "observer_node_id": "ed25519:<hex public key>",
  "kind": "confirm",
  "status": "confirmed",
  "replaced_previous": false
}
```

### Status and reputation policy

Each observation is weighted by the observer's last persisted reputation score,
clamped to `[0.25, 4.0]`. The corroboration threshold is
`2.0 / clamp(reporter_score, 0.5, 2.0)`. A report becomes:

- `disputed` when dispute weight meets the threshold and is at least twice the
  confirm weight;
- `confirmed` when confirm weight meets the threshold and is at least three
  times the dispute weight;
- `pending` otherwise.

`rejected` is terminal. Reputation scores are bounded to `[0.0, 2.0]` and are
recomputed from reports, derived observation correctness, and recorded duplicate
deliveries. This is deterministic but deliberately not a naive majority vote.
