# Vaultix HTTP API v1

All domain endpoints are mounted under `/api/v1`. `/health` remains unprefixed
for liveness checks.

## `POST /api/v1/assess/simulate`

Simulates an unsigned Base64 Solana transaction without submitting it. The
response keeps the original `simulation` and `warnings` fields and adds an
advisory decision. Existing clients are unaffected by the added fields.

Request:

```json
{
  "encoded_transaction": "AQAAAAAAAA=="
}
```

Response:

```json
{
  "simulation": {
    "err": null,
    "logs": ["Program log: Instruction: Approve"],
    "unitsConsumed": 300
  },
  "warnings": [
    "Simulation invokes Approve/ApproveChecked: verify token delegation target and amount"
  ],
  "decision": "warn",
  "risk_score": 65,
  "blocked": false,
  "reasons": [
    "Simulation invokes Approve/ApproveChecked: verify token delegation target and amount"
  ]
}
```

`decision` is `allow`, `warn`, or `block`. The score is a deterministic heuristic
in `0..=100`: `0–39` allows, `40–74` warns, and `75–100` blocks. An execution
error always scores `100`. `blocked` is `true` only for `block`.

This decision is **advisory**. A wallet or signing client must call this endpoint
before signing and refuse to sign when `decision` is `block`. The API itself does
not stop a transaction from being broadcast.

## `POST /api/v1/reports`

Submits an unsigned `ThreatReport` from the local detection engine. The node
overwrites `reporter_id` with its derived Ed25519 node ID, signs the canonical
payload, validates freshness, stores the report, and broadcasts it to configured
peers.

Request: a bare signed-shape `ThreatReport` JSON object with `signature: null`.

Response:

```json
{
  "report_id": "rep-001",
  "outcome": "stored",
  "peers_notified": 1
}
```

`outcome` is `stored` or `duplicate`. Peer delivery failures are logged and do
not fail the local submission.

## `POST /api/v1/peers/reports`

Peer-to-peer submission endpoint. See `crates/networking/PROTOCOL.md` for the
request and response schemas and authentication rules.

## `GET /api/v1/reports/{id}`

Returns the stored report with status and provenance. Returns `404` if unknown:

```json
{
  "report": { "...ThreatReport...": "..." },
  "status": "pending",
  "origin_node_id": "ed25519:<hex>",
  "received_from": null,
  "signature_valid": true,
  "first_seen_at": 1800000000,
  "last_seen_at": 1800000000
}
```

## `POST /api/v1/reports/{id}/confirm` and `/dispute`

Records an independent observation signed by this node. The observer node ID is
forced to the caller's cryptographic identity, so a node cannot corroborate its
own report by claiming another observer.

Request (both fields optional; `{}` is valid and uses the server clock):

```json
{
  "evidence": ["independent recheck"],
  "created_at": 1800000001
}
```

Response:

```json
{
  "report_id": "rep-001",
  "observer_node_id": "ed25519:<hex>",
  "kind": "confirm",
  "status": "pending",
  "replaced_previous": false
}
```

The signed observation is stored locally and broadcast to configured peers;
peer delivery failures are logged and do not fail the local request. Duplicate
observations from the same observer replace the previous record instead of
adding a second vote. A report author receives `400` when trying to observe its
own report.

## `POST /api/v1/peers/observations`

Peer-to-peer observation endpoint. See `crates/networking/PROTOCOL.md` for the
signed envelope and authentication rules. The response uses the same
observation acknowledgement schema as the local confirm/dispute routes.

## `GET /api/v1/reports/{id}/observations`

Returns all independent observations for a report, oldest first:

```json
{
  "report_id": "rep-001",
  "observations": [
    {
      "observer_node_id": "ed25519:<hex>",
      "kind": "confirm",
      "evidence": ["independent recheck"],
      "created_at": 1800000001
    }
  ]
}
```

Returns `404` for an unknown report.

## `GET /api/v1/reputation/{address}`

Returns a deterministic, bounded reputation snapshot for a cryptographic node ID:

```json
{
  "node_id": "ed25519:<hex>",
  "reports_submitted": 2,
  "corroborated": 1,
  "contradicted": 0,
  "duplicates": 0,
  "score": 1.11,
  "updated_at": 1800000002
}
```

The score is in `[0.0, 2.0]`. Corroborated reports and accurate observations
raise it; disputed reports, inaccurate observations, and duplicate deliveries
lower it. Report status uses reputation-weighted observations rather than a
naive majority count.

## `GET /api/v1/node/status`

```json
{
  "node_id": "ed25519:<hex>",
  "display_name": "vaultix-node-local-01",
  "schema_version": 1,
  "peer_count": 1,
  "status": "ok"
}
```
