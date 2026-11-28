# Vaultix HTTP API v1

All domain endpoints are mounted under `/api/v1`. `/health` remains unprefixed
for liveness checks.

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

`GET /api/v1/reputation/{address}` is planned with the reputation module.
