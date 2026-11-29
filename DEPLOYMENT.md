# Vaultix deployment notes

This document covers the local Docker Compose stack and the transaction gateway.
It is written for someone who does not want to manage Rust or Python runtimes by
hand.

## What starts

| Service | Port | What it does |
|---|---:|---|
| `api` | `8080` | Rust API: assessments, signed reports, observations, reputation |
| `dashboard` | `8501` | Streamlit UI for people |
| `gateway` | `8082` | JSON-RPC proxy that can stop broadcast on a `block` decision |

Start everything:

```bash
cp .env.example .env
docker compose up --build
```

Stop everything:

```bash
docker compose down
```

Data stays in the `vaultix-data` volume. To remove the database and node key too:

```bash
docker compose down -v
```

That destroys local state. Only do it when you want a fresh node.

## Configuration

Values come from `.env`. Important ones:

```text
SOLANA_RPC_URL=https://api.devnet.solana.com
SOLANA_WS_URL=wss://api.devnet.solana.com
VAULTIX_API_KEY=
VAULTIX_GATEWAY_API_URL=http://api:8080
VAULTIX_GATEWAY_API_KEY=
VAULTIX_GATEWAY_FAIL_OPEN=false
```

Rules:

- Keep `VAULTIX_GATEWAY_FAIL_OPEN=false` unless you intentionally accept
  broadcasts while Vaultix is unreachable.
- If you set `VAULTIX_API_KEY`, set the same value as
  `VAULTIX_GATEWAY_API_KEY` so the gateway can call the API.
- `.env`, keys, and databases are ignored by Git and Docker builds.

## Wallet setup

Point the wallet's Solana RPC endpoint at:

```text
http://127.0.0.1:8082
```

Only `sendTransaction` is accepted by the gateway. Keep other RPC methods pointed
at your normal Solana RPC provider.

Flow:

```text
wallet signs locally
  -> gateway receives sendTransaction
  -> gateway calls Vaultix /api/v1/assess/simulate
  -> block: wallet receives JSON-RPC error, nothing is broadcast
  -> allow/warn: request is forwarded to Solana RPC
```

The gateway does not hold wallet keys and cannot sign. It only controls whether
an already-signed transaction is forwarded.

## Before public exposure

The compose stack is suitable for local and demo use. Before putting it on a
public host, add:

- HTTPS/TLS at a reverse proxy
- authentication on the gateway
- rate limiting
- firewall rules that expose only the ports you need
- monitoring and log rotation

## Health checks

```bash
curl http://127.0.0.1:8080/health
curl http://127.0.0.1:8082/health
```

Both should return JSON with `"status": "ok"`.
