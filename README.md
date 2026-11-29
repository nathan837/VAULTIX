# Vaultix

Vaultix is a decentralized Web3 fraud intelligence and transaction protection platform, initially targeting the **Solana** blockchain.

## Prerequisites

- **Rust** (stable toolchain, Edition 2021) via [rustup](https://rustup.rs/)
- **SQLite** (bundled/managed via SQLx)

## Quick Start

1. Copy the example environment file:

   ```bash
   cp .env.example .env
   ```

2. Review and adjust `.env` values as needed (for example, `VAULTIX_PORT` or `DATABASE_URL`).

3. Format, check, and run tests across the workspace:

   ```bash
   cargo fmt --all
   cargo check --workspace
   cargo test --workspace
   ```

4. Run the API server:

   ```bash
   cargo run -p vaultix-api
   ```

5. Verify the health endpoint:

   ```bash
   curl http://127.0.0.1:8080/health
   ```

   Expected response:

   ```json
   {
     "status": "ok",
     "service": "vaultix"
   }
   ```

## Run everything with Docker Compose

The compose stack starts three services:

- `api` — Rust assessment and intelligence API on port `8080`
- `dashboard` — Streamlit dashboard on port `8501`
- `gateway` — transaction gateway on port `8082`

```bash
cp .env.example .env
docker compose up --build
```

Check health:

```bash
curl http://127.0.0.1:8080/health
curl http://127.0.0.1:8082/health
```

The API node key and SQLite database live in the `vaultix-data` Docker volume.
No key files or databases are committed.

For a free public HTTPS demo, Render Blueprint support is in `render.yaml`.
See [DEPLOYMENT.md](DEPLOYMENT.md) for the click-through steps.

## Transaction gateway

The gateway is a JSON-RPC proxy. A wallet signs a transaction, then points its
`sendTransaction` request at the gateway. The gateway asks Vaultix to simulate
the transaction and forwards it to Solana only for `allow` or `warn`.
`block` decisions and unavailable Vaultix decisions are refused by default.

See [gateway/README.md](gateway/README.md) for setup and
[DEPLOYMENT.md](DEPLOYMENT.md) for deployment notes.

## Documentation

See [PROJECT_CONTEXT.md](PROJECT_CONTEXT.md) for architecture details, crate boundaries, developer ownership, shared models, and Git workflow rules.
