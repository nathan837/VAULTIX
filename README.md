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

## Documentation

See [PROJECT_CONTEXT.md](PROJECT_CONTEXT.md) for architecture details, crate boundaries, developer ownership, shared models, and Git workflow rules.
