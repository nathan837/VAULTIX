FROM rust:1-slim AS builder

RUN apt-get update \
    && apt-get install -y --no-install-recommends pkg-config libsqlite3-dev \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app
COPY Cargo.toml Cargo.lock ./
COPY crates ./crates
# sqlx::migrate! embeds these files at compile time, so they must be present
# before cargo build runs.
COPY migrations ./migrations
RUN cargo build --release -p vaultix-api

FROM debian:bookworm-slim

RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates libsqlite3-0 \
    && rm -rf /var/lib/apt/lists/*

COPY --from=builder /app/target/release/vaultix-api /usr/local/bin/vaultix-api

EXPOSE 8080
CMD ["sh", "-c", "VAULTIX_PORT=${PORT:-8080} exec vaultix-api"]
