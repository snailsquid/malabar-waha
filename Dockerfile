FROM rust:1-slim-bookworm AS builder

RUN apt-get update && apt-get install -y --no-install-recommends \
    build-essential \
    cmake \
    pkg-config \
    git \
    ca-certificates \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app
COPY Cargo.toml Cargo.lock ./
COPY src ./src
RUN cargo build --release --locked

FROM debian:bookworm-slim

RUN apt-get update && apt-get install -y --no-install-recommends \
    ca-certificates \
    git \
    curl \
    && rm -rf /var/lib/apt/lists/* \
    && useradd --system --create-home --home-dir /data --shell /usr/sbin/nologin malabar

WORKDIR /data
COPY --from=builder /app/target/release/malabar-waha /usr/local/bin/malabar-waha

ENV BIND_ADDR=0.0.0.0:8080 \
    MALABAR_DB=/data/malabar-waha.db \
    MALABAR_CACHE_DIR=/data/cache \
    RUST_LOG=info

VOLUME ["/data"]
USER malabar
EXPOSE 8080

HEALTHCHECK --interval=30s --timeout=5s --start-period=15s --retries=3 \
    CMD curl -fsS http://127.0.0.1:8080/healthz || exit 1

ENTRYPOINT ["/usr/local/bin/malabar-waha"]
