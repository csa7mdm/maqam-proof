# syntax=docker/dockerfile:1
# Maqam Proof (وثيقة) — Ultra-lean White-Label Server (< 15 MB distroless image)

FROM rust:1.85-slim-bookworm AS builder
WORKDIR /app

COPY Cargo.toml Cargo.lock ./
COPY crates ./crates

RUN cargo build --release --bin proof-server && \
    strip /app/target/release/proof-server

FROM gcr.io/distroless/cc-debian12:nonroot
WORKDIR /data
COPY --from=builder /app/target/release/proof-server /usr/local/bin/proof-server

ENV MPROOF_BIND_ADDR=0.0.0.0:8080 \
    MPROOF_DB_PATH=/data/maqam-proof.sqlite \
    MPROOF_BATCH_INTERVAL_SECS=3600

EXPOSE 8080
ENTRYPOINT ["/usr/local/bin/proof-server"]
