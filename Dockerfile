# Multi-stage Dockerfile for HostNavik v0.6.0 (100% Rust, zero Chrome/Node/Python)
FROM rust:1.86-slim-bookworm AS builder
WORKDIR /src
COPY . .
RUN cargo build --release --workspace --bins

FROM debian:bookworm-slim
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates && rm -rf /var/lib/apt/lists/*
COPY --from=builder /src/target/release/hostnavik /usr/local/bin/hostnavik
COPY --from=builder /src/target/release/hostnavik-worker /usr/local/bin/hostnavik-worker
EXPOSE 9222 3000
ENTRYPOINT ["/usr/local/bin/hostnavik"]
CMD ["serve", "--host", "0.0.0.0", "--port", "9222"]
