# Multi-stage Hardened Non-Root Dockerfile for HostNavik v0.8.0 (Single Rust binary, zero Chrome/Node/Python)
FROM rust:1.86-slim-bookworm AS builder
WORKDIR /src
COPY . .
RUN cargo build --release --bin hostnavik

FROM debian:bookworm-slim
LABEL org.opencontainers.image.title="HostNavik" \
      org.opencontainers.image.version="0.8.0" \
      org.opencontainers.image.description="100% Pure-Rust OS-sandboxed headless browser for AI agents & scraping"
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates curl && rm -rf /var/lib/apt/lists/* \
    && useradd -r -u 10001 -m -s /sbin/nologin hostnavik
COPY --from=builder /src/target/release/hostnavik /usr/local/bin/hostnavik
USER hostnavik
WORKDIR /home/hostnavik
EXPOSE 9222 3000
HEALTHCHECK --interval=30s --timeout=3s --start-period=5s --retries=3 \
  CMD curl -fsS http://127.0.0.1:9222/json/version || exit 1
ENTRYPOINT ["/usr/local/bin/hostnavik"]
CMD ["serve", "--host", "0.0.0.0", "--port", "9222"]
