# HostNavik — Rust-First, OS-Sandboxed Headless Browser

HostNavik is an experimental headless browser built mainly in Rust. It is
developed by ViBAAN as part of the HOST AI project.

## Status

- **Version:** v1.0.0
- **Stage:** staging
- **Production:** **NO-GO** — do not rely on it for production work yet.
- **Tests:** 113 tests pass.

A staging test pass is not a production approval. More real-world page,
compatibility, and security testing is still needed before production use.

## Memory comparison (dummy page only)

Measured on the same dummy page:

| Metric | HostNavik | Obscura 0.2.9 |
|---|---:|---:|
| PSS | 44.8 MB | 42.6 MB |
| RSS | 53.6 MB | 44.5 MB |
| Binary size | ~109 MiB | ~151 MiB |

**Caveat:** this is a dummy-page measurement only. It does not prove
real-world memory use, speed, or compatibility. On this dummy page,
Obscura 0.2.9 still uses less PSS and RSS memory than HostNavik;
HostNavik's binary is smaller in this comparison.

## Workspace crates

- `crates/hostnavik-core` — HTTPS/TLS with `rustls`, DNS-pinned SSRF policy,
  RFC 6265 cookie jar, sealed profiles, secret redaction, tracker blocking,
  and read-only / read-write policy lanes.
- `crates/hostnavik-dom` — HTML DOM, CSS cascade, and DOM-to-Markdown
  extraction.
- `crates/hostnavik-render` — layout, glyph rasterization, painting, PNG
  screenshots, and pure-Rust PDF export.
- `crates/hostnavik-worker` — out-of-process, OS-sandboxed V8 worker.
- `crates/hostnavik-cdp` — Chrome DevTools Protocol server and MCP
  JSON-RPC 2.0 stdio server.
- `crates/hostnavik-cli` — the `hostnavik` command-line interface
  (`fetch`, `scrape`, `serve`, `mcp`, `bench`).

The runtime has no Python or Node.js dependency. The main non-Rust
component is the pinned V8 C++ static library, confined inside the
OS-sandboxed worker binary. See `docs/V8_PIN.md` in this repository.

## Quick start (staging / evaluation only)

```bash
export RUSTY_V8_ARCHIVE_SHA256=c5182b69b5530da17d086a99deb595509af439cc26cc3612713087ebd75b7894
cargo build --release --bin hostnavik --bin hostnavik-worker
cargo test --workspace

./target/release/hostnavik fetch https://example.com --dump markdown --screenshot out.png --pdf out.pdf
./target/release/hostnavik serve --port 9222
./target/release/hostnavik mcp --read-only
./target/release/hostnavik bench --pages 1000 --concurrency 8
```

## Licence

See the `LICENSE` file in this repository. Third-party components keep
their own licences and provenance notices.
