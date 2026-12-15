# HostNavik — Rust-First, OS-Sandboxed Headless Browser

**Status (v0.4.0, staging — production NO-GO):**
- Production use is not approved yet: a fresh Playwright `connectOverCDP` run, live Landlock verification on a Landlock-enabled kernel, and a real-site soak still remain.
- **Feature Parity:** **42 / 42 PASS** (`docs/PARITY_MATRIX.md`)
- **P0 Security Register:** **15 / 15 CLOSED** (`docs/P0_SECURITY.md`)
- **Playwright Core CDP Compatibility:** **21 / 21 PASS** (including file uploads, iframe reads, and injected cookies)
- **Runtime Dependencies:** **Zero Python / Zero Node.js** (`js/supervisor.py` and `js/runner.js` removed). Sole non-Rust component is the pinned V8 C++ static library (`RUSTY_V8_ARCHIVE_SHA256` in `docs/V8_PIN.md`), confined strictly inside the OS-sandboxed `hostnavik-worker` binary.

## Workspace Crates

- `crates/hostnavik-core` — `rustls` HTTPS/TLS, DNS-pinned SSRF policy, RFC 6265 `CookieJar`, `chacha20poly1305` sealed profiles, `HN-P24` secret redaction, tracker blocking, and `ReadOnly`/`ReadWrite` policy lanes.
- `crates/hostnavik-dom` — `html5ever` index-arena DOM, `dom_mut`, `cssparser` stylesheet cascade, and DOM-to-Markdown extractor.
- `crates/hostnavik-render` — `taffy` block/flex/grid layout, `fontdue` glyph rasterization, `tiny-skia` painting, PNG screenshot encoding, and pure-Rust PDF export.
- `crates/hostnavik-worker` — Out-of-process OS-sandboxed V8 worker binary (`hostnavik-worker`: Linux `CLONE_NEWUSER|CLONE_NEWNET`, `seccomp-bpf`, `PR_SET_NO_NEW_PRIVS`, `PR_SET_PDEATHSIG`, `rlimits`, Landlock) + async `tokio` V8 runtime + `WorkerSupervisor` & multi-worker `WorkerPool`.
- `crates/hostnavik-cdp` — WebSocket Chrome DevTools Protocol server (`tokio-tungstenite`) + MCP JSON-RPC 2.0 stdio server.
- `crates/hostnavik-cli` — Unified `hostnavik` CLI (`fetch`, `scrape`, `serve`, `mcp`, `bench`).

## Quick Start

```bash
export RUSTY_V8_ARCHIVE_SHA256=c5182b69b5530da17d086a99deb595509af439cc26cc3612713087ebd75b7894
cargo build --release --bin hostnavik --bin hostnavik-worker
cargo test --workspace

./target/release/hostnavik fetch https://example.com --dump markdown --screenshot out.png --pdf out.pdf
./target/release/hostnavik serve --port 9222
./target/release/hostnavik mcp --read-only
./target/release/hostnavik bench --pages 1000 --concurrency 8
```
