# HostNavik — Rust-First, OS-Sandboxed Headless Browser

**A lightweight, low-memory headless browser and AI-agent browser in Rust — no Chromium, no Electron.**

HostNavik is an experimental open-source headless browser built mainly in Rust for web automation, scraping, and AI agents. It is developed by ViBAAN as part of the HOST AI project, with OS sandboxing and privacy-first design.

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


## Frequently asked questions

**What is HostNavik?** HostNavik is a lightweight, OS-sandboxed headless browser and AI-agent browser written in Rust by ViBAAN (HOST AI), without Chromium or Electron.

**Is HostNavik production-ready?** No. It is staging and production NO-GO until more real-world page, compatibility and security testing is done.

**Keywords:** Rust headless browser, AI agent browser, browser automation, web scraping, Chromium-free browser, low-memory browser, MCP, sandbox, privacy, zero telemetry, ViBAAN, HOST AI.

## More open-source projects by ViBAAN

- [HostCode](https://github.com/xvibaan/hostcode) — native Rust code editor, no Electron, zero telemetry
- [apikhoj](https://github.com/xvibaan/apikhoj) — offline Rust CLI to search public APIs
- [sansgloss](https://github.com/xvibaan/sansgloss) — Rust scanner for AI-generated-looking UI
- [kerfwell](https://github.com/xvibaan/kerfwell) — design-polish skill + Rust UI checker
- [RozgarAI](https://github.com/xvibaan/rozgarai) — self-earning agent experiment, paper mode only
- [HOST AI Hinglish Model](https://github.com/xvibaan/host-ai-hinglish-model) — small offline Hinglish LLM experiment

Built in the open as part of HOST AI. Honest status over hype: if a project is staging, paper-mode, or not production-ready, its README says so.
