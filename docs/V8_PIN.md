# V8 / deno_core Supply-Chain Pin (Verified)

## Prebuilt V8 Static Library Pin (`RUSTY_V8_ARCHIVE_SHA256`)

- **Target**: `x86_64-unknown-linux-gnu`
- **Crate**: `v8 158.1.0` (via `deno_core 0.414.0` -> `deno_v8 0.6.0`)
- **Artifact URL**: `https://github.com/denoland/rusty_v8/releases/download/v158.1.0/librusty_v8_release_x86_64-unknown-linux-gnu.a.gz`
- **Verified SHA-256 (`RUSTY_V8_ARCHIVE_SHA256`)**: `c5182b69b5530da17d086a99deb595509af439cc26cc3612713087ebd75b7894`
- **Size**: 41,622,740 bytes (~39.7 MiB compressed)

## Rust Crate Pins (`Cargo.lock`)

| Package | Version | Role |
|---|---|---|
| `deno_core` | `0.414.0` | V8 isolate runtime inside isolated `hostnavik-worker` binary only |
| `v8` | `158.1.0` | `rusty_v8` bindings to V8 C++ engine (sole unavoidable non-Rust component) |
| `deno_v8` | `0.6.0` | Facade over `v8` |
| `deno_error` | `=0.7.1` | Typed JS error box for DOM/Web API ops |

All other components of HostNavik (networking, TLS, SSRF, cookies, HTML5 parser, CSS cascade, Taffy layout, font rasterization, PNG/PDF export, OS sandbox supervisor, IPC, WebSocket CDP, MCP, CLI, and benchmark harness) are 100% Rust with zero Python or Node.js dependencies.
