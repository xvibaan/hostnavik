# Servo Engine Integration Contract (`--features servo`)

## Why Servo Is Not Compiled in Lightweight Sandbox Environments
Embedding `libservo` (SpiderMonkey/MozJS + Stylo + WebRender + GStreamer/media) requires:
- **Disk**: >= 32 GB free space for Cargo + MozJS C++ build artifacts
- **RAM**: >= 16 GB RAM (32 GB recommended for parallel linking)
- **Toolchain**: `clang`/`llvm`, `cmake`, `ninja`, `pkg-config`, Python 3, platform graphics libs (EGL/OpenGL/Vulkan or OSMesa for headless)

In smaller build containers (< 4 GB free disk, 8 GB RAM), HostNavik builds with its default `EngineKind::V8Worker` backend and **fails closed** if `ServoEngine::new()` is requested without `--features servo`.

## Architecture
- `crates/hostnavik-worker/src/engine.rs` defines the pure-Rust `BrowserEngine` trait and `EngineCapabilities` matrix.
- `EngineKind::V8Worker` (active): Out-of-process OS-sandboxed V8 worker (`deno_core`), `html5ever`, `cssparser`, `taffy`, `tiny-skia`.
- `EngineKind::Servo` (feature-gated): Spawns a dedicated per-tab OS-sandboxed `hostnavik-worker` process hosting `libservo`'s `Servo` + `WebView` + `RenderingContext` (software/offscreen WebRender) communicating over the existing length-capped newline-JSON IPC protocol.

## Live Diagnostic Against Telegram Web K (`https://web.telegram.org/k/`)
Inspecting live `https://web.telegram.org/k/` (34 KB shell HTML) confirms it requires:
- `<script type="module" crossorigin src="./index-T46HVg59.js">` (ES Modules)
- `Worker(...)` (Web Workers)
- `SharedWorker` & `ServiceWorker`
- `IndexedDB` + `SubtleCrypto` (AES/PBKDF2/RSA) + `WebAssembly`

HostNavik's current `V8Worker` backend intentionally strips `WebAssembly` and `SharedArrayBuffer` (`P0-05`) and does not implement ES Modules, Web Workers, ServiceWorker, or IndexedDB — therefore heavy SPAs like Telegram Web remain **NO-GO** on `V8Worker` until `libservo` is linked on a full build host.
