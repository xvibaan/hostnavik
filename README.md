# HostNavik — Rust-First, OS-Sandboxed Browser

**A lightweight, low-memory, pure-Rust browser foundation and AI-agent browser — no Chromium, no Electron, no Blood.**

HostNavik is developed by ViBAAN as part of the HOST AI project, with out-of-process OS sandboxing, fail-closed security defaults, and zero telemetry.

## Honest Status

- **Version:** `v1.0.0` (+ production-hardening patch)
- **Stage:** **Hardened Staging**
- **Production:** **NO-GO** until `libservo` is compiled on a full build host (heavy SPAs like Telegram Web K require ES Modules / Web Workers / ServiceWorker / IndexedDB / Wasm) and Windows Authenticode signing + Job Object runtime are verified on Windows.
- **Language:** 100% Rust (only pinned `rusty_v8` C++ static library inside the sandboxed worker binary).

## What Is Verified in Pure Rust

- **Out-of-process tabs & crash recovery (`hostnavik-worker`, `hostnavik-cdp`)**: Each CDP tab runs in its own worker PID; default `256 MiB` live `VmRSS` watchdog kills runaway pages without taking down other tabs or the broker; crashed workers are reaped, counted, and respawned cleanly.
- **OS sandbox & TLS (`hostnavik-worker`, `hostnavik-core`)**: Linux `CLONE_NEWUSER|CLONE_NEWNET`, `seccomp-bpf`, `PR_SET_NO_NEW_PRIVS`, `PR_SET_PDEATHSIG(SIGKILL)`, Landlock, and `setrlimit`; `rustls` pinned to TLS 1.3 and TLS 1.2 only; fail-closed Windows Job Object FFI ready in `sandbox.rs` (unverified on Windows OS).
- **Browser foundations (`hostnavik-core`, `hostnavik-dom`)**:
  - `browser_data.rs`: `TabManager` (pin/mute/reorder/zoom `25%..500%`/crash recovery/session restore excluding private tabs), bounded `HistoryStore`, `BookmarkStore` (folders + JSON import/export), `DownloadManager`, typed `BrowserSettings` (dark mode `ColorScheme`, tracking protection, DNT, JS toggle, per-page RSS cap), `find_in_page`, `ShortcutRegistry` (15 default chords with conflict check), `ProfileManager` (isolated profiles + private mode), and bounded `DevToolsState` ring buffers.
  - `permissions.rs`: Fail-closed `PermissionPolicy` / Permission Center (`camera`, `microphone`, `geolocation`, `notifications`, `clipboard`, `midi`, `download`) and hardened `DownloadPolicy` (path traversal, NUL, reserved Windows names, dangerous executable extensions, size cap).
  - `vault.rs`: `ChaCha20-Poly1305` AEAD encrypted `PasswordVault` with iterated SHA-256 key derivation, exact-origin lookup, redacted `Debug`, and memory wipe on `lock()`.
  - `extensions.rs`: Fail-closed Manifest V3 `ExtensionRegistry` (allowlisted safe perms only; blocks `debugger`, `nativeMessaging`, `proxy`, `<all_urls>`).
  - `cert_info.rs`: Pure-Rust X.509 DER fingerprint & TLS connection summary inspector.
  - `updater.rs`: Pure-Rust HTTPS-only auto-updater with SemVer anti-downgrade, FIPS 180-4 SHA-256 verification, and atomic `.new` -> `.bak` staged swap.
  - `hostnavik-dom/src/a11y.rs`: Iterative accessibility tree & audit (`img-missing-alt`, `button-unlabeled`, `link-empty`, `heading-skip`, `html-missing-lang`).
- **Pluggable Engine (`hostnavik-worker/src/engine.rs`)**: `BrowserEngine` trait with active `V8WorkerEngine` and fail-closed `#[cfg(feature = "servo")]` `ServoEngine` adapter. See `docs/SERVO_INTEGRATION.md`.
- **Remaining laptop / CI tasks**: See `docs/LAPTOP_CHECKLIST.md`.

## Quick start

```bash
cargo test --workspace
cargo build --release --bin hostnavik --bin hostnavik-worker
./target/release/hostnavik update --manifest-url https://github.com/xvibaan/hostnavik/releases/latest/download/update-manifest.json
```

## Licence

See `LICENSE` and `NOTICE.md`.
