# HostNavik — Laptop / CI Checklist (Remaining Environment-Blocked Work)

Everything verifiable in a lightweight Linux container (< 4 GB disk, 8 GB RAM, no Windows OS, no signing cert) is already implemented, tested, and included in the patch. The items below **require your laptop, a Windows CI runner, or a high-spec build host**:

## 1. Apply Patch & Push to GitHub
```bash
unzip hostnavik-v2-complete-hardening-patch.zip
git apply hostnavik-v2-complete-hardening.patch
git add -A
git commit -m "HostNavik v1.1 hardening: browser foundations, vault, a11y, extensions, updater, fuzz/soak"
git push
```

## 2. Windows Signed Release & Auto-Update Publish
- Add repository secrets in GitHub -> Settings -> Secrets -> Actions:
  - `WINDOWS_CERT_PFX_B64` (base64 of your Authenticode `.pfx` code-signing certificate)
  - `WINDOWS_CERT_PASSWORD` (PFX password)
- Push a tag to trigger `.github/workflows/release-windows.yml`:
```bash
git tag v1.1.0 && git push --tags
```
- The workflow builds `hostnavik-windows-x86_64.exe`, signs it with `signtool.exe`, generates `SHA256SUMS.txt` and `update-manifest.json`, and publishes a GitHub Release.

## 3. Windows Sandbox Runtime Verification
- On a Windows 10/11 machine (or `windows-latest` CI), verify Win32 Job Object enforcement in `crates/hostnavik-worker/src/sandbox.rs` (`JOB_OBJECT_LIMIT_PROCESS_MEMORY` + `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`).

## 4. Servo Engine Real Build & Telegram Web E2E
- Requires **>= 32 GB free disk**, **>= 16 GB RAM**, `clang`/`llvm`, `cmake`, `ninja`, `pkg-config`, and platform graphics libraries.
- Wire `libservo` under `#[cfg(feature = "servo")]` in `crates/hostnavik-worker/src/engine.rs` (see `docs/SERVO_INTEGRATION.md`).
- Test live `https://web.telegram.org/k/` for ES Modules, Web Workers, ServiceWorker, IndexedDB, and WebAssembly support.

## 5. Continuous Nightly `cargo-fuzz`
```bash
rustup toolchain install nightly
cargo install cargo-fuzz
cargo +nightly fuzz run fuzz_core -- -max_total_time=600
cargo +nightly fuzz run fuzz_dom -- -max_total_time=600
```

## 6. Native Desktop GUI Shell (Optional)
- All pure-Rust backend models (tabs, history, bookmarks, downloads, settings, encrypted password vault, find-in-page, zoom, dark mode, shortcuts, profiles, private mode, permission center, cert inspector, accessibility, DevTools ring buffers) are ready in `hostnavik-core` and `hostnavik-dom` to connect to a native Rust GUI shell (e.g., `egui`/`eframe`, `iced`, or `winit` + `wgpu`).
