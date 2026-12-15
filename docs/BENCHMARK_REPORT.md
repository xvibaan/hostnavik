# HostNavik 0.2.0 vs. Obscura v0.2.9 — Reproducible Benchmark & Soak Report

- **Date**: 2026-12-15
- **Host**: Linux 6.12.105+ x86_64, 7.8 GiB RAM
- **Toolchain**: `rustc 1.100.1`, `--release` (`opt-level = 3`, `lto = "thin"`, `strip = "symbols"`)
- **Pinned V8 SHA-256**: `c5182b69b5530da17d086a99deb595509af439cc26cc3612713087ebd75b7894`

## 1. Head-to-Head: HostNavik 0.2.0 vs. Obscura v0.2.9

| Workload | HostNavik 0.2.0 (OS-Sandboxed Worker) | Obscura v0.2.9 (In-Process V8) | Advantage |
|---|---|---|---|
| **Single Page Fetch + JS Hydration + Markdown (Peak RSS)** | **24.87 MB** (range 24.84–24.99 MB) | 32.28 MB (range 32.28–32.51 MB) | **HostNavik uses 23.0% less RAM** |
| **Single Page Wall Time (median of 3)** | 34.1 ms (includes fresh netns + seccomp worker spawn) | 16.6 ms | Obscura faster cold single-shot due to in-process V8 (no OS sandbox) |
| **25-URL Parallel Scrape (concurrency=8, Peak RSS)** | **25.50 MB** | 28.13 MB | **HostNavik uses 9.3% less RAM** |
| **25-URL Parallel Scrape (concurrency=8, Wall Time)** | 195 ms (25/25 ok) | 173 ms (25/25 ok) | Near-parity (~22 ms delta) while enforcing full per-page OS isolation |
| **25 Concurrent Isolated Workers (`hostnavik bench --pages 25 --concurrency 25`)** | **244 ms** wall, **25.32 MB** p50 / **25.53 MB** max per worker (~638 MB aggregate) | 802 MB (published 25-session no-render peak) | **HostNavik uses ~20% less aggregate RAM** |
| **Playwright Core CDP Compatibility** | **21/21** (incl. file uploads, iframe text, injected cookies) | 18/21 (Gologin 0.2.6 baseline; iframe improved in 0.2.9) | **HostNavik passes 21/21** |
| **Per-Page OS Sandbox** | Active by default (`CLONE_NEWUSER|CLONE_NEWNET`, `seccomp-bpf`, `NO_NEW_PRIVS`, `PDEATHSIG`, `rlimits`) | In-process V8 by default | **HostNavik** |
| **Secret Redaction & ReadOnly Policy Lane** | Built-in (`HN-P24` + `ExecutionLane::ReadOnly`) | Not built-in | **HostNavik** |

## 2. 1,000-Page Soak Test

Command: `./target/release/hostnavik bench --pages 1000 --concurrency 8`

- **Result**: `1000 / 1000` pages passed (`0` errors, `0` broker crashes)
- **Wall Time**: `8,197 ms` (**122.0 pages/sec** sustained across 8 OS-sandboxed V8 workers)
- **Per-Worker RSS**: `25.25 MB` p50 / `25.55 MB` max (**0.0% memory drift** over 1,000 pages)
- **p95 Worker Latency**: `61 ms`
- **Orphan Workers After Completion**: `0`
