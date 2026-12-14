# Credits & licences

This crate itself: **MIT** (see `LICENSE`), matching the public repo
`xvibaan/hostnavik`, which is MIT. Aligned 2026-12-14: earlier drafts of
`Cargo.toml`, this file, and `src/lib.rs` said Apache-2.0 while
`LICENSE` and the public repo said MIT — MIT is the licence kept, and
all of them now say MIT.

All code in this crate is original, written for HostNavik in our own
style. **No code was copied from Obscura or any other project** — only
the stack direction (idea) was taken: Rust + V8/deno_core + own DOM +
Servo html5ever + Taffy + tiny-skia + CDP + MCP, following the owner's
instruction to use everything Obscura uses and go beyond it. Obscura is
credited for that direction only:

- **Obscura** — h4ckf0r0day/obscura — direction/idea credit only; no
  Obscura code, assets, or text are included here. Its licence is
  recorded as Apache-2.0 as stated by the owner (2026-12-14) and is
  **unverified** from source in this round; since no Obscura code is
  used, no Obscura licence notice is owed by this crate. Re-verify from
  source before ever using Obscura code.

Direct dependencies (licence verified 2026-12-14 offline from the
`license` field in each crate's local cargo-registry `Cargo.toml`).
The full transitive list — all 223 third-party packages in
`Cargo.lock`, with method, flags, and unverified items — is in
[`NOTICES.md`](NOTICES.md):

| Crate | Version used | Licence (crate metadata) | Role here |
|---|---|---|---|
| html5ever | 0.40.1 | MIT OR Apache-2.0 | Servo HTML5 parser |
| markup5ever | 0.40.0 | MIT OR Apache-2.0 | parser interfaces / QualName |
| taffy | 0.16.1 | MIT | block/flex layout |
| tiny-skia | 0.12.0 | BSD-3-Clause | CPU painting to PNG |
| tiny-skia-path | 0.12.0 | BSD-3-Clause | transitive (tiny-skia) |
| serde / serde_json | 1.0.230 / 1.0.157 | MIT OR Apache-2.0 | CDP/MCP JSON |
| deno_core | 0.414.0 | MIT | V8 isolate (feature `v8`, off by default) |
| deno_error | 0.7.1 | MIT | JsErrorBox for DOM op errors (feature `v8`) |
| tokio | 1.54.2 | MIT | per-isolate runtime context (feature `v8`) |
| v8 (rusty_v8 bindings) | 158.1.0 | MIT | via deno_v8 facade (feature `v8`) |

Where a dependency offers a choice including MIT (e.g.
`MIT OR Apache-2.0`), the MIT option is the one relied on.

V8 engine itself: **BSD-3-Clause** (V8 project authors; headers in the
bundled tree state a BSD-style licence, and the crate's `build/NOTICE`
states BSD-3-Clause for the Chromium build fork). The V8 `LICENSE`
file is not in the `v8` crate tarball, and neither deno_core nor the
`v8` crate tarball contains a LICENSE file — full texts are
**unverified** from local files and must be included from upstream
before shipping a binary that embeds V8. Bundled third-party inside
V8 (Abseil, ICU, libc++, etc.) is likewise **unverified** locally; see
`NOTICES.md`. Pin `RUSTY_V8_ARCHIVE_SHA256` before shipping.

Servo: only its html5ever/markup5ever parser crates are used, under
MIT OR Apache-2.0 as above; no other Servo code is included.
