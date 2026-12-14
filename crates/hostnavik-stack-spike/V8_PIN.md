# V8 / deno_core pin (from Cargo.lock, 2026-12-14)

Source of truth: `crate/Cargo.lock` in this round. Every version and
checksum below is copied verbatim from that lockfile — nothing here is
invented or fetched from elsewhere. The checksum is the crates.io
tarball SHA-256 recorded by Cargo for that exact package version.

There is **no package named `rusty_v8`** in `Cargo.lock`: the rusty_v8
bindings are published on crates.io as the **`v8`** crate, reached via
the `deno_v8` facade (`deno_core -> deno_v8 -> v8` + `v8x`).

| Package | Version (lock) | Checksum (lock, SHA-256) | Role |
|---|---|---|---|
| `deno_core` | 0.414.0 | `6d4e15856ece38597e21e95e1e4f76e078c01d9e9ea5f20f93c4cdfde8ae8812` | V8 isolate runtime (feature `v8`, off by default) |
| `v8` | 158.1.0 | `9d75077d9df3edb43e4826380649c15c228af8f3d4b4fa1f9565341e8bff6d0f` | rusty_v8 bindings to the V8 engine |
| `deno_v8` | 0.6.0 | `e0198c60938e5d4ab69a4fb10089726c5a6a2bfd1160e92322ce400c95fac47c` | facade: depends on `v8` and `v8x` |
| `v8x` | 149.4.0-rc.4 | `3701ffb3692a24808503d17f758b0a3f688d2c451779247982566b5941033e63` | pulled in by `deno_v8` |
| `serde_v8` | 0.323.0 | `6349532f5adb72d8cac5d7b3dc8a894d8be494ca079bc174337189c227581cf7` | serde <-> V8 values (via deno_core) |
| `deno_error` | 0.7.1 | `bfafd2219b29886a71aecbb3449e462deed1b2c474dc5b12f855f0e58c478931` | direct dep (feature `v8`), pinned `=0.7.1` in Cargo.toml |
| `deno_ops` | 0.290.0 | `d3d6b26bbb576cc7bb9576964a049541830fdfbcd2df981d852a4ba022d06c34` | transitive (deno_core) |
| `deno_error_macro` | 0.7.1 | `1c28ede88783f14cd8aae46ca89f230c226b40e4a81ab06fa52ed72af84beb2f` | transitive (deno_error) |
| `deno_path_util` | 0.6.4 | `78c7e98943f0d068928906db0c7bde89de684fa32c6a8018caacc4cee2cdd72b` | transitive (deno_core) |
| `deno_unsync` | 0.4.4 | `6742a724e8becb372a74c650a1aefb8924a5b8107f7d75b3848763ea24b27a87` | transitive (deno_core) |

All ten are `registry+https://github.com/rust-lang/crates.io-index`
packages in the lock. Licence (local registry `Cargo.toml` `license`
field, checked 2026-12-14): all MIT, except `v8x` = MIT OR Apache-2.0.
The V8 engine itself is BSD-3-Clause — see `CREDITS.md` / `NOTICES.md`.

## What this pin does and does not cover

- `Cargo.toml` asks for `deno_core = "0.414"` (a range); the exact
  versions above are pinned **only by `Cargo.lock`**. Keep `Cargo.lock`
  in the push, or the pin is lost. (`deno_error` is already exact:
  `=0.7.1`.)
- These checksums pin the **crate tarballs**, not the prebuilt V8
  static library that the `v8` crate's build script downloads at build
  time. That archive's hash (`RUSTY_V8_ARCHIVE_SHA256`) is **not in
  Cargo.lock and not in this crate**, so it is not recorded here —
  it must be taken from the actual archive used in a real build and
  pinned before shipping a binary that embeds V8 (as `CREDITS.md`
  already says). Do not fill it in from memory or from the web.

## Lockfile counts (same snapshot)

- `Cargo.lock`: **224 packages** total = 1 root crate
  (`hostnavik-stack-spike 0.1.0`, no source/checksum, as expected)
  + **223 third-party** crates.io packages, every one with a checksum.
- Licence coverage from the local cargo registry
  (`~/.cargo/registry/src/`): all **223/223** third-party packages were
  found extracted locally, and all **223/223** carry a `license`
  expression in their registry `Cargo.toml`. Full distribution and
  per-package list: `NOTICES.md` in the crate (summary reproduced in
  `team5/SCAN.md`).
