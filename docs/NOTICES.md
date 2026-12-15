# Third-party notices

Generated 2026-12-14 (licence round) from `Cargo.lock` in this crate.
Method: every package in the lockfile was looked up **offline** in the
local cargo registry (`~/.cargo/registry/src/`); the licence expression
below is copied verbatim from the `license` field of that package's
registry `Cargo.toml`. "LICENSE file in tarball" records whether the
extracted crate contained a `LICENSE*`/`LICENCE*`/`COPYING*` file.
Anything not found that way is marked **unverified** — no licence is
guessed. This file lists notices; it does not reproduce full licence
texts. Before distributing a binary, include the full licence texts of
the packages actually shipped.

This crate itself (`hostnavik-stack-spike`, HostNavik original code) is
**MIT** — see `LICENSE`. That matches the public repo
`xvibaan/hostnavik` (MIT). Where a dependency offers a choice including
MIT (e.g. `MIT OR Apache-2.0`), the MIT option is the one relied on.

Scope note: `Cargo.lock` resolves all platforms and build dependencies,
so this list (223 third-party packages) is wider than what any single
build compiles or ships. All are listed anyway; nothing is hidden.

## Licence summary (223 third-party packages)

| Licence expression (verbatim) | Packages |
|---|---|
| MIT OR Apache-2.0 | 99 |
| MIT | 50 |
| Unicode-3.0 | 25 |
| Apache-2.0 OR MIT | 14 |
| MIT/Apache-2.0 | 7 |
| BSD-3-Clause | 5 |
| Apache-2.0 | 3 |
| Zlib | 3 |
| Apache-2.0 WITH LLVM-exception OR Apache-2.0 OR MIT | 3 |
| Unlicense OR MIT | 2 |
| Apache-2.0/MIT | 2 |
| MIT OR Zlib OR Apache-2.0 | 2 |
| (MIT OR Apache-2.0) AND Unicode-3.0 | 2 |
| 0BSD OR MIT OR Apache-2.0 | 1 |
| BSD-2-Clause | 1 |
| Zlib OR Apache-2.0 OR MIT | 1 |
| MPL-2.0 | 1 |
| ISC | 1 |
| MIT OR Apache-2.0 OR LGPL-2.1-or-later | 1 |

Flags worth knowing:

- `cooked-waker 5.0.0` is **MPL-2.0** (file-level copyleft) — the only
  copyleft-only entry. Keep its notices; if its files are modified,
  MPL-2.0 source-availability duties apply to those files.
- `r-efi 7.2.0` offers `MIT OR Apache-2.0 OR LGPL-2.1-or-later`; the
  MIT option is relied on, not LGPL.
- 13 packages ship **no licence file in their crate tarball** (licence
  expression above still comes from their registry metadata; recount
  2026-12-14 — the 12 windows-* packages do ship a lowercase
  `license-mit` file):
  base64-simd 0.8.0, deno_core 0.414.0, deno_error_macro 0.7.1, deno_ops 0.290.0, deno_v8 0.6.0, r-efi 7.2.0, serde_v8 0.323.0, sys_traits_macros 0.1.0, taffy 0.16.1, v8 158.1.0, vsimd 0.8.0, winapi-i686-pc-windows-gnu 0.4.0, winapi-x86_64-pc-windows-gnu 0.4.0. Their full licence texts are **unverified**
  locally — fetch them from upstream before binary distribution.

## V8 / deno_core / rusty_v8 notices

Only relevant with `--features v8` (off by default).

- **deno_core 0.414.0 — MIT.** Verified offline: local registry
  `Cargo.toml` for `deno_core-0.414.0` carries `license = "MIT"`. The
  crate tarball itself contains no LICENSE file, so the full MIT text
  and copyright line are **unverified** from the tarball alone.
- **deno_error / deno_ops / deno_path_util / deno_unsync / deno_v8 /
  serde_v8 — MIT** per their registry `Cargo.toml` `license` fields
  (see table). `deno_v8 0.6.0` is the facade to the `v8` crate.
- **v8 158.1.0 crate (rusty_v8 bindings) — MIT** per its registry
  `Cargo.toml` `license` field. No LICENSE file in the tarball;
  full text **unverified** locally.
- **V8 engine itself — BSD-3-Clause.** Local evidence: headers in the
  bundled V8 tree state "Copyright 2012 the V8 project authors" and
  "Use of this source code is governed by a BSD-style license", and
  `build/NOTICE` in the crate states the Chromium build fork is under
  Chromium's BSD-3-Clause licence. The V8 `LICENSE` file itself is not
  present in the crate tarball, so the full BSD-3-Clause text is
  **unverified** from local files — include upstream V8's LICENSE
  verbatim when shipping a binary that embeds V8.
- **Bundled third-party inside V8** (the crate's `third_party/` tree
  includes abseil-cpp, icu, libc++, partition_alloc, highway, simdutf
  and others): no licence files for these were found in the local
  crate tarball, so their licences are **unverified** here. Earlier
  notes recorded Abseil as Apache-2.0 and ICU under the Unicode
  licence; re-verify against the actual prebuilt archive
  (`RUSTY_V8_ARCHIVE_SHA256` pin) before shipping.

## Obscura

No Obscura code, assets, or text are included in this crate — only the
stack direction (idea) was taken, per owner instruction. See
`CREDITS.md`. No Obscura licence notice is therefore owed by this
crate; if Obscura code is ever used, its licence must be re-verified
from source first (currently recorded only as owner-stated Apache-2.0,
**unverified** from source in this round).

## All packages in Cargo.lock

| Package | Version | Licence (registry Cargo.toml) | LICENSE file in tarball |
|---|---|---|---|
| adler2 | 2.0.1 | 0BSD OR MIT OR Apache-2.0 | yes |
| aho-corasick | 1.1.5 | Unlicense OR MIT | yes |
| anyhow | 1.0.105 | MIT OR Apache-2.0 | yes |
| arrayref | 0.3.9 | BSD-2-Clause | yes |
| arrayvec | 0.7.9 | MIT OR Apache-2.0 | yes |
| autocfg | 1.5.1 | Apache-2.0 OR MIT | yes |
| base64 | 0.22.1 | MIT OR Apache-2.0 | yes |
| base64-simd | 0.8.0 | MIT | no |
| bindgen | 0.70.1 | BSD-3-Clause | yes |
| bindgen | 0.72.1 | BSD-3-Clause | yes |
| bit-set | 0.8.0 | Apache-2.0 OR MIT | yes |
| bit-vec | 0.8.0 | Apache-2.0 OR MIT | yes |
| bitflags | 2.13.2 | MIT OR Apache-2.0 | yes |
| bitvec | 1.1.1 | MIT | yes |
| boxed_error | 0.2.3 | MIT | yes |
| bumpalo | 3.20.4 | MIT OR Apache-2.0 | yes |
| bytemuck | 1.25.2 | Zlib OR Apache-2.0 OR MIT | yes |
| bytes | 1.12.2 | MIT | yes |
| calendrical_calculations | 0.2.4 | Apache-2.0 | yes |
| cc | 1.14.0 | MIT OR Apache-2.0 | yes |
| cexpr | 0.6.0 | Apache-2.0/MIT | yes |
| cfg-if | 1.0.5 | MIT OR Apache-2.0 | yes |
| clang-sys | 1.9.1 | Apache-2.0 | yes |
| cooked-waker | 5.0.0 | MPL-2.0 | yes |
| core_maths | 0.1.1 | MIT | yes |
| crc32fast | 1.5.6 | MIT OR Apache-2.0 | yes |
| data-encoding | 2.11.1 | MIT | yes |
| debugid | 0.8.0 | Apache-2.0 | yes |
| deno_core | 0.414.0 | MIT | no |
| deno_error | 0.7.1 | MIT | yes |
| deno_error_macro | 0.7.1 | MIT | no |
| deno_ops | 0.290.0 | MIT | no |
| deno_path_util | 0.6.4 | MIT | yes |
| deno_unsync | 0.4.4 | MIT | yes |
| deno_v8 | 0.6.0 | MIT | no |
| diplomat | 0.16.1 | MIT OR Apache-2.0 | yes |
| diplomat-runtime | 0.16.1 | MIT OR Apache-2.0 | yes |
| diplomat_core | 0.16.1 | MIT OR Apache-2.0 | yes |
| displaydoc | 0.2.7 | MIT OR Apache-2.0 | yes |
| either | 1.19.0 | MIT OR Apache-2.0 | yes |
| equivalent | 1.0.3 | Apache-2.0 OR MIT | yes |
| errno | 0.3.15 | MIT OR Apache-2.0 | yes |
| fastrand | 2.5.0 | Apache-2.0 OR MIT | yes |
| fdeflate | 0.3.7 | MIT OR Apache-2.0 | yes |
| find-msvc-tools | 0.1.18 | MIT OR Apache-2.0 | yes |
| flate2 | 1.1.11 | MIT OR Apache-2.0 | yes |
| foldhash | 0.2.0 | Zlib | yes |
| form_urlencoded | 1.2.3 | MIT OR Apache-2.0 | yes |
| fslock | 0.2.1 | MIT | yes |
| funty | 2.0.0 | MIT | yes |
| futures | 0.3.34 | MIT OR Apache-2.0 | yes |
| futures-channel | 0.3.34 | MIT OR Apache-2.0 | yes |
| futures-core | 0.3.34 | MIT OR Apache-2.0 | yes |
| futures-executor | 0.3.34 | MIT OR Apache-2.0 | yes |
| futures-io | 0.3.34 | MIT OR Apache-2.0 | yes |
| futures-macro | 0.3.34 | MIT OR Apache-2.0 | yes |
| futures-sink | 0.3.34 | MIT OR Apache-2.0 | yes |
| futures-task | 0.3.34 | MIT OR Apache-2.0 | yes |
| futures-util | 0.3.34 | MIT OR Apache-2.0 | yes |
| getrandom | 0.4.4 | MIT OR Apache-2.0 | yes |
| glob | 0.3.4 | MIT OR Apache-2.0 | yes |
| gzip-header | 1.1.0 | MIT/Apache-2.0 | yes |
| hashbrown | 0.17.2 | MIT OR Apache-2.0 | yes |
| heck | 0.5.0 | MIT OR Apache-2.0 | yes |
| home | 0.5.12 | MIT OR Apache-2.0 | yes |
| html5ever | 0.40.1 | MIT OR Apache-2.0 | yes |
| icu_calendar | 2.4.0 | Unicode-3.0 | yes |
| icu_calendar_data | 2.4.0 | Unicode-3.0 | yes |
| icu_collections | 2.4.0 | Unicode-3.0 | yes |
| icu_locale_core | 2.4.0 | Unicode-3.0 | yes |
| icu_locale_fallback | 2.4.0 | Unicode-3.0 | yes |
| icu_locale_fallback_data | 2.4.0 | Unicode-3.0 | yes |
| icu_normalizer | 2.4.0 | Unicode-3.0 | yes |
| icu_normalizer_data | 2.4.0 | Unicode-3.0 | yes |
| icu_properties | 2.4.0 | Unicode-3.0 | yes |
| icu_properties_data | 2.4.0 | Unicode-3.0 | yes |
| icu_provider | 2.4.0 | Unicode-3.0 | yes |
| idna | 1.1.0 | MIT OR Apache-2.0 | yes |
| idna_adapter | 1.2.2 | Apache-2.0 OR MIT | yes |
| if_chain | 1.0.3 | MIT/Apache-2.0 | yes |
| indexmap | 2.15.0 | Apache-2.0 OR MIT | yes |
| inventory | 0.3.25 | MIT OR Apache-2.0 | yes |
| itertools | 0.13.0 | MIT OR Apache-2.0 | yes |
| itoa | 1.0.19 | MIT OR Apache-2.0 | yes |
| ixdtf | 0.6.7 | Unicode-3.0 | yes |
| js-sys | 0.3.107 | MIT OR Apache-2.0 | yes |
| libc | 0.2.191 | MIT OR Apache-2.0 | yes |
| libloading | 0.8.9 | ISC | yes |
| libm | 0.2.16 | MIT | yes |
| linux-raw-sys | 0.4.15 | Apache-2.0 WITH LLVM-exception OR Apache-2.0 OR MIT | yes |
| litemap | 0.8.3 | Unicode-3.0 | yes |
| lock_api | 0.4.14 | MIT OR Apache-2.0 | yes |
| log | 0.4.35 | MIT OR Apache-2.0 | yes |
| markup5ever | 0.40.0 | MIT OR Apache-2.0 | yes |
| memchr | 2.8.4 | Unlicense OR MIT | yes |
| minimal-lexical | 0.2.1 | MIT/Apache-2.0 | yes |
| miniz_oxide | 0.8.9 | MIT OR Zlib OR Apache-2.0 | yes |
| miniz_oxide | 0.9.1 | MIT OR Zlib OR Apache-2.0 | yes |
| mio | 1.2.6 | MIT | yes |
| new_debug_unreachable | 1.0.6 | MIT | yes |
| nom | 7.1.3 | MIT | yes |
| num-bigint | 0.4.8 | MIT OR Apache-2.0 | yes |
| num-integer | 0.1.47 | MIT OR Apache-2.0 | yes |
| num-traits | 0.2.19 | MIT OR Apache-2.0 | yes |
| outref | 0.5.2 | MIT | yes |
| parking_lot | 0.12.5 | MIT OR Apache-2.0 | yes |
| parking_lot_core | 0.9.12 | MIT OR Apache-2.0 | yes |
| paste | 1.0.15 | MIT OR Apache-2.0 | yes |
| percent-encoding | 2.3.2 | MIT OR Apache-2.0 | yes |
| phf | 0.14.0 | MIT | yes |
| phf_codegen | 0.14.0 | MIT | yes |
| phf_generator | 0.14.0 | MIT | yes |
| phf_shared | 0.14.0 | MIT | yes |
| pin-project | 1.2.0 | Apache-2.0 OR MIT | yes |
| pin-project-internal | 1.2.0 | Apache-2.0 OR MIT | yes |
| pin-project-lite | 0.2.19 | Apache-2.0 OR MIT | yes |
| png | 0.18.1 | MIT OR Apache-2.0 | yes |
| potential_utf | 0.1.6 | Unicode-3.0 | yes |
| precomputed-hash | 0.1.1 | MIT | yes |
| prettyplease | 0.2.37 | MIT OR Apache-2.0 | yes |
| proc-macro2 | 1.0.107 | MIT OR Apache-2.0 | yes |
| quote | 1.0.47 | MIT OR Apache-2.0 | yes |
| r-efi | 7.2.0 | MIT OR Apache-2.0 OR LGPL-2.1-or-later | no |
| radium | 0.7.0 | MIT | yes |
| redox_syscall | 0.5.18 | MIT | yes |
| regex | 1.13.2 | MIT OR Apache-2.0 | yes |
| regex-automata | 0.4.19 | MIT OR Apache-2.0 | yes |
| regex-syntax | 0.8.12 | MIT OR Apache-2.0 | yes |
| resb | 0.1.2 | Unicode-3.0 | yes |
| rustc-hash | 1.1.0 | Apache-2.0/MIT | yes |
| rustc-hash | 2.1.4 | Apache-2.0 OR MIT | yes |
| rustix | 0.38.44 | Apache-2.0 WITH LLVM-exception OR Apache-2.0 OR MIT | yes |
| rustversion | 1.0.23 | MIT OR Apache-2.0 | yes |
| scopeguard | 1.2.0 | MIT OR Apache-2.0 | yes |
| serde | 1.0.230 | MIT OR Apache-2.0 | yes |
| serde_core | 1.0.230 | MIT OR Apache-2.0 | yes |
| serde_derive | 1.0.230 | MIT OR Apache-2.0 | yes |
| serde_json | 1.0.157 | MIT OR Apache-2.0 | yes |
| serde_v8 | 0.323.0 | MIT | no |
| shlex | 1.3.0 | MIT OR Apache-2.0 | yes |
| shlex | 2.0.1 | MIT OR Apache-2.0 | yes |
| signal-hook-registry | 1.4.9 | MIT OR Apache-2.0 | yes |
| simd-adler32 | 0.3.10 | MIT | yes |
| siphasher | 1.0.5 | MIT OR Apache-2.0 | yes |
| slab | 0.4.12 | MIT | yes |
| slotmap | 1.1.1 | Zlib | yes |
| smallvec | 1.16.6 | MIT OR Apache-2.0 | yes |
| socket2 | 0.6.7 | MIT OR Apache-2.0 | yes |
| sourcemap | 9.3.2 | BSD-3-Clause | yes |
| stable_deref_trait | 1.2.1 | MIT OR Apache-2.0 | yes |
| static_assertions | 1.1.0 | MIT OR Apache-2.0 | yes |
| strck | 1.0.0 | MIT | yes |
| strict-num | 0.1.1 | MIT | yes |
| string_cache | 0.11.0 | MIT OR Apache-2.0 | yes |
| string_cache_codegen | 0.11.2 | MIT OR Apache-2.0 | yes |
| stringcase | 0.4.0 | MIT | yes |
| strum | 0.27.2 | MIT | yes |
| strum_macros | 0.27.2 | MIT | yes |
| syn | 2.0.119 | MIT OR Apache-2.0 | yes |
| syn | 3.0.10 | MIT OR Apache-2.0 | yes |
| syn-match | 0.3.1 | MIT | yes |
| synstructure | 0.14.0 | MIT | yes |
| sys_traits | 0.1.30 | MIT | yes |
| sys_traits_macros | 0.1.0 | MIT | no |
| taffy | 0.16.1 | MIT | no |
| tap | 1.0.1 | MIT | yes |
| temporal_capi | 0.2.6 | MIT OR Apache-2.0 | yes |
| temporal_rs | 0.2.6 | MIT OR Apache-2.0 | yes |
| tendril | 0.5.1 | MIT OR Apache-2.0 | yes |
| thiserror | 2.0.21 | MIT OR Apache-2.0 | yes |
| thiserror-impl | 2.0.21 | MIT OR Apache-2.0 | yes |
| timezone_provider | 0.2.6 | MIT OR Apache-2.0 | yes |
| tiny-skia | 0.12.0 | BSD-3-Clause | yes |
| tiny-skia-path | 0.12.0 | BSD-3-Clause | yes |
| tinystr | 0.8.5 | Unicode-3.0 | yes |
| tokio | 1.54.2 | MIT | yes |
| tokio-macros | 2.7.2 | MIT | yes |
| unicode-id-start | 1.5.0 | (MIT OR Apache-2.0) AND Unicode-3.0 | yes |
| unicode-ident | 1.0.27 | (MIT OR Apache-2.0) AND Unicode-3.0 | yes |
| url | 2.5.9 | MIT OR Apache-2.0 | yes |
| utf8_iter | 1.1.0 | Apache-2.0 OR MIT | yes |
| utf_types | 1.0.0 | Apache-2.0 OR MIT | yes |
| uuid | 1.29.3 | Apache-2.0 OR MIT | yes |
| v8 | 158.1.0 | MIT | no |
| v8x | 149.4.0-rc.4 | MIT OR Apache-2.0 | yes |
| version_check | 0.9.5 | MIT/Apache-2.0 | yes |
| vsimd | 0.8.0 | MIT | no |
| wasi | 0.11.1+wasi-snapshot-preview1 | Apache-2.0 WITH LLVM-exception OR Apache-2.0 OR MIT | yes |
| wasm-bindgen | 0.2.130 | MIT OR Apache-2.0 | yes |
| wasm-bindgen-macro | 0.2.130 | MIT OR Apache-2.0 | yes |
| wasm-bindgen-macro-support | 0.2.130 | MIT OR Apache-2.0 | yes |
| wasm-bindgen-shared | 0.2.130 | MIT OR Apache-2.0 | yes |
| wasm_dep_analyzer | 0.4.0 | MIT | yes |
| web_atoms | 0.3.0 | MIT OR Apache-2.0 | yes |
| which | 6.0.3 | MIT | yes |
| winapi | 0.3.9 | MIT/Apache-2.0 | yes |
| winapi-i686-pc-windows-gnu | 0.4.0 | MIT/Apache-2.0 | no |
| winapi-x86_64-pc-windows-gnu | 0.4.0 | MIT/Apache-2.0 | no |
| windows-link | 0.2.1 | MIT OR Apache-2.0 | yes |
| windows-sys | 0.59.0 | MIT OR Apache-2.0 | yes |
| windows-sys | 0.61.2 | MIT OR Apache-2.0 | yes |
| windows-targets | 0.52.6 | MIT OR Apache-2.0 | yes |
| windows_aarch64_gnullvm | 0.52.6 | MIT OR Apache-2.0 | yes |
| windows_aarch64_msvc | 0.52.6 | MIT OR Apache-2.0 | yes |
| windows_i686_gnu | 0.52.6 | MIT OR Apache-2.0 | yes |
| windows_i686_gnullvm | 0.52.6 | MIT OR Apache-2.0 | yes |
| windows_i686_msvc | 0.52.6 | MIT OR Apache-2.0 | yes |
| windows_x86_64_gnu | 0.52.6 | MIT OR Apache-2.0 | yes |
| windows_x86_64_gnullvm | 0.52.6 | MIT OR Apache-2.0 | yes |
| windows_x86_64_msvc | 0.52.6 | MIT OR Apache-2.0 | yes |
| winsafe | 0.0.19 | MIT | yes |
| writeable | 0.6.4 | Unicode-3.0 | yes |
| wyz | 0.5.1 | MIT | yes |
| yoke | 0.8.4 | Unicode-3.0 | yes |
| yoke-derive | 0.8.4 | Unicode-3.0 | yes |
| zerofrom | 0.1.8 | Unicode-3.0 | yes |
| zerofrom-derive | 0.1.8 | Unicode-3.0 | yes |
| zerotrie | 0.2.5 | Unicode-3.0 | yes |
| zerovec | 0.11.9 | Unicode-3.0 | yes |
| zerovec-derive | 0.11.7 | Unicode-3.0 | yes |
| zlib-rs | 0.6.9 | Zlib | yes |
| zmij | 1.0.23 | MIT | yes |
| zoneinfo64 | 0.3.0 | Unicode-3.0 | yes |
