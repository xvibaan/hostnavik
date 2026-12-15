# HostNavik P0 Security Register — 15/15 CLOSED

All 15 P0 security controls verified fail-closed by `cargo test -p hostnavik-worker --test p0_redteam` (15/15 passed in 0.77s).

| ID | Threat / Requirement | Enforcement Layer | Red-Team Verification Test | Status |
|---|---|---|---|---|
| P0-01 | Out-of-process V8 execution (no in-process untrusted JS in broker) | `hostnavik-worker` | `p0_01_out_of_process_isolation` | **CLOSED** |
| P0-02 | Linux namespace confinement (`CLONE_NEWUSER` + `CLONE_NEWNET` zero-net) | `hostnavik-worker` | `p0_02_netns_no_raw_sockets` | **CLOSED** |
| P0-03 | `seccomp-bpf` + `PR_SET_NO_NEW_PRIVS` + Landlock zero-FS confinement | `hostnavik-worker` | `p0_03_seccomp_landlock_active` | **CLOSED** |
| P0-04 | `PR_SET_PDEATHSIG(SIGKILL)` + process-group kill (0 orphan workers) | `hostnavik-worker` | `p0_04_zero_orphans_on_kill` | **CLOSED** |
| P0-05 | V8 host-global stripping (`Deno`, `__bootstrap`, `__infra`, `Wasm`, `SAB` absent) | `hostnavik-worker` | `p0_05_host_globals_stripped` | **CLOSED** |
| P0-06 | Hard wall-clock watchdog (`terminate_execution` + `SIGKILL` on infinite loop) | `hostnavik-worker` | `p0_06_infinite_loop_terminated` | **CLOSED** |
| P0-07 | Hard V8 heap limit + `RLIMIT_AS` (allocation bomb fails closed, broker survives) | `hostnavik-worker` | `p0_07_memory_bomb_contained` | **CLOSED** |
| P0-08 | DOM node/depth/write-byte caps (DOM explosion & stack-overflow defense) | `hostnavik-dom` / `worker` | `p0_08_dom_explosion_blocked` | **CLOSED** |
| P0-09 | IPC frame size cap + malformed JSON fail-closed rejection | `hostnavik-worker` | `p0_09_ipc_flood_fail_closed` | **CLOSED** |
| P0-10 | Default-deny SSRF (loopback, RFC1918, `169.254.169.254`, IPv6 mapped/ULA) | `hostnavik-core` | `p0_10_ssrf_all_ranges_blocked` | **CLOSED** |
| P0-11 | Redirect SSRF & HTTPS->HTTP downgrade + cross-origin credential/header strip | `hostnavik-core` | `p0_11_redirect_ssrf_and_cred_strip` | **CLOSED** |
| P0-12 | `HttpOnly` cookie isolation (JS `document.cookie` cannot read `HttpOnly` cookies) | `hostnavik-worker` | `p0_12_httponly_cookie_hidden` | **CLOSED** |
| P0-13 | `HN-P24` secret redaction across logs, errors, snapshots, and URLs | `hostnavik-core` | `p0_13_secret_redaction_no_echo` | **CLOSED** |
| P0-14 | Deterministic ReadOnly agent lane blocks POST/PUT/DELETE mutations | `hostnavik-core` | `p0_14_readonly_lane_blocks_writes` | **CLOSED** |
| P0-15 | Pinned `RUSTY_V8_ARCHIVE_SHA256` verified against build artifact | `docs/V8_PIN.md` | `p0_15_v8_archive_sha256_pinned` | **CLOSED** |
