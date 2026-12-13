# HostNavik — Rust AI Browser Without Chromium

**Fast. Light. Yours. Built for humans and AI agents alike.**

HostNavik is an experimental local browser core written in Rust.
The goal is simple: open the web **without Chromium**, using as little
RAM as possible, with speed and safety built in from the start.

It is made so that **AI agents can use the web too**: a small, local,
scriptable browser core that an AI assistant can drive to fetch, read,
and act on pages, without carrying a giant Chromium engine everywhere.

Built by **ViBAAN (Host)** for everyone, everywhere. Anyone in the world
can read the code, run it, learn from it, and build on it under the
MIT license.

## Why HostNavik?

- **No Chromium** — a small, original Rust core instead of a giant engine
- **Low RAM** — designed for modest machines and small servers
- **Fast** — native Rust fetch, parse, and sandbox paths
- **Private by design** — local first, sealed profiles, secret redaction
- **Open for all** — MIT licensed, free to use and improve
- **AI-ready** — designed for AI agents to browse safely on your behalf

## What works today

- Own HTTP/TLS fetch path (rustls)
- Cookie jar and sealed profile storage
- Form submission
- Encoding and HTML entity decoding
- Secret-redaction layer for outgoing text
- DOM + timer JavaScript sandbox (supervisor + runner on Node)

## Honest status

This is **early staging code, not a finished browser** (checked 2026-12-14):

- Feature parity: **6/42**
- P0 security issues closed: **0/15**
- Merged crate tests: **300 pass, 0 fail** (redaction HN-P24 fixed; fresh verifier probe: 307 pass, 0 fail)
- Replacing Chromium today: **NO-GO**
- No 10x speed claim — that proof does not exist yet

What is missing: a full layout/painting engine, reliable rendering of
everyday websites, and production-grade security. That is the work ahead,
and it is happening in the open.


## HostNavik vs Obscura (honest comparison)

Obscura (h4ckf0r0day/obscura, Apache-2.0) is a mature Rust headless
browser. Its published benchmark numbers are **Obscura's**, measured on
its own engine — not HostNavik's.

| | Obscura | HostNavik (today) |
|---|---|---|
| Engine | Rust + V8 JavaScript, CDP/MCP | Rust core, JS sandbox via Node runner |
| Chromium | Not used | Not used in this core; **not yet a Chromium replacement (NO-GO)** |
| RAM (published) | ~27-31 MB/process on fixtures, median peak RSS 64.2 MB on 98 real pages (their benchmark) | Not yet measured head-to-head |
| Speed (published) | Fast on fixtures; median 5.2 s vs Chrome 2.1 s on 98 real pages (their benchmark) | No speed claim; no 10x claim |
| Tests | Their suite | **300 pass, 0 fail** (307 with verifier probe) |
| Feature parity | Broad | **6/42** |
| P0 security closed | Their record | **0/15** (not yet fresh-verifier proven) |
| License | Apache-2.0 | MIT |

HostNavik is original code, not a copy of Obscura. The goal is to earn
comparable numbers with live proof, step by step, in the open.

## Try it

You need a Rust toolchain (cargo). The JS sandbox also uses Node and Python 3.

```sh
git clone https://github.com/xvibaan/hostnavik.git
cd hostnavik
cargo check
cargo test
```

## Roadmap

1. Merge all engine pieces into one crate with a fresh verifier pass
2. Close the P0 security list
3. Raise parity step by step with live proof on real pages
4. Profile persistence, downloads, screenshots, automation API
5. Measure RAM and speed honestly against existing Rust browsers

## Contributing

Issues, ideas, and pull requests are welcome from every country.
Please keep claims honest: show a measurement, not a slogan.

## License

MIT — see `LICENSE`. Third-party crates keep their own licenses
(rustls, ring, flate2, brotli-decompressor, chacha20poly1305,
webpki-roots); their code is not copied here, it comes from Cargo.

---

*HostNavik — bina Chromium, kam RAM, tez speed. Duniya bhar ke liye khula.*
