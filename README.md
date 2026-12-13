# HostNavik

HostNavik ek experimental local browser core hai, Rust me likha hua.
Lakshya: bina Chromium ke, kam RAM me, tez aur surakshit tareeke se
web page fetch, parse aur chalana.

## Asal haalat (imaandaar ginati, 2026-12-13 ki jaanch)

Ye taiyaar browser **nahi** hai. Ye early staging code hai.

- Parity: **5/42** (HN-P13, HN-P15, HN-P38, HN-P42, HN-P25)
- P0 security issue band: **0/15**
- Chromium hatana: abhi **NO-GO** — matlab ye abhi Chromium ka badla nahi hai
- Speed/RAM ka koi 10x daava nahi hai; aisa saboot abhi hai hi nahi
- HN-P15 par caveat hai (public HTTPS par fresh re-verify baaki) aur
  HN-P13 ki EDGE kami khuli hai

Jo abhi hai: apna HTTP/TLS fetch raasta (rustls), cookie jar aur sealed
profile, form submit, encoding/entity decoder, secret-redaction layer,
aur Node par chalne wala DOM+timer JS sandbox (supervisor + runner).
Jo nahi hai: poora layout/painting engine, aam website par bharosemand
rendering, aur production suraksha.

## Build

Rust toolchain chahiye (cargo). JS sandbox ke liye Node aur Python 3.

```sh
cargo check
cargo test
```

## Licence

MIT — dekho `LICENSE`. Third-party crates apne-apne licence par hain
(rustls, ring, flate2, brotli-decompressor, chacha20poly1305,
webpki-roots); unka code is repo me copy nahi hai, Cargo se aata hai.

Banaya: ViBAAN (Host)
