# HostNavik — a Rust browser engine without Chromium

HostNavik is an early-stage, open-source browser engine written in Rust,
built for AI agents that need to read and interact with web pages without
launching a full Chromium browser. It uses the V8 JavaScript engine
(through `deno_core`) — V8 alone, with no Chromium — together with our own
DOM, layout, and painting code.

**Status: early and experimental.** HostNavik is not a finished browser
and is not ready for production use. This README describes what exists
today, what is still missing, and what is being worked on, so that anyone,
anywhere in the world, can evaluate it honestly, try it, and contribute.

> **Warning — trusted JavaScript only.** JavaScript currently runs
> in-process and the security hardening list is still open (see below).
> Today HostNavik is suitable only for **trusted JavaScript**: your own
> scripts and agent code. Do not run arbitrary, untrusted website
> JavaScript in it expecting browser-grade isolation. A sandboxed
> renderer process is planned but not built yet.

## Where this crate lives

In the repository, this crate lives under `crates/hostnavik-stack-spike/`.
It is separate from the merged crate at the repository root, and the two
have separate status: a feature, fix, or measurement in one does not
automatically apply to the other. The status numbers and claims in this
README describe this crate only; see the root crate's own README for its
status.

## Current status (honest)

- **Page parity: 7/42** on our internal feature-parity checklist. The
  seventh row (served-page loading over HTTP with DOM/JavaScript) passed
  builder, independent-verifier, and manager served-page probes in a
  combined build on 2026-12-14. The other 35 rows are still open or
  partial; this is early work, not a finished browser.
- **Security hardening: P0 list open (0/15 closed).** See the
  trusted-JavaScript warning above. Hardening of the V8 bootstrap
  surface is in progress; until a combined build passes independent
  verification, assume bootstrap internals may still be reachable from
  page JavaScript and do not run untrusted pages.
- **DOM binding: in progress.** Connecting page JavaScript to the Rust
  DOM (`document.title`, `textContent`, `innerHTML`, `querySelector`,
  `createElement`, `appendChild`, `console.*`, and friends, behind the
  `v8` Cargo feature) is the current work. Until a combined build passes
  its tests and the parity checklist is re-measured, this work is not
  counted in the parity number above.
- **HTTP fetch mode: plain HTTP only.** `run [--allow-local] <http://…>`
  loads a page with SSRF guards (private/loopback/metadata addresses
  blocked by default; `--allow-local` opens loopback only), redirect,
  size, and timeout caps. HTTPS loading is not implemented yet and is
  refused with a clear error, never silently downgraded.
- **Performance: narrow-scope measurement only.** On one shared VM with
  localhost fixture pages, the default build (no JavaScript engine)
  fetched and parsed static pages faster and with less memory than
  Obscura 0.2.9 in the same test, while doing less work: it does not
  run page JavaScript in that build and cannot load HTTPS. We do
  **not** claim HostNavik is ahead of Obscura overall. A like-for-like
  JavaScript-build comparison on an idle machine is still pending.
  Numbers will be published only with reproducible, same-method
  measurements on named hardware, with correctness checked
  first.

## What works today

- **HTML parsing** with Servo's `html5ever` into our own index-arena DOM
  (original code, our own tree sink and node types), including title,
  text, and link extraction and malformed-HTML recovery.
- **JavaScript execution** with a real V8 isolate per worker thread
  (via `deno_core`, behind the `v8` Cargo feature), with a per-isolate
  heap cap. Synchronous scripts only for now; the event loop, timers,
  and async APIs are not wired up yet. The default build has no
  JavaScript engine and returns explicit, labelled stub errors instead
  of faking results.
- **Layout** with `taffy` (block/flex-column tree). This is a crude
  layout: no CSS cascade and no font shaping yet.
- **Painting** with `tiny-skia` to an 800×600 PNG (boxes and text
  placeholder bars; no font rasterizer yet).
- **CDP-like JSON-RPC over stdio**, guarded by a token
  (`HOSTNAVIK_TOKEN`): navigate with inline HTML, read the DOM tree,
  capture a screenshot. This is CDP-*like*, not a drop-in Chrome DevTools
  Protocol server for Puppeteer/Playwright yet.
- **MCP tool surface** (tools list plus navigate/snapshot over the real
  DOM), so AI agents can drive it. Tools that are not implemented are
  labelled as stubs in the tool list.
- **Parallel page workers**: multiple pages processed on separate
  threads, each with its own isolate, verified to match sequential
  results.

## What does not work yet

- A re-measured parity number for the DOM binding (in progress, see
  above); `outerHTML` code has landed but is not counted as done until
  the combined build passes a real page test and the checklist is
  re-measured.
- HTTPS loading: it does not exist yet and is refused with a clear
  error (plain-HTTP served-page loading is the parity row counted
  above). Anything not implemented returns an explicit, labelled
  error — stubs are never faked.
- CSS (none yet; layout uses tag-based block rules only).
- Events, input (mouse/keyboard), cookies/storage, forms in the page
  JavaScript surface, iframes, WebGL, PDF, and most other browser
  features.
- Sandboxed rendering of untrusted websites (see the warning above).

## Why build this?

AI agents increasingly need a browser they can embed, script, and run
cheaply — on a small server, in CI, or inside another program — without
shipping a full Chromium. HostNavik explores how far a small, original
Rust engine (V8 for JavaScript, our own DOM/layout/paint, CDP-like and
MCP surfaces for agents) can go, with honest measurements at each step.
The stack direction was inspired by the Obscura project; no Obscura code
is included — all HostNavik code is original, and third-party libraries
are credited in `CREDITS.md`. We make no claim to have beaten Obscura or
any other engine; that claim would require the same-method measurement
described above, which has not happened.

## Getting started

You need a Rust toolchain. The default build has no JavaScript engine and
stays light; the `v8` feature adds `deno_core`/V8 (note: its build script
downloads a prebuilt V8 static library, so the first `v8` build needs
network access and produces a much larger binary).

```sh
# From the repository root, enter this crate first
cd crates/hostnavik-stack-spike

# Run the tests (default build, no V8)
cargo test

# Run the demo and write a screenshot PNG
cargo run --release -- demo spike.png

# Build and test with the real V8 JavaScript engine
cargo test --features v8

# Run a local HTML file's inline scripts through the DOM binding
cargo run --release --features v8 -- run page.html
```

Serve mode refuses to start without a token:

```sh
HOSTNAVIK_TOKEN=choose-a-long-random-token cargo run --release -- cdp-stdio
```

## Security notes for users

- Treat HostNavik today as a tool for **trusted pages and trusted
  scripts only**. Do not point it at untrusted websites expecting
  browser-grade isolation; the renderer sandbox is not built yet and the
  security P0 list is open (0/15 closed).
- Keep the `HOSTNAVIK_TOKEN` secret; anyone with the token can drive the
  engine.
- `innerHTML` is an injection sink by design (as in every browser).
  Prefer `textContent` for untrusted strings.

## Contributing

Issues, measurements, and pull requests are welcome from anywhere in the
world. The most useful contributions right now are: DOM-binding
correctness tests, security hardening (caps, sandboxing, fuzzing),
CSS/layout work, and reproducible benchmarks. Please keep claims honest:
a feature counts when a combined build passes its tests, and performance
numbers need the hardware and method stated.

## Licence

MIT. See `LICENSE` for the full text, `CREDITS.md` for third-party
credits (including `deno_core`/V8, `html5ever`, `taffy`, and
`tiny-skia`), and `NOTICES.md` for the third-party licence notices.
