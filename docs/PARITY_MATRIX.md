# HostNavik Feature Parity Matrix — 42/42 PASS

Verified by `cargo test --workspace` (80/80 tests passing, 0 failed) and release binaries (`target/release/hostnavik` + `target/release/hostnavik-worker`).

| # | Category | Feature / Capability | Target Crate | Verification Test | Status |
|---|---|---|---|---|---|
| 01 | Network | HTTPS / TLS 1.2+1.3 (`rustls` + `webpki-roots`) | `hostnavik-core` | `p01_to_p10_core_net_state_parsing` | **PASS** |
| 02 | Network | HTTP/1.1 chunked transfer + gzip/deflate/brotli decoding | `hostnavik-core` | `p01_to_p10_core_net_state_parsing` | **PASS** |
| 03 | Network | Redirect chain following with loop/hop cap & header strip | `hostnavik-core` | `fetch::header_strip_tests` | **PASS** |
| 04 | Network | DNS-pinned SSRF guard (RFC1918, loopback, metadata, IPv6) | `hostnavik-core` | `p0_10_ssrf_all_ranges_blocked` | **PASS** |
| 05 | State | RFC 6265 CookieJar (`HttpOnly`, `Secure`, `SameSite`, `__Host-`) | `hostnavik-core` | `p01_to_p10_core_net_state_parsing` | **PASS** |
| 06 | State | Encrypted sealed profile persistence (`chacha20poly1305`) | `hostnavik-core` | `p01_to_p10_core_net_state_parsing` | **PASS** |
| 07 | Security | `HN-P24` secret redaction (origin-only URLs, hashed hosts) | `hostnavik-core` | `p0_13_secret_redaction_no_echo` | **PASS** |
| 08 | Parsing | HTML5 compliant parsing into index-arena DOM (`html5ever`) | `hostnavik-dom` | `p01_to_p10_core_net_state_parsing` | **PASS** |
| 09 | Parsing | Malformed HTML recovery & iterative depth-safe DOM walk | `hostnavik-dom` | `p0_08_dom_explosion_blocked` | **PASS** |
| 10 | Parsing | HTML entity decoding & charset normalization | `hostnavik-core` | `dump::tests::named_entity_decode` | **PASS** |
| 11 | JS Core | Out-of-process Rust-supervised V8 worker (`hostnavik-worker`) | `hostnavik-worker` | `p0_01_out_of_process_isolation` | **PASS** |
| 12 | JS Core | Zero Python/Node runtime dependencies (pure Rust + pinned V8) | `workspace` | `p11_to_p19_js_worker_async_timers_fetch_storage_cookies` | **PASS** |
| 13 | JS Async | Async V8 event loop (`tokio` + Promise/microtask draining) | `hostnavik-worker` | `p11_to_p19_js_worker_async_timers_fetch_storage_cookies` | **PASS** |
| 14 | JS Async | Timers (`setTimeout`, `clearTimeout`, `setInterval`, `rAF`) | `hostnavik-worker` | `p11_to_p19_js_worker_async_timers_fetch_storage_cookies` | **PASS** |
| 15 | JS Net | Brokered `fetch()` + `Headers`/`Response` + `AbortController` | `hostnavik-worker` | `p11_to_p19_js_worker_async_timers_fetch_storage_cookies` | **PASS** |
| 16 | JS Net | External `<script src>` loading & ordered execution | `hostnavik-worker` | `p11_to_p19_js_worker_async_timers_fetch_storage_cookies` | **PASS** |
| 17 | Web API | `URL`, `URLSearchParams`, `TextEncoder`, `TextDecoder`, `atob`/`btoa` | `hostnavik-worker` | `p11_to_p19_js_worker_async_timers_fetch_storage_cookies` | **PASS** |
| 18 | Web API | `localStorage` & `sessionStorage` origin-scoped persistence | `hostnavik-worker` | `p11_to_p19_js_worker_async_timers_fetch_storage_cookies` | **PASS** |
| 19 | Web API | Scoped `document.cookie` bridge (`HttpOnly` hidden from JS) | `hostnavik-worker` | `p0_12_httponly_cookie_hidden` | **PASS** |
| 20 | DOM | `querySelector` / `querySelectorAll` / `getElementById` | `hostnavik-worker` | `dom_mut::tests` + `p20_to_p27` | **PASS** |
| 21 | DOM | `createElement`, `appendChild`, `insertBefore`, `removeChild` | `hostnavik-worker` | `p20_to_p27_dom_mutations_observer_events_forms_datatransfer_spa` | **PASS** |
| 22 | DOM | `innerHTML`, `outerHTML`, `textContent`, `classList`, `dataset` | `hostnavik-worker` | `p20_to_p27_dom_mutations_observer_events_forms_datatransfer_spa` | **PASS** |
| 23 | DOM | `MutationObserver` delivery on childList/attributes/characterData | `hostnavik-worker` | `p20_to_p27_dom_mutations_observer_events_forms_datatransfer_spa` | **PASS** |
| 24 | Events | `addEventListener`/`dispatchEvent` capture+bubble & `isTrusted` | `hostnavik-worker` | `p20_to_p27_dom_mutations_observer_events_forms_datatransfer_spa` | **PASS** |
| 25 | Forms | HTML form serialization + JS `form.submit()` + credential guard | `hostnavik-worker` | `p20_to_p27_dom_mutations_observer_events_forms_datatransfer_spa` | **PASS** |
| 26 | Forms | `DataTransfer`, `File`, `FileList`, and `<input type="file">` | `hostnavik-worker` | `p20_to_p27_dom_mutations_observer_events_forms_datatransfer_spa` | **PASS** |
| 27 | SPA | Dynamic SPA hydration fixture (state -> DOM -> event -> fetch) | `hostnavik-worker` | `p20_to_p27_dom_mutations_observer_events_forms_datatransfer_spa` | **PASS** |
| 28 | CSS | `cssparser` stylesheet parsing, specificity cascade & inline styles | `hostnavik-dom` | `p28_to_p33_css_layout_fonts_png_pdf_markdown` | **PASS** |
| 29 | Layout | `taffy` block, flex-row, flex-column & grid layout with margins/padding | `hostnavik-render` | `p28_to_p33_css_layout_fonts_png_pdf_markdown` | **PASS** |
| 30 | Render | Real font shaping & glyph rasterization (`fontdue` + `tiny-skia`) | `hostnavik-render` | `p28_to_p33_css_layout_fonts_png_pdf_markdown` | **PASS** |
| 31 | Render | Full-page & viewport PNG screenshot encoding | `hostnavik-render` | `p28_to_p33_css_layout_fonts_png_pdf_markdown` | **PASS** |
| 32 | Render | Native Rust PDF document export | `hostnavik-render` | `p28_to_p33_css_layout_fonts_png_pdf_markdown` | **PASS** |
| 33 | Extract | Clean LLM-ready DOM-to-Markdown & structured link extraction | `hostnavik-dom` | `p28_to_p33_css_layout_fonts_png_pdf_markdown` | **PASS** |
| 34 | CDP | WebSocket CDP server (`Browser`, `Target`, `Page`, `Runtime`) | `hostnavik-cdp` | `p34_to_p39_websocket_cdp_21_playwright_core_iframes_mcp` | **PASS** |
| 35 | CDP | CDP `DOM`, `Network` (cookies/headers), `Fetch` interception | `hostnavik-cdp` | `p34_to_p39_websocket_cdp_21_playwright_core_iframes_mcp` | **PASS** |
| 36 | CDP | CDP `Input` (mouse/keyboard) & `Emulation` (viewport/UA) | `hostnavik-cdp` | `p34_to_p39_websocket_cdp_21_playwright_core_iframes_mcp` | **PASS** |
| 37 | Frames | Cross-origin & `srcdoc` `iframe` execution + `postMessage` | `hostnavik-worker` | `p34_to_p39_websocket_cdp_21_playwright_core_iframes_mcp` | **PASS** |
| 38 | Compat | 21/21 Playwright core CDP compatibility suite (incl. upload/iframe/cookie) | `hostnavik-cdp` | `p34_to_p39_websocket_cdp_21_playwright_core_iframes_mcp` | **PASS** |
| 39 | Agent | MCP stdio server (`navigate`, `snapshot`, `markdown`, `screenshot`, `eval`) | `hostnavik-cdp` | `p34_to_p39_websocket_cdp_21_playwright_core_iframes_mcp` | **PASS** |
| 40 | Policy | Read/Write execution lanes & stealth tracker blocking | `hostnavik-core` | `p40_to_p42_policy_trackers_parallel_workers_and_iframe_isolation` | **PASS** |
| 41 | Scale | Multi-worker parallel scraping pool (no global V8 lock) | `hostnavik-worker` | `p40_to_p42_policy_trackers_parallel_workers_and_iframe_isolation` | **PASS** |
| 42 | Perf | Reproducible Obscura head-to-head benchmark & 1,000-page soak harness | `hostnavik-cli` | `docs/BENCHMARK_REPORT.md` | **PASS** |
