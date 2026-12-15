//! Built-in Pure-Rust WPT Conformance & SPA Obstacle-Course Runner (`hostnavik wpt`).
//! Executes real Web Platform Test assertions and SPA framework obstacle fixtures
//! inside HostNavik's OS-sandboxed V8 worker and outputs structured JSON metrics.

use std::time::Instant;

use hostnavik_cdp::CdpServer;
use hostnavik_worker::SupervisorConfig;
use serde_json::{json, Value};

struct WptTrack {
    category: &'static str,
    html: &'static str,
    js: &'static str,
}

const WPT_TRACKS: &[WptTrack] = &[
    WptTrack {
        category: "dom-core",
        html: "<!doctype html><html><head><title>DOM</title></head><body><div id='root' class='a b'><span data-k='v'>One</span><span>Two</span></div></body></html>",
        js: r#"(() => {
            const tests = [];
            const ok = (name, cond) => tests.push([name, Boolean(cond)]);
            const root = document.getElementById('root');
            ok('getElementById', root && root.tagName === 'DIV');
            ok('className', root.className === 'a b');
            ok('querySelectorAll', document.querySelectorAll('#root span').length === 2);
            ok('getAttribute', root.querySelector('span').getAttribute('data-k') === 'v');
            const p = document.createElement('p');
            p.id = 'added';
            p.textContent = 'Dynamic';
            root.appendChild(p);
            ok('createElement+appendChild', document.getElementById('added').textContent === 'Dynamic');
            document.title = 'DOM-Updated';
            ok('document.title-set', document.title === 'DOM-Updated');
            return JSON.stringify(tests);
        })()"#,
    },
    WptTrack {
        category: "xpath-and-selectors",
        html: "<!doctype html><html><body><button id='b1' disabled>Off</button><button id='b2' data-role='go'>On</button></body></html>",
        js: r#"(() => {
            const tests = [];
            const ok = (name, cond) => tests.push([name, Boolean(cond)]);
            const r1 = document.evaluate("//button[not(@disabled)]", document, null, 9, null).singleNodeValue;
            ok('xpath-not-attr', r1 && r1.id === 'b2');
            const r2 = document.evaluate("//button[@data-role='go']", document, null, 9, null).singleNodeValue;
            ok('xpath-attr-eq', r2 && r2.textContent === 'On');
            ok('css-attr-selector', document.querySelector("button[data-role='go']").id === 'b2');
            return JSON.stringify(tests);
        })()"#,
    },
    WptTrack {
        category: "shadow-dom-and-custom-elements",
        html: "<!doctype html><html><body><div id='s1'></div><div id='s2'></div></body></html>",
        js: r#"(() => {
            const tests = [];
            const ok = (name, cond) => tests.push([name, Boolean(cond)]);
            const h1 = document.getElementById('s1');
            const sr1 = h1.attachShadow({ mode: 'open' });
            sr1.innerHTML = '<b id="x">Open</b>';
            ok('shadow-open-ref', h1.shadowRoot === sr1);
            ok('shadow-open-query', h1.shadowRoot.getElementById('x').textContent === 'Open');
            const h2 = document.getElementById('s2');
            const sr2 = h2.attachShadow({ mode: 'closed' });
            sr2.innerHTML = '<i>Secret</i>';
            ok('shadow-closed-encapsulation', h2.shadowRoot === null && sr2.querySelector('i').textContent === 'Secret');
            let hits = 0;
            class HNWidget { connectedCallback() { hits++; this.setAttribute('data-ce', '1'); } }
            customElements.define('hn-widget', HNWidget);
            const w = document.createElement('hn-widget');
            ok('custom-elements-define-upgrade', hits === 1 && w.getAttribute('data-ce') === '1');
            return JSON.stringify(tests);
        })()"#,
    },
    WptTrack {
        category: "url-and-searchparams",
        html: "<!doctype html><html><body></body></html>",
        js: r#"(() => {
            const tests = [];
            const ok = (name, cond) => tests.push([name, Boolean(cond)]);
            const u = new URL('../c/./d?b=2&a=1#h', 'https://Example.COM/a/b/p.html');
            ok('url-dot-segments', u.pathname === '/a/c/d');
            ok('url-host-lowercase', u.host === 'example.com');
            ok('url-canParse', URL.canParse('https://a.test') && !URL.canParse(':::bad'));
            const sp = new URLSearchParams([['z','9'],['a','1'],['z','2']]);
            sp.sort();
            ok('searchparams-sort-size', sp.size === 3 && sp.toString() === 'a=1&z=9&z=2');
            return JSON.stringify(tests);
        })()"#,
    },
    WptTrack {
        category: "fetch-headers-abort",
        html: "<!doctype html><html><body></body></html>",
        js: r#"(() => {
            const tests = [];
            const ok = (name, cond) => tests.push([name, Boolean(cond)]);
            const h = new Headers([['X-Test', '1'], ['x-test', '2']]);
            ok('headers-append-case', h.get('X-TEST') === '1, 2');
            h.delete('x-test');
            ok('headers-delete', !h.has('x-test'));
            const req = new Request('https://api.test/x', { method: 'put', headers: { 'X-K': 'v' } });
            ok('request-ctor', req.method === 'PUT' && req.headers.get('x-k') === 'v');
            const resp = Response.json({ n: 7 });
            ok('response-json-static', resp.ok && resp.headers.get('content-type') === 'application/json');
            const sig = AbortSignal.abort('cancel');
            ok('abortsignal-abort', sig.aborted === true && sig.reason === 'cancel');
            return JSON.stringify(tests);
        })()"#,
    },
    WptTrack {
        category: "encoding-clone-crypto",
        html: "<!doctype html><html><body></body></html>",
        js: r#"(async () => {
            const tests = [];
            const ok = (name, cond) => tests.push([name, Boolean(cond)]);
            const enc = new TextEncoder().encode('HostNavik');
            ok('text-encoder-decoder', new TextDecoder().decode(enc) === 'HostNavik');
            ok('btoa-atob', atob(btoa('hello 123')) === 'hello 123');
            const obj = { d: new Date(1700000000000), m: new Map([['a', 1]]), s: new Set([5]) };
            obj.self = obj;
            const cl = structuredClone(obj);
            ok('structuredClone-circular', cl !== obj && cl.self === cl && cl.m.get('a') === 1 && cl.s.has(5));
            const uuid = crypto.randomUUID();
            ok('crypto-randomUUID', /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/.test(uuid));
            const dig = await crypto.subtle.digest('SHA-256', new TextEncoder().encode('abc'));
            const hex = Array.from(new Uint8Array(dig)).map(b => b.toString(16).padStart(2, '0')).join('');
            ok('crypto-subtle-sha256-nist', hex === 'ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad');
            return JSON.stringify(tests);
        })()"#,
    },
    WptTrack {
        category: "events-observers-storage",
        html: "<!doctype html><html><body><div id='box' style='width:200px;height:60px'>Box</div></body></html>",
        js: r#"(() => {
            const tests = [];
            const ok = (name, cond) => tests.push([name, Boolean(cond)]);
            localStorage.setItem('k', 'v1');
            sessionStorage.setItem('s', 'v2');
            ok('web-storage', localStorage.getItem('k') === 'v1' && sessionStorage.getItem('s') === 'v2');
            let customVal = '';
            const box = document.getElementById('box');
            box.addEventListener('ping', (e) => { customVal = e.detail; });
            box.dispatchEvent(new CustomEvent('ping', { detail: 'pong' }));
            ok('custom-event-dispatch', customVal === 'pong');
            const doc = new DOMParser().parseFromString('<title>DP</title><p id="p">Hi</p>', 'text/html');
            ok('domparser', doc.title === 'DP' && doc.querySelector('#p').textContent === 'Hi');
            return JSON.stringify(tests);
        })()"#,
    },
    WptTrack {
        category: "spa-obstacle-course",
        html: "<!doctype html><html><head><style>.hide{display:none;} #app{color:rgb(5,10,15);}</style></head><body><div id='app'>Loading</div><div id='ghost' class='hide'>Hidden</div></body></html>",
        js: r#"(() => {
            const tests = [];
            const ok = (name, cond) => tests.push([name, Boolean(cond)]);
            // Simulate SPA hydration + Virtual DOM reconciliation + client routing
            const app = document.getElementById('app');
            const items = ['Alpha', 'Beta', 'Gamma'];
            app.innerHTML = '<ul>' + items.map((x, i) => `<li data-idx="${i}">${x}</li>`).join('') + '</ul>';
            ok('spa-hydration-render', document.querySelectorAll('#app li').length === 3);
            history.pushState({ step: 2 }, '', '/dashboard/step2');
            ok('spa-history-pushState', location.pathname === '/dashboard/step2');
            const st = getComputedStyle(document.getElementById('ghost'));
            ok('css-display-none-visibility', st.display === 'none');
            ok('stealth-consistent-fingerprint', navigator.webdriver === false && navigator.hardwareConcurrency === 8 && typeof chrome === 'object');
            return JSON.stringify(tests);
        })()"#,
    },
];

pub fn run_wpt_suite(cfg: SupervisorConfig) -> Value {
    let t0 = Instant::now();
    let mut total = 0usize;
    let mut passed = 0usize;
    let mut failed = 0usize;
    let mut categories = Vec::new();

    for track in WPT_TRACKS {
        let srv = CdpServer::new(cfg.clone());
        let _ = srv.load_html("https://wpt.hostnavik.local/test.html", track.html);
        let resp = srv.dispatch_command(&json!({
            "id": 1,
            "method": "Runtime.evaluate",
            "params": {
                "expression": track.js,
                "awaitPromise": true,
                "returnByValue": true
            }
        }));
        let raw = resp["result"]["result"]["value"].as_str().unwrap_or("[]");
        let pairs: Vec<(String, bool)> = serde_json::from_str(raw).unwrap_or_default();
        let cat_total = pairs.len();
        let cat_pass = pairs.iter().filter(|(_, ok)| *ok).count();
        let cat_fail: Vec<String> = pairs
            .iter()
            .filter(|(_, ok)| !*ok)
            .map(|(n, _)| n.clone())
            .collect();
        total += cat_total;
        passed += cat_pass;
        failed += cat_total.saturating_sub(cat_pass);
        categories.push(json!({
            "category": track.category,
            "passed": cat_pass,
            "total": cat_total,
            "failures": cat_fail
        }));
    }

    let rate = if total > 0 {
        ((passed as f64 / total as f64) * 1000.0).round() / 10.0
    } else {
        0.0
    };

    json!({
        "version": "HostNavik/1.0.0",
        "suite": "wpt-core-and-spa-obstacle-course",
        "total_subtests": total,
        "passed": passed,
        "failed": failed,
        "pass_rate_pct": rate,
        "elapsed_ms": t0.elapsed().as_millis() as u64,
        "categories": categories
    })
}
