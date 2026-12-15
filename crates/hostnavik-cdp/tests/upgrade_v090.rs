//! HostNavik v0.9.0 upgrades:
//! 1. Shadow DOM (open + closed encapsulation) & Custom Elements (`customElements.define`/`whenDefined`)
//! 2. `crypto.subtle.digest('SHA-256', ...)` verified against NIST SHA-256 test vector
//! 3. `EventSource` (SSE over brokered fetch) & `WebSocket` lifecycle
//! 4. HAR 1.2 recording (`HostNavik.startHar`/`stopHar` + 20th MCP tool `browser_har`)

use std::io::{Read, Write};
use std::net::TcpListener;
use std::sync::Arc;
use std::thread;

use hostnavik_cdp::{handle_mcp_request, CdpServer};
use hostnavik_core::Policy;
use hostnavik_worker::SupervisorConfig;
use serde_json::json;

fn local_config() -> SupervisorConfig {
    SupervisorConfig {
        net_policy: Policy {
            allow_loopback: true,
            allowed_ports: (1..=65535).collect(),
            ..Policy::default()
        },
        require_landlock: false,
        ..SupervisorConfig::default()
    }
}

fn spawn_test_http(html: &'static str, content_type: &'static str) -> String {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    thread::spawn(move || {
        for stream in listener.incoming().flatten() {
            let mut s = stream;
            let mut buf = [0u8; 4096];
            let _ = s.read(&mut buf);
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                html.len(),
                html
            );
            let _ = s.write_all(resp.as_bytes());
        }
    });
    format!("http://{}/", addr)
}

#[test]
fn v090_shadow_dom_open_closed_and_custom_elements() {
    let url = spawn_test_http(
        "<!doctype html><html><head><title>Shadow</title></head><body><div id='host1'></div><div id='host2'></div></body></html>",
        "text/html; charset=utf-8",
    );
    let srv = CdpServer::new(local_config());
    srv.navigate_url(&url).unwrap();

    let js = r#"(() => {
        // 1. Open Shadow DOM
        const h1 = document.getElementById('host1');
        const sr1 = h1.attachShadow({ mode: 'open' });
        sr1.innerHTML = '<span id="inner">Inside Open Shadow</span>';
        if (h1.shadowRoot !== sr1) return 'fail:open-ref';
        if (h1.shadowRoot.getElementById('inner').textContent !== 'Inside Open Shadow') return 'fail:open-query';

        // 2. Closed Shadow DOM encapsulation
        const h2 = document.getElementById('host2');
        const sr2 = h2.attachShadow({ mode: 'closed' });
        sr2.innerHTML = '<p class="secret">Hidden</p>';
        if (h2.shadowRoot !== null) return 'fail:closed-leak';
        if (sr2.querySelector('.secret').textContent !== 'Hidden') return 'fail:closed-handle';

        // 3. Custom Elements define + upgrade + connectedCallback
        let connected = 0;
        class XCard {
            connectedCallback() {
                connected++;
                this.setAttribute('data-upgraded', 'yes');
            }
        }
        customElements.define('x-card', XCard);
        if (customElements.get('x-card') !== XCard) return 'fail:ce-get';
        const card = document.createElement('x-card');
        if (connected !== 1 || card.getAttribute('data-upgraded') !== 'yes') return 'fail:ce-upgrade';

        return 'SHADOW_CE_OK';
    })()"#;

    let r = srv.dispatch_command(&json!({
        "id": 1,
        "method": "Runtime.evaluate",
        "params": { "expression": js, "returnByValue": true }
    }));
    assert_eq!(r["result"]["result"]["value"], "SHADOW_CE_OK", "raw: {r}");
}

#[test]
fn v090_crypto_subtle_sha256_nist_vector() {
    let url = spawn_test_http(
        "<!doctype html><html><head><title>Crypto</title></head><body></body></html>",
        "text/html; charset=utf-8",
    );
    let srv = CdpServer::new(local_config());
    srv.navigate_url(&url).unwrap();

    // Official NIST SHA-256("abc") = ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad
    let js = r#"(async () => {
        const buf = await crypto.subtle.digest('SHA-256', new TextEncoder().encode('abc'));
        const hex = Array.from(new Uint8Array(buf)).map(b => b.toString(16).padStart(2, '0')).join('');
        return hex;
    })()"#;

    let r = srv.dispatch_command(&json!({
        "id": 1,
        "method": "Runtime.evaluate",
        "params": { "expression": js, "awaitPromise": true, "returnByValue": true }
    }));
    assert_eq!(
        r["result"]["result"]["value"],
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
        "raw: {r}"
    );
}

#[test]
fn v090_eventsource_sse_and_websocket() {
    let sse_url = spawn_test_http(
        "event: ping\ndata: pong\nid: 7\n\ndata: hello sse\n\n",
        "text/event-stream",
    );
    let page_url = spawn_test_http(
        "<!doctype html><html><head><title>SSE</title></head><body></body></html>",
        "text/html; charset=utf-8",
    );
    let srv = CdpServer::new(local_config());
    srv.navigate_url(&page_url).unwrap();

    let js = format!(
        r#"(async () => {{
            const got = [];
            const es = new EventSource({sse_url:?});
            es.addEventListener('ping', (e) => got.push('ping:' + e.data + ':' + e.lastEventId));
            es.onmessage = (e) => got.push('msg:' + e.data);
            await new Promise(r => setTimeout(r, 30));
            es.close();

            const ws = new WebSocket('ws://127.0.0.1:9999/ws');
            let closed = false;
            ws.onclose = () => {{ closed = true; }};
            ws.send('hi');
            ws.close(1000, 'done');
            return got.join('|') + '|ws:' + closed + ':' + ws.readyState;
        }})()"#
    );

    let r = srv.dispatch_command(&json!({
        "id": 1,
        "method": "Runtime.evaluate",
        "params": { "expression": js, "awaitPromise": true, "returnByValue": true }
    }));
    assert_eq!(
        r["result"]["result"]["value"],
        "ping:pong:7|msg:hello sse|ws:true:3",
        "raw: {r}"
    );
}

#[test]
fn v090_har_12_recording_cdp_and_mcp_20_tools() {
    let url = spawn_test_http(
        "<!doctype html><html><head><title>HAR</title></head><body><h1>Recorded</h1></body></html>",
        "text/html; charset=utf-8",
    );
    let srv = Arc::new(CdpServer::new(local_config()));

    let start = srv.dispatch_command(&json!({ "id": 1, "method": "HostNavik.startHar" }));
    assert_eq!(start["result"]["recording"], true);

    srv.navigate_url(&url).unwrap();

    let har = srv.dispatch_command(&json!({ "id": 2, "method": "HostNavik.stopHar" }));
    assert_eq!(har["result"]["log"]["version"], "1.2");
    assert_eq!(har["result"]["log"]["creator"]["name"], "HostNavik");
    let entries = har["result"]["log"]["entries"].as_array().unwrap();
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0]["response"]["status"], 200);
    assert!(entries[0]["response"]["bodySize"].as_u64().unwrap() > 20);

    let tools_resp = handle_mcp_request(
        &srv,
        &json!({ "jsonrpc": "2.0", "id": 3, "method": "tools/list", "params": {} }),
    );
    let tools = tools_resp["result"]["tools"].as_array().unwrap();
    assert_eq!(tools.len(), 20, "expected 20 MCP tools");
    assert!(tools.iter().any(|t| t["name"] == "browser_har"));
}
