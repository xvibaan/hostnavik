//! HostNavik v0.7.0 upgrade verification:
//! 1. Disk-backed `--user-data-dir` session persistence (localStorage + cookies across restarts)
//! 2. Automatic worker recycling (`--worker-max-evals` / `--worker-max-rss`) with state preservation
//! 3. WPT-hardened Web APIs (URL, URLSearchParams, Headers, Request, Response.json, AbortSignal,
//!    structuredClone, crypto.randomUUID, DOMParser)
//! 4. Version 0.7.0 & MCP policy_status observability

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

fn spawn_test_http(html: &'static str) -> String {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    thread::spawn(move || {
        for stream in listener.incoming().flatten() {
            let mut s = stream;
            let mut buf = [0u8; 4096];
            let _ = s.read(&mut buf);
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                html.len(),
                html
            );
            let _ = s.write_all(resp.as_bytes());
        }
    });
    format!("http://{}/app", addr)
}

#[test]
fn v070_persistent_user_data_dir_survives_restart() {
    let url = spawn_test_http("<!doctype html><html><head><title>Persist</title></head><body><h1>Hi</h1></body></html>");
    let profile_dir = std::env::temp_dir().join(format!(
        "hostnavik_v070_profile_{}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&profile_dir);

    // Instance 1: write localStorage & cookie
    {
        let mut cfg = local_config();
        cfg.user_data_dir = Some(profile_dir.clone());
        let srv1 = CdpServer::new(cfg);
        srv1.navigate_url(&url).expect("nav 1");

        let r = srv1.dispatch_command(&json!({
            "id": 1,
            "method": "Runtime.evaluate",
            "params": {
                "expression": "localStorage.setItem('theme','dark'); localStorage.setItem('token','hn-v070'); localStorage.getItem('token')",
                "returnByValue": true
            }
        }));
        assert_eq!(r["result"]["result"]["value"], "hn-v070");

        let c = srv1.dispatch_command(&json!({
            "id": 2,
            "method": "Network.setCookie",
            "params": { "name": "sid", "value": "persist-999", "domain": "127.0.0.1", "path": "/" }
        }));
        assert_eq!(c["result"]["success"], true);
    }

    assert!(
        profile_dir.join("storage.json").is_file(),
        "storage.json must be written to user_data_dir"
    );

    // Instance 2: fresh CdpServer loading the same user_data_dir
    {
        let mut cfg = local_config();
        cfg.user_data_dir = Some(profile_dir.clone());
        let srv2 = CdpServer::new(cfg);
        srv2.navigate_url(&url).expect("nav 2");

        let r = srv2.dispatch_command(&json!({
            "id": 3,
            "method": "Runtime.evaluate",
            "params": {
                "expression": "localStorage.getItem('theme') + '|' + localStorage.getItem('token')",
                "returnByValue": true
            }
        }));
        assert_eq!(r["result"]["result"]["value"], "dark|hn-v070");

        let cookies = srv2.dispatch_command(&json!({
            "id": 4,
            "method": "Network.getCookies",
            "params": {}
        }));
        let arr = cookies["result"]["cookies"].as_array().unwrap();
        assert!(
            arr.iter().any(|c| c["name"] == "sid" && c["value"] == "persist-999"),
            "persisted cookie missing after restart: {cookies}"
        );
    }

    let _ = std::fs::remove_dir_all(&profile_dir);
}

#[test]
fn v070_worker_auto_recycling_preserves_dom_and_storage() {
    let url = spawn_test_http(
        "<!doctype html><html><head><title>Recycle</title></head><body><div id='out'>init</div></body></html>",
    );
    let mut cfg = local_config();
    cfg.worker_max_evals = Some(2);
    let srv = CdpServer::new(cfg);
    srv.navigate_url(&url).expect("nav");

    let pid1 = srv.worker_pid().expect("worker spawned");
    assert_eq!(srv.recycled_worker_count(), 0);

    // Eval 1: mutate localStorage & DOM
    let r1 = srv.dispatch_command(&json!({
        "id": 1,
        "method": "Runtime.evaluate",
        "params": {
            "expression": "localStorage.setItem('keep','yes'); document.getElementById('out').textContent='mutated'; 'e1'",
            "returnByValue": true
        }
    }));
    assert_eq!(r1["result"]["result"]["value"], "e1");

    // Eval 1 (after initial layout sync eval) hits worker_max_evals == 2 -> triggers recycle
    assert!(
        srv.recycled_worker_count() >= 1,
        "expected worker recycle count >= 1, got {}",
        srv.recycled_worker_count()
    );
    assert!(srv.worker_pid().is_none(), "old worker should be dropped after recycle");

    // Eval 3: spawns a fresh worker with preserved DOM & localStorage
    let r3 = srv.dispatch_command(&json!({
        "id": 3,
        "method": "Runtime.evaluate",
        "params": {
            "expression": "localStorage.getItem('keep') + '|' + document.getElementById('out').textContent",
            "returnByValue": true
        }
    }));
    assert_eq!(r3["result"]["result"]["value"], "yes|mutated");
    let pid2 = srv.worker_pid().expect("new worker spawned");
    assert_ne!(pid1, pid2, "recycled worker must have a fresh OS PID");
}

#[test]
fn v070_wpt_web_apis_conformance() {
    let url = spawn_test_http("<!doctype html><html><head><title>WPT</title></head><body></body></html>");
    let srv = CdpServer::new(local_config());
    srv.navigate_url(&url).expect("nav");

    let js = r#"(() => {
        // 1. URL dot-segment & relative resolution + canParse
        const u1 = new URL('../c/./d?z=2&a=1#sec', 'https://Example.COM/a/b/file.html');
        if (u1.pathname !== '/a/c/d') return 'fail:pathname:' + u1.pathname;
        if (u1.host !== 'example.com') return 'fail:host:' + u1.host;
        if (!URL.canParse('https://ok.test') || URL.canParse('not a url')) return 'fail:canParse';
        const u2 = new URL('//cdn.test/x.js', 'https://a.test/p');
        if (u2.href !== 'https://cdn.test/x.js') return 'fail:proto-rel:' + u2.href;

        // 2. URLSearchParams sort, size, entries, iterable ctor
        const sp = new URLSearchParams([['b','2'],['a','1'],['b','3']]);
        if (sp.size !== 3) return 'fail:sp.size:' + sp.size;
        sp.sort();
        if (sp.toString() !== 'a=1&b=2&b=3') return 'fail:sp.sort:' + sp.toString();

        // 3. Headers append, delete, iteration
        const h = new Headers([['X-A', '1'], ['x-a', '2'], ['X-B', '3']]);
        h.delete('X-B');
        if (h.get('x-a') !== '1, 2' || h.has('x-b')) return 'fail:headers';
        const pairs = Array.from(h.entries());
        if (pairs.length !== 1) return 'fail:headers.entries';

        // 4. Request & Response.json & AbortSignal.abort
        const req = new Request('https://api.test/v1', { method: 'post', headers: h });
        if (req.method !== 'POST' || req.headers.get('x-a') !== '1, 2') return 'fail:request';
        const resp = Response.json({ ok: 42 });
        if (resp.headers.get('content-type') !== 'application/json') return 'fail:resp.json';
        const sig = AbortSignal.abort('stop');
        if (!sig.aborted || sig.reason !== 'stop') return 'fail:abort';

        // 5. structuredClone with Date, Map, Set, circular ref
        const orig = { d: new Date(1700000000000), m: new Map([['k', 1]]), s: new Set([1, 2]) };
        orig.self = orig;
        const cloned = structuredClone(orig);
        if (cloned === orig || cloned.self !== cloned || cloned.d.getTime() !== 1700000000000 || cloned.m.get('k') !== 1 || !cloned.s.has(2)) {
            return 'fail:structuredClone';
        }

        // 6. crypto.randomUUID v4 format
        const uuid = crypto.randomUUID();
        if (!/^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/.test(uuid)) {
            return 'fail:uuid:' + uuid;
        }

        // 7. DOMParser
        const doc = new DOMParser().parseFromString('<html><head><title>Parsed</title></head><body><p id="p1">Hello DOMParser</p></body></html>', 'text/html');
        if (doc.title !== 'Parsed' || doc.querySelector('#p1').textContent !== 'Hello DOMParser') {
            return 'fail:domparser';
        }

        return 'WPT_OK';
    })()"#;

    let r = srv.dispatch_command(&json!({
        "id": 1,
        "method": "Runtime.evaluate",
        "params": { "expression": js, "returnByValue": true }
    }));
    assert_eq!(r["result"]["result"]["value"], "WPT_OK", "raw: {r}");
}

#[test]
fn v070_version_and_mcp_policy_status() {
    let mut cfg = local_config();
    cfg.worker_max_rss_mb = Some(256);
    cfg.worker_max_evals = Some(50);
    let srv = Arc::new(CdpServer::new(cfg));

    let ver = srv.dispatch_command(&json!({ "id": 1, "method": "Browser.getVersion" }));
    assert_eq!(ver["result"]["product"], "HostNavik/0.9.0");

    let resp = handle_mcp_request(&srv, &json!({
        "jsonrpc": "2.0",
        "id": 2,
        "method": "tools/call",
        "params": { "name": "policy_status", "arguments": {} }
    }));
    let txt = resp["result"]["content"][0]["text"].as_str().unwrap();
    let val: serde_json::Value = serde_json::from_str(txt).unwrap();
    assert_eq!(val["version"], "0.9.0");
    assert_eq!(val["worker_max_rss_mb"], 256);
    assert_eq!(val["worker_max_evals"], 50);
    assert_eq!(val["recycled_workers"], 0);
}
