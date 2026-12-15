use std::io::{Read, Write};
use std::net::TcpListener;
use std::thread;

use hostnavik_cdp::{handle_mcp_request, CdpServer};
use hostnavik_core::Policy;
use hostnavik_worker::SupervisorConfig;
use serde_json::json;

fn test_config() -> SupervisorConfig {
    let mut cfg = SupervisorConfig::default();
    cfg.require_landlock = false;
    cfg.strict_sandbox = false;
    cfg.net_policy = Policy {
        allow_loopback: true,
        allowed_ports: (1..=65535).collect(),
        ..Policy::default()
    };
    cfg
}

#[test]
fn v060_mcp_12_obscura_tools_and_aliases() {
    let srv = CdpServer::new(test_config());

    let list_resp = handle_mcp_request(&srv, &json!({ "id": 1, "method": "tools/list" }));
    let tools = list_resp["result"]["tools"].as_array().expect("tools array");
    let names: Vec<&str> = tools.iter().filter_map(|t| t["name"].as_str()).collect();
    for expected in [
        "browser_navigate",
        "browser_snapshot",
        "browser_click",
        "browser_fill",
        "browser_type",
        "browser_evaluate",
        "browser_wait_for",
        "browser_screenshot",
        "browser_pdf",
        "browser_tabs",
        "browser_cookies",
        "browser_close",
        "policy_status",
    ] {
        assert!(names.contains(&expected), "missing MCP tool: {expected}");
    }

    srv.load_html(
        "http://localhost/mcp",
        "<!doctype html><html><head><title>MCP Page</title></head><body><input id='inp'/><button id='btn' onclick=\"document.getElementById('out').textContent='ok:'+document.getElementById('inp').value\">Go</button><div id='out'></div></body></html>",
    )
    .expect("load_html");

    let r_fill = handle_mcp_request(
        &srv,
        &json!({
            "id": 2,
            "method": "tools/call",
            "params": { "name": "browser_fill", "arguments": { "selector": "#inp", "value": "agent" } }
        }),
    );
    assert!(r_fill["result"]["content"][0]["text"].as_str().unwrap().contains("agent"));

    let r_click = handle_mcp_request(
        &srv,
        &json!({
            "id": 3,
            "method": "tools/call",
            "params": { "name": "browser_click", "arguments": { "selector": "#btn" } }
        }),
    );
    assert!(r_click["result"]["content"][0]["text"].as_str().unwrap().contains("clicked"));

    let r_eval = handle_mcp_request(
        &srv,
        &json!({
            "id": 4,
            "method": "tools/call",
            "params": { "name": "browser_evaluate", "arguments": { "expression": "document.getElementById('out').textContent" } }
        }),
    );
    assert!(r_eval["result"]["content"][0]["text"].as_str().unwrap().contains("ok:agent"));

    let r_wait = handle_mcp_request(
        &srv,
        &json!({
            "id": 5,
            "method": "tools/call",
            "params": { "name": "browser_wait_for", "arguments": { "selector": "#out" } }
        }),
    );
    assert!(r_wait["result"]["content"][0]["text"].as_str().unwrap().contains("true"));

    let r_tab = handle_mcp_request(
        &srv,
        &json!({
            "id": 6,
            "method": "tools/call",
            "params": { "name": "browser_tabs", "arguments": { "action": "create", "url": "about:blank" } }
        }),
    );
    assert!(r_tab["result"]["content"][0]["text"].as_str().unwrap().contains("hostnavik-target-"));
}

#[test]
fn v060_http_proxy_forwarding() {
    let proxy_listener = TcpListener::bind("127.0.0.1:0").expect("bind proxy");
    let proxy_addr = proxy_listener.local_addr().unwrap();

    let handle = thread::spawn(move || {
        if let Ok((mut stream, _)) = proxy_listener.accept() {
            let mut buf = [0u8; 4096];
            let n = stream.read(&mut buf).unwrap_or(0);
            let req = String::from_utf8_lossy(&buf[..n]);
            assert!(
                req.starts_with("GET http://127.0.0.1:19999/proxied HTTP/1.1"),
                "expected absolute-URI HTTP proxy request, got: {req}"
            );
            let body = "<!doctype html><html><head><title>Via Proxy</title></head><body><p id='p'>ProxyOK</p></body></html>";
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            let _ = stream.write_all(resp.as_bytes());
        }
    });

    let mut cfg = test_config();
    cfg.proxy_url = Some(format!("http://{proxy_addr}"));
    let srv = CdpServer::new(cfg);
    srv.navigate_url("http://127.0.0.1:19999/proxied").expect("navigate via proxy");
    let _ = handle.join();

    let (r, _) = srv.dispatch_with_events(&json!({
        "id": 1,
        "method": "Runtime.evaluate",
        "params": { "expression": "document.title + ':' + document.getElementById('p').textContent" }
    }));
    assert_eq!(r["result"]["result"]["value"], "Via Proxy:ProxyOK");
}

#[test]
fn v060_stealth_fingerprint_and_tracker_blocking() {
    let mut cfg = test_config();
    cfg.stealth = true;
    cfg.lane_policy.block_trackers = true;

    assert!(
        cfg.lane_policy
            .check_request("GET", "https://google-analytics.com", "google-analytics.com")
            .is_err()
    );

    let srv = CdpServer::new(cfg);
    srv.load_html("http://localhost/stealth", "<!doctype html><html><body></body></html>")
        .expect("load_html");

    let (r, _) = srv.dispatch_with_events(&json!({
        "id": 1,
        "method": "Runtime.evaluate",
        "params": {
            "expression": "String(navigator.webdriver) + '|' + (navigator.plugins.length >= 2) + '|' + (typeof window.chrome.runtime)"
        }
    }));
    assert_eq!(r["result"]["result"]["value"], "false|true|object");
}
