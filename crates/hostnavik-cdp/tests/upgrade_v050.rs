use std::io::{Read, Write};
use std::net::TcpListener;
use std::thread;

use hostnavik_cdp::CdpServer;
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
fn v050_xpath_attributes_and_not_operator() {
    let srv = CdpServer::new(test_config());
    srv.load_html(
        "http://localhost/xpath",
        "<!doctype html><html><body>
            <button id='b1' disabled>Disabled</button>
            <button id='b2' class='btn primary'>Enabled</button>
            <span class='badge item'>Tag1</span>
            <span class='item'>Tag2</span>
        </body></html>",
    )
    .expect("load_html");

    let (r, _) = srv.dispatch_with_events(&json!({
        "id": 1,
        "method": "Runtime.evaluate",
        "params": {
            "expression": "(() => {
                const r1 = document.evaluate(\"//button[not(@disabled)]\", document, null, XPathResult.FIRST_ORDERED_NODE_TYPE, null);
                const r2 = document.evaluate(\"//span[contains(@class, 'badge')]\", document, null, XPathResult.ORDERED_NODE_SNAPSHOT_TYPE, null);
                const r3 = document.evaluate(\"//button[@id='b1']\", document, null, XPathResult.ANY_UNORDERED_NODE_TYPE, null);
                return (r1.singleNodeValue && r1.singleNodeValue.id) + '|' + r2.snapshotLength + '|' + (r2.snapshotItem(0) && r2.snapshotItem(0).textContent) + '|' + (r3.singleNodeValue && r3.singleNodeValue.textContent);
            })()"
        }
    }));
    assert_eq!(r["result"]["result"]["value"], "b2|1|Tag1|Disabled");
}

#[test]
fn v050_external_stylesheet_fetch_and_cascade() {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    let addr = listener.local_addr().unwrap();
    let handle = thread::spawn(move || {
        for _ in 0..2 {
            if let Ok((mut stream, _)) = listener.accept() {
                let mut buf = [0u8; 2048];
                let _ = stream.read(&mut buf);
                let req = String::from_utf8_lossy(&buf);
                let (ct, body) = if req.starts_with("GET /app.css") {
                    (
                        "text/css",
                        ".ext-box { color: rgb(7, 88, 99); font-size: 26px; width: 420px; height: 80px; }",
                    )
                } else {
                    (
                        "text/html",
                        "<!doctype html><html><head><link rel='stylesheet' href='/app.css'></head><body><div id='ext' class='ext-box'>Styled</div></body></html>",
                    )
                };
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: {ct}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = stream.write_all(resp.as_bytes());
            }
        }
    });

    let srv = CdpServer::new(test_config());
    let url = format!("http://{addr}/");
    srv.navigate_url(&url).expect("navigate_url");
    let _ = handle.join();

    let (r, _) = srv.dispatch_with_events(&json!({
        "id": 1,
        "method": "Runtime.evaluate",
        "params": {
            "expression": "(() => { const el = document.getElementById('ext'); const cs = getComputedStyle(el); const rc = el.getBoundingClientRect(); return cs.color + '|' + cs.fontSize + '|' + rc.width + 'x' + rc.height; })()"
        }
    }));
    assert_eq!(r["result"]["result"]["value"], "rgb(7, 88, 99)|26px|420x80");
}

#[test]
fn v050_intersection_and_resize_observers() {
    let srv = CdpServer::new(test_config());
    srv.load_html(
        "http://localhost/obs",
        "<!doctype html><html><body><div id='box' style='width: 200px; height: 50px;'>Vis</div></body></html>",
    )
    .expect("load_html");

    let (r, _) = srv.dispatch_with_events(&json!({
        "id": 1,
        "method": "Runtime.evaluate",
        "params": {
            "awaitPromise": true,
            "expression": "(async () => {
                let ioHit = null, roHit = null;
                const el = document.getElementById('box');
                new IntersectionObserver((entries) => { ioHit = entries[0].isIntersecting + ':' + entries[0].intersectionRatio; }).observe(el);
                new ResizeObserver((entries) => { roHit = entries[0].contentRect.width + 'x' + entries[0].contentRect.height; }).observe(el);
                await Promise.resolve();
                await Promise.resolve();
                return ioHit + '|' + roHit;
            })()"
        }
    }));
    assert_eq!(r["result"]["result"]["value"], "true:1|200x50");
}
