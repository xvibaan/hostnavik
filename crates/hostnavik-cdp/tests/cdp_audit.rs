//! Gap 1 & Gap 2 Audit Suite:
//! - Gap 1: Every previously-no-op CDP method has real, observable effects (or returns proper CDP error).
//! - Gap 2: Cross-origin iframe isolation (contentDocument === null, contentWindow.document throws SecurityError,
//!          same-origin read OK, postMessage origin validation enforced).

use std::collections::HashMap;
use std::io::{Read, Write};
use std::net::TcpListener;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use futures_util::{SinkExt, StreamExt};
use hostnavik_cdp::CdpServer;
use hostnavik_core::Policy;
use hostnavik_worker::{IframeSeed, SupervisorConfig, WorkerRequest, WorkerSupervisor};
use serde_json::{json, Value};
use tokio::net::TcpListener as AsyncTcpListener;
use tokio_tungstenite::tungstenite::Message;

fn local_config() -> SupervisorConfig {
    SupervisorConfig {
        net_policy: Policy {
            allow_loopback: true,
            allowed_ports: (1..=65535).collect(),
            ..Policy::default()
        },
        hard_deadline: Duration::from_secs(10),
        strict_sandbox: true,
        require_landlock: false,
        ..SupervisorConfig::default()
    }
}

async fn cdp_call_raw(
    ws: &mut tokio_tungstenite::WebSocketStream<
        tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>,
    >,
    id: u64,
    method: &str,
    params: Value,
) -> (Value, Vec<Value>) {
    let req = json!({ "id": id, "method": method, "params": params });
    ws.send(Message::Text(req.to_string().into())).await.unwrap();
    let mut events = Vec::new();
    loop {
        let msg = ws.next().await.unwrap().unwrap();
        let txt = msg.into_text().unwrap();
        let val: Value = serde_json::from_str(&txt).unwrap();
        if val.get("id").and_then(|v| v.as_u64()) == Some(id) {
            return (val, events);
        }
        events.push(val);
    }
}

async fn cdp_ok(
    ws: &mut tokio_tungstenite::WebSocketStream<
        tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>,
    >,
    id: u64,
    method: &str,
    params: Value,
) -> (Value, Vec<Value>) {
    let (val, events) = cdp_call_raw(ws, id, method, params).await;
    assert!(val.get("error").is_none(), "CDP {method} errored: {val}");
    (val["result"].clone(), events)
}

#[tokio::test]
async fn gap1_cdp_noop_handlers_real_observable_effects() {
    let captured_ua: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
    let ua_clone = Arc::clone(&captured_ua);

    let http_listener = TcpListener::bind("127.0.0.1:0").expect("bind http");
    let http_addr = http_listener.local_addr().unwrap();
    std::thread::spawn(move || {
        for stream in http_listener.incoming().take(16) {
            let Ok(mut s) = stream else { break };
            let mut buf = [0u8; 4096];
            let n = s.read(&mut buf).unwrap_or(0);
            let req = String::from_utf8_lossy(&buf[..n]);
            for line in req.lines() {
                if let Some(rest) = line.strip_prefix("User-Agent: ") {
                    ua_clone.lock().unwrap().push(rest.trim().to_string());
                }
            }
            let path = req
                .lines()
                .next()
                .and_then(|l| l.split_whitespace().nth(1))
                .unwrap_or("/");
            let (status, body) = match path {
                "/page" => (
                    "HTTP/1.1 200 OK",
                    r#"<!doctype html><html><head><title>Audit</title></head><body>
                       <button id="btn" onclick="document.getElementById('out').textContent='clicked'">Click Me</button>
                       <input id="inp" type="text" value="" />
                       <div id="out">initial</div>
                       </body></html>"#,
                ),
                "/blocked" => ("HTTP/1.1 200 OK", "<html><body>should be blocked</body></html>"),
                _ => ("HTTP/1.1 404 Not Found", "not found"),
            };
            let resp = format!(
                "{status}\r\nContent-Type: text/html\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            let _ = s.write_all(resp.as_bytes());
        }
    });
    let http_base = format!("http://{http_addr}");

    let listener = AsyncTcpListener::bind("127.0.0.1:0").await.expect("bind cdp");
    let cdp_addr = listener.local_addr().unwrap();
    let server = Arc::new(CdpServer::new(local_config()));
    let srv_bg = Arc::clone(&server);
    tokio::spawn(async move {
        let _ = srv_bg.serve(listener).await;
    });

    let ws_url = format!("ws://{cdp_addr}/devtools/browser/hostnavik");
    let (mut ws, _) = tokio_tungstenite::connect_async(&ws_url).await.expect("ws connect");

    // 1. Target.setDiscoverTargets & Target.setAutoAttach emit real CDP events
    let (_r, evs1) = cdp_ok(&mut ws, 1, "Target.setDiscoverTargets", json!({"discover": true})).await;
    assert!(evs1.iter().any(|e| e["method"] == "Target.targetCreated"), "Target.targetCreated event expected");

    let (_r, evs2) = cdp_ok(&mut ws, 2, "Target.setAutoAttach", json!({"autoAttach": true})).await;
    assert!(evs2.iter().any(|e| e["method"] == "Target.attachedToTarget"), "Target.attachedToTarget event expected");

    // 2. Target.createTarget + Target.closeTarget + unknown targetId error
    let (ct, _) = cdp_ok(&mut ws, 3, "Target.createTarget", json!({"url": "about:blank"})).await;
    let new_tid = ct["targetId"].as_str().unwrap().to_string();
    let (cl, evs3) = cdp_ok(&mut ws, 4, "Target.closeTarget", json!({"targetId": new_tid})).await;
    assert_eq!(cl["success"], true);
    assert!(evs3.iter().any(|e| e["method"] == "Target.targetDestroyed"));
    let (bad_close, _) = cdp_call_raw(&mut ws, 5, "Target.closeTarget", json!({"targetId": "nonexistent-target"})).await;
    assert_eq!(bad_close["error"]["code"], -32000, "unknown targetId must error");

    // 3. Emulation.setDeviceMetricsOverride -> Page.getLayoutMetrics + window.innerWidth/Height
    cdp_ok(&mut ws, 6, "Emulation.setDeviceMetricsOverride", json!({"width": 900, "height": 640})).await;
    let (lm, _) = cdp_ok(&mut ws, 7, "Page.getLayoutMetrics", json!({})).await;
    assert_eq!(lm["visualViewport"]["clientWidth"], 900);
    assert_eq!(lm["visualViewport"]["clientHeight"], 640);

    // 4. Emulation.setUserAgentOverride -> HTTP User-Agent header + JS navigator.userAgent
    cdp_ok(&mut ws, 8, "Emulation.setUserAgentOverride", json!({"userAgent": "AuditBot/9.9"})).await;

    // 5. Page.navigate emits Page.frameNavigated & Page.loadEventFired, sends UA header
    let (_nav, nav_evs) = cdp_ok(&mut ws, 9, "Page.navigate", json!({"url": format!("{http_base}/page")})).await;
    assert!(nav_evs.iter().any(|e| e["method"] == "Page.frameNavigated"));
    assert!(nav_evs.iter().any(|e| e["method"] == "Page.loadEventFired"));
    assert!(captured_ua.lock().unwrap().iter().any(|u| u == "AuditBot/9.9"), "wire HTTP User-Agent must match override");

    let (ev_ua, _) = cdp_ok(&mut ws, 10, "Runtime.evaluate", json!({"expression": "navigator.userAgent + '|' + window.innerWidth"})).await;
    assert_eq!(ev_ua["result"]["value"], "AuditBot/9.9|900");

    // 6. DOM.getBoxModel + Input.dispatchMouseEvent click on #btn mutates #out
    let (doc, _) = cdp_ok(&mut ws, 11, "DOM.getDocument", json!({})).await;
    let root_id = doc["root"]["nodeId"].as_u64().unwrap();
    let (btn_q, _) = cdp_ok(&mut ws, 12, "DOM.querySelector", json!({"nodeId": root_id, "selector": "#btn"})).await;
    let btn_id = btn_q["nodeId"].as_u64().unwrap();
    let (bm, _) = cdp_ok(&mut ws, 13, "DOM.getBoxModel", json!({"nodeId": btn_id})).await;
    let content = bm["model"]["content"].as_array().unwrap();
    let cx = (content[0].as_f64().unwrap() + content[2].as_f64().unwrap()) / 2.0;
    let cy = (content[1].as_f64().unwrap() + content[5].as_f64().unwrap()) / 2.0;

    cdp_ok(&mut ws, 14, "Input.dispatchMouseEvent", json!({"type": "mousePressed", "x": cx, "y": cy, "button": "left"})).await;
    cdp_ok(&mut ws, 15, "Input.dispatchMouseEvent", json!({"type": "mouseReleased", "x": cx, "y": cy, "button": "left"})).await;
    let (out_ev, _) = cdp_ok(&mut ws, 16, "Runtime.evaluate", json!({"expression": "document.getElementById('out').textContent"})).await;
    assert_eq!(out_ev["result"]["value"], "clicked");

    // 7. DOM.focus + Input.insertText updates #inp.value
    let (inp_q, _) = cdp_ok(&mut ws, 17, "DOM.querySelector", json!({"nodeId": root_id, "selector": "#inp"})).await;
    let inp_id = inp_q["nodeId"].as_u64().unwrap();
    cdp_ok(&mut ws, 18, "DOM.focus", json!({"nodeId": inp_id})).await;
    cdp_ok(&mut ws, 19, "Input.insertText", json!({"text": "hello_cdp"})).await;
    let (inp_ev, _) = cdp_ok(&mut ws, 20, "Runtime.evaluate", json!({"expression": "document.getElementById('inp').focus(); document.getElementById('inp').value + '|' + document.activeElement.id"})).await;
    assert_eq!(inp_ev["result"]["value"], "hello_cdp|inp");

    // 8. Runtime.callFunctionOn executes real function
    let (cf, _) = cdp_ok(&mut ws, 21, "Runtime.callFunctionOn", json!({"functionDeclaration": "function(){ return 21 * 2; }"})).await;
    assert_eq!(cf["result"]["value"], 42);

    // 9. Network.setBlockedURLs blocks matching URL
    cdp_ok(&mut ws, 22, "Network.setBlockedURLs", json!({"urls": ["*/blocked"]})).await;
    let (blk_nav, _) = cdp_call_raw(&mut ws, 23, "Page.navigate", json!({"url": format!("{http_base}/blocked")})).await;
    assert!(blk_nav["error"]["message"].as_str().unwrap().contains("ERR_BLOCKED_BY_CLIENT"));

    // 10. Network.emulateNetworkConditions offline blocks + latency delays
    cdp_ok(&mut ws, 24, "Network.emulateNetworkConditions", json!({"offline": true, "latency": 0})).await;
    let (off_nav, _) = cdp_call_raw(&mut ws, 25, "Page.navigate", json!({"url": format!("{http_base}/page")})).await;
    assert!(off_nav["error"]["message"].as_str().unwrap().contains("ERR_INTERNET_DISCONNECTED"));

    cdp_ok(&mut ws, 26, "Network.emulateNetworkConditions", json!({"offline": false, "latency": 120})).await;
    let t0 = Instant::now();
    cdp_ok(&mut ws, 27, "Page.navigate", json!({"url": format!("{http_base}/page")})).await;
    assert!(t0.elapsed() >= Duration::from_millis(110), "latency emulation must delay navigation");

    // 11. Fetch.continueRequest with unknown requestId returns -32000 (not fake {})
    let (fetch_err, _) = cdp_call_raw(&mut ws, 28, "Fetch.continueRequest", json!({"requestId": "missing-req"})).await;
    assert_eq!(fetch_err["error"]["code"], -32000);

    // 12. Unsupported CDP method returns -32601 Method not found
    let (unsup, _) = cdp_call_raw(&mut ws, 29, "Debugger.enable", json!({})).await;
    assert_eq!(unsup["error"]["code"], -32601);
}

#[test]
fn gap2_iframe_cross_origin_isolation_and_postmessage() {
    let sup = WorkerSupervisor::new(local_config());
    let html = r#"<!doctype html><html><body>
            <iframe id="same" src="https://parent.example/child"></iframe>
            <iframe id="cross" src="https://evil.other/secret"></iframe>
            <div id="res"></div>
            <script>
              const sameText = document.getElementById('same').contentDocument.body.textContent;
              const crossDoc = document.getElementById('cross').contentDocument;
              let crossErr = 'none';
              try {
                const x = document.getElementById('cross').contentWindow.document;
              } catch (e) {
                crossErr = e.name + ':' + e.message;
              }
              let delivered = '';
              const sameWin = document.getElementById('same').contentWindow;
              sameWin.addEventListener('message', e => { delivered = e.data + '@' + e.origin; });
              // Wrong targetOrigin must be rejected; matching targetOrigin must deliver
              document.getElementById('cross').contentWindow.postMessage('bad_secret', 'https://wrong.example');
              sameWin.postMessage('good_msg', 'https://parent.example');
              document.getElementById('res').textContent = JSON.stringify({
                sameText,
                crossDocIsNull: crossDoc === null,
                crossErr,
                delivered,
              });
            </script>
        </body></html>"#;
    let doc = hostnavik_dom::parse_html(html);
    let same_id = hostnavik_dom::dom_mut::query_selector(&doc, "#same").unwrap().unwrap();
    let cross_id = hostnavik_dom::dom_mut::query_selector(&doc, "#cross").unwrap().unwrap();
    let req = WorkerRequest {
        url: "https://parent.example/app".into(),
        html: html.into(),
        visible_cookies: String::new(),
        local_storage: HashMap::new(),
        session_storage: HashMap::new(),
        external_scripts: HashMap::new(),
        iframes: vec![
            IframeSeed {
                node_id: same_id,
                url: "https://parent.example/child".into(),
                html: "<html><body><p>Same Origin Child</p></body></html>".into(),
            },
            IframeSeed {
                node_id: cross_id,
                url: "https://evil.other/secret".into(),
                html: "<html><body><p>Cross Origin Secret</p></body></html>".into(),
            },
        ],
        eval_scripts: vec![],
        heap_limit_mb: 64,
        timeout_ms: 5_000,
        strict_sandbox: true,
        require_landlock: false,
        stealth: false,
        viewport_w: 1280,
        viewport_h: 800,
        user_agent: None,
        data_limit_mb: 512,
        nofile_limit: 64,
        cpu_limit_secs: 5,
        persistent: false,
    };

    let outcome = sup.execute(req).expect("worker execute");
    assert_eq!(outcome.status, "ok");
    let res_text = outcome.body_text.trim();
    assert!(res_text.contains("Same Origin Child"), "same-origin iframe readable: {res_text}");
    assert!(res_text.contains("\"crossDocIsNull\":true"), "cross-origin contentDocument must be null: {res_text}");
    assert!(res_text.contains("SecurityError"), "cross-origin contentWindow.document must throw SecurityError: {res_text}");
    assert!(!outcome.postmessage_rejections.is_empty(), "wrong-origin postMessage must be rejected, got {:?}", outcome.postmessage_rejections);
    assert!(res_text.contains("good_msg@https://parent.example"), "matching-origin postMessage must deliver: {res_text}");
}
