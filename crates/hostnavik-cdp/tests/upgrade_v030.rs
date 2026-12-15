use base64::Engine as _;
use hostnavik_cdp::CdpServer;
use hostnavik_worker::SupervisorConfig;
use serde_json::json;

fn test_config() -> SupervisorConfig {
    let mut cfg = SupervisorConfig::default();
    cfg.require_landlock = false;
    cfg.strict_sandbox = false;
    cfg
}

#[test]
fn v030_multitab_target_isolation() {
    let srv = CdpServer::new(test_config());

    // Create tab 2
    let (r1, ev1) = srv.dispatch_with_events(&json!({
        "id": 1,
        "method": "Target.createTarget",
        "params": { "url": "about:blank" }
    }));
    let tid2 = r1["result"]["targetId"].as_str().expect("targetId").to_string();
    assert!(ev1.iter().any(|e| e["method"] == "Target.targetCreated"));

    // Attach to tab 2
    let (r2, _) = srv.dispatch_with_events(&json!({
        "id": 2,
        "method": "Target.attachToTarget",
        "params": { "targetId": tid2 }
    }));
    let sid2 = r2["result"]["sessionId"].as_str().expect("sessionId").to_string();
    assert_ne!(sid2, "hostnavik-session-1");

    // Set state in tab 2 via sessionId, verify tab 1 is untouched
    let (r3, _) = srv.dispatch_with_events(&json!({
        "id": 3,
        "sessionId": sid2,
        "method": "Runtime.evaluate",
        "params": { "expression": "window.__tabTag = 'tab2'; window.__tabTag" }
    }));
    assert_eq!(r3["result"]["result"]["value"], "tab2");

    let (r4, _) = srv.dispatch_with_events(&json!({
        "id": 4,
        "method": "Runtime.evaluate",
        "params": { "expression": "typeof window.__tabTag" }
    }));
    assert_eq!(r4["result"]["result"]["value"], "undefined");

    // getTargets lists both targets
    let (r5, _) = srv.dispatch_with_events(&json!({ "id": 5, "method": "Target.getTargets", "params": {} }));
    let infos = r5["result"]["targetInfos"].as_array().unwrap();
    assert_eq!(infos.len(), 2);

    // activateTarget + closeTarget
    let (r6, _) = srv.dispatch_with_events(&json!({
        "id": 6,
        "method": "Target.activateTarget",
        "params": { "targetId": tid2 }
    }));
    assert!(r6["error"].is_null());

    let (r7, ev7) = srv.dispatch_with_events(&json!({
        "id": 7,
        "method": "Target.closeTarget",
        "params": { "targetId": tid2 }
    }));
    assert_eq!(r7["result"]["success"], true);
    assert!(ev7.iter().any(|e| e["method"] == "Target.targetDestroyed" && e["params"]["targetId"] == tid2));
}

#[test]
fn v030_fetch_interception_fulfill_navigation() {
    let srv = CdpServer::new(test_config());

    let (r1, _) = srv.dispatch_with_events(&json!({
        "id": 1,
        "method": "Fetch.enable",
        "params": {}
    }));
    assert!(r1["error"].is_null());

    let (_, ev2) = srv.dispatch_with_events(&json!({
        "id": 2,
        "method": "Page.navigate",
        "params": { "url": "https://example.invalid/intercepted" }
    }));
    let paused = ev2.iter().find(|e| e["method"] == "Fetch.requestPaused").expect("Fetch.requestPaused");
    let rid = paused["params"]["requestId"].as_str().unwrap().to_string();

    let body_b64 = base64::engine::general_purpose::STANDARD.encode(
        "<!doctype html><html><head><title>Intercepted OK</title></head><body><h1 id='msg'>Mocked</h1></body></html>",
    );
    let (r3, ev3) = srv.dispatch_with_events(&json!({
        "id": 3,
        "method": "Fetch.fulfillRequest",
        "params": { "requestId": rid, "responseCode": 200, "body": body_b64 }
    }));
    assert!(r3["error"].is_null());
    assert!(ev3.iter().any(|e| e["method"] == "Page.frameNavigated"));
    assert!(ev3.iter().any(|e| e["method"] == "Page.loadEventFired"));

    let (r4, _) = srv.dispatch_with_events(&json!({
        "id": 4,
        "method": "Runtime.evaluate",
        "params": { "expression": "document.title + ':' + document.getElementById('msg').textContent" }
    }));
    assert_eq!(r4["result"]["result"]["value"], "Intercepted OK:Mocked");
}

#[test]
fn v030_document_write_computed_style_and_layout_rect() {
    let srv = CdpServer::new(test_config());

    // First verify document.open/write/close + getComputedStyle
    let (r1, _) = srv.dispatch_with_events(&json!({
        "id": 1,
        "method": "Runtime.evaluate",
        "params": {
            "expression": "document.open(); document.write('<html><head><title>DocWrite</title></head><body><div id=\"box\" style=\"color: rgb(255, 0, 0); font-size: 20px;\">Hi</div></body></html>'); document.close(); getComputedStyle(document.getElementById('box')).color + '|' + getComputedStyle(document.getElementById('box')).fontSize + '|' + document.title"
        }
    }));
    assert_eq!(r1["result"]["result"]["value"], "rgb(255, 0, 0)|20px|DocWrite");

    // Verify load_html syncs layout_document rects into _layoutRect
    srv.load_html(
        "http://localhost/layout",
        "<!doctype html><html><body><div id='hero' style='width: 300px; height: 120px;'>Hero</div></body></html>",
    )
    .expect("load_html");

    let (r2, _) = srv.dispatch_with_events(&json!({
        "id": 2,
        "method": "Runtime.evaluate",
        "params": {
            "expression": "(() => { const r = document.getElementById('hero').getBoundingClientRect(); return r.width + 'x' + r.height; })()"
        }
    }));
    let dims = r2["result"]["result"]["value"].as_str().unwrap_or("");
    assert_eq!(dims, "300x120");
}
