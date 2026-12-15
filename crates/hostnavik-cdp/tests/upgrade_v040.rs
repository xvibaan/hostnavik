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
fn v040_css_cascade_computed_style_and_display_none() {
    let srv = CdpServer::new(test_config());
    srv.load_html(
        "http://localhost/css",
        "<!doctype html><html><head><style>.badge { color: rgb(12, 34, 56); font-size: 22px; } .hidden { display: none; }</style></head><body><span id='b' class='badge'>Hi</span><div id='h' class='hidden'>Secret</div></body></html>",
    )
    .expect("load_html");

    let (r, _) = srv.dispatch_with_events(&json!({
        "id": 1,
        "method": "Runtime.evaluate",
        "params": {
            "expression": "(() => { const b = getComputedStyle(document.getElementById('b')); const h = getComputedStyle(document.getElementById('h')); return b.color + '|' + b.fontSize + '|' + h.display; })()"
        }
    }));
    assert_eq!(r["result"]["result"]["value"], "rgb(12, 34, 56)|22px|none");
}

#[test]
fn v040_spa_history_pushstate_popstate_and_navigated_within_doc() {
    let srv = CdpServer::new(test_config());
    srv.load_html("http://localhost/app", "<!doctype html><html><body><div id='app'>1</div></body></html>")
        .expect("load_html");

    let (r1, ev1) = srv.dispatch_with_events(&json!({
        "id": 1,
        "method": "Runtime.evaluate",
        "params": {
            "expression": "window.__pop = []; window.addEventListener('popstate', e => window.__pop.push(e.state && e.state.page)); history.pushState({ page: 2 }, '', '/app/step2'); location.pathname + '|' + history.length"
        }
    }));
    assert_eq!(r1["result"]["result"]["value"], "/app/step2|2");
    assert!(
        ev1.iter().any(|e| e["method"] == "Page.navigatedWithinDocument" && e["params"]["url"] == "http://localhost/app/step2"),
        "expected Page.navigatedWithinDocument, got: {ev1:?}"
    );

    let (r2, _) = srv.dispatch_with_events(&json!({
        "id": 2,
        "method": "Runtime.evaluate",
        "params": {
            "expression": "history.back(); location.pathname + '|' + history.state"
        }
    }));
    assert_eq!(r2["result"]["result"]["value"], "/app|null", "r2={r2:?}");
}

#[test]
fn v040_origin_scoped_local_storage_isolation() {
    let srv = CdpServer::new(test_config());
    srv.load_html(
        "http://alpha.test/page1",
        "<!doctype html><html><body><script>localStorage.setItem('tok', 'alpha-secret');</script></body></html>",
    )
    .expect("alpha page1");

    // Same origin preserves localStorage
    srv.load_html("http://alpha.test/page2", "<!doctype html><html><body></body></html>")
        .expect("alpha page2");
    let (r_same, _) = srv.dispatch_with_events(&json!({
        "id": 1,
        "method": "Runtime.evaluate",
        "params": { "expression": "localStorage.getItem('tok')" }
    }));
    assert_eq!(r_same["result"]["result"]["value"], "alpha-secret");

    // Cross-origin isolates localStorage
    srv.load_html("http://beta.test/page1", "<!doctype html><html><body></body></html>")
        .expect("beta page1");
    let (r_cross, _) = srv.dispatch_with_events(&json!({
        "id": 2,
        "method": "Runtime.evaluate",
        "params": { "expression": "String(localStorage.getItem('tok'))" }
    }));
    assert_eq!(r_cross["result"]["result"]["value"], "null");
}

#[test]
fn v040_enter_key_submits_form() {
    let srv = CdpServer::new(test_config());
    srv.load_html(
        "http://localhost/form",
        "<!doctype html><html><body><form id='f'><input id='q' name='q' value='rust'/></form><script>window.__submitted = false; document.getElementById('f').addEventListener('submit', e => { e.preventDefault(); window.__submitted = true; }); document.getElementById('q').focus();</script></body></html>",
    )
    .expect("load_html");

    let (r1, _) = srv.dispatch_with_events(&json!({
        "id": 1,
        "method": "Input.dispatchKeyEvent",
        "params": { "type": "keyDown", "key": "Enter" }
    }));
    assert!(r1["error"].is_null());

    let (r2, _) = srv.dispatch_with_events(&json!({
        "id": 2,
        "method": "Runtime.evaluate",
        "params": { "expression": "window.__submitted" }
    }));
    assert_eq!(r2["result"]["result"]["value"], true);
}
