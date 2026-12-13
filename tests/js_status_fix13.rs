//! Fix13 Team3: JS nested validator / naam guard jad — nested
//! unknown value recursive scan, truncated/took-too-long marker
//! concept, maxPending config seema par bhes band. Dummy/local hi,
//! staging, zero spend, production nahi.

use std::fs;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use hostnavik_combined::js::{run_supervisor, JsConfig, JsOutcome};

static COUNTER: AtomicUsize = AtomicUsize::new(0);
const PAYLOAD: &str = "{\"scripts\":[\"console.log('x')\"],\"seed\":{\"children\":[]}}";
const DOM: &str = "\"title\":\"T\",\"body\":{\"tag\":\"body\",\"attrs\":{}}";

fn run_fake(name: &str, json_line: &str) -> JsOutcome {
    let n = COUNTER.fetch_add(1, Ordering::SeqCst);
    let dir = std::env::temp_dir().join(format!(
        "hostnavik-fix13-{name}-{}-{n}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    fs::write(
        dir.join("supervisor.py"),
        format!("import sys\nsys.stdin.read()\nprint({json_line:?}, flush=True)\n"),
    )
    .unwrap();
    fs::write(dir.join("runner.js"), "// dummy runner\n").unwrap();
    let cfg = JsConfig {
        supervisor_path: Some(dir.join("supervisor.py")),
        timeout: Duration::from_millis(5000),
        snapshot_timeout: Duration::from_millis(100),
        ..JsConfig::default()
    };
    run_supervisor(&cfg, PAYLOAD).expect("outcome")
}

fn dom_extra(name: &str, extra: &str) -> JsOutcome {
    run_fake(
        name,
        &format!("{{\"status\":\"ok\",\"logs\":[],\"dom\":{{{DOM},{extra}}}}}"),
    )
}

#[test]
fn nested_unknown_value_ok_nahi_bachta() {
    for (name, extra) in [
        ("meta-note-killed", "\"meta\":{\"note\":\"worker killed\"}"),
        ("meta-deep", "\"meta\":{\"a\":{\"b\":{\"c\":\"page crashed\"}}}"),
        ("meta-list", "\"meta\":{\"notes\":[\"all good\",\"callback hung\"]}"),
        ("meta-listlist", "\"meta\":[[[[[\"snapshot truncated\"]]]]]"),
        ("meta-dictlist", "\"meta\":[{\"x\":[\"request denied\"]}]"),
        ("direct-note", "\"note\":\"worker killed\""),
        ("was-killed", "\"note\":\"the worker was killed\""),
        ("glued-killed", "\"note\":\"workerkilled\""),
        ("tasks-pending", "\"note\":\"tasks still pending\""),
        ("still-running", "\"note\":\"still running\""),
        ("bare-pending", "\"note\":\"pending\""),
        ("job-aborted", "\"detail\":\"job aborted\""),
        ("terminated", "\"detail\":\"process terminated\""),
        ("config-bhes", "\"maxPending\":\"worker killed\""),
        ("config-bhes-trunc", "\"pendingLimit\":\"log output truncated\""),
        ("config-bhes-dict", "\"maxPending\":{\"note\":\"worker killed\"}"),
        ("negated-bhes", "\"errorFreeMode\":\"worker killed\""),
        ("max-pending-exceeded", "\"maxPendingExceeded\":true"),
        ("pending-remaining", "\"pendingRemaining\":2"),
        ("note-died", "\"meta\":{\"note\":\"worker died\"}"),
        ("note-cancelled", "\"meta\":{\"note\":\"request was cancelled\"}"),
        ("note-failed-load", "\"meta\":{\"note\":\"page failed to load\"}"),
        ("note-error-loading", "\"meta\":{\"note\":\"error while loading\"}"),
        ("note-unknown-error", "\"meta\":{\"note\":\"unknown error\"}"),
        ("note-error-occurred", "\"meta\":{\"note\":\"error occurred\"}"),
        ("note-went-wrong", "\"meta\":{\"note\":\"something went wrong\"}"),
        ("note-session-expired", "\"meta\":{\"note\":\"session expired\"}"),
        ("status-was-killed", "\"status\":\"the worker was killed\""),
        ("status-died", "\"status\":\"worker died\""),
    ] {
        let out = dom_extra(name, extra);
        assert_ne!(out.status, "ok", "{name} ok bacha: {}", out.raw_json);
    }
    // Body/child extra field bhi structural hai, content nahi.
    let out = run_fake(
        "body-extra",
        "{\"status\":\"ok\",\"logs\":[],\"dom\":{\"title\":\"T\",\"body\":{\"tag\":\"body\",\"attrs\":{},\"note\":\"worker killed\"}}}",
    );
    assert_ne!(out.status, "ok", "body-extra ok bacha: {}", out.raw_json);
    let out = run_fake(
        "child-extra",
        "{\"status\":\"ok\",\"logs\":[],\"dom\":{\"title\":\"T\",\"body\":{\"tag\":\"body\",\"attrs\":{},\"children\":[{\"tag\":\"div\",\"attrs\":{},\"note\":\"snapshot truncated\"}]}}}",
    );
    assert_ne!(out.status, "ok", "child-extra ok bacha: {}", out.raw_json);
    let out = run_fake(
        "top-meta",
        &format!("{{\"status\":\"ok\",\"logs\":[],\"meta\":{{\"note\":\"worker killed\"}},\"dom\":{{{DOM}}}}}"),
    );
    assert_ne!(out.status, "ok", "top-meta ok bacha: {}", out.raw_json);
}

#[test]
fn truncated_took_long_marker() {
    for (name, entry, want) in [
        ("page-load-took", "page load took too long", "timeout"),
        ("load-took", "load took too long", "timeout"),
        ("took-long", "took too long", "timeout"),
        ("nav-took", "navigation took too long", "timeout"),
        ("log-trunc", "log output truncated", "error"),
        ("snap-trunc", "snapshot truncated", "error"),
        ("out-trunc", "output truncated", "error"),
        ("dom-trunc", "dom truncated", "error"),
        ("resp-trunc", "response truncated", "error"),
        ("bare-trunc", "truncated", "error"),
        ("was-trunc", "snapshot was truncated", "error"),
        ("log-truncation", "log truncation", "error"),
        ("worker-hung", "worker hung", "hang"),
        ("page-hung", "page hung", "hang"),
        ("page-expired", "page load expired", "timeout"),
        ("output-cut", "output cut off", "error"),
        ("snap-cropped", "snapshot cropped", "error"),
        ("data-clipped", "data clipped", "error"),
    ] {
        let json = format!(
            "{{\"status\":\"ok\",\"logs\":[],\"scriptsRun\":1,\"scriptErrors\":[{{\"index\":0,\"error\":\"{entry}\"}}],\"dom\":{{{DOM}}}}}"
        );
        let out = run_fake(name, &json);
        assert_eq!(out.status, want, "{name}: {}", out.raw_json);
    }
    for (name, extra) in [
        ("status-trunc", "\"status\":\"snapshot truncated\""),
        ("status-took", "\"status\":\"page load took too long\""),
        ("note-trunc", "\"meta\":{\"note\":\"log output truncated\"}"),
    ] {
        let out = dom_extra(name, extra);
        assert_ne!(out.status, "ok", "{name} ok bacha: {}", out.raw_json);
    }
}

#[test]
fn benign_overblock_nahi() {
    for (name, extra) in [
        ("max-pending", "\"maxPending\":5"),
        ("pending-limit", "\"pendingLimit\":5"),
        ("max-active-timers", "\"maxActiveTimers\":9"),
        ("pending-budget", "\"pendingBudget\":100"),
        ("async-ceiling", "\"asyncCeiling\":4"),
        ("max-pending-count", "\"maxPendingCount\":5"),
        ("truncation-limit", "\"truncationLimit\":1000"),
        ("error-mode-enum", "\"errorMode\":\"error\""),
        ("max-errors", "\"maxErrors\":5"),
        ("failure-threshold", "\"failureThreshold\":3"),
        ("meta-welcome", "\"meta\":{\"note\":\"welcome to our page\"}"),
        ("meta-neg", "\"meta\":{\"note\":\"worker not killed\"}"),
        ("meta-no-errors", "\"meta\":{\"note\":\"no errors\"}"),
        ("meta-error-free", "\"meta\":{\"note\":\"error free zone\"}"),
        ("meta-loading", "\"meta\":{\"note\":\"loading\"}"),
        ("meta-long", "\"meta\":{\"note\":\"the worker killed the old design and shipped a new page today\"}"),
        ("meta-nested-benign", "\"meta\":{\"a\":{\"b\":[\"hello\",{\"c\":\"world\"}]}}"),
        ("error-free-true", "\"errorFreeMode\":true"),
        ("zeros", "\"pendingCallbacks\":0,\"maxPending\":0"),
        ("status-ready", "\"status\":\"ready\""),
        ("status-active", "\"status\":\"active\""),
        ("status-complete", "\"status\":\"complete\""),
    ] {
        let out = dom_extra(name, extra);
        assert_eq!(out.status, "ok", "{name} overblock: {}", out.raw_json);
    }
    for (name, entry) in [
        ("not-truncated", "snapshot not truncated"),
        ("ordinary-long", "user saw a timeout error page and retried happily"),
        ("fetch-failed", "TimeoutError: fetch failed"),
        ("photo-cropped", "photo cropped"),
    ] {
        let json = format!(
            "{{\"status\":\"ok\",\"logs\":[],\"scriptsRun\":1,\"scriptErrors\":[{{\"index\":0,\"error\":\"{entry}\"}}],\"dom\":{{{DOM}}}}}"
        );
        let out = run_fake(name, &json);
        assert_eq!(out.status, "ok", "{name} overblock: {}", out.raw_json);
    }
    // Page content saboot nahi.
    let out = run_fake(
        "page-content",
        "{\"status\":\"ok\",\"logs\":[\"worker killed\"],\"result\":{\"note\":\"snapshot truncated\"},\"dom\":{\"title\":\"Worker killed snapshot truncated\",\"body\":{\"tag\":\"body\",\"attrs\":{\"note\":\"worker killed\"},\"text\":\"page load took too long\"}}}",
    );
    assert_eq!(out.status, "ok", "page-content overblock: {}", out.raw_json);
}
