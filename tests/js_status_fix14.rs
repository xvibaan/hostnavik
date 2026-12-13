//! Fix14 Team3: JS structural arth-grammar — predicate morphology,
//! negation polarity, plural aakaar, marker loss/duration shape,
//! config event-token + cap/allowance, negated pending, goodstate.
//! Dummy/local hi, staging, zero spend, production nahi.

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
        "hostnavik-fix14-{name}-{}-{n}",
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

fn note(name: &str, v: &str) -> JsOutcome {
    dom_extra(name, &format!("\"meta\":{{\"note\":\"{v}\"}}"))
}

#[test]
fn nested_anjaan_predicate_ok_nahi_bachta() {
    for (name, v) in [
        ("exploded", "renderer exploded"),
        ("disappeared", "tab disappeared"),
        ("refused", "socket refused"),
        ("asleep", "worker asleep"),
        ("offline", "engine offline"),
        ("silent", "connection silent"),
        ("unresponsive", "frame unresponsive"),
        ("motionless", "pipeline motionless"),
        ("bare-halted", "halted"),
        ("plural-renderers", "renderers exploded"),
        ("plural-tabs", "tabs disappeared"),
        ("plural-entries", "entries dropped"),
        ("plural-processes", "processes terminated"),
        ("plural-sessions", "sessions expired"),
        ("never-arrived", "response never arrived"),
        ("not-delivered", "result not delivered"),
        ("not-working", "worker not working"),
        ("no-heartbeat", "no heartbeat from worker"),
        ("without-reply", "without reply"),
        ("never-started", "job never started"),
    ] {
        let out = note(name, v);
        assert_ne!(out.status, "ok", "{name} ok bacha: {}", out.raw_json);
    }
    // Gehrai me bhi wahi grammar.
    let out = dom_extra(
        "deep-exploded",
        "\"meta\":{\"a\":[{\"b\":[{\"c\":\"renderer exploded\"}]}]}",
    );
    assert_ne!(out.status, "ok", "deep ok bacha: {}", out.raw_json);
    let out = dom_extra("status-exploded", "\"status\":\"renderer exploded\"");
    assert_ne!(out.status, "ok", "status ok bacha: {}", out.raw_json);
    let out = dom_extra("status-not-ready", "\"status\":\"not ready\"");
    assert_ne!(out.status, "ok", "not-ready ok bacha: {}", out.raw_json);
}

#[test]
fn marker_loss_duration_shape() {
    for (name, entry, want) in [
        ("records-purged", "records purged", "error"),
        ("history-omitted", "history omitted", "error"),
        ("content-erased", "content erased", "error"),
        ("took-forever", "rendering took forever", "timeout"),
        ("took-way-long", "load took way too long", "timeout"),
        ("exceeded-duration", "navigation exceeded allowed duration", "timeout"),
        ("cut-short", "output cut short", "error"),
        ("trunc-follows", "truncated output follows", "error"),
        ("body-incomplete", "response body incomplete", "error"),
        ("hung-up", "worker hung up", "hang"),
        ("renderer-exploded", "renderer exploded", "error"),
        ("cb-timeout-occurred", "callback timeout occurred", "hang"),
    ] {
        let json = format!(
            "{{\"status\":\"ok\",\"logs\":[],\"scriptsRun\":1,\"scriptErrors\":[{{\"index\":0,\"error\":\"{entry}\"}}],\"dom\":{{{DOM}}}}}"
        );
        let out = run_fake(name, &json);
        assert_eq!(out.status, want, "{name}: {}", out.raw_json);
    }
}

#[test]
fn config_event_bhes_band() {
    for (name, extra) in [
        ("quota-drained", "\"pendingQuotaDrained\":true"),
        ("ceiling-saturated", "\"asyncCeilingSaturated\":true"),
        ("budget-overflowed", "\"timerBudgetOverflowed\":true"),
        ("cap-breached", "\"pendingCapBreached\":true"),
        ("allowance-exhausted", "\"pendingAllowanceExhausted\":true"),
        ("worker-vanished", "\"workerVanished\":true"),
        ("page-loaded-false", "\"pageLoaded\":false"),
        ("config-value-bhes", "\"maxPending\":\"renderer exploded\""),
        ("negated-value-bhes", "\"hasNoErrors\":\"response never arrived\""),
        ("no-pending-false", "\"noPending\":false"),
        ("pending-free-false", "\"pendingFree\":false"),
        ("nested-config-bhes", "\"meta\":{\"maxPending\":\"daemon vanished\"}"),
        ("nested-status-error", "\"meta\":{\"status\":\"error\"}"),
    ] {
        let out = dom_extra(name, extra);
        assert_ne!(out.status, "ok", "{name} ok bacha: {}", out.raw_json);
    }
    let out = run_fake(
        "logs-trimmed-cap",
        &format!("{{\"status\":\"ok\",\"logs\":[],\"logsTrimmedForOutputCap\":3,\"dom\":{{{DOM}}}}}"),
    );
    assert_ne!(out.status, "ok", "logs-trimmed ok bacha: {}", out.raw_json);
    let out = run_fake(
        "result-truncated-cap",
        &format!("{{\"status\":\"ok\",\"logs\":[],\"resultTruncatedForOutputCap\":true,\"dom\":{{{DOM}}}}}"),
    );
    assert_ne!(out.status, "ok", "result-truncated ok bacha: {}", out.raw_json);
}

#[test]
fn benign_overblock_nahi() {
    for (name, extra) in [
        ("pending-cap", "\"pendingCap\":5"),
        ("pending-allowance", "\"pendingAllowance\":5"),
        ("timer-allowance", "\"timerAllowance\":9"),
        ("no-pending-true", "\"noPending\":true"),
        ("pending-free-true", "\"pendingFree\":true"),
        ("no-active-timers", "\"noActiveTimers\":true"),
        ("quota-drained-false", "\"pendingQuotaDrained\":false"),
        ("page-loaded-true", "\"pageLoaded\":true"),
        ("welcome", "\"meta\":{\"note\":\"welcome to our page\"}"),
        ("hello-world", "\"meta\":{\"note\":\"hello world\"}"),
        ("thanks-visiting", "\"meta\":{\"note\":\"thanks for visiting\"}"),
        ("never-exploded", "\"meta\":{\"note\":\"renderer never exploded\"}"),
        ("no-errors", "\"meta\":{\"note\":\"no errors\"}"),
        ("error-free", "\"meta\":{\"note\":\"error free zone\"}"),
        ("page-loaded-note", "\"meta\":{\"note\":\"page loaded successfully\"}"),
        ("worker-working", "\"meta\":{\"note\":\"worker working\"}"),
        ("lunch-ready", "\"meta\":{\"note\":\"lunch is ready\"}"),
        ("cat-sat", "\"meta\":{\"note\":\"the cat sat\"}"),
        ("loading-label", "\"meta\":{\"note\":\"loading\"}"),
        ("status-healthy", "\"status\":\"healthy\""),
        ("status-online", "\"status\":\"online\""),
        ("error-mode-enum", "\"errorMode\":\"error\""),
        ("nested-error-mode-enum", "\"meta\":{\"errorMode\":\"error\"}"),
        ("deep-error-mode-enum", "\"meta\":{\"a\":[{\"errorMode\":\"error\"}]}"),
        ("max-pending", "\"maxPending\":5"),
        ("truncation-limit", "\"truncationLimit\":1000"),
    ] {
        let out = dom_extra(name, extra);
        assert_eq!(out.status, "ok", "{name} overblock: {}", out.raw_json);
    }
    for (name, entry) in [
        ("photo-cropped", "photo cropped"),
        ("fetch-failed", "TimeoutError: fetch failed"),
        ("user-cancelled", "user cancelled"),
        ("not-truncated", "snapshot not truncated"),
        ("never-froze", "renderer never froze"),
        ("log-capacity-user", "log-capacity exceeded by user"),
    ] {
        let json = format!(
            "{{\"status\":\"ok\",\"logs\":[],\"scriptsRun\":1,\"scriptErrors\":[{{\"index\":0,\"error\":\"{entry}\"}}],\"dom\":{{{DOM}}}}}"
        );
        let out = run_fake(name, &json);
        assert_eq!(out.status, "ok", "{name} overblock: {}", out.raw_json);
    }
    let out = run_fake(
        "seed-skipped",
        &format!("{{\"status\":\"ok\",\"logs\":[],\"seed\":{{\"seeded\":3,\"skipped\":2}},\"dom\":{{{DOM}}}}}"),
    );
    assert_eq!(out.status, "ok", "seed-skipped overblock: {}", out.raw_json);
    // Page content saboot nahi.
    let out = run_fake(
        "page-content",
        "{\"status\":\"ok\",\"logs\":[\"worker exploded\"],\"result\":{\"note\":\"engine offline\"},\"dom\":{\"title\":\"renderer exploded\",\"body\":{\"tag\":\"body\",\"attrs\":{\"note\":\"tab disappeared\"},\"text\":\"response never arrived\"}}}",
    );
    assert_eq!(out.status, "ok", "page-content overblock: {}", out.raw_json);
}
