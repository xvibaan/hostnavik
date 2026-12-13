//! Fix12 Team2: JS evidence structural jad — token-arth key parivar,
//! dom.error/status value, unknown field error-ish value, marker/OOM
//! arth-grammar, negated-naam value-aware, benign config overblock
//! ghata. Dummy/local hi, staging, zero spend, production nahi.

use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use hostnavik_combined::js::{run_supervisor, JsConfig, JsOutcome};

static COUNTER: AtomicUsize = AtomicUsize::new(0);
const PAYLOAD: &str = "{\"scripts\":[\"console.log('x')\"],\"seed\":{\"children\":[]}}";
const OK_DOM: &str = "{\"status\":\"ok\",\"logs\":[],\"dom\":{\"title\":\"T\"}}";

fn fake(name: &str, supervisor_code: &str) -> PathBuf {
    let n = COUNTER.fetch_add(1, Ordering::SeqCst);
    let dir = std::env::temp_dir().join(format!(
        "hostnavik-fix12-{name}-{}-{n}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    fs::write(dir.join("supervisor.py"), supervisor_code).unwrap();
    fs::write(dir.join("runner.js"), "// dummy runner\n").unwrap();
    dir
}

fn cfg(dir: &PathBuf) -> JsConfig {
    JsConfig {
        supervisor_path: Some(dir.join("supervisor.py")),
        timeout: Duration::from_millis(500),
        snapshot_timeout: Duration::from_millis(100),
        ..JsConfig::default()
    }
}

fn run_fake(name: &str, json_line: &str) -> JsOutcome {
    let dir = fake(
        name,
        &format!("import sys\nsys.stdin.read()\nprint({json_line:?}, flush=True)\n"),
    );
    run_supervisor(&cfg(&dir), PAYLOAD).expect("outcome")
}

fn run_fake_stderr(name: &str, stderr_text: &str) -> JsOutcome {
    let escaped: String = stderr_text
        .chars()
        .map(|c| {
            if c == '\'' {
                "\\'".to_string()
            } else if c.is_ascii_graphic() || c == ' ' {
                c.to_string()
            } else if (c as u32) <= 0xffff {
                format!("\\u{:04x}", c as u32)
            } else {
                format!("\\U{:08x}", c as u32)
            }
        })
        .collect();
    let dir = fake(
        name,
        &format!(
            "import sys\nsys.stdin.read()\nsys.stderr.write('{escaped}'); sys.stderr.flush()\nprint({OK_DOM:?}, flush=True)\n"
        ),
    );
    run_supervisor(&cfg(&dir), PAYLOAD).expect("outcome")
}

const DOM: &str = "\"title\":\"T\",\"body\":{\"tag\":\"body\",\"attrs\":{}}";

#[test]
fn dom_token_arth_ok_nahi_bachta() {
    for (name, extra) in [
        ("timers-pending", "\"timersPending\":\"2\""),
        ("active-async", "\"activeAsync\":1"),
        ("pending-callbacks", "\"pendingCallbacks\":2"),
        ("glued", "\"callbackspending\":2"),
        ("remaining", "\"callbacksRemaining\":3"),
        ("outstanding", "\"outstanding\":1"),
        ("unresolved", "\"unresolvedPromises\":2"),
        ("dom-error", "\"error\":\"boom-x\""),
        ("dom-status-error", "\"status\":\"error\""),
        ("dom-status-failed", "\"status\":\"failed\""),
        ("dom-state-timeout", "\"state\":\"timeout\""),
        ("unknown-marker", "\"note\":\"timeout error\""),
        ("unknown-oom", "\"weirdField\":\"out of memory\""),
        ("negated-false", "\"errorFreeMode\":false"),
        ("has-no-errors-false", "\"hasNoErrors\":false"),
        ("cleared-false", "\"errorsCleared\":false"),
        ("config-bhes", "\"errorMode\":\"timeout error\""),
        ("timed-out", "\"timedOut\":true"),
        ("failed-true", "\"failed\":true"),
        ("faults", "\"faults\":[\"x\"]"),
        ("in-flight", "\"inFlight\":2"),
        ("open-timers", "\"openTimers\":2"),
        ("awaiting", "\"awaitingCallbacks\":2"),
        ("double-neg", "\"errorsNotCleared\":true"),
        ("error-free-0", "\"errorFree\":0"),
        ("status-progress", "\"status\":\"in progress\""),
    ] {
        let json = format!("{{\"status\":\"ok\",\"logs\":[],\"dom\":{{{DOM},{extra}}}}}");
        let out = run_fake(name, &json);
        assert_ne!(out.status, "ok", "{name} ok bacha: {}", out.raw_json);
    }
    // Top-level pending work bhi.
    let out = run_fake(
        "pending-work-top",
        &format!("{{\"status\":\"ok\",\"logs\":[],\"pendingWork\":2,\"dom\":{{{DOM}}}}}"),
    );
    assert_ne!(out.status, "ok", "pendingWork ok bacha");
}

#[test]
fn marker_arth_grammar() {
    for (name, entry, want) in [
        ("deadline-was", "deadline was exceeded", "timeout"),
        ("script-size", "script size limit exceeded", "error"),
        ("script-huge", "script huge", "error"),
        ("code-oversized", "code oversized", "error"),
        ("log-limit", "log limit exceeded", "error"),
        ("stack", "maximum call stack size exceeded", "error"),
        ("glued-deadline", "deadlineexceeded", "timeout"),
        ("logcap", "logcap", "error"),
        ("time-limit", "execution time limit exceeded", "timeout"),
        ("took-long", "script execution took too long", "timeout"),
        ("page-load", "page load timeout", "timeout"),
        ("deadline-missed", "deadline missed", "timeout"),
    ] {
        let json = format!(
            "{{\"status\":\"ok\",\"logs\":[],\"scriptsRun\":1,\"scriptErrors\":[{{\"index\":0,\"error\":\"{entry}\"}}],\"dom\":{{{DOM}}}}}"
        );
        let out = run_fake(name, &json);
        assert_eq!(out.status, want, "{name}: {}", out.raw_json);
    }
}

#[test]
fn oom_arth_grammar_stderr() {
    for (name, text) in [
        ("couldnt", "couldn't allocate"),
        ("insufficient-ram", "insufficient RAM"),
        ("ram-exhausted", "RAM exhausted"),
        ("heap-space", "heap space exhausted"),
        ("allocating", "allocating memory failed"),
        ("cyrillic", "оом"),
        ("greek", "οομ"),
        ("glued", "memoryexhausted"),
        ("heap-overflow", "heap overflow"),
        ("cyrillic-upper", "ООМ"),
        ("greek-upper", "ΟΟΜ"),
    ] {
        let out = run_fake_stderr(name, text);
        assert_eq!(out.status, "memory", "{name}: {}", out.raw_json);
    }
}

#[test]
fn benign_overblock_nahi() {
    for (name, extra) in [
        ("error-free-mode", "\"errorFreeMode\":true"),
        ("has-no-errors", "\"hasNoErrors\":true"),
        ("errors-cleared", "\"errorsCleared\":true"),
        ("status-ok", "\"status\":\"ok\""),
        ("status-ready", "\"status\":\"ready\""),
        ("error-null", "\"error\":null"),
        ("error-mode", "\"errorMode\":\"strict\""),
        ("error-handler", "\"errorHandler\":true"),
        ("max-errors", "\"maxErrors\":5"),
        ("error-rate", "\"errorRate\":0.01"),
        ("pending-timeout-ms", "\"pendingTimeoutMs\":2000"),
        ("terror", "\"terror\":\"movie\""),
        ("zeros", "\"activeAsync\":0,\"pendingCallbacks\":0,\"timersPending\":0"),
        ("settled-count", "\"settledCount\":5"),
        ("active-users", "\"activeUsers\":5"),
        ("failed-false", "\"failed\":false"),
        ("timed-out-false", "\"timedOut\":false"),
        ("in-flight-0", "\"inFlight\":0"),
    ] {
        let json = format!("{{\"status\":\"ok\",\"logs\":[],\"dom\":{{{DOM},{extra}}}}}");
        let out = run_fake(name, &json);
        assert_eq!(out.status, "ok", "{name} overblock: {}", out.raw_json);
    }
    for (name, text) in [
        ("zoom", "zoom meeting room memory lane oomph"),
        ("alloc-ok", "allocation succeeded"),
        ("disk-space", "insufficient space on disk"),
    ] {
        let out = run_fake_stderr(name, text);
        assert_eq!(out.status, "ok", "{name} overblock: {}", out.raw_json);
    }
}
