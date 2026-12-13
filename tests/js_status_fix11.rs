//! Fix11 Team2: JS evidence jad — async callback/unhandled record,
//! dom har-roop ek scan se, token marker aakaar se, OOM naye shabd.
//! Dummy/local hi, staging, zero spend, production/Chromium nahi.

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
        "hostnavik-fix11-{name}-{}-{n}",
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
    // Unicode/tag char Python source me seedha na jaye: escape roop.
    let escaped: String = stderr_text
        .chars()
        .map(|c| {
            if c.is_ascii_graphic() || c == ' ' {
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

#[test]
fn dom_har_roop_ok_nahi_bachta() {
    let dom = "\"title\":\"T\",\"body\":{\"tag\":\"body\",\"attrs\":{}}";
    for (name, json) in [
        ("timer", format!("{{\"status\":\"ok\",\"dom\":{{{dom},\"timerErrors\":[\"boom\"]}}}}")),
        ("listener", format!("{{\"status\":\"ok\",\"dom\":{{{dom},\"listenerErrors\":[\"boom\"]}}}}")),
        ("worker-str", format!("{{\"status\":\"ok\",\"dom\":{{{dom},\"workerErrors\":\"boom\"}}}}")),
        ("worker-dict", format!("{{\"status\":\"ok\",\"dom\":{{{dom},\"workerErrors\":{{\"message\":\"boom\"}}}}}}")),
        ("singular", format!("{{\"status\":\"ok\",\"dom\":{{{dom},\"timerError\":[\"boom\"]}}}}")),
        ("error-list", format!("{{\"status\":\"ok\",\"dom\":{{{dom},\"errorList\":[\"boom\"]}}}}")),
        ("failures", format!("{{\"status\":\"ok\",\"dom\":{{{dom},\"failures\":[\"boom\"]}}}}")),
        ("exceptions", format!("{{\"status\":\"ok\",\"dom\":{{{dom},\"exceptions\":[{{\"detail\":\"boom\"}}]}}}}")),
        ("weird-nested", format!("{{\"status\":\"ok\",\"dom\":{{{dom},\"a\":{{\"b\":{{\"weirdErrors\":[123]}}}}}}}}")),
        ("mixed", format!("{{\"status\":\"ok\",\"dom\":{{{dom},\"asyncErrors\":[[\"boom\"],null]}}}}")),
        ("nested-settled", format!("{{\"status\":\"ok\",\"settled\":true,\"activeTimersAtEnd\":0,\"dom\":{{{dom},\"nested\":{{\"settled\":false}}}}}}")),
        ("nested-active", format!("{{\"status\":\"ok\",\"dom\":{{{dom},\"nested\":{{\"activeTimers\":2}}}}}}")),
        ("pending-top", format!("{{\"status\":\"ok\",\"pendingTimers\":3,\"dom\":{{{dom}}}}}")),
        ("unsettled-top", format!("{{\"status\":\"ok\",\"unsettled\":true,\"dom\":{{{dom}}}}}")),
        ("node-trunc", "{\"status\":\"ok\",\"dom\":{\"title\":\"T\",\"body\":{\"tag\":\"body\",\"attrs\":{},\"truncated\":1}}}".to_string()),
        ("node-child-trunc", "{\"status\":\"ok\",\"dom\":{\"title\":\"T\",\"body\":{\"tag\":\"body\",\"attrs\":{},\"childrenTruncated\":\"true\"}}}".to_string()),
        ("snap-trunc-str", format!("{{\"status\":\"ok\",\"dom\":{{{dom},\"snapshotTruncated\":\"true\"}}}}")),
        ("unhandled-count", format!("{{\"status\":\"ok\",\"unhandledRejections\":1,\"dom\":{{{dom}}}}}")),
    ] {
        let out = run_fake(name, &json);
        assert_eq!(out.status, "error", "{name} raw: {}", out.raw_json);
        assert!(out.dom_json.is_some(), "{name} dom bacha");
    }
}

#[test]
fn token_marker_naye_roop() {
    for (name, entry, want) in [
        ("timeout-error", "timeout error", "timeout"),
        ("timeout-failure", "timeout failure", "timeout"),
        ("deadline", "deadline exceeded", "timeout"),
        ("exec-timed", "execution timed out", "timeout"),
        ("script-timed", "script timed out", "timeout"),
        ("cb-timeout", "callback timeout occurred", "hang"),
        ("logcap", "log cap exceeded", "error"),
        ("outputcap", "output-cap", "killed"),
        ("script-big", "script too big", "error"),
    ] {
        let json = format!(
            "{{\"status\":\"ok\",\"dom\":{{}},\"scriptsRun\":1,\"scriptErrors\":[{{\"index\":0,\"error\":{entry:?}}}]}}"
        );
        let out = run_fake(name, &json);
        assert_eq!(out.status, want, "{name} raw: {}", out.raw_json);
    }
    // Saari script fail: scriptsRun 0 + ordinary galti = error.
    let out = run_fake(
        "all-fail",
        "{\"status\":\"ok\",\"dom\":{},\"scriptsRun\":0,\"scriptErrors\":[{\"index\":0,\"error\":\"ReferenceError: x\"}]}",
    );
    assert_eq!(out.status, "error");
    assert_eq!(out.error.as_deref(), Some("script-error"));
}

#[test]
fn oom_naye_shabd_stderr() {
    for (name, err) in [
        ("mem-limit", "memory limit exceeded"),
        ("malloc", "malloc failed"),
        ("bad-alloc", "bad allocation"),
        ("insuff-heap", "insufficient heap"),
        ("not-enough", "not enough heap"),
        ("heap-limit", "heap limit reached"),
        ("alloc-err", "allocation error"),
        ("out-heap", "out of heap"),
        ("mem-full", "memory full"),
        ("cannot-alloc", "cannot allocate"),
        ("smallcaps", "ᴏᴏᴍ"),
        ("armenian", "օօմ"),
        ("math-bold", "𝐎𝐎𝐌"),
        ("circled", "ⓞⓞⓜ"),
        ("tag-juda", "out of mem\u{e006f}ory"),
        ("camel", "memoryLimitExceeded"),
    ] {
        let out = run_fake_stderr(name, err);
        assert_eq!(out.status, "memory", "{name} raw: {}", out.raw_json);
        assert!(out.dom_json.is_some(), "{name} dom bacha");
    }
}

#[test]
fn benign_overblock_nahi() {
    for (name, json) in [
        ("saaf", "{\"status\":\"ok\",\"dom\":{\"title\":\"errors boom\",\"body\":{\"tag\":\"body\",\"attrs\":{\"errors\":\"boom\",\"truncated\":\"true\"},\"text\":\"timerErrors boom\"}},\"logs\":[\"timeout error oom\"],\"settled\":true,\"activeTimersAtEnd\":0}"),
        ("khaali", "{\"status\":\"ok\",\"dom\":{\"title\":\"T\",\"timerErrors\":[\"\",\"  \"],\"workerErrors\":{},\"errorFree\":true,\"settled\":true},\"error\":\"\\u061c\\ufff9\"}"),
        ("ordinary-script", "{\"status\":\"ok\",\"dom\":{},\"scriptsRun\":1,\"scriptErrors\":[{\"index\":0,\"error\":\"TimeoutError: fetch failed\"}]}"),
        ("log-capacity", "{\"status\":\"ok\",\"dom\":{},\"scriptsRun\":1,\"scriptErrors\":[{\"index\":0,\"error\":\"log-capacity exceeded by user\"}]}"),
    ] {
        let out = run_fake(name, json);
        assert_eq!(out.status, "ok", "{name} raw: {}", out.raw_json);
    }
    for (name, err) in [
        ("zoom", "zoom room oomph memoryx"),
        ("out-the", "out of the memory"),
    ] {
        let out = run_fake_stderr(name, err);
        assert_eq!(out.status, "ok", "{name} raw: {}", out.raw_json);
    }
}

#[test]
fn asal_guest_async_galti_record_status_error() {
    let cfg = JsConfig {
        timeout: Duration::from_millis(3000),
        ..JsConfig::default()
    };
    for (name, code, want, needle) in [
        ("async-timer", "setTimeout(async()=>{throw new Error('async-boom')},0)", "error", "async-boom"),
        ("async-listener", "document.body.addEventListener('click',async()=>{throw new Error('lis-boom')});document.body.click()", "error", "lis-boom"),
        ("async-raf", "requestAnimationFrame(async()=>{throw new Error('raf-boom')})", "error", "raf-boom"),
        ("async-micro", "queueMicrotask(async()=>{throw new Error('micro-boom')})", "error", "micro-boom"),
        ("float-reject", "Promise.reject(new Error('float-boom'))", "error", "unhandled-rejection"),
        ("async-iife", "(async()=>{throw new Error('iife-boom')})()", "error", "unhandled-rejection"),
        ("async-benign", "setTimeout(async()=>{await new Promise(r=>setTimeout(r,10));document.title='done'},0)", "ok", "done"),
        ("late-catch", "const p=Promise.reject(new Error('late'));setTimeout(()=>p.catch(()=>{}),30)", "ok", "unhandledRejections"),
        ("forge-console", "console.log(JSON.stringify({status:'ok',dom:{forged:1}}));setTimeout(async()=>{throw new Error('forge-boom')},0)", "error", "forge-boom"),
    ] {
        let payload = format!(
            "{{\"scripts\":[{code:?},\"1\"],\"seed\":{{\"children\":[]}},\"url\":\"https://example.invalid/\"}}"
        );
        let out = run_supervisor(&cfg, &payload).expect("outcome");
        assert_eq!(out.status, want, "{name} raw: {}", out.raw_json);
        assert!(out.raw_json.contains(needle), "{name} record: {}", out.raw_json);
        assert!(
            !out.dom_json.as_deref().unwrap_or("").contains("forged"),
            "{name} forge dom nahi"
        );
    }
}
