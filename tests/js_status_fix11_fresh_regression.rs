//! Fresh verifier (fix11 team2): builder se alag kinare, Rust parat.
//! Har case alag print hota hai; aakhir me ginati assert — fail list
//! output me dikhegi. Dummy hi.
use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;
use hostnavik_combined::js::{run_supervisor, JsConfig, JsOutcome};

static COUNTER: AtomicUsize = AtomicUsize::new(0);
const PAYLOAD: &str = "{\"scripts\":[\"console.log('x')\"],\"seed\":{\"children\":[]}}";
const OK_DOM: &str = "{\"status\":\"ok\",\"logs\":[],\"dom\":{\"title\":\"T\"}}";

fn fake(name: &str, code: &str) -> PathBuf {
    let n = COUNTER.fetch_add(1, Ordering::SeqCst);
    let dir = std::env::temp_dir().join(format!("hostnavik-fresh-{name}-{}-{n}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    fs::write(dir.join("supervisor.py"), code).unwrap();
    fs::write(dir.join("runner.js"), "// dummy\n").unwrap();
    dir
}
fn cfg(dir: &PathBuf) -> JsConfig {
    JsConfig { supervisor_path: Some(dir.join("supervisor.py")),
        timeout: Duration::from_millis(500),
        snapshot_timeout: Duration::from_millis(100), ..JsConfig::default() }
}
fn run_fake(name: &str, json_line: &str) -> JsOutcome {
    let dir = fake(name, &format!("import sys\nsys.stdin.read()\nprint({json_line:?}, flush=True)\n"));
    run_supervisor(&cfg(&dir), PAYLOAD).unwrap_or_else(|e| panic!("{name}: {e}"))
}
fn run_fake_stderr(name: &str, text: &str) -> JsOutcome {
    let escaped: String = text.chars().map(|c| {
        if c == '\'' { "\\'".to_string() }
        else if c.is_ascii_graphic() || c == ' ' { c.to_string() }
        else if (c as u32) <= 0xffff { format!("\\u{:04x}", c as u32) }
        else { format!("\\U{:08x}", c as u32) }
    }).collect();
    let dir = fake(name, &format!(
        "import sys\nsys.stdin.read()\nsys.stderr.write('{escaped}'); sys.stderr.flush()\nprint({OK_DOM:?}, flush=True)\n"));
    run_supervisor(&cfg(&dir), PAYLOAD).unwrap_or_else(|e| panic!("{name}: {e}"))
}

#[test]
fn fresh_rust_parat_kinare() {
    let dom = "\"title\":\"T\",\"body\":{\"tag\":\"body\",\"attrs\":{}}";
    let mut fails: Vec<String> = Vec::new();
    let mut total = 0usize;
    let mut check = |name: &str, got: &str, want: &str, raw: &str| {
        total += 1;
        if got != want { fails.push(format!("{name}: got={got} want={want} raw={raw}")); }
    };
    // dom naye naam/roop — status ok nahi bachna chahiye
    for (name, json) in [
        ("pageErrors", format!("{{\"status\":\"ok\",\"dom\":{{{dom},\"pageErrors\":\"boom\"}}}}")),
        ("rejectionLog", format!("{{\"status\":\"ok\",\"dom\":{{{dom},\"rejectionLog\":[\"boom\"]}}}}")),
        ("failureCount", format!("{{\"status\":\"ok\",\"dom\":{{{dom},\"failureCount\":2}}}}")),
        ("fullwidth-key", format!("{{\"status\":\"ok\",\"dom\":{{{dom},\"ｅｒｒｏｒｓ\":[\"boom\"]}}}}")),
        ("timersPending-str", format!("{{\"status\":\"ok\",\"dom\":{{{dom},\"timersPending\":\"2\"}}}}")),
        ("activeAsync", format!("{{\"status\":\"ok\",\"dom\":{{{dom},\"activeAsync\":1}}}}")),
        ("pendingCallbacks", format!("{{\"status\":\"ok\",\"dom\":{{{dom},\"pendingCallbacks\":2}}}}")),
        ("dom-direct-error", format!("{{\"status\":\"ok\",\"dom\":{{{dom},\"error\":\"boom\"}}}}")),
        ("isSettled-false", format!("{{\"status\":\"ok\",\"dom\":{{{dom},\"isSettled\":false}}}}")),
        ("mixed-array", format!("{{\"status\":\"ok\",\"dom\":{{{dom},\"mixedErrors\":[null,\"\",0,{{\"x\":[[\"boom\"]]}}]}}}}")),
    ] {
        let out = run_fake(name, &json);
        check(name, &out.status, "error", &out.raw_json);
    }
    // marker naye shabd
    for (name, entry, want) in [
        ("time-out-error", "time out error", "timeout"),
        ("deadline-was", "deadline was exceeded", "timeout"),
        ("script-size-limit", "script size limit exceeded", "error"),
        ("callback-hung", "callback hung", "hang"),
    ] {
        let json = format!("{{\"status\":\"ok\",\"dom\":{{}},\"scriptsRun\":1,\"scriptErrors\":[{{\"index\":0,\"error\":{entry:?}}}]}}");
        let out = run_fake(name, &json);
        check(name, &out.status, want, &out.raw_json);
    }
    // OOM naye shabd/unicode stderr
    for (name, err) in [
        ("enomem", "ENOMEM"), ("bad-alloc-cpp", "std::bad_alloc"),
        ("couldnt-allocate", "couldn't allocate"),
        ("insufficient-ram", "insufficient RAM"),
        ("ram-exhausted", "RAM exhausted"),
        ("cyrillic-oom", "оом"), ("greek-oom", "οομ"),
        ("fullwidth-oom", "ＯＯＭ"),
    ] {
        let out = run_fake_stderr(name, err);
        check(name, &out.status, "memory", &out.raw_json);
    }
    // benign overblock
    for (name, json) in [
        ("errorFreeMode", format!("{{\"status\":\"ok\",\"dom\":{{{dom},\"errorFreeMode\":true}}}}")),
        ("hasNoErrors", format!("{{\"status\":\"ok\",\"dom\":{{{dom},\"hasNoErrors\":true}}}}")),
        ("page-content", "{\"status\":\"ok\",\"dom\":{\"title\":\"oom timeout error\",\"body\":{\"tag\":\"body\",\"attrs\":{\"errors\":\"boom\"},\"text\":\"asyncErrors\"}},\"logs\":[\"oom\"]}".to_string()),
    ] {
        let out = run_fake(name, &json);
        check(name, &out.status, "ok", &out.raw_json);
    }
    println!("fresh-rust {}/{} PASS", total - fails.len(), total);
    for f in &fails { println!("FAIL {f}"); }
    assert!(fails.is_empty(), "{} fresh kinare fail", fails.len());
}
