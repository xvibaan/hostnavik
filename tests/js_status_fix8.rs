//! Fix8 Team2 fresh saboot: JS status seam jhootha ok band (Rust
//! teesri parat). Fix7 fresh verifier Tier-1/2/3: ok JSON ke baad
//! supervisor SIGKILL/exit-3, ok+kill/cap error field, claimed exit
//! galat, duplicate key (top/nested/escape), counter type-confusion,
//! callbackErrors dict-roop, dom gayab, nested dom status par raw
//! correction — sab non-ok/Err fail-closed, dom bacha kar. Benign
//! overblock alag naapa. Dummy/local hi, zero spend, S1/production
//! nahi, asal secret nahi.

use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use hostnavik_combined::js::{run_supervisor, JsConfig, JsOutcome};

static COUNTER: AtomicUsize = AtomicUsize::new(0);
const PAYLOAD: &str = "{\"scripts\":[\"console.log('x')\"],\"seed\":{\"children\":[]}}";

fn fake(name: &str, supervisor_code: &str) -> PathBuf {
    let n = COUNTER.fetch_add(1, Ordering::SeqCst);
    let dir = std::env::temp_dir().join(format!(
        "hostnavik-fix8-{name}-{}-{n}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    fs::write(dir.join("supervisor.py"), supervisor_code).unwrap();
    fs::write(dir.join("runner.js"), "// dummy runner (existence)\n").unwrap();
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

/// Fake supervisor jo diya JSON chhaape, phir `after` python chale.
fn run_fake(name: &str, json_line: &str, after: &str) -> Result<JsOutcome, String> {
    let dir = fake(
        name,
        &format!(
            "import os, signal, sys\nsys.stdin.read()\nprint({json_line:?}, flush=True)\n{after}\n"
        ),
    );
    run_supervisor(&cfg(&dir), PAYLOAD)
}

const OK_DOM: &str = "{\"status\":\"ok\",\"logs\":[],\"dom\":{\"title\":\"T\"}}";

#[test]
fn ok_baad_supervisor_exit3_error_dom_bacha() {
    let out = run_fake("exit3", OK_DOM, "sys.exit(3)").expect("outcome");
    assert_eq!(out.status, "error", "raw: {}", out.raw_json);
    assert_eq!(out.error.as_deref(), Some("exit-3"));
    assert!(out.dom_json.is_some(), "dom overblock nahi");
    assert!(out.raw_json.contains("\"status\":\"error\""), "{}", out.raw_json);
    assert!(!out.raw_json.contains("\"status\":\"ok\""), "{}", out.raw_json);
}

#[test]
fn ok_baad_supervisor_sigkill_killed() {
    let out = run_fake(
        "sigkill",
        OK_DOM,
        "os.kill(os.getpid(), signal.SIGKILL)",
    )
    .expect("outcome");
    assert_eq!(out.status, "killed", "raw: {}", out.raw_json);
    assert_eq!(out.error.as_deref(), Some("signal-9"));
    assert!(out.dom_json.is_some());
    assert!(out.raw_json.contains("\"status\":\"killed\""), "{}", out.raw_json);
}

#[test]
fn ok_plus_kill_cap_error_field_downgrade() {
    for (err, want) in [
        ("supervisor-timeout-kill", "killed"),
        ("output-cap", "killed"),
        ("signal-9", "killed"),
        ("rss-cap-kill", "memory"),
        ("log-cap", "error"),
        ("timeout", "timeout"),
        ("callback-timeout", "hang"),
        ("kuch-aur-galti", "error"),
    ] {
        let json = format!(
            "{{\"status\":\"ok\",\"error\":\"{err}\",\"logs\":[],\"dom\":{{}}}}"
        );
        let out = run_fake("ok-err", &json, "").expect("outcome");
        assert_eq!(out.status, want, "{err} raw: {}", out.raw_json);
        assert_eq!(out.error.as_deref(), Some(err));
        assert!(out.dom_json.is_some(), "{err} dom bacha");
    }
}

#[test]
fn duplicate_key_har_roop_fail_closed() {
    for (name, json) in [
        ("dup-hang-ok", "{\"status\":\"hang\",\"status\":\"ok\",\"dom\":{}}"),
        ("dup-ok-hang", "{\"status\":\"ok\",\"status\":\"hang\",\"dom\":{}}"),
        (
            "dup-counter",
            "{\"status\":\"ok\",\"callbackTimeouts\":0,\"callbackTimeouts\":5,\"dom\":{}}",
        ),
        ("dup-nested", "{\"status\":\"ok\",\"dom\":{\"a\":1,\"a\":2}}"),
        (
            "dup-escape",
            "{\"status\":\"ok\",\"\\u0073tatus\":\"hang\",\"dom\":{}}",
        ),
    ] {
        let err = run_fake(name, json, "").expect_err("duplicate Err hona chahiye");
        assert!(err.contains("duplicate-key"), "{name}: {err}");
    }
}

#[test]
fn counter_type_confusion_ok_nahi_dom_bacha() {
    for (name, json) in [
        ("ctr-string", "{\"status\":\"ok\",\"callbackTimeouts\":\"2\",\"dom\":{\"t\":1}}"),
        ("ctr-float", "{\"status\":\"ok\",\"callbackTimeouts\":1.5,\"dom\":{\"t\":1}}"),
        ("ctr-bool", "{\"status\":\"ok\",\"callbackTimeouts\":true,\"dom\":{\"t\":1}}"),
        ("ctr-negative", "{\"status\":\"ok\",\"callbackTimeouts\":-1,\"dom\":{\"t\":1}}"),
        ("logcap-string", "{\"status\":\"ok\",\"logCapHits\":\"3\",\"dom\":{\"t\":1}}"),
        ("logcap-float", "{\"status\":\"ok\",\"logCapHits\":2.5,\"dom\":{\"t\":1}}"),
    ] {
        let out = run_fake(name, json, "").expect("outcome");
        assert_eq!(out.status, "error", "{name} raw: {}", out.raw_json);
        assert!(
            out.error.as_deref().unwrap_or("").starts_with("counter-type:"),
            "{name}: {:?}",
            out.error
        );
        assert!(out.dom_json.is_some(), "{name} dom bacha, exception nahi");
    }
}

#[test]
fn claimed_exit_galat_ok_nahi() {
    for (name, json, want, want_err) in [
        (
            "exit-minus9",
            "{\"status\":\"ok\",\"logs\":[],\"dom\":{},\"exit\":-9}",
            "killed",
            "signal-9",
        ),
        (
            "exit-3",
            "{\"status\":\"ok\",\"logs\":[],\"dom\":{},\"exit\":3}",
            "error",
            "exit-3",
        ),
        (
            "exit-string",
            "{\"status\":\"ok\",\"logs\":[],\"dom\":{},\"exit\":\"0\"}",
            "error",
            "exit-type",
        ),
        (
            "exit-bool",
            "{\"status\":\"ok\",\"logs\":[],\"dom\":{},\"exit\":true}",
            "error",
            "exit-type",
        ),
    ] {
        let out = run_fake(name, json, "").expect("outcome");
        assert_eq!(out.status, want, "{name} raw: {}", out.raw_json);
        assert_eq!(out.error.as_deref(), Some(want_err), "{name}");
    }
}

#[test]
fn callback_dict_roop_pakda_jaye() {
    let out = run_fake(
        "cb-dict-timeout",
        "{\"status\":\"ok\",\"dom\":{},\"callbackErrors\":[{\"error\":\"Script execution timed out\"}]}",
        "",
    )
    .expect("outcome");
    assert_eq!(out.status, "hang", "raw: {}", out.raw_json);

    let out = run_fake(
        "cb-dict-ordinary",
        "{\"status\":\"ok\",\"dom\":{},\"callbackErrors\":[{\"error\":\"beech\"}]}",
        "",
    )
    .expect("outcome");
    assert_eq!(out.status, "error");
    assert_eq!(out.error.as_deref(), Some("callback-error"));

    let out = run_fake(
        "cb-entry-number",
        "{\"status\":\"ok\",\"dom\":{},\"callbackErrors\":[123]}",
        "",
    )
    .expect("outcome");
    assert_eq!(out.status, "error");
    assert_eq!(
        out.error.as_deref(),
        Some("error-list-type:callbackErrors")
    );
}

#[test]
fn dom_gayab_ok_nahi() {
    for (name, json) in [
        ("dom-null", "{\"status\":\"ok\",\"logs\":[],\"dom\":null}"),
        ("dom-missing", "{\"status\":\"ok\",\"logs\":[]}"),
        ("dom-string", "{\"status\":\"ok\",\"logs\":[],\"dom\":\"x\"}"),
    ] {
        let out = run_fake(name, json, "").expect("outcome");
        assert_eq!(out.status, "error", "{name} raw: {}", out.raw_json);
        assert_eq!(out.error.as_deref(), Some("dom-missing"), "{name}");
    }
}

#[test]
fn raw_correction_top_level_span_nested_surakshit() {
    // Verifier R06: dom ka status pehle aata hai; correction sirf
    // top-level status badle, dom wala "ok" waisa hi rahe.
    let out = run_fake(
        "raw-span",
        "{\"dom\":{\"status\":\"ok\",\"title\":\"T\"},\"status\":\"ok\",\"callbackTimeouts\":2,\"logs\":[]}",
        "",
    )
    .expect("outcome");
    assert_eq!(out.status, "hang", "raw: {}", out.raw_json);
    assert!(
        out.raw_json.contains("\"dom\":{\"status\":\"ok\""),
        "nested dom status surakshit: {}",
        out.raw_json
    );
    assert!(
        out.raw_json.contains(",\"status\":\"hang\""),
        "top-level status hang: {}",
        out.raw_json
    );
    assert!(
        out.raw_json.contains("\"error\":\"callback-timeout\""),
        "raw error bhi sach: {}",
        out.raw_json
    );
}

#[test]
fn khaali_field_saboot_nahi_overblock_nahi() {
    let out = run_fake(
        "khaali-field",
        "{\"status\":\"ok\",\"logs\":[],\"dom\":{},\"error\":\"\",\"hangReason\":\"\",\"snapshotError\":\"\"}",
        "",
    )
    .expect("outcome");
    assert_eq!(out.status, "ok", "raw: {}", out.raw_json);
    assert_eq!(out.error, None);
    assert_eq!(out.snapshot_error, None);
}

#[test]
fn benign_saaf_ok_overblock_nahi() {
    for (name, json) in [
        (
            "saaf-ok",
            "{\"status\":\"ok\",\"logs\":[\"sahi\"],\"dom\":{\"title\":\"T\"},\"callbackErrors\":[],\"scriptErrors\":[{\"index\":0,\"error\":\"beech\"}],\"callbackTimeouts\":0,\"logCapHits\":0,\"exit\":0}",
        ),
        (
            "nested-dom-ok",
            "{\"status\":\"ok\",\"logs\":[],\"dom\":{\"status\":\"ok\"}}",
        ),
    ] {
        let out = run_fake(name, json, "").expect("outcome");
        assert_eq!(out.status, "ok", "{name} raw: {}", out.raw_json);
        assert_eq!(out.error, None, "{name}");
    }
}

#[test]
fn lax_json_fail_closed() {
    for (name, json) in [
        ("trailing-comma", "{\"status\":\"ok\",\"dom\":{},}"),
        ("single-quote", "{'status':'ok','dom':{}}"),
        ("nan-counter", "{\"status\":\"ok\",\"callbackTimeouts\":NaN,\"dom\":{}}"),
    ] {
        let err = run_fake(name, json, "").expect_err("kharab JSON Err");
        assert!(err.contains("json-kharab"), "{name}: {err}");
    }
}

#[test]
fn ok_plus_stderr_oom_memory() {
    let dir = fake(
        "oom-stderr",
        &format!(
            "import sys\nsys.stdin.read()\nsys.stderr.write('FATAL: JavaScript heap out of memory\\n')\nprint({OK_DOM:?}, flush=True)\n"
        ),
    );
    let out = run_supervisor(&cfg(&dir), PAYLOAD).expect("outcome");
    assert_eq!(out.status, "memory", "raw: {}", out.raw_json);
    assert!(out.dom_json.is_some());
}

#[test]
fn non_ok_process_sach_barkarar() {
    // Hang JSON ke baad SIGKILL: kill chhupa nahi, killed bane.
    let out = run_fake(
        "hang-sigkill",
        "{\"status\":\"hang\",\"error\":\"callback-timeout\",\"dom\":{}}",
        "os.kill(os.getpid(), signal.SIGKILL)",
    )
    .expect("outcome");
    assert_eq!(out.status, "killed");
    assert_eq!(out.error.as_deref(), Some("signal-9"));

    // Memory pehle se kill-sach hai, signal par bhi memory barkarar.
    let out = run_fake(
        "memory-sigkill",
        "{\"status\":\"memory\",\"error\":\"rss-cap-kill\"}",
        "os.kill(os.getpid(), signal.SIGKILL)",
    )
    .expect("outcome");
    assert_eq!(out.status, "memory");

    // Denied + exit 3 supervisor ka asal raasta hai, barkarar.
    let out = run_fake(
        "denied-exit3",
        "{\"status\":\"denied\",\"error\":\"netns-failed-fail-closed\"}",
        "sys.exit(3)",
    )
    .expect("outcome");
    assert_eq!(out.status, "denied");
}

#[test]
fn field_type_confusion_ok_nahi() {
    for (name, json, want_err) in [
        (
            "error-number",
            "{\"status\":\"ok\",\"logs\":[],\"dom\":{},\"error\":123}",
            "error-type",
        ),
        (
            "hangreason-number",
            "{\"status\":\"ok\",\"logs\":[],\"dom\":{},\"hangReason\":5}",
            "field-type:hangReason",
        ),
        (
            "snaperr-bool",
            "{\"status\":\"ok\",\"logs\":[],\"dom\":{},\"snapshotError\":true}",
            "field-type:snapshotError",
        ),
        (
            "logs-not-list",
            "{\"status\":\"ok\",\"logs\":\"x\",\"dom\":{}}",
            "logs-type",
        ),
    ] {
        let out = run_fake(name, json, "").expect("outcome");
        assert_eq!(out.status, "error", "{name} raw: {}", out.raw_json);
        assert_eq!(out.error.as_deref(), Some(want_err), "{name}");
    }
}
