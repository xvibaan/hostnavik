//! Fix9 Team3 fresh saboot: JS status evidence-normalize (Rust
//! teesri parat, supervisor mirror). Fix8 team2 verifier ke 9
//! saboot-roop — stderr OOM naye shabd/case, 8KiB cap-paar OOM,
//! padded/case evidence, dict khaali error par message — aur 1
//! overblock (khaali callback entry) band. Benign overblock alag
//! naapa (zoom/room shabd-seema, ordinary galti, bada benign
//! stderr). Dummy/local hi, zero spend, S1/production nahi.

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
        "hostnavik-fix9-{name}-{}-{n}",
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

/// Fake supervisor jo diya JSON chhaape (saaf exit).
fn run_fake(name: &str, json_line: &str) -> Result<JsOutcome, String> {
    let dir = fake(
        name,
        &format!("import sys\nsys.stdin.read()\nprint({json_line:?}, flush=True)\n"),
    );
    run_supervisor(&cfg(&dir), PAYLOAD)
}

/// Fake supervisor jo stderr par diya text likh kar ok JSON chhaape.
fn run_fake_stderr(name: &str, stderr_text: &str) -> Result<JsOutcome, String> {
    let dir = fake(
        name,
        &format!(
            "import sys\nsys.stdin.read()\nsys.stderr.write({stderr_text:?}); sys.stderr.flush()\nprint({OK_DOM:?}, flush=True)\n"
        ),
    );
    run_supervisor(&cfg(&dir), PAYLOAD)
}

#[test]
fn stderr_oom_naye_shabd_memory_dom_bacha() {
    for (name, err) in [
        ("alloc-lower", "allocation failed: out of memory"),
        ("oom-akela", "out of memory"),
        ("heap-hyphen", "heap-out-of-memory"),
        ("oom-killed", "OOM killed process"),
        ("oom-upper", "OUT OF MEMORY"),
        ("heap-underscore", "heap_out_of_memory"),
        ("oom-eof", "process oom"),
        ("alloc-hyphen", "allocation-failed"),
    ] {
        let out = run_fake_stderr(name, err).expect("outcome");
        assert_eq!(out.status, "memory", "{name} raw: {}", out.raw_json);
        assert_eq!(out.error.as_deref(), Some("heap-out-of-memory"), "{name}");
        assert!(out.dom_json.is_some(), "{name} dom bacha");
        assert!(
            out.raw_json.contains("\"status\":\"memory\""),
            "{name} raw sach: {}",
            out.raw_json
        );
    }
}

#[test]
fn stderr_oom_cap_paar_rolling_scan() {
    // 8KiB rakhe-buf ke paar phrase: pehle andekha tha, ok bachta tha.
    let pad9000 = format!("{}\nheap out of memory", "x".repeat(9000));
    let out = run_fake_stderr("cap-paar-9000", &pad9000).expect("outcome");
    assert_eq!(out.status, "memory", "raw: {}", out.raw_json);
    assert!(out.dom_json.is_some());

    // Phrase 8KiB seema ko kaat kar aaye.
    let crossing = format!("{} heap out of memory", "x".repeat(8185));
    let out = run_fake_stderr("cap-crossing", &crossing).expect("outcome");
    assert_eq!(out.status, "memory", "raw: {}", out.raw_json);

    // Phrase Rust read-chunk (4096) seema ko kaat kar aaye.
    let chunk_crossing = format!("{} out of memory ", "x".repeat(4090));
    let out = run_fake_stderr("chunk-crossing", &chunk_crossing).expect("outcome");
    assert_eq!(out.status, "memory", "raw: {}", out.raw_json);
}

#[test]
fn stderr_benign_overblock_nahi() {
    for (name, err) in [
        ("zoom-room", "zoom meeting, room booked, oomph"),
        ("memoryx", "out of memoryx is not a phrase"),
        ("warning", "DeprecationWarning: kuch purana"),
    ] {
        let out = run_fake_stderr(name, err).expect("outcome");
        assert_eq!(out.status, "ok", "{name} raw: {}", out.raw_json);
        assert_eq!(out.error, None, "{name}");
    }
    // Bada benign stderr cap ke paar bhi ok (cap-cross fail-closed
    // nahi, rolling khoj hi hai).
    let benign_big = format!("{}\nwarning khatam", "z".repeat(9000));
    let out = run_fake_stderr("benign-bada", &benign_big).expect("outcome");
    assert_eq!(out.status, "ok", "raw: {}", out.raw_json);
}

#[test]
fn evidence_padded_case_downgrade() {
    for (name, json, want, want_err) in [
        (
            "padded-timeout",
            "{\"status\":\"ok\",\"dom\":{},\"scriptErrors\":[\" timeout \"]}",
            "timeout",
            "timeout",
        ),
        (
            "timeout-case",
            "{\"status\":\"ok\",\"dom\":{},\"scriptErrors\":[\"Timeout\"]}",
            "timeout",
            "timeout",
        ),
        (
            "logcap-newline",
            "{\"status\":\"ok\",\"dom\":{},\"scriptErrors\":[\"log-cap\\n\"]}",
            "error",
            "log-cap",
        ),
        (
            "log-cap-upper-underscore",
            "{\"status\":\"ok\",\"dom\":{},\"scriptErrors\":[\" LOG_CAP \"]}",
            "error",
            "log-cap",
        ),
        (
            "script-too-large-padded",
            "{\"status\":\"ok\",\"dom\":{},\"scriptErrors\":[\" Script Too Large \"]}",
            "error",
            "script-too-large",
        ),
        (
            "snapshot-padded-case",
            "{\"status\":\"ok\",\"dom\":{},\"snapshotError\":\" Snapshot-Timeout \"}",
            "hang",
            "snapshot-timeout",
        ),
        (
            "cb-timed-out-upper",
            "{\"status\":\"ok\",\"dom\":{},\"callbackErrors\":[\"TIMED-OUT\"]}",
            "hang",
            "callback-timeout",
        ),
        (
            "error-output-cap-padded",
            "{\"status\":\"ok\",\"dom\":{},\"error\":\" OUTPUT-CAP \"}",
            "killed",
            " OUTPUT-CAP ",
        ),
        (
            "error-oom-killed",
            "{\"status\":\"ok\",\"dom\":{},\"error\":\"OOM killed\"}",
            "memory",
            "OOM killed",
        ),
    ] {
        let out = run_fake(name, json).expect("outcome");
        assert_eq!(out.status, want, "{name} raw: {}", out.raw_json);
        assert_eq!(out.error.as_deref(), Some(want_err), "{name}");
        assert!(out.dom_json.is_some(), "{name} dom bacha");
    }
}

#[test]
fn dict_khaali_error_par_message_pakda() {
    for (name, json, want, want_err) in [
        (
            "dict-khaali-timeout",
            "{\"status\":\"ok\",\"dom\":{},\"scriptErrors\":[{\"error\":\"\",\"message\":\"timeout\"}]}",
            "timeout",
            "timeout",
        ),
        (
            "dict-whitespace-logcap",
            "{\"status\":\"ok\",\"dom\":{},\"scriptErrors\":[{\"error\":\"  \",\"message\":\" log-cap \"}]}",
            "error",
            "log-cap",
        ),
        (
            "dict-cb-timedout",
            "{\"status\":\"ok\",\"dom\":{},\"callbackErrors\":[{\"error\":\"\",\"message\":\"timed out\"}]}",
            "hang",
            "callback-timeout",
        ),
    ] {
        let out = run_fake(name, json).expect("outcome");
        assert_eq!(out.status, want, "{name} raw: {}", out.raw_json);
        assert_eq!(out.error.as_deref(), Some(want_err), "{name}");
        assert!(out.dom_json.is_some(), "{name} dom bacha");
    }
}

#[test]
fn khaali_entry_overblock_band_benign_ok() {
    for (name, json) in [
        ("cb-khaali", "{\"status\":\"ok\",\"dom\":{},\"callbackErrors\":[\"\"]}"),
        (
            "cb-whitespace",
            "{\"status\":\"ok\",\"dom\":{},\"callbackErrors\":[\"  \"]}",
        ),
        (
            "cb-dict-khaali",
            "{\"status\":\"ok\",\"dom\":{},\"callbackErrors\":[{\"error\":\"\"}]}",
        ),
        (
            "cb-dict-dono-khaali",
            "{\"status\":\"ok\",\"dom\":{},\"callbackErrors\":[{\"error\":\"\",\"message\":\"\"}]}",
        ),
        (
            "cb-dict-khaali-message",
            "{\"status\":\"ok\",\"dom\":{},\"callbackErrors\":[{\"message\":\" \"}]}",
        ),
        ("script-khaali", "{\"status\":\"ok\",\"dom\":{},\"scriptErrors\":[\"\"]}"),
        (
            "ordinary-script",
            "{\"status\":\"ok\",\"dom\":{},\"scriptErrors\":[{\"index\":0,\"error\":\"ReferenceError: x nahi\"}]}",
        ),
    ] {
        let out = run_fake(name, json).expect("outcome");
        assert_eq!(out.status, "ok", "{name} raw: {}", out.raw_json);
        assert_eq!(out.error, None, "{name}");
    }
    // Khaali ke saath asal callback galti phir bhi saboot hai.
    let out = run_fake(
        "cb-khaali-plus-asal",
        "{\"status\":\"ok\",\"dom\":{},\"callbackErrors\":[\"\",\"beech\"]}",
    )
    .expect("outcome");
    assert_eq!(out.status, "error", "raw: {}", out.raw_json);
    assert_eq!(out.error.as_deref(), Some("callback-error"));
}

#[test]
fn counter_minus_zero_ek_niyam() {
    // Supervisor se ek niyam: -0 ka maan 0, ok barkarar.
    let out = run_fake(
        "ctr-minus-zero",
        "{\"status\":\"ok\",\"dom\":{},\"callbackTimeouts\":-0,\"logCapHits\":-0}",
    )
    .expect("outcome");
    assert_eq!(out.status, "ok", "raw: {}", out.raw_json);
    // -1 phir bhi counter-type hai.
    let out = run_fake(
        "ctr-minus-one",
        "{\"status\":\"ok\",\"dom\":{},\"callbackTimeouts\":-1}",
    )
    .expect("outcome");
    assert_eq!(out.status, "error", "raw: {}", out.raw_json);
    assert_eq!(
        out.error.as_deref(),
        Some("counter-type:callbackTimeouts")
    );
}
