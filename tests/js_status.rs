//! Fix7 Team3 saboot (fix8 me merged crate me port; leftover fake
//! ok me dom:{} joda — fix8 me dom-gayab ok downgrade hota hai,
//! asal supervisor ok me dom hamesha deta hai): JS status seam — timer hang par status 'ok'
//! bolta tha (fix6 verifier v07/v08). Ab hang/timeout/kill/cap alag
//! label, koi raasta hang ko ok nahi kehta, benign overblock nahi,
//! dom har non-ok par bhi milta hai. Asal supervisor + fake
//! supervisor (jhootha ok correction, anjaan status fail-closed)
//! dono par jaanch. Dummy/local hi, zero spend, S1/production nahi.

use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use hostnavik_combined::js::{run_supervisor, JsConfig};

static COUNTER: AtomicUsize = AtomicUsize::new(0);

fn fake_dir(name: &str, supervisor_code: &str) -> PathBuf {
    let n = COUNTER.fetch_add(1, Ordering::SeqCst);
    let dir = std::env::temp_dir().join(format!(
        "hostnavik-fix7-{name}-{}-{n}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    fs::write(dir.join("supervisor.py"), supervisor_code).unwrap();
    fs::write(dir.join("runner.js"), "// dummy runner (existence)\n").unwrap();
    dir
}

fn fake_cfg(dir: &PathBuf) -> JsConfig {
    JsConfig {
        supervisor_path: Some(dir.join("supervisor.py")),
        timeout: Duration::from_millis(500),
        snapshot_timeout: Duration::from_millis(100),
        ..JsConfig::default()
    }
}

const PAYLOAD: &str = "{\"scripts\":[\"console.log('x')\"],\"seed\":{\"children\":[]}}";

fn fake_printing(name: &str, json_line: &str) -> PathBuf {
    fake_dir(
        name,
        &format!(
            "import sys\nsys.stdin.read()\nprint({json_line:?}, flush=True)\n"
        ),
    )
}

#[test]
fn asal_timer_hang_status_hang_dom_bacha() {
    // Fix6 v07 asal roop: timer callback while(true). Pehle status
    // ok tha; ab hang + callback-timeout, dom phir bhi milta hai.
    let c = JsConfig {
        timeout: Duration::from_millis(2000),
        snapshot_timeout: Duration::from_millis(500),
        ..JsConfig::default()
    };
    let started = Instant::now();
    let out = run_supervisor(
        &c,
        "{\"scripts\":[\"setTimeout(function(){while(true){}},10);\
         document.getElementById('m').textContent='bacha'\"],\
         \"seed\":{\"children\":[{\"tag\":\"div\",\"attrs\":[[\"id\",\"m\"]],\
         \"children\":[{\"text\":\"seed\"}]}]}}",
    )
    .expect("hang par bhi outcome mile, Err nahi");
    assert!(started.elapsed() < Duration::from_secs(8), "{:?}", started.elapsed());
    assert_eq!(out.status, "hang", "raw: {}", out.raw_json);
    assert_eq!(out.error.as_deref(), Some("callback-timeout"));
    assert!(out.dom_json.as_deref().unwrap_or("").contains("bacha"));
    assert!(!out.raw_json.contains("\"status\": \"ok\""), "{}", out.raw_json);
    assert!(!out.raw_json.contains("\"status\":\"ok\""), "{}", out.raw_json);
    assert!(out.callback_errors_json.is_some());
    assert!(!out.leftover_killed);
}

#[test]
fn asal_console_flood_status_error_logcap() {
    // Fix6 v08 asal roop: console flood par ok tha; ab error/log-cap.
    let c = JsConfig {
        timeout: Duration::from_millis(2000),
        snapshot_timeout: Duration::from_millis(500),
        ..JsConfig::default()
    };
    let out = run_supervisor(
        &c,
        "{\"scripts\":[\"for(let i=0;i<100000;i++)console.log('x'.repeat(10))\"],\
         \"seed\":{\"children\":[]}}",
    )
    .expect("flood par outcome mile");
    assert_eq!(out.status, "error", "raw: {}", out.raw_json);
    assert_eq!(out.error.as_deref(), Some("log-cap"));
    assert!(out.dom_json.is_some(), "dom bacha rahe, overblock nahi");
}

#[test]
fn asal_benign_timer_status_ok_barkarar() {
    let c = JsConfig {
        timeout: Duration::from_millis(2000),
        snapshot_timeout: Duration::from_millis(500),
        ..JsConfig::default()
    };
    let out = run_supervisor(
        &c,
        "{\"scripts\":[\"setTimeout(function(){console.log('timer-ok')},50)\"],\
         \"seed\":{\"children\":[]}}",
    )
    .expect("benign Ok");
    assert_eq!(out.status, "ok", "raw: {}", out.raw_json);
    assert_eq!(out.error, None);
    assert!(out.logs.iter().any(|l| l == "timer-ok"));
}

#[test]
fn jhootha_ok_callback_timeout_rust_parat_theek_kare() {
    // Buggy/purana supervisor hang saboot ke saath ok bole to Rust
    // teesri parat label hang kare, raw_json bhi ok na bole.
    let dir = fake_printing(
        "jhootha-ok-cb",
        "{\"status\":\"ok\",\"logs\":[],\"dom\":{\"title\":\"T\"},\
         \"callbackErrors\":[\"Script execution timed out after 500ms\"]}",
    );
    let out = run_supervisor(&fake_cfg(&dir), PAYLOAD).expect("outcome");
    assert_eq!(out.status, "hang", "raw: {}", out.raw_json);
    assert_eq!(out.error.as_deref(), Some("callback-timeout"));
    assert!(!out.raw_json.contains("\"ok\""), "raw bhi sach: {}", out.raw_json);
    assert!(out.dom_json.is_some(), "dom overblock nahi");
}

#[test]
fn jhootha_ok_snapshot_timeout_hang_bane() {
    let dir = fake_printing(
        "jhootha-ok-snap",
        "{\"status\":\"ok\",\"logs\":[],\"dom\":null,\
         \"snapshotError\":\"snapshot-timeout\"}",
    );
    let out = run_supervisor(&fake_cfg(&dir), PAYLOAD).expect("outcome");
    assert_eq!(out.status, "hang", "raw: {}", out.raw_json);
    assert_eq!(out.error.as_deref(), Some("snapshot-timeout"));
}

#[test]
fn jhootha_ok_logcap_error_bane() {
    let dir = fake_printing(
        "jhootha-ok-logcap",
        "{\"status\":\"ok\",\"logs\":[],\"dom\":{},\
         \"scriptErrors\":[{\"index\":0,\"error\":\"log-cap\"}]}",
    );
    let out = run_supervisor(&fake_cfg(&dir), PAYLOAD).expect("outcome");
    assert_eq!(out.status, "error", "raw: {}", out.raw_json);
    assert_eq!(out.error.as_deref(), Some("log-cap"));
}

#[test]
fn saaf_ok_rust_parat_overblock_nahi() {
    let dir = fake_printing(
        "saaf-ok",
        "{\"status\":\"ok\",\"logs\":[\"sahi\"],\"dom\":{\"title\":\"T\"},\
         \"scriptErrors\":[{\"index\":0,\"error\":\"beech\"}],\
         \"callbackErrors\":[]}",
    );
    let out = run_supervisor(&fake_cfg(&dir), PAYLOAD).expect("outcome");
    assert_eq!(out.status, "ok", "raw: {}", out.raw_json);
    assert_eq!(out.error, None);
}

#[test]
fn anjaan_status_fail_closed() {
    let dir = fake_printing(
        "anjaan-status",
        "{\"status\":\"super-ok\",\"logs\":[],\"dom\":{}}",
    );
    let err = run_supervisor(&fake_cfg(&dir), PAYLOAD)
        .expect_err("anjaan status Err hona chahiye");
    assert!(err.contains("js-output-status-unknown"), "{err}");
}

#[test]
fn killed_status_passthrough_ok_nahi_banta() {
    let dir = fake_printing(
        "killed-passthrough",
        "{\"status\":\"killed\",\"error\":\"supervisor-timeout-kill\",\"logs\":[]}",
    );
    let out = run_supervisor(&fake_cfg(&dir), PAYLOAD).expect("outcome");
    assert_eq!(out.status, "killed");
    assert_eq!(out.error.as_deref(), Some("supervisor-timeout-kill"));
}

#[test]
fn leftover_kill_chhupa_nahi_par_ok_overblock_nahi() {
    // Supervisor sahi JSON de kar exit, leftover child pipe pakde:
    // Rust group-kill marega, status ok rahega (benign output), par
    // leftover_killed=true se kill saaf dikhega, orphan nahi bachega.
    let dir = fake_dir(
        "leftover-killed-flag",
        "import os, subprocess, sys\n\
         sys.stdin.read()\n\
         child = subprocess.Popen(['sleep', '20'])\n\
         here = os.path.dirname(os.path.abspath(__file__))\n\
         open(os.path.join(here, 'child.pid'), 'w').write(str(child.pid))\n\
         print('{\"status\":\"ok\",\"logs\":[\"sahi\"],\"dom\":{}}', flush=True)\n",
    );
    let started = Instant::now();
    let out = run_supervisor(&fake_cfg(&dir), PAYLOAD).expect("sahi JSON Ok");
    assert!(started.elapsed() < Duration::from_secs(5));
    assert_eq!(out.status, "ok");
    assert!(out.leftover_killed, "kill chhupa nahi");
    let child: i32 = fs::read_to_string(dir.join("child.pid"))
        .unwrap()
        .trim()
        .parse()
        .unwrap();
    let deadline = Instant::now() + Duration::from_secs(2);
    let mut alive = true;
    while Instant::now() < deadline {
        alive = match fs::read_to_string(format!("/proc/{child}/stat")) {
            Ok(s) => {
                let state = s.rsplit(") ").next().unwrap_or("?").chars().next();
                !matches!(state, Some('Z') | Some('X') | Some('x'))
            }
            Err(_) => false,
        };
        if !alive {
            break;
        }
        std::thread::sleep(Duration::from_millis(25));
    }
    assert!(!alive, "leftover orphan nahi bacha");
}
