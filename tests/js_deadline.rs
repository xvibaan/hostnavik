//! Fix6 Team3 saboot: JS combined pipeline ka drain/deadline kinara
//! (fix5 Team4 verifier E11/E12). Fake supervisor (trusted-layer atakna)
//! + asal supervisor (guest hang / benign) dono par:
//! - hard deadline par return atke nahi (pipe pakadne wala descendant ho
//!   tab bhi), process-group kill se orphan na bache,
//! - supervisor exit ke baad pipe pakda ho to bhi bounded + leftover mare,
//! - bada output cap par jaldi kate, cap ke andar ka benign output na kate,
//! - setsid escape par bhi return bounded (orphan seam REPORT me saaf).
//! Dummy/local hi, zero spend, S1/production nahi.

use std::fs;
use std::path::PathBuf;
use std::process::Command;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use hostnavik_combined::js::{run_supervisor, JsConfig};

static COUNTER: AtomicUsize = AtomicUsize::new(0);

fn fake_dir(name: &str, supervisor_code: &str) -> PathBuf {
    let n = COUNTER.fetch_add(1, Ordering::SeqCst);
    let dir = std::env::temp_dir().join(format!(
        "hostnavik-fix6-{name}-{}-{n}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    fs::write(dir.join("supervisor.py"), supervisor_code).unwrap();
    fs::write(dir.join("runner.js"), "// dummy runner (existence)\n").unwrap();
    dir
}

/// Chhota budget: Rust hard deadline = 500 + 2*100 + 6000 = 6.7s.
fn cfg(dir: &PathBuf) -> JsConfig {
    JsConfig {
        supervisor_path: Some(dir.join("supervisor.py")),
        timeout: Duration::from_millis(500),
        snapshot_timeout: Duration::from_millis(100),
        ..JsConfig::default()
    }
}

fn read_pid(dir: &PathBuf, file: &str) -> i32 {
    fs::read_to_string(dir.join(file))
        .unwrap_or_else(|e| panic!("pid file {file}: {e}"))
        .trim()
        .parse()
        .unwrap()
}

/// /proc se jaancho: process asal me jeeta hai (zombie = mara hua).
fn pid_alive(pid: i32) -> bool {
    match fs::read_to_string(format!("/proc/{pid}/stat")) {
        Ok(s) => {
            let state = s
                .rsplit(") ")
                .next()
                .and_then(|rest| rest.chars().next())
                .unwrap_or('?');
            state != 'Z' && state != 'X' && state != 'x'
        }
        Err(_) => false,
    }
}

fn wait_dead(pid: i32, budget: Duration) -> bool {
    let started = Instant::now();
    while started.elapsed() < budget {
        if !pid_alive(pid) {
            return true;
        }
        std::thread::sleep(Duration::from_millis(25));
    }
    !pid_alive(pid)
}

fn cleanup_pid(pid: i32) {
    if pid_alive(pid) {
        let _ = Command::new("/bin/kill")
            .arg("-9")
            .arg(pid.to_string())
            .status();
    }
}

const PAYLOAD: &str = "{\"scripts\":[\"console.log('x')\"],\"seed\":{\"children\":[]}}";

#[test]
fn hangpipe_deadline_bounded_orphan_dead() {
    // E11 asal roop: supervisor atka, uska child Rust ke stdout/stderr
    // pipe pakde hai. Purana code: drain join child ke marne tak atka
    // (verifier naap 15.1s / 60.3s). Fix: group kill + bounded collect.
    let dir = fake_dir(
        "hangpipe",
        "import os, subprocess, sys, time\n\
         sys.stdin.read()\n\
         child = subprocess.Popen(['sleep', '20'])\n\
         here = os.path.dirname(os.path.abspath(__file__))\n\
         open(os.path.join(here, 'child.pid'), 'w').write(str(child.pid))\n\
         time.sleep(60)\n",
    );
    let started = Instant::now();
    let r = run_supervisor(&cfg(&dir), PAYLOAD);
    let elapsed = started.elapsed();
    let child = read_pid(&dir, "child.pid");
    let child_dead = wait_dead(child, Duration::from_secs(2));
    cleanup_pid(child);
    assert!(
        elapsed >= Duration::from_millis(5500),
        "deadline se pehle nahi kata: {elapsed:?}"
    );
    assert!(
        elapsed < Duration::from_secs(10),
        "return deadline+grace me bandha (6.7s+~1.5s): {elapsed:?}"
    );
    let err = r.expect_err("hang par Err hona chahiye");
    assert!(err.contains("js-hard-deadline"), "{err}");
    assert!(child_dead, "pipe pakadne wala child orphan nahi bacha");
}

#[test]
fn hangorphan_devnull_deadline_orphan_dead() {
    // E12: child pipe nahi pakadta (DEVNULL), par supervisor kill ke
    // baad orphan jeeta tha. Group kill use bhi mare.
    let dir = fake_dir(
        "hangorphan",
        "import os, subprocess, sys, time\n\
         sys.stdin.read()\n\
         child = subprocess.Popen(['sleep', '20'], stdout=subprocess.DEVNULL,\n\
                                  stderr=subprocess.DEVNULL)\n\
         here = os.path.dirname(os.path.abspath(__file__))\n\
         open(os.path.join(here, 'child.pid'), 'w').write(str(child.pid))\n\
         time.sleep(60)\n",
    );
    let started = Instant::now();
    let r = run_supervisor(&cfg(&dir), PAYLOAD);
    let elapsed = started.elapsed();
    let child = read_pid(&dir, "child.pid");
    let child_dead = wait_dead(child, Duration::from_secs(2));
    cleanup_pid(child);
    assert!(
        elapsed < Duration::from_secs(10),
        "return bandha: {elapsed:?}"
    );
    let err = r.expect_err("hang par Err");
    assert!(err.contains("js-hard-deadline"), "{err}");
    assert!(child_dead, "DEVNULL child orphan nahi bacha");
}

#[test]
fn exit_pipe_held_bounded_leftover_killed() {
    // Supervisor sahi JSON de kar exit, par child stdout pipe pakde
    // jeeta hai. Purana code deadline ke baad bhi join par atka rehta
    // (deadline sirf child-alive loop me jaancha jata tha).
    let dir = fake_dir(
        "exitpipe",
        "import os, subprocess, sys\n\
         sys.stdin.read()\n\
         child = subprocess.Popen(['sleep', '20'])\n\
         here = os.path.dirname(os.path.abspath(__file__))\n\
         open(os.path.join(here, 'child.pid'), 'w').write(str(child.pid))\n\
         print('{\"status\":\"ok\",\"logs\":[\"sahi\"],\"dom\":{}}', flush=True)\n",
    );
    let started = Instant::now();
    let r = run_supervisor(&cfg(&dir), PAYLOAD);
    let elapsed = started.elapsed();
    let child = read_pid(&dir, "child.pid");
    let child_dead = wait_dead(child, Duration::from_secs(2));
    cleanup_pid(child);
    assert!(
        elapsed < Duration::from_secs(5),
        "exit ke baad pipe-held return bandha: {elapsed:?}"
    );
    let out = r.expect("sahi JSON + leftover kill = Ok");
    assert_eq!(out.status, "ok");
    assert!(out.logs.iter().any(|l| l == "sahi"), "{:?}", out.logs);
    assert!(child_dead, "leftover child mara");
}

#[test]
fn stdout_flood_early_cap_kill() {
    // Bada output: cap cross hote hi group kill, poora deadline nahi.
    let dir = fake_dir(
        "outflood",
        "import os, sys, time\n\
         sys.stdin.read()\n\
         here = os.path.dirname(os.path.abspath(__file__))\n\
         open(os.path.join(here, 'self.pid'), 'w').write(str(os.getpid()))\n\
         chunk = 'x' * 65536\n\
         for _ in range(64):\n\
         \x20   sys.stdout.write(chunk); sys.stdout.flush()\n\
         time.sleep(60)\n",
    );
    let started = Instant::now();
    let r = run_supervisor(&cfg(&dir), PAYLOAD);
    let elapsed = started.elapsed();
    let me = read_pid(&dir, "self.pid");
    let dead = wait_dead(me, Duration::from_secs(2));
    cleanup_pid(me);
    assert!(
        elapsed < Duration::from_secs(4),
        "cap par jaldi kata, deadline 6.7s nahi liya: {elapsed:?}"
    );
    let err = r.expect_err("flood par Err");
    assert!(err.contains("js-output-cap"), "{err}");
    assert!(dead, "flood supervisor mara, orphan nahi");
}

#[test]
fn stderr_flood_early_cap_kill() {
    let dir = fake_dir(
        "errflood",
        "import os, sys, time\n\
         sys.stdin.read()\n\
         here = os.path.dirname(os.path.abspath(__file__))\n\
         open(os.path.join(here, 'self.pid'), 'w').write(str(os.getpid()))\n\
         chunk = 'e' * 65536\n\
         for _ in range(64):\n\
         \x20   sys.stderr.write(chunk); sys.stderr.flush()\n\
         time.sleep(60)\n",
    );
    let started = Instant::now();
    let r = run_supervisor(&cfg(&dir), PAYLOAD);
    let elapsed = started.elapsed();
    let me = read_pid(&dir, "self.pid");
    let dead = wait_dead(me, Duration::from_secs(2));
    cleanup_pid(me);
    assert!(
        elapsed < Duration::from_secs(4),
        "stderr cap par jaldi kata: {elapsed:?}"
    );
    let err = r.expect_err("stderr flood par Err");
    assert!(err.contains("js-stderr-cap"), "{err}");
    assert!(dead, "stderr flood supervisor mara");
}

#[test]
fn setsid_escape_return_bounded() {
    // Trusted layer setsid karke group se nikal jaye to group kill use
    // nahi marega — par return phir bhi bounded hona chahiye (koi
    // unbounded join nahi). Guest JS spawn/setsid kar hi nahi sakta
    // (node --permission); ye seam REPORT me saaf hai. Test escapee ko
    // khud saaf karta hai.
    let dir = fake_dir(
        "setsid",
        "import os, subprocess, sys, time\n\
         sys.stdin.read()\n\
         child = subprocess.Popen(['sleep', '20'], start_new_session=True)\n\
         here = os.path.dirname(os.path.abspath(__file__))\n\
         open(os.path.join(here, 'child.pid'), 'w').write(str(child.pid))\n\
         time.sleep(60)\n",
    );
    let started = Instant::now();
    let r = run_supervisor(&cfg(&dir), PAYLOAD);
    let elapsed = started.elapsed();
    let child = read_pid(&dir, "child.pid");
    cleanup_pid(child);
    assert!(
        elapsed < Duration::from_secs(10),
        "setsid escape par bhi return bandha: {elapsed:?}"
    );
    let err = r.expect_err("hang par Err");
    assert!(err.contains("js-hard-deadline"), "{err}");
}

#[test]
fn writer_blocked_deadline_bounded() {
    // Supervisor stdin padhta hi nahi, payload pipe buffer se bada:
    // writer atka rehta tha, join unbounded tha.
    let dir = fake_dir(
        "nowrite",
        "import time\n\
         time.sleep(60)\n",
    );
    let payload = "x".repeat(900_000);
    let started = Instant::now();
    let r = run_supervisor(&cfg(&dir), &payload);
    let elapsed = started.elapsed();
    assert!(
        elapsed < Duration::from_secs(10),
        "writer-block par return bandha: {elapsed:?}"
    );
    let err = r.expect_err("hang par Err");
    assert!(err.contains("js-hard-deadline"), "{err}");
}

#[test]
fn benign_large_output_under_cap_ok() {
    // Cap ke andar ka bada benign output early-kill se na kate.
    let dir = fake_dir(
        "bigok",
        "import sys\n\
         sys.stdin.read()\n\
         pad = 'x' * 250000\n\
         sys.stdout.write('{\\\"status\\\":\\\"ok\\\",\\\"pad\\\":\\\"' + pad +\n\
                          '\\\",\\\"logs\\\":[\\\"bada-sahi\\\"],\\\"dom\\\":{}}')\n",
    );
    let started = Instant::now();
    let r = run_supervisor(&cfg(&dir), PAYLOAD);
    let elapsed = started.elapsed();
    assert!(elapsed < Duration::from_secs(4), "{elapsed:?}");
    let out = r.expect("250KB benign output Ok");
    assert_eq!(out.status, "ok");
    assert!(out.output_bytes > 240_000, "{}", out.output_bytes);
    assert!(out.logs.iter().any(|l| l == "bada-sahi"));
}

#[test]
fn benign_real_supervisor_timer_aur_guest_hang() {
    // Asal supervisor: benign timer wala JS chale (overblock nahi),
    // guest infinite loop supervisor layer par timeout ho, dom bache,
    // Rust hard deadline tak baat na jaye.
    let mut c = JsConfig {
        timeout: Duration::from_millis(2000),
        snapshot_timeout: Duration::from_millis(500),
        ..JsConfig::default()
    };
    let started = Instant::now();
    let out = run_supervisor(
        &c,
        "{\"scripts\":[\"setTimeout(function(){console.log('timer-ok')},300)\"],\
         \"seed\":{\"title\":\"T\",\"children\":[{\"tag\":\"div\",\"attrs\":[[\"id\",\"m\"]],\
         \"children\":[{\"text\":\"seed\"}]}]},\"url\":\"http://127.0.0.1/page\"}",
    )
    .expect("benign timer JS Ok");
    assert!(started.elapsed() < Duration::from_secs(6), "{:?}", started.elapsed());
    assert_eq!(out.status, "ok", "raw: {}", out.raw_json);
    assert!(out.logs.iter().any(|l| l == "timer-ok"), "{:?}", out.logs);
    assert_eq!(out.netns, Some(true));

    c.timeout = Duration::from_millis(500);
    c.snapshot_timeout = Duration::from_millis(100);
    let started = Instant::now();
    let out = run_supervisor(
        &c,
        "{\"scripts\":[\"while(true){}\"],\
         \"seed\":{\"children\":[{\"tag\":\"div\",\"attrs\":[[\"id\",\"s\"]],\
         \"children\":[{\"text\":\"bacha\"}]}]}}",
    )
    .expect("guest hang supervisor timeout de, Rust Err nahi");
    let elapsed = started.elapsed();
    assert!(
        elapsed < Duration::from_millis(6700),
        "guest hang Rust deadline se pehle kata: {elapsed:?}"
    );
    assert_eq!(out.status, "timeout", "raw: {}", out.raw_json);
    let dom = out.dom_json.expect("timeout par dom bacha");
    assert!(dom.contains("bacha"), "{dom}");
}

#[test]
fn parent_death_supervisor_aur_child_mare() {
    // Caller (Rust process) SIGKILL se mare to PDEATHSIG supervisor ko
    // SIGTERM de, supervisor handler apne child ko maar kar nikle.
    // Helper mode: yahi test binary dobara, env se pehchan.
    if let Ok(dir) = std::env::var("HOSTNAVIK_FIX6_PDEATH_DIR") {
        let dir = PathBuf::from(dir);
        let _ = run_supervisor(&cfg(&dir), PAYLOAD);
        std::thread::sleep(Duration::from_secs(20));
        return;
    }
    let dir = fake_dir(
        "pdeath",
        "import os, signal, subprocess, sys, time\n\
         sys.stdin.read()\n\
         child = subprocess.Popen(['sleep', '20'], stdout=subprocess.DEVNULL,\n\
                                  stderr=subprocess.DEVNULL)\n\
         here = os.path.dirname(os.path.abspath(__file__))\n\
         open(os.path.join(here, 'self.pid'), 'w').write(str(os.getpid()))\n\
         open(os.path.join(here, 'child.pid'), 'w').write(str(child.pid))\n\
         def on_term(signum, frame):\n\
         \x20   child.kill()\n\
         \x20   sys.exit(128 + signum)\n\
         signal.signal(signal.SIGTERM, on_term)\n\
         time.sleep(60)\n",
    );
    let exe = std::env::current_exe().unwrap();
    let mut helper = Command::new(exe)
        .arg("parent_death_supervisor_aur_child_mare")
        .arg("--exact")
        .arg("--nocapture")
        .env("HOSTNAVIK_FIX6_PDEATH_DIR", &dir)
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn()
        .unwrap();
    // Fake supervisor + child pid file aane tak ruko (bandha).
    let started = Instant::now();
    while !(dir.join("self.pid").exists() && dir.join("child.pid").exists()) {
        assert!(started.elapsed() < Duration::from_secs(15), "pid file nahi aayi");
        std::thread::sleep(Duration::from_millis(25));
    }
    let sup = read_pid(&dir, "self.pid");
    let child = read_pid(&dir, "child.pid");
    assert!(pid_alive(sup) && pid_alive(child), "pehle dono jeete hon");
    // Caller ko SIGKILL: koi cleanup code nahi chalega.
    let _ = Command::new("/bin/kill")
        .arg("-9")
        .arg(helper.id().to_string())
        .status();
    let _ = helper.wait();
    let sup_dead = wait_dead(sup, Duration::from_secs(3));
    let child_dead = wait_dead(child, Duration::from_secs(3));
    cleanup_pid(sup);
    cleanup_pid(child);
    assert!(sup_dead, "caller death par supervisor mara (PDEATHSIG)");
    assert!(child_dead, "caller death par child orphan nahi bacha");
}
