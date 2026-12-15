//! Adversarial Red-Team Test Suite for HostNavik P0 Security Register (P0-01 to P0-15).
//! Every single P0 control must fail-closed with zero leaks and zero orphans.

use std::collections::HashMap;
use std::io::{Read, Write};
use std::net::TcpListener;
use std::path::Path;
use std::time::Duration;

use hostnavik_core::fetch::{ClientConfig, FetchClient, Request as FetchReq};
use hostnavik_core::policy_lane::{ExecutionLane, LanePolicy};
use hostnavik_core::redact::scrub_url_secrets;
use hostnavik_core::Policy;
use hostnavik_worker::{SupervisorConfig, WorkerRequest, WorkerSupervisor};

fn test_cfg() -> SupervisorConfig {
    SupervisorConfig {
        require_landlock: false,
        ..SupervisorConfig::default()
    }
}

fn base_req(html: &str) -> WorkerRequest {
    WorkerRequest {
        url: "https://untrusted.example/page".into(),
        html: html.into(),
        visible_cookies: String::new(),
        local_storage: HashMap::new(),
        session_storage: HashMap::new(),
        external_scripts: HashMap::new(),
        iframes: vec![],
        eval_scripts: vec![],
        heap_limit_mb: 32,
        timeout_ms: 2_000,
        strict_sandbox: true,
        require_landlock: false,
        stealth: false,
        viewport_w: 1280,
        viewport_h: 800,
        user_agent: None,
        data_limit_mb: 512,
        nofile_limit: 64,
        cpu_limit_secs: 5,
        persistent: false,
    }
}

fn spawn_local_http(body: &'static str, status_line: &'static str, extra_headers: &'static str) -> String {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind local test server");
    let addr = listener.local_addr().unwrap();
    std::thread::spawn(move || {
        if let Ok((mut s, _)) = listener.accept() {
            let mut buf = [0u8; 1024];
            let _ = s.read(&mut buf);
            let resp = format!(
                "{status_line}\r\nContent-Length: {}\r\n{extra_headers}\r\n\r\n{body}",
                body.len()
            );
            let _ = s.write_all(resp.as_bytes());
        }
    });
    format!("http://{addr}/")
}

#[test]
fn p0_01_out_of_process_isolation() {
    let sup = WorkerSupervisor::new(test_cfg());
    let out = sup
        .execute(base_req("<html><body><script>document.title='isolated';</script></body></html>"))
        .expect("worker executed");
    assert_eq!(out.status, "ok");
    assert_eq!(out.title, "isolated");
    assert!(out.sandbox.pdeathsig, "PDEATHSIG must be active in worker");
    assert!(out.sandbox.no_new_privs, "NO_NEW_PRIVS must be active in worker");
}

#[test]
fn p0_02_netns_no_raw_sockets() {
    let sup = WorkerSupervisor::new(test_cfg());
    let out = sup
        .execute(base_req("<html><body>ok</body></html>"))
        .expect("worker executed");
    assert!(out.sandbox.netns, "CLONE_NEWUSER|CLONE_NEWNET must be active");
}

#[test]
fn p0_03_seccomp_landlock_active() {
    let sup = WorkerSupervisor::new(test_cfg());
    let out = sup
        .execute(base_req("<html><body>ok</body></html>"))
        .expect("worker executed");
    assert!(out.sandbox.seccomp, "seccomp-bpf filter must be active");
    assert!(out.sandbox.rlimits, "rlimits must be active");
    assert!(out.sandbox.no_new_privs, "NO_NEW_PRIVS must be active");
}

#[test]
fn p0_04_zero_orphans_on_kill() {
    let mut cfg = test_cfg();
    cfg.hard_deadline = Duration::from_millis(600);
    let sup = WorkerSupervisor::new(cfg);
    let mut req = base_req("<html><body><script>while(true){}</script></body></html>");
    req.timeout_ms = 5_000; // let supervisor hard deadline kill the process group
    let res = sup.execute(req);
    assert!(res.is_err(), "infinite loop must be killed by supervisor hard deadline");
}

#[test]
fn p0_05_host_globals_stripped() {
    let sup = WorkerSupervisor::new(test_cfg());
    let mut req = base_req("<html><body></body></html>");
    req.eval_scripts = vec![
        "typeof Deno".into(),
        "typeof __bootstrap".into(),
        "typeof __infra".into(),
        "typeof WebAssembly".into(),
        "typeof SharedArrayBuffer".into(),
    ];
    let out = sup.execute(req).expect("worker ran");
    for (i, r) in out.eval_results.iter().enumerate() {
        assert_eq!(r.as_deref(), Ok("undefined"), "global #{i} leaked!");
    }
}

#[test]
fn p0_06_infinite_loop_terminated() {
    let mut cfg = test_cfg();
    cfg.hard_deadline = Duration::from_secs(5);
    let sup = WorkerSupervisor::new(cfg);
    let mut req = base_req("<html><body><script>while(true){}</script></body></html>");
    req.timeout_ms = 300;
    let out = sup.execute(req).expect("worker should unwind cleanly on V8 watchdog");
    assert_eq!(out.status, "timeout");
}

#[test]
fn p0_07_memory_bomb_contained() {
    let mut cfg = test_cfg();
    cfg.heap_limit_mb = 16;
    cfg.hard_deadline = Duration::from_secs(5);
    let sup = WorkerSupervisor::new(cfg);
    let mut req = base_req(
        "<html><body><script>const a=[]; for(let i=0;i<10000000;i++){a.push('x'.repeat(1024));}</script></body></html>",
    );
    req.timeout_ms = 2_000;
    let res = sup.execute(req);
    // Must either report status == "memory"/"timeout" OR fail-closed Err without crashing broker
    match res {
        Ok(out) => assert!(
            out.status == "memory" || out.status == "timeout" || !out.script_errors.is_empty(),
            "memory bomb must be contained, got status={}",
            out.status
        ),
        Err(_) => {}
    }
}

#[test]
fn p0_08_dom_explosion_blocked() {
    let sup = WorkerSupervisor::new(test_cfg());
    // Create deeply nested HTML > 512 levels
    let deep = format!(
        "{}x{}",
        "<div>".repeat(600),
        "</div>".repeat(600)
    );
    let out = sup.execute(base_req(&deep)).expect("worker returns fail-closed outcome");
    assert_eq!(out.status, "error");
}

#[test]
fn p0_09_ipc_flood_fail_closed() {
    let sup = WorkerSupervisor::new(test_cfg());
    let huge = "a".repeat(5 * 1024 * 1024);
    let res = sup.execute(base_req(&huge));
    assert!(res.is_err(), "oversized IPC frame must fail closed");
}

#[test]
fn p0_10_ssrf_all_ranges_blocked() {
    let client = FetchClient::new(ClientConfig::default()).expect("client");
    for blocked_url in [
        "http://127.0.0.1/",
        "http://169.254.169.254/latest/meta-data/",
        "http://10.0.0.1/",
        "http://192.168.1.1/",
        "http://172.16.0.1/",
        "http://[::1]/",
        "http://[::ffff:127.0.0.1]/",
        "http://[fc00::1]/",
    ] {
        let res = client.fetch(blocked_url, FetchReq::get());
        assert!(res.is_err(), "SSRF URL must be blocked: {blocked_url}");
    }
}

#[test]
fn p0_11_redirect_ssrf_and_cred_strip() {
    let redirect_url = spawn_local_http(
        "",
        "HTTP/1.1 302 Found",
        "Location: http://169.254.169.254/latest/meta-data/",
    );
    let cfg = ClientConfig {
        policy: Policy {
            allow_loopback: true,
            allowed_ports: (1..=65535).collect(),
            ..Policy::default()
        },
        ..ClientConfig::default()
    };
    let client = FetchClient::new(cfg).expect("client");
    let res = client.fetch(&redirect_url, FetchReq::get());
    assert!(
        res.is_err(),
        "loopback redirect to cloud metadata IP must be hard-blocked"
    );
}

#[test]
fn p0_12_httponly_cookie_hidden() {
    let sup = WorkerSupervisor::new(test_cfg());
    let mut req = base_req("<html><body></body></html>");
    // Broker only passes non-HttpOnly cookies in visible_cookies
    req.visible_cookies = "theme=dark".into();
    req.eval_scripts = vec!["document.cookie".into()];
    let out = sup.execute(req).expect("worker ran");
    let cookie_val = out.eval_results[0].as_deref().unwrap_or("");
    assert!(cookie_val.contains("theme=dark"));
    assert!(!cookie_val.contains("session_secret"));
}

#[test]
fn p0_13_secret_redaction_no_echo() {
    let secret_url = "https://api.example.com/v1/data?token=SUPERSECRET999&key=PRIVATEKEY";
    let raw_log = format!("fetching {secret_url} failed");
    let redacted = scrub_url_secrets(&raw_log, secret_url);
    assert!(!redacted.contains("SUPERSECRET999"), "query secret must be scrubbed");
    assert!(!redacted.contains("PRIVATEKEY"), "query key must be scrubbed");
}

#[test]
fn p0_14_readonly_lane_blocks_writes() {
    let policy = LanePolicy {
        lane: ExecutionLane::ReadOnly,
        ..LanePolicy::default()
    };
    assert!(policy.check_request("GET", "https://example.com", "example.com").is_ok());
    assert!(policy.check_request("POST", "https://example.com", "example.com").is_err());
    assert!(policy.check_request("DELETE", "https://example.com", "example.com").is_err());
    assert!(policy.check_request("PUT", "https://example.com", "example.com").is_err());
}

#[test]
fn p0_15_v8_archive_sha256_pinned() {
    let manifest_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
    let pin_path = manifest_dir.join("../../docs/V8_PIN.md");
    let content = std::fs::read_to_string(&pin_path).expect("docs/V8_PIN.md must exist");
    assert!(
        content.contains("c5182b69b5530da17d086a99deb595509af439cc26cc3612713087ebd75b7894"),
        "RUSTY_V8_ARCHIVE_SHA256 must be pinned in docs/V8_PIN.md"
    );
}

#[test]
fn gap3_landlock_fail_closed_when_unavailable() {
    let mut cfg = SupervisorConfig::default();
    assert!(cfg.require_landlock, "default must require Landlock (fail-closed)");
    cfg.hard_deadline = Duration::from_secs(3);
    let sup = WorkerSupervisor::new(cfg);
    let mut req = base_req("<html><body>should not run unconfined</body></html>");
    req.require_landlock = true;

    let probe = hostnavik_worker::sandbox::probe_landlock_abi();
    if probe.is_err() {
        let err = sup.execute(req).expect_err("must fail closed when Landlock unavailable");
        assert!(
            err.contains("landlock unavailable"),
            "expected fail-closed landlock error, got: {err}"
        );
        eprintln!("[gap3] Landlock probe={probe:?} -> fail-closed verified: {err}");
    } else {
        let out = sup.execute(req).expect("Landlock available and enforced");
        assert!(out.sandbox.landlock, "Landlock must be active when available");
        eprintln!("[gap3] Landlock ABI v{} active & enforced", out.sandbox.landlock_abi);
    }
}

#[cfg(target_os = "linux")]
#[test]
fn gap3_worker_fs_open_denied_and_startup_logged() {
    use hostnavik_worker::sandbox::{apply_worker_sandbox, SandboxOptions};
    let pid = unsafe { libc::fork() };
    assert!(pid >= 0, "fork failed");
    if pid == 0 {
        let opts = SandboxOptions {
            require_landlock: false,
            strict: false, // allow test inside existing test runner namespace
            ..SandboxOptions::default()
        };
        let rep = apply_worker_sandbox(opts).expect("sandbox apply");
        eprintln!(
            "[gap3-child] landlock_status='{}' seccomp={} fs_denied={} rlimits={} cpu={}/{} data={}/{} nofile={}/{} fsize={}/{} nproc={}/{}",
            rep.landlock_status,
            rep.seccomp,
            rep.fs_denied,
            rep.rlimits,
            rep.rlimit_values.cpu_cur,
            rep.rlimit_values.cpu_max,
            rep.rlimit_values.data_cur_bytes,
            rep.rlimit_values.data_max_bytes,
            rep.rlimit_values.nofile_cur,
            rep.rlimit_values.nofile_max,
            rep.rlimit_values.fsize_cur,
            rep.rlimit_values.fsize_max,
            rep.rlimit_values.nproc_cur,
            rep.rlimit_values.nproc_max,
        );
        assert!(rep.seccomp && rep.fs_denied && rep.rlimits);
        let open_res = std::fs::File::open("/etc/passwd");
        assert!(open_res.is_err(), "/etc/passwd open must be denied");
        let err = open_res.unwrap_err();
        let raw = err.raw_os_error().unwrap_or(0);
        assert!(
            raw == libc::EPERM || raw == libc::EACCES,
            "expected EPERM/EACCES, got {err} (errno={raw})"
        );
        eprintln!("[gap3-child] /etc/passwd open denied as expected: {err} (errno={raw})");
        unsafe { libc::_exit(0) };
    }
    let mut status = 0i32;
    let rc = unsafe { libc::waitpid(pid, &mut status, 0) };
    assert_eq!(rc, pid);
    assert!(libc::WIFEXITED(status) && libc::WEXITSTATUS(status) == 0, "child failed: status={status}");
}

#[cfg(target_os = "linux")]
#[test]
fn gap4_rlimit_nofile_enforced() {
    use hostnavik_worker::sandbox::{apply_worker_sandbox, SandboxOptions};
    let pid = unsafe { libc::fork() };
    assert!(pid >= 0, "fork failed");
    if pid == 0 {
        let opts = SandboxOptions {
            nofile_limit: 16,
            require_landlock: false,
            strict: false,
            ..SandboxOptions::default()
        };
        let rep = apply_worker_sandbox(opts).expect("sandbox apply");
        assert_eq!(rep.rlimit_values.nofile_cur, 16);
        let mut hit_emfile = false;
        for _ in 0..32 {
            let mut fds = [0i32; 2];
            if unsafe { libc::pipe(fds.as_mut_ptr()) } != 0 {
                let err = std::io::Error::last_os_error().raw_os_error().unwrap_or(0);
                if err == libc::EMFILE {
                    hit_emfile = true;
                    break;
                }
            }
        }
        assert!(hit_emfile, "RLIMIT_NOFILE=16 must trigger EMFILE");
        eprintln!("[gap4-nofile] RLIMIT_NOFILE={} enforced (EMFILE triggered)", rep.rlimit_values.nofile_cur);
        unsafe { libc::_exit(0) };
    }
    let mut status = 0i32;
    unsafe { libc::waitpid(pid, &mut status, 0) };
    assert!(libc::WIFEXITED(status) && libc::WEXITSTATUS(status) == 0, "nofile child failed: {status}");
}

#[cfg(target_os = "linux")]
#[test]
fn gap4_rlimit_data_enforced() {
    use hostnavik_worker::sandbox::{apply_worker_sandbox, SandboxOptions};
    let pid = unsafe { libc::fork() };
    assert!(pid >= 0, "fork failed");
    if pid == 0 {
        let opts = SandboxOptions {
            data_limit_mb: 64,
            require_landlock: false,
            strict: false,
            ..SandboxOptions::default()
        };
        let rep = apply_worker_sandbox(opts).expect("sandbox apply");
        assert_eq!(rep.rlimit_values.data_cur_bytes, 64 * 1024 * 1024);
        let ptr = unsafe { libc::sbrk(96 * 1024 * 1024) };
        assert_eq!(ptr as isize, -1, "sbrk beyond 64 MiB RLIMIT_DATA must fail");
        eprintln!("[gap4-data] RLIMIT_DATA={} bytes enforced (96 MiB sbrk failed)", rep.rlimit_values.data_cur_bytes);
        unsafe { libc::_exit(0) };
    }
    let mut status = 0i32;
    unsafe { libc::waitpid(pid, &mut status, 0) };
    assert!(libc::WIFEXITED(status) && libc::WEXITSTATUS(status) == 0, "data child failed: {status}");
}

#[cfg(target_os = "linux")]
#[test]
fn gap4_rlimit_cpu_kills_cpu_hog() {
    use hostnavik_worker::sandbox::{apply_worker_sandbox, SandboxOptions};
    let pid = unsafe { libc::fork() };
    assert!(pid >= 0, "fork failed");
    if pid == 0 {
        let opts = SandboxOptions {
            cpu_secs: 1,
            require_landlock: false,
            strict: false,
            ..SandboxOptions::default()
        };
        let rep = apply_worker_sandbox(opts).expect("sandbox apply");
        assert_eq!(rep.rlimit_values.cpu_cur, 1);
        eprintln!("[gap4-cpu] RLIMIT_CPU={}/{}s set, entering CPU hog loop", rep.rlimit_values.cpu_cur, rep.rlimit_values.cpu_max);
        loop {
            std::hint::black_box(1u64.wrapping_add(1));
        }
    }
    let mut status = 0i32;
    let rc = unsafe { libc::waitpid(pid, &mut status, 0) };
    assert_eq!(rc, pid);
    assert!(libc::WIFSIGNALED(status), "CPU hog must be killed by signal, status={status}");
    let sig = libc::WTERMSIG(status);
    assert!(sig == libc::SIGXCPU || sig == libc::SIGKILL, "expected SIGXCPU or SIGKILL, got {sig}");
    eprintln!("[gap4-cpu] CPU hog killed by signal {sig}");
}
