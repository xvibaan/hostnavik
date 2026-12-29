//! Pure-Rust WorkerSupervisor & WorkerPool: spawns isolated `hostnavik-worker`
//! processes in their own process group, enforces env scrub, DNS-pinned SSRF +
//! LanePolicy on brokered `fetch()`, hard deadlines with process-group SIGKILL,
//! HN-P24 secret redaction, and guaranteed zero-orphan reaping.

use std::collections::HashMap;
use std::io::{BufRead, BufReader, Write};
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use hostnavik_core::fetch::{ClientConfig, FetchClient, Request as FetchReq};
use hostnavik_core::policy_lane::LanePolicy;
use hostnavik_core::redact::scrub_url_secrets;
use hostnavik_core::Policy;

use crate::protocol::{
    BrokerToWorker, WorkerOutcome, WorkerRequest, WorkerToBroker, MAX_IPC_FRAME_BYTES,
};

#[derive(Debug, Clone)]
pub struct SupervisorConfig {
    pub worker_bin: Option<PathBuf>,
    pub net_policy: Policy,
    pub lane_policy: LanePolicy,
    pub hard_deadline: Duration,
    pub strict_sandbox: bool,
    pub require_landlock: bool,
    pub heap_limit_mb: usize,
    pub data_limit_mb: u64,
    pub nofile_limit: u64,
    pub cpu_limit_secs: u64,
    pub stealth: bool,
    pub proxy_url: Option<String>,
    pub user_data_dir: Option<PathBuf>,
    pub profile_key: Option<String>,
    pub worker_max_rss_mb: Option<u64>,
    pub worker_max_evals: Option<u64>,
    pub worker_idle_ttl_secs: Option<u64>,
}

impl Default for SupervisorConfig {
    fn default() -> Self {
        Self {
            worker_bin: None,
            net_policy: Policy::default(),
            lane_policy: LanePolicy::default(),
            hard_deadline: Duration::from_secs(10),
            strict_sandbox: true,
            require_landlock: true,
            heap_limit_mb: 64,
            data_limit_mb: 512,
            nofile_limit: 64,
            cpu_limit_secs: 5,
            stealth: false,
            proxy_url: None,
            user_data_dir: None,
            profile_key: None,
            worker_max_rss_mb: Some(256),
            worker_max_evals: None,
            worker_idle_ttl_secs: None,
        }
    }
}

pub struct WorkerSupervisor {
    pub config: SupervisorConfig,
    pub fetch_client: Arc<Mutex<FetchClient>>,
}

impl WorkerSupervisor {
    pub fn new(config: SupervisorConfig) -> Self {
        let client = FetchClient::new(ClientConfig {
            policy: config.net_policy.clone(),
            proxy_url: config.proxy_url.clone(),
            ..Default::default()
        })
        .expect("FetchClient init");
        Self {
            config,
            fetch_client: Arc::new(Mutex::new(client)),
        }
    }

    pub fn resolve_worker_command(&self) -> Result<(PathBuf, Vec<String>), String> {
        if let Some(p) = &self.config.worker_bin {
            if p.is_file() {
                return Ok((p.clone(), Vec::new()));
            }
        }
        if let Ok(p) = std::env::var("HOSTNAVIK_WORKER_BIN") {
            let pb = PathBuf::from(p);
            if pb.is_file() {
                return Ok((pb, Vec::new()));
            }
        }
        // Single multi-call binary mode: if we are already the `hostnavik` CLI binary,
        // re-exec ourselves with `--internal-worker` (zero duplicate V8 binary needed!).
        if let Ok(exe) = std::env::current_exe() {
            if exe.file_name().and_then(|n| n.to_str()) == Some("hostnavik") && exe.is_file() {
                return Ok((exe, vec!["--internal-worker".to_string()]));
            }
            // Walk up ancestor directories (supports release, debug, and Cargo test out/ layouts)
            let mut cur = exe.parent();
            for _ in 0..6 {
                let Some(dir) = cur else { break };
                let unified = dir.join("hostnavik");
                if unified.is_file() {
                    return Ok((unified, vec!["--internal-worker".to_string()]));
                }
                let cand = dir.join("hostnavik-worker");
                if cand.is_file() {
                    return Ok((cand, Vec::new()));
                }
                cur = dir.parent();
            }
        }
        Err("hostnavik worker binary not found (build with cargo build --bin hostnavik)".into())
    }

    pub fn resolve_worker_bin(&self) -> Result<PathBuf, String> {
        self.resolve_worker_command().map(|(p, _)| p)
    }

    /// Execute a `WorkerRequest` inside a fresh OS-sandboxed `hostnavik-worker` process.
    pub fn execute(&self, mut req: WorkerRequest) -> Result<WorkerOutcome, String> {
        let (bin, args) = self.resolve_worker_command()?;
        req.strict_sandbox = self.config.strict_sandbox;
        req.require_landlock = self.config.require_landlock;
        req.heap_limit_mb = self.config.heap_limit_mb;
        req.data_limit_mb = self.config.data_limit_mb;
        req.nofile_limit = self.config.nofile_limit;
        req.cpu_limit_secs = self.config.cpu_limit_secs;
        req.stealth = self.config.stealth;

        let mut cmd = Command::new(&bin);
        cmd.args(&args)
            .env_clear()
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null());

        #[cfg(unix)]
        {
            use std::os::unix::process::CommandExt;
            unsafe {
                cmd.pre_exec(|| {
                    libc::setpgid(0, 0);
                    Ok(())
                });
            }
        }

        let mut child = cmd
            .spawn()
            .map_err(|e| format!("failed to spawn hostnavik-worker: {e}"))?;
        let pid = child.id();

        let mut stdin = child
            .stdin
            .take()
            .ok_or("worker stdin unavailable")?;
        let stdout = child
            .stdout
            .take()
            .ok_or("worker stdout unavailable")?;

        // Watchdog thread that hard-kills the worker process group on deadline OR per-page RSS breach
        let finished = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let killed_by_watchdog = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let killed_by_rss_kb = Arc::new(std::sync::atomic::AtomicU64::new(0));
        let wd_fin = Arc::clone(&finished);
        let wd_killed = Arc::clone(&killed_by_watchdog);
        let wd_rss = Arc::clone(&killed_by_rss_kb);
        let deadline = self.config.hard_deadline;
        let max_rss_kb = self.config.worker_max_rss_mb.filter(|&m| m > 0).map(|m| m.saturating_mul(1024));

        let wd = std::thread::spawn(move || {
            let start = Instant::now();
            while !wd_fin.load(std::sync::atomic::Ordering::Relaxed) {
                if let Some(cap_kb) = max_rss_kb {
                    if let Some(rss_kb) = read_process_rss_kb(pid) {
                        if rss_kb >= cap_kb {
                            wd_rss.store(rss_kb, std::sync::atomic::Ordering::SeqCst);
                            kill_process_group(pid);
                            return;
                        }
                    }
                }
                if start.elapsed() >= deadline {
                    wd_killed.store(true, std::sync::atomic::Ordering::SeqCst);
                    kill_process_group(pid);
                    return;
                }
                std::thread::sleep(Duration::from_millis(15));
            }
        });

        // Send Start frame
        let start_frame = serde_json::to_string(&BrokerToWorker::Start(req.clone()))
            .map_err(|e| format!("serialize Start failed: {e}"))?;
        if start_frame.len() > MAX_IPC_FRAME_BYTES {
            kill_and_reap(&mut child, pid, &finished);
            let _ = wd.join();
            return Err("Start frame exceeds MAX_IPC_FRAME_BYTES".into());
        }
        if let Err(e) = stdin
            .write_all(start_frame.as_bytes())
            .and_then(|_| stdin.write_all(b"\n"))
            .and_then(|_| stdin.flush())
        {
            kill_and_reap(&mut child, pid, &finished);
            let _ = wd.join();
            return Err(format!("failed writing Start to worker: {e}"));
        }

        // Handle IPC messages from worker until Done / Fatal / EOF
        let mut reader = BufReader::new(stdout);
        let mut line = String::new();
        let mut final_outcome: Option<Result<WorkerOutcome, String>> = None;

        loop {
            line.clear();
            match reader.read_line(&mut line) {
                Ok(0) => break,
                Ok(n) if n > MAX_IPC_FRAME_BYTES => {
                    final_outcome = Some(Err("worker IPC output exceeded cap (fail-closed)".into()));
                    break;
                }
                Ok(_) => {
                    let msg: WorkerToBroker = match serde_json::from_str(line.trim()) {
                        Ok(m) => m,
                        Err(_) => {
                            final_outcome = Some(Err("malformed worker IPC JSON (fail-closed)".into()));
                            break;
                        }
                    };
                    match msg {
                        WorkerToBroker::FetchRequest {
                            id,
                            url,
                            method,
                            headers,
                            body,
                        } => {
                            let reply = self.handle_broker_fetch(id, &url, &method, headers, body);
                            let encoded = serde_json::to_string(&reply).unwrap_or_default();
                            if stdin
                                .write_all(encoded.as_bytes())
                                .and_then(|_| stdin.write_all(b"\n"))
                                .and_then(|_| stdin.flush())
                                .is_err()
                            {
                                break;
                            }
                        }
                        WorkerToBroker::Done(mut outcome) => {
                            scrub_worker_outcome(&mut outcome, &req.url);
                            final_outcome = Some(Ok(outcome));
                            break;
                        }
                        WorkerToBroker::Fatal { error } => {
                            final_outcome = Some(Err(format!("worker fatal: {error}")));
                            break;
                        }
                        WorkerToBroker::Ready(mut outcome) => {
                            scrub_worker_outcome(&mut outcome, &req.url);
                            final_outcome = Some(Ok(outcome));
                            break;
                        }
                        WorkerToBroker::EvalResult { .. } => {}
                    }
                }
                Err(e) => {
                    final_outcome = Some(Err(format!("worker IPC read error: {e}")));
                    break;
                }
            }
        }

        drop(stdin);
        kill_and_reap(&mut child, pid, &finished);
        let _ = wd.join();

        let breached_rss = killed_by_rss_kb.load(std::sync::atomic::Ordering::SeqCst);
        if breached_rss > 0 {
            return Err(format!(
                "worker process-group killed: RSS {} MiB exceeded per-page limit {} MiB",
                breached_rss / 1024,
                self.config.worker_max_rss_mb.unwrap_or(0)
            ));
        }
        if killed_by_watchdog.load(std::sync::atomic::Ordering::SeqCst) {
            return Err(format!(
                "worker process-group killed after {} ms hard deadline",
                deadline.as_millis()
            ));
        }

        final_outcome.unwrap_or_else(|| Err("worker exited without Done frame (fail-closed)".into()))
    }

    fn handle_broker_fetch(
        &self,
        id: u64,
        url: &str,
        method: &str,
        headers: HashMap<String, String>,
        body: Option<String>,
    ) -> BrokerToWorker {
        let parsed = match url::Url::parse(url) {
            Ok(u) => u,
            Err(_) => {
                return BrokerToWorker::FetchResponse {
                    id,
                    ok: false,
                    status: 0,
                    body: String::new(),
                    headers: HashMap::new(),
                    error: Some("invalid URL".into()),
                }
            }
        };
        let host = parsed.host_str().unwrap_or("");
        let origin = parsed.origin().ascii_serialization();
        if let Err(reason) = self.config.lane_policy.check_request(method, &origin, host) {
            return BrokerToWorker::FetchResponse {
                id,
                ok: false,
                status: 0,
                body: String::new(),
                headers: HashMap::new(),
                error: Some(reason),
            };
        }

        let req = FetchReq {
            method: method.to_string(),
            headers: headers.into_iter().collect(),
            body: body.map(|b| b.into_bytes()),
            credential_body: false,
        };

        let res = {
            let client = self.fetch_client.lock().unwrap();
            client.fetch(url, req)
        };

        match res {
            Ok(resp) => {
                let body_str = String::from_utf8_lossy(&resp.body).into_owned();
                let mut out_headers = HashMap::new();
                for (k, v) in resp.headers {
                    out_headers.insert(k, v);
                }
                BrokerToWorker::FetchResponse {
                    id,
                    ok: (200..300).contains(&resp.status),
                    status: resp.status,
                    body: body_str,
                    headers: out_headers,
                    error: None,
                }
            }
            Err(e) => BrokerToWorker::FetchResponse {
                id,
                ok: false,
                status: 0,
                body: String::new(),
                headers: HashMap::new(),
                error: Some(format!("{:?}", e.kind)),
            },
        }
    }
}

fn scrub_worker_outcome(outcome: &mut WorkerOutcome, url: &str) {
    for line in &mut outcome.console {
        *line = scrub_url_secrets(line, url);
    }
    for err in &mut outcome.script_errors {
        *err = scrub_url_secrets(err, url);
    }
    if let Some(ref mut e) = outcome.error {
        *e = scrub_url_secrets(e, url);
    }
}

fn kill_process_group(pid: u32) {
    #[cfg(unix)]
    unsafe {
        libc::kill(-(pid as libc::pid_t), libc::SIGKILL);
        libc::kill(pid as libc::pid_t, libc::SIGKILL);
    }
    #[cfg(not(unix))]
    let _ = pid;
}

fn kill_and_reap(child: &mut Child, pid: u32, finished: &std::sync::atomic::AtomicBool) {
    finished.store(true, std::sync::atomic::Ordering::SeqCst);
    kill_process_group(pid);
    let _ = child.wait();
}

/// Read resident set size (VmRSS) in KiB for any Linux PID from `/proc/<pid>/status`.
pub fn read_process_rss_kb(pid: u32) -> Option<u64> {
    let status = std::fs::read_to_string(format!("/proc/{pid}/status")).ok()?;
    for line in status.lines() {
        if let Some(rest) = line.strip_prefix("VmRSS:") {
            let num = rest.split_whitespace().next()?;
            return num.parse::<u64>().ok();
        }
    }
    None
}

/// Multi-worker parallel execution pool: spawns independent `hostnavik-worker`
/// processes across threads with zero global V8 lock contention.
pub struct WorkerPool {
    config: SupervisorConfig,
    concurrency: usize,
}

impl WorkerPool {
    pub fn new(config: SupervisorConfig, concurrency: usize) -> Self {
        Self {
            config,
            concurrency: concurrency.max(1),
        }
    }

    pub fn run_batch(&self, requests: Vec<WorkerRequest>) -> Vec<Result<WorkerOutcome, String>> {
        let total = requests.len();
        if total == 0 {
            return Vec::new();
        }
        let queue = Arc::new(Mutex::new(
            requests.into_iter().enumerate().collect::<Vec<_>>(),
        ));
        let results: Arc<Mutex<Vec<Option<Result<WorkerOutcome, String>>>>> =
            Arc::new(Mutex::new((0..total).map(|_| None).collect()));

        let workers = self.concurrency.min(total);
        let mut handles = Vec::with_capacity(workers);
        for _ in 0..workers {
            let q = Arc::clone(&queue);
            let res = Arc::clone(&results);
            let cfg = self.config.clone();
            handles.push(std::thread::spawn(move || {
                let sup = WorkerSupervisor::new(cfg);
                loop {
                    let next = { q.lock().unwrap().pop() };
                    let Some((idx, req)) = next else { break };
                    let out = sup.execute(req);
                    res.lock().unwrap()[idx] = Some(out);
                }
            }));
        }
        for h in handles {
            let _ = h.join();
        }
        Arc::try_unwrap(results)
            .unwrap()
            .into_inner()
            .unwrap()
            .into_iter()
            .map(|o| o.unwrap_or_else(|| Err("missing batch slot".into())))
            .collect()
    }
}

#[derive(Debug, Clone)]
pub struct EvalSnapshot {
    pub value: String,
    pub title: String,
    pub body_text: String,
    pub html_snapshot: String,
}

/// Persistent OS-sandboxed `hostnavik-worker` process for a single CDP page navigation.
pub struct PersistentWorker {
    child: Child,
    pid: u32,
    stdin: std::process::ChildStdin,
    reader: BufReader<std::process::ChildStdout>,
    next_eval_id: u64,
    last_used: Instant,
    supervisor: WorkerSupervisor,
}

impl PersistentWorker {
    pub fn spawn(sup: &WorkerSupervisor, mut req: WorkerRequest) -> Result<(Self, WorkerOutcome), String> {
        let (bin, args) = sup.resolve_worker_command()?;
        req.persistent = true;
        req.strict_sandbox = sup.config.strict_sandbox;
        req.require_landlock = sup.config.require_landlock;
        req.heap_limit_mb = sup.config.heap_limit_mb;
        req.data_limit_mb = sup.config.data_limit_mb;
        req.nofile_limit = sup.config.nofile_limit;
        req.cpu_limit_secs = sup.config.cpu_limit_secs;
        req.stealth = sup.config.stealth;

        let mut cmd = Command::new(&bin);
        cmd.args(&args)
            .env_clear()
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null());

        #[cfg(unix)]
        {
            use std::os::unix::process::CommandExt;
            unsafe {
                cmd.pre_exec(|| {
                    libc::setpgid(0, 0);
                    Ok(())
                });
            }
        }

        let mut child = cmd
            .spawn()
            .map_err(|e| format!("failed to spawn persistent hostnavik-worker: {e}"))?;
        let pid = child.id();
        let mut stdin = child.stdin.take().ok_or("worker stdin unavailable")?;
        let stdout = child.stdout.take().ok_or("worker stdout unavailable")?;

        let start_frame = serde_json::to_string(&BrokerToWorker::Start(req.clone()))
            .map_err(|e| format!("serialize Start failed: {e}"))?;
        if start_frame.len() > MAX_IPC_FRAME_BYTES {
            let _ = child.kill();
            let _ = child.wait();
            return Err("Start frame exceeds MAX_IPC_FRAME_BYTES".into());
        }
        stdin
            .write_all(start_frame.as_bytes())
            .and_then(|_| stdin.write_all(b"\n"))
            .and_then(|_| stdin.flush())
            .map_err(|e| format!("failed writing Start to persistent worker: {e}"))?;

        let mut reader = BufReader::new(stdout);
        let mut line = String::new();
        let outcome = loop {
            line.clear();
            match reader.read_line(&mut line) {
                Ok(0) => return Err("persistent worker exited before Ready".into()),
                Ok(n) if n > MAX_IPC_FRAME_BYTES => {
                    return Err("worker IPC output exceeded cap".into());
                }
                Ok(_) => {
                    let msg: WorkerToBroker = serde_json::from_str(line.trim())
                        .map_err(|_| "malformed worker IPC JSON".to_string())?;
                    match msg {
                        WorkerToBroker::FetchRequest { id, url, method, headers, body } => {
                            let reply = sup.handle_broker_fetch(id, &url, &method, headers, body);
                            let encoded = serde_json::to_string(&reply).unwrap_or_default();
                            stdin
                                .write_all(encoded.as_bytes())
                                .and_then(|_| stdin.write_all(b"\n"))
                                .and_then(|_| stdin.flush())
                                .map_err(|e| format!("failed writing FetchResponse: {e}"))?;
                        }
                        WorkerToBroker::Ready(mut out) | WorkerToBroker::Done(mut out) => {
                            scrub_worker_outcome(&mut out, &req.url);
                            break out;
                        }
                        WorkerToBroker::Fatal { error } => {
                            return Err(format!("worker fatal: {error}"));
                        }
                        WorkerToBroker::EvalResult { .. } => {}
                    }
                }
                Err(e) => return Err(format!("worker IPC read error: {e}")),
            }
        };

        Ok((
            Self {
                child,
                pid,
                stdin,
                reader,
                next_eval_id: 1,
                last_used: Instant::now(),
                supervisor: WorkerSupervisor::new(sup.config.clone()),
            },
            outcome,
        ))
    }

    pub fn pid(&self) -> u32 {
        self.pid
    }

    pub fn idle_secs(&self) -> u64 {
        self.last_used.elapsed().as_secs()
    }

    pub fn is_idle_expired(&self) -> bool {
        if let Some(ttl) = self.supervisor.config.worker_idle_ttl_secs {
            return self.last_used.elapsed() >= Duration::from_secs(ttl);
        }
        false
    }

    pub fn eval_count(&self) -> u64 {
        self.next_eval_id.saturating_sub(1)
    }

    /// Current resident memory of this worker process in KiB (Linux `/proc/<pid>/status`).
    pub fn rss_kb(&self) -> Option<u64> {
        read_process_rss_kb(self.pid)
    }

    /// Returns true if the worker OS process is still running.
    pub fn is_alive(&mut self) -> bool {
        matches!(self.child.try_wait(), Ok(None))
    }

    /// Immediately SIGKILL this tab's worker process group and reap it.
    pub fn force_kill(&mut self) {
        kill_process_group(self.pid);
        let _ = self.child.kill();
        let _ = self.child.wait();
    }

    /// Returns `Some(reason)` if this worker exceeded `--worker-max-rss` or `--worker-max-connections`/`evals`.
    pub fn should_recycle(&self) -> Option<String> {
        if let Some(max_evals) = self.supervisor.config.worker_max_evals {
            if max_evals > 0 && self.eval_count() >= max_evals {
                return Some(format!(
                    "worker eval count {} reached limit {}",
                    self.eval_count(),
                    max_evals
                ));
            }
        }
        if let Some(max_rss_mb) = self.supervisor.config.worker_max_rss_mb {
            if max_rss_mb > 0 {
                if let Some(kb) = self.rss_kb() {
                    if kb >= max_rss_mb.saturating_mul(1024) {
                        return Some(format!(
                            "worker RSS {} MiB exceeded limit {} MiB",
                            kb / 1024,
                            max_rss_mb
                        ));
                    }
                }
            }
        }
        None
    }

    pub fn eval(&mut self, expression: &str) -> Result<EvalSnapshot, String> {
        self.last_used = Instant::now();
        let eid = self.next_eval_id;
        self.next_eval_id += 1;
        let frame = serde_json::to_string(&BrokerToWorker::Eval {
            id: eid,
            expression: expression.to_string(),
        })
        .map_err(|e| format!("serialize Eval failed: {e}"))?;
        if frame.len() > MAX_IPC_FRAME_BYTES {
            return Err("Eval frame exceeds MAX_IPC_FRAME_BYTES".into());
        }
        let finished = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let killed_by_deadline = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let killed_by_rss_kb = Arc::new(std::sync::atomic::AtomicU64::new(0));
        let wd_fin = Arc::clone(&finished);
        let wd_dead = Arc::clone(&killed_by_deadline);
        let wd_rss = Arc::clone(&killed_by_rss_kb);
        let pid = self.pid;
        let deadline = self.supervisor.config.hard_deadline;
        let max_rss_kb = self
            .supervisor
            .config
            .worker_max_rss_mb
            .filter(|&m| m > 0)
            .map(|m| m.saturating_mul(1024));

        let wd = std::thread::spawn(move || {
            let start = Instant::now();
            while !wd_fin.load(std::sync::atomic::Ordering::Relaxed) {
                if let Some(cap_kb) = max_rss_kb {
                    if let Some(rss_kb) = read_process_rss_kb(pid) {
                        if rss_kb >= cap_kb {
                            wd_rss.store(rss_kb, std::sync::atomic::Ordering::SeqCst);
                            kill_process_group(pid);
                            return;
                        }
                    }
                }
                if start.elapsed() >= deadline {
                    wd_dead.store(true, std::sync::atomic::Ordering::SeqCst);
                    kill_process_group(pid);
                    return;
                }
                std::thread::sleep(Duration::from_millis(15));
            }
        });

        let write_res = self
            .stdin
            .write_all(frame.as_bytes())
            .and_then(|_| self.stdin.write_all(b"\n"))
            .and_then(|_| self.stdin.flush());
        if let Err(e) = write_res {
            finished.store(true, std::sync::atomic::Ordering::SeqCst);
            let _ = wd.join();
            return Err(format!("failed writing Eval: {e}"));
        }

        let mut line = String::new();
        let outcome: Result<EvalSnapshot, String> = loop {
            line.clear();
            match self.reader.read_line(&mut line) {
                Ok(0) => break Err("persistent worker exited during Eval".into()),
                Ok(n) if n > MAX_IPC_FRAME_BYTES => {
                    break Err("worker IPC output exceeded cap".into());
                }
                Ok(_) => {
                    let msg: WorkerToBroker = match serde_json::from_str(line.trim()) {
                        Ok(m) => m,
                        Err(_) => break Err("malformed worker IPC JSON".to_string()),
                    };
                    match msg {
                        WorkerToBroker::FetchRequest { id, url, method, headers, body } => {
                            let reply = self.supervisor.handle_broker_fetch(id, &url, &method, headers, body);
                            let encoded = serde_json::to_string(&reply).unwrap_or_default();
                            if let Err(e) = self
                                .stdin
                                .write_all(encoded.as_bytes())
                                .and_then(|_| self.stdin.write_all(b"\n"))
                                .and_then(|_| self.stdin.flush())
                            {
                                break Err(format!("failed writing FetchResponse: {e}"));
                            }
                        }
                        WorkerToBroker::EvalResult {
                            id,
                            ok,
                            value,
                            error,
                            title,
                            body_text,
                            html_snapshot,
                        } if id == eid => {
                            if ok {
                                break Ok(EvalSnapshot {
                                    value,
                                    title,
                                    body_text,
                                    html_snapshot,
                                });
                            } else {
                                break Err(error.unwrap_or_else(|| "JS evaluation error".into()));
                            }
                        }
                        WorkerToBroker::Fatal { error } => {
                            break Err(format!("worker fatal: {error}"));
                        }
                        _ => {}
                    }
                }
                Err(e) => break Err(format!("worker IPC read error: {e}")),
            }
        };

        finished.store(true, std::sync::atomic::Ordering::SeqCst);
        let _ = wd.join();
        let breached_rss = killed_by_rss_kb.load(std::sync::atomic::Ordering::SeqCst);
        if breached_rss > 0 {
            let _ = self.child.wait();
            return Err(format!(
                "worker process-group killed: RSS {} MiB exceeded per-page limit {} MiB",
                breached_rss / 1024,
                self.supervisor.config.worker_max_rss_mb.unwrap_or(0)
            ));
        }
        if killed_by_deadline.load(std::sync::atomic::Ordering::SeqCst) {
            let _ = self.child.wait();
            return Err(format!(
                "worker process-group killed after {} ms hard deadline during Eval",
                deadline.as_millis()
            ));
        }
        outcome
    }
}

impl Drop for PersistentWorker {
    fn drop(&mut self) {
        if let Ok(frame) = serde_json::to_string(&BrokerToWorker::Shutdown) {
            let _ = self.stdin.write_all(frame.as_bytes());
            let _ = self.stdin.write_all(b"\n");
            let _ = self.stdin.flush();
        }
        kill_process_group(self.pid);
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}
