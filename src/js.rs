//! HostNavik JS jod (fix5 Team4, 2026-12-13 IST) — fetch -> JS -> DOM
//! snapshot ek pipeline. JS asal me alag process me chalta hai:
//! Rust -> python3 supervisor.py -> unshare -rn + node --permission
//! runner.js. Wajah: Node vm akela security boundary nahi hai;
//! supervisor ki bandish (netns, fs/child band, env scrub, RSS/output
//! cap, hard kill) hi asal seema hai, isliye use Rust ke andar ghusa
//! kar kamzor nahi kiya gaya. Rust taraf bhi wahi niyam: env scrub,
//! teeno pipe nonblocking ek hi loop me (deadlock nahi, unbounded
//! join nahi), output cap, hard deadline par process-group kill,
//! galat output = fail-closed error.
//!
//! Fix6 Team3 (fix5 verifier E11/E12): pehle drain-thread `join()`
//! unbounded the — supervisor kill ke baad bhi pipe pakadne wala
//! descendant return ko apne marne tak atka sakta tha (naap 15.1s /
//! 60.3s), aur supervisor exit ke baad pipe-held par deadline jaanch
//! hi nahi hoti thi. Ab supervisor apne process group me chalta hai,
//! node bhi usi group me rehta hai (`--in-own-process-group`), hard
//! deadline / output-cap par poora group SIGKILL hota hai, aur collect
//! loop har raaste par bandha hai: return <= hard deadline + reap/
//! drain grace (1.5s), setsid-escape par bhi. Linux par PDEATHSIG
//! (SIGTERM) bhi hai: Rust caller mare to supervisor ka handler node
//! ko maar kar niklega, orphan nahi bachega. Guest JS spawn/setsid
//! kar hi nahi sakta (node --permission); setsid-escape sirf trusted
//! layer ka kinara hai, wahan return bandha hai par escapee ko group
//! kill nahi maar sakta (seam REPORT me).
//!
//! Aage ka asar / seema:
//! - RAM: fetch parat ~MiB ki hai, Node process ~50MiB RSS leta hai
//!   (naapa gaya, REPORT me). Pipeline sequential hai, body parse ke
//!   baad chhod diya jata hai; parallel page = parallel Node, isliye
//!   concurrency caller ko bandhni hogi.
//! - document.cookie bridge NAHI hai: cookie sirf jar me rehti hai,
//!   JS ko dikhti hi nahi (HttpOnly se bhi sakht). document.cookie
//!   padhne wala page undefined payega — seema saaf hai.
//! - External script fetch nahi hota (page.rs), isliye subresource
//!   SSRF/cookie-leak surface khulta hi nahi.
//! Fix7 Team3 status sach (fix8 me merged crate me port + sakht):
//! `JsOutcome.status` asal haalat bolta hai — `ok` sirf saaf
//! completion (ordinary script/timer galti error-list me, stage ok),
//! `timeout` guest budget khatam, `hang` timer callback/snapshot
//! apni vm-timeout se kata (dom phir bhi milta hai), `killed`
//! supervisor/signal process-kill, `error` log-cap jaisi kap,
//! `denied`/`memory` alag. Rust khud group-kill kare to Err ka label
//! `js-*-killed` hai. Teesri parat yahan hai: supervisor galti se
//! hang/cap par `ok` bol de to `parse_outcome` saboot
//! (callbackTimeouts/callbackErrors/scriptErrors/snapshotError/
//! logCapHits) dekh kar label theek karta hai, raw_json ka top-level
//! status/error span bhi theek hota hai; anjaan status fail-closed
//! Err hai. Supervisor exit ke baad leftover descendant mara ho to
//! `leftover_killed=true` saaf milta hai, sahi JSON ka `ok`
//! overblock nahi hota.
//!
//! Fix8 (fix7 fresh verifier FAIL): `ok` sirf tab jab supervisor
//! process saaf exit + ek hi sachha JSON (duplicate key kahin bhi =
//! Err) + counter sakht non-negative integer. Ok ke baad
//! SIGKILL/exit-nonzero, ok+kill/cap error field, claimed exit
//! galat, counter type-confusion, callbackErrors dict-roop, dom
//! gayab — sab downgrade (killed/error), dom bacha kar. Khaali
//! hangReason/snapshotError saboot nahi. Jhootha ok aage chal kar
//! pure agent ko gumrah karega, isliye har shak fail-closed hai.
//!
//! Fix9 (fix8 team2 fresh verifier FAIL): saboot-roop normalize
//! hota hai — evidence string trim/lowercase/separator-normalize
//! karke exact token match, dict me khaali `error` par `message`,
//! khaali entry saboot nahi (overblock band). Supervisor stderr
//! OOM jaanch case-insensitive shabd-set (`out of memory`,
//! `allocation failed`, akela shabd `oom`, hyphen roop) hai aur
//! 8KiB rakhe-buf se aage rolling scan se khojti hai. Counter
//! `-0` ka maan 0 hai (supervisor se ek niyam). Normalize sirf
//! downgrade disha me hai; guest khud `ok` nahi bana sakta.
//! Fix11 Team2 evidence jad: async callback/unhandled rejection
//! runner me record hota hai; yahan dom/top structural saboot har
//! roop me (workerErrors/singular/errorList/failures/nested
//! settled/activeTimers/timer/listener/weird/nested) ek scan se
//! pakda jata hai, page content (title/attrs/text/logs/result)
//! saboot nahi banta. Token marker aakaar se (chhota marker-roop)
//! aur OOM shabd-set chauda hai, fold supervisor ke barabar
//! koshish hai. Guest forge nahi kar sakta: sirf downgrade hai.
//! Supervisor na mile / netns na mile / output kharab = JS stage
//! fail-closed, fetch ka natija phir bhi milta hai (aadha sach
//! chhupa nahi, js stage ka status alag saaf hai).

use std::io::{Read, Write};
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use crate::fetch::{FetchClient, Request};
use crate::net::error::NetResult;
use crate::page::{json_escape, parse_html, PageStats, MAX_HTML_BYTES};

pub const MAX_JS_OUTPUT_BYTES: usize = 300_000;
pub const MAX_JS_PAYLOAD_BYTES: usize = 900_000;
/// Supervisor ke apne stderr ki kul seema (rakha sirf 8KiB jata hai).
/// Asal supervisor stderr khaali/chhota hota hai (node ka stderr wo
/// khud drain karta hai); isse bada = toota hua trusted layer, cap
/// par group kill karke jaldi Err, poora deadline CPU flood nahi.
pub const MAX_JS_STDERR_BYTES: usize = 1_048_576;
/// Supervisor exit ke baad pipe EOF ka intezaar. Drain saath-saath
/// hota hai, isliye exit par pipe me bacha data <=64KiB hota hai aur
/// EOF turant aata hai; grace sirf leftover-descendant kinare ke liye
/// hai, uske baad group kill karke bandha return.
const DRAIN_GRACE_AFTER_EXIT: Duration = Duration::from_millis(1_000);
/// Group SIGKILL ke baad supervisor reap ka intezaar. SIGKILL par
/// process turant marta hai; grace sirf scheduling/D-state ke liye.
const KILL_REAP_GRACE: Duration = Duration::from_millis(1_000);
/// Group SIGKILL ke baad pipe EOF ka intezaar (escapee pipe pakde ho
/// to iske baad bhi return bandha hai, join kabhi unbounded nahi).
const KILL_DRAIN_GRACE: Duration = Duration::from_millis(500);

#[derive(Clone)]
pub struct JsConfig {
    /// supervisor.py ka path. None = env HOSTNAVIK_JS_SUPERVISOR,
    /// phir crate ke js/ folder, phir ./js/ (cwd). Na mile to
    /// fail-closed (JS chalega hi nahi).
    pub supervisor_path: Option<PathBuf>,
    pub python_bin: String,
    /// Guest script + timer kul budget.
    pub timeout: Duration,
    /// Snapshot ek koshish ka budget (do koshish tak).
    pub snapshot_timeout: Duration,
    pub heap_mb: u32,
    pub rss_mb: u32,
    /// Default false: netns na mile to JS band (fail-closed). Sirf
    /// jaan-bujh kar test me on karna.
    pub allow_no_netns: bool,
}

impl Default for JsConfig {
    fn default() -> Self {
        Self {
            supervisor_path: None,
            python_bin: "/usr/bin/python3".to_string(),
            timeout: Duration::from_millis(2000),
            snapshot_timeout: Duration::from_millis(1500),
            heap_mb: 64,
            rss_mb: 256,
            allow_no_netns: false,
        }
    }
}

impl JsConfig {
    fn resolve_supervisor(&self) -> Result<PathBuf, String> {
        let candidates: Vec<PathBuf> = if let Some(p) = &self.supervisor_path {
            vec![p.clone()]
        } else if let Ok(p) = std::env::var("HOSTNAVIK_JS_SUPERVISOR") {
            vec![PathBuf::from(p)]
        } else {
            vec![
                PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("js/supervisor.py"),
                PathBuf::from("js/supervisor.py"),
            ]
        };
        for cand in &candidates {
            if cand.is_file() {
                let runner = cand.with_file_name("runner.js");
                if runner.is_file() {
                    return Ok(cand.clone());
                }
                return Err(
                    "supervisor mila par runner.js nahi (path chhapa nahi)".to_string(),
                );
            }
        }
        Err("JS supervisor nahi mila (fail-closed, path chhapa nahi)".to_string())
    }
}

#[derive(Clone)]
pub struct JsOutcome {
    /// ok / timeout / hang / killed / error / denied / memory —
    /// asal haalat (fix7): hang/cap/kill kabhi ok nahi bolta.
    pub status: String,
    pub error: Option<String>,
    /// DOM snapshot ka raw JSON (None = snapshot nahi bana;
    /// snapshot_error me wajah saaf hai).
    pub dom_json: Option<String>,
    pub snapshot_error: Option<String>,
    pub snapshot_attempts: Option<u64>,
    pub logs: Vec<String>,
    pub script_errors_json: Option<String>,
    /// Timer callback host-level galtiyon ka raw JSON (hang saboot).
    pub callback_errors_json: Option<String>,
    /// Supervisor exit ke baad pipe pakadne wala leftover descendant
    /// group-kill se mara gaya (sahi JSON phir bhi Ok, par kill
    /// chhupa nahi).
    pub leftover_killed: bool,
    pub scripts_run: Option<u64>,
    pub seed_json: Option<String>,
    pub elapsed_ms: Option<u64>,
    pub peak_rss_mb: Option<u64>,
    pub netns: Option<bool>,
    pub output_bytes: usize,
    /// Supervisor ka poora JSON jawab (cap ke andar).
    pub raw_json: String,
}

#[derive(Clone)]
pub enum JsStage {
    Ran { outcome: Box<JsOutcome>, stats: PageStats, title: String },
    Skipped { reason: String },
    Failed { error: String, stats: Option<PageStats> },
}

#[derive(Clone)]
pub struct PipelineOutcome {
    pub status: u16,
    pub final_url: String,
    pub content_type: Option<String>,
    pub body_bytes: usize,
    pub wire_bytes: usize,
    pub cookies_stored: usize,
    pub cookies_refused: usize,
    pub js: JsStage,
}

/// Outcome ke har chhapne wale surface par ek hi URL-secret scrub
/// (fix11): koi field chhoota to wahi bypass banta hai (dom ke
/// andar ke error array, callbackErrors, snapshotError pehle
/// chhoote the). Naya field jude to yahan jodna lazmi hai.
fn scrub_outcome(outcome: &mut JsOutcome, final_url: &str) {
    let scrub = |s: &str| crate::redact::scrub_url_secrets(s, final_url);
    for log in &mut outcome.logs {
        *log = scrub(log);
    }
    if let Some(e) = &mut outcome.error {
        *e = scrub(e);
    }
    if let Some(v) = &mut outcome.dom_json {
        *v = scrub(v);
    }
    if let Some(v) = &mut outcome.snapshot_error {
        *v = scrub(v);
    }
    if let Some(v) = &mut outcome.script_errors_json {
        *v = scrub(v);
    }
    if let Some(v) = &mut outcome.callback_errors_json {
        *v = scrub(v);
    }
    if let Some(v) = &mut outcome.seed_json {
        *v = scrub(v);
    }
    outcome.raw_json = scrub(&outcome.raw_json);
}

/// Ek pipeline: fetch (ek raasta, ek jar) -> gate -> parse -> JS ->
/// snapshot. Fetch fail ho to Err (JS chalta hi nahi). JS fail ho to
/// fetch natija + JsStage::Failed/Skipped saaf milta hai.
pub fn fetch_and_run_js(
    client: &FetchClient,
    url: &str,
    req: Request,
    js: &JsConfig,
) -> NetResult<PipelineOutcome> {
    let resp = client.fetch(url, req)?;
    let content_type = resp.header("content-type").map(|s| s.to_string());
    let mut out = PipelineOutcome {
        status: resp.status,
        final_url: resp.final_url.clone(),
        content_type: content_type.clone(),
        body_bytes: resp.body.len(),
        wire_bytes: resp.wire_bytes,
        cookies_stored: resp.cookies_stored,
        cookies_refused: resp.cookies_refused,
        js: JsStage::Skipped { reason: "not-run".to_string() },
    };
    // Gate: status, content-type, charset, size — koi bhi na mile to
    // JS band, wajah saaf. Error page ka script chalana staging me
    // band hai (2xx hi).
    if !(200..=299).contains(&resp.status) {
        out.js = JsStage::Skipped { reason: format!("status-{}", resp.status) };
        return Ok(out);
    }
    let ct = content_type.clone().unwrap_or_default();
    let mut parts = ct.split(';');
    let mime = parts.next().unwrap_or("").trim().to_ascii_lowercase();
    if mime != "text/html" && mime != "application/xhtml+xml" {
        out.js = JsStage::Skipped { reason: "content-type-unsupported".to_string() }; // server header value reason me nahi (fix8)
        return Ok(out);
    }
    for param in parts {
        let param = param.trim().to_ascii_lowercase();
        if let Some(charset) = param.strip_prefix("charset=") {
            let charset = charset.trim_matches('"');
            if charset != "utf-8" && charset != "us-ascii" && charset != "ascii" {
                out.js = JsStage::Skipped { reason: "charset-unsupported".to_string() }; // server header value reason me nahi (fix8)
                return Ok(out);
            }
        }
    }
    if resp.body.len() > MAX_HTML_BYTES {
        out.js = JsStage::Skipped { reason: "body-too-large-for-js".to_string() };
        return Ok(out);
    }
    let html = match std::str::from_utf8(&resp.body) {
        Ok(s) => s,
        Err(_) => {
            out.js = JsStage::Skipped { reason: "invalid-utf8".to_string() };
            return Ok(out);
        }
    };
    let page = parse_html(html);
    // Body yahin chhod do: aage sirf seed+script jeete hain (RAM seema).
    drop(resp);
    let mut payload = String::from("{\"scripts\":[");
    for (i, s) in page.scripts.iter().enumerate() {
        if i > 0 {
            payload.push(',');
        }
        payload.push_str(&json_escape(s));
    }
    payload.push_str("],\"seed\":");
    payload.push_str(&page.seed_json);
    payload.push_str(",\"url\":");
    payload.push_str(&json_escape(&out.final_url));
    payload.push('}');
    if payload.len() > MAX_JS_PAYLOAD_BYTES {
        out.js = JsStage::Failed {
            error: format!("js-payload-too-large: {} byte", payload.len()),
            stats: Some(page.stats),
        };
        return Ok(out);
    }
    match run_supervisor(js, &payload) {
        Ok(mut outcome) => {
            // Fix9 jad, fix11 poora: har chhapne wala surface ek hi
            // scrub khaata hai — logs, error, scriptErrors,
            // callbackErrors, snapshotError, seed, raw_json aur
            // dom snapshot poora (uske andar timer/listener error
            // array mixed-type/array-of-objects/object-field/
            // nested/ajnabi-naam kis bhi roop me ho, roop-jaanch
            // nahi isliye shape-bypass nahi). Title bhi: script
            // title me token bhar de to woh bhi echo hai; aam shabd
            // wala title scrub ke aam-shabd niyam se barkarar rehta
            // hai. JS ke andar location.href poora rehta hai
            // (bartav nahi badla), sirf bahar chhapne wala roop
            // band hai, origin barkarar.
            scrub_outcome(&mut outcome, &out.final_url);
            let title = crate::redact::scrub_url_secrets(&page.title, &out.final_url);
            out.js = JsStage::Ran {
                outcome: Box::new(outcome),
                stats: page.stats,
                title,
            };
        }
        Err(e) => {
            // Failed error bhi log-raasta hai (supervisor output ka
            // ajnabi status jaisa hissa usme aa sakta hai).
            let error = crate::redact::scrub_url_secrets(&e, &out.final_url);
            out.js = JsStage::Failed { error, stats: Some(page.stats) };
        }
    }
    Ok(out)
}

/// Supervisor subprocess: env scrub, apna process group, teeno pipe
/// nonblocking ek loop me, output/stderr cap par jaldi group kill,
/// hard deadline par group kill. Har raaste par return bandha hai
/// (deadline + reap/drain grace); koi unbounded join/wait nahi.
/// Kharab output = Err (fail-closed).
pub fn run_supervisor(cfg: &JsConfig, payload: &str) -> Result<JsOutcome, String> {
    #[cfg(unix)]
    {
        run_supervisor_unix(cfg, payload)
    }
    #[cfg(not(unix))]
    {
        // Supervisor raasta (unshare/netns/process-group) unix ka hai;
        // gair-unix par JS stage fail-closed, fetch natija phir bhi
        // milta hai. Chup-chaap aadhi bandish se chalana galat hoga.
        let _ = (cfg, payload);
        Err("js-supervisor-sirf-unix (fail-closed)".to_string())
    }
}

#[cfg(unix)]
#[derive(Clone, Copy, PartialEq)]
enum KillReason {
    /// Hard deadline cross: Err.
    Deadline,
    /// Stdout cap cross: Err, deadline ka intezaar nahi.
    OutputCap,
    /// Stderr cap cross: Err, deadline ka intezaar nahi.
    StderrCap,
    /// Supervisor exit ho gaya par leftover descendant pipe pakde hai:
    /// group saaf karo, output phir bhi jaancho (sahi JSON = Ok).
    PipeHeldLeftover,
}

#[cfg(unix)]
fn run_supervisor_unix(cfg: &JsConfig, payload: &str) -> Result<JsOutcome, String> {
    use std::os::unix::io::AsRawFd;
    use std::os::unix::process::CommandExt;

    let supervisor = cfg.resolve_supervisor()?;
    let timeout_ms = cfg.timeout.as_millis().clamp(50, 30_000) as u64;
    let snapshot_ms = cfg.snapshot_timeout.as_millis().clamp(100, 5_000) as u64;
    let mut cmd = Command::new(&cfg.python_bin);
    cmd.arg(&supervisor)
        .arg("--timeout-ms")
        .arg(timeout_ms.to_string())
        .arg("--snapshot-timeout-ms")
        .arg(snapshot_ms.to_string())
        .arg("--heap-mb")
        .arg(cfg.heap_mb.clamp(8, 1024).to_string())
        .arg("--rss-mb")
        .arg(cfg.rss_mb.clamp(32, 4096).to_string())
        // Rust supervisor ko apne process group me chalata hai aur
        // supervisor ko kehta hai node ko bhi usi group me rakhe
        // (alag session nahi), taaki deadline par ek group-kill
        // supervisor + node + pipe pakadne wale descendant sab ko
        // mare, orphan na bache.
        .arg("--in-own-process-group")
        .env_clear()
        .env("PATH", "/usr/bin:/bin")
        .current_dir(std::env::temp_dir())
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .process_group(0);
    if cfg.allow_no_netns {
        cmd.arg("--allow-no-netns");
    }
    // Linux: caller (ye process/thread) mare to supervisor ko SIGTERM
    // mile; supervisor ka handler node ko maar kar niklega. Bina iske
    // caller crash par supervisor+node apni deadline tak orphan rehte
    // (RAM/concurrency slot ghira rehta). pre_exec me sirf
    // async-signal-safe syscall hain, allocation nahi.
    #[cfg(any(target_os = "linux", target_os = "android"))]
    {
        let parent_pid = std::process::id() as i32;
        unsafe {
            cmd.pre_exec(move || {
                // PR_SET_PDEATHSIG = 1, SIGTERM = 15.
                if prctl(1, 15, 0, 0, 0) != 0 {
                    return Err(std::io::Error::last_os_error());
                }
                // Parent prctl se pehle hi mar gaya ho to ppid badal
                // chuka hoga; tab khud band ho jao, orphan mat bano.
                if getppid() != parent_pid {
                    kill(getpid(), 15);
                    _exit(127);
                }
                Ok(())
            });
        }
    }
    let mut child: Child = cmd
        .spawn()
        .map_err(|e| format!("supervisor spawn fail (fail-closed): {e}"))?;
    let pgid = child.id();
    let mut stdin = Some(child.stdin.take().unwrap());
    let mut stdout = child.stdout.take().unwrap();
    let mut stderr = child.stderr.take().unwrap();
    // Teeno pipe nonblocking: ek hi loop likhta/padhta/wait karta hai,
    // isliye na drain thread hai, na unbounded join. Pipe pakadne
    // wala descendant ho tab bhi loop apni ghadi se bandha hai.
    for fd in [stdin.as_ref().unwrap().as_raw_fd(), stdout.as_raw_fd(), stderr.as_raw_fd()] {
        if let Err(e) = set_nonblocking(fd) {
            kill_group(pgid);
            reap_bounded(&mut child, KILL_REAP_GRACE);
            return Err(format!("js-pipe-nonblocking-fail (fail-closed): {e}"));
        }
    }
    let payload_bytes = payload.as_bytes();
    let mut written = 0usize;
    let mut stdin_open = true;
    let mut out_buf: Vec<u8> = Vec::new();
    let mut out_total = 0usize;
    let mut out_eof = false;
    let mut err_buf: Vec<u8> = Vec::new();
    let mut err_total = 0usize;
    // Fix9: stderr OOM rolling scan — rakha-buf 8KiB hai, par khoj
    // poori stream par hai, cap ke paar wala phrase bhi saboot hai.
    let mut err_scanner = OomScanner::new();
    let mut err_eof = false;
    // Hard deadline: guest + seed + snapshot 2 koshish + supervisor
    // grace + Rust grace. Isse aage supervisor atka hai, group kill.
    let deadline = Instant::now()
        + Duration::from_millis(timeout_ms + 2 * snapshot_ms + 6_000);
    let mut exit_status = None;
    let mut exit_at: Option<Instant> = None;
    let mut kill_reason: Option<KillReason> = None;
    let mut kill_at: Option<Instant> = None;
    let mut out_chunk = [0u8; 16384];
    let mut err_chunk = [0u8; 4096];
    loop {
        let mut progress = false;
        if stdin_open {
            if written >= payload_bytes.len() {
                // stdin drop = supervisor ko EOF.
                stdin_open = false;
                stdin = None;
            } else {
                let end = (written + 16384).min(payload_bytes.len());
                match stdin.as_mut().unwrap().write(&payload_bytes[written..end]) {
                    Ok(0) => {
                        stdin_open = false;
                        stdin = None;
                    }
                    Ok(n) => {
                        written += n;
                        progress = true;
                        if written >= payload_bytes.len() {
                            stdin_open = false;
                            stdin = None;
                        }
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {}
                    Err(_) => {
                        // EPIPE aadi: supervisor gaya/band, likhna band.
                        stdin_open = false;
                        stdin = None;
                    }
                }
            }
        }
        if !out_eof {
            match stdout.read(&mut out_chunk) {
                Ok(0) => {
                    out_eof = true;
                    progress = true;
                }
                Ok(n) => {
                    progress = true;
                    out_total += n;
                    if out_buf.len() <= MAX_JS_OUTPUT_BYTES {
                        let room = MAX_JS_OUTPUT_BYTES + 1
                            - out_buf.len().min(MAX_JS_OUTPUT_BYTES + 1);
                        out_buf.extend_from_slice(&out_chunk[..n.min(room)]);
                    }
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {}
                Err(_) => {
                    out_eof = true;
                    progress = true;
                }
            }
        }
        if !err_eof {
            match stderr.read(&mut err_chunk) {
                Ok(0) => {
                    err_eof = true;
                    progress = true;
                }
                Ok(n) => {
                    progress = true;
                    err_total += n;
                    err_scanner.feed(&err_chunk[..n]);
                    if err_buf.len() < 8192 {
                        err_buf.extend_from_slice(&err_chunk[..n.min(8192 - err_buf.len())]);
                    }
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {}
                Err(_) => {
                    err_eof = true;
                    progress = true;
                }
            }
        }
        if exit_status.is_none() {
            match child.try_wait() {
                Ok(Some(status)) => {
                    exit_status = Some(status);
                    exit_at = Some(Instant::now());
                    progress = true;
                }
                Ok(None) => {}
                Err(e) => {
                    kill_group(pgid);
                    return Err(format!("supervisor wait fail: {e}"));
                }
            }
        }
        let now = Instant::now();
        // Cap cross = pakka kharab output (asal supervisor cap isse
        // chhota hai), jaldi group kill; flood par deadline tak CPU
        // nahi jalega, benign cap-ke-andar output katega nahi.
        if kill_reason.is_none() && out_total > MAX_JS_OUTPUT_BYTES {
            kill_group(pgid);
            kill_reason = Some(KillReason::OutputCap);
            kill_at = Some(now);
            stdin_open = false;
            stdin = None;
        } else if kill_reason.is_none() && err_total > MAX_JS_STDERR_BYTES {
            kill_group(pgid);
            kill_reason = Some(KillReason::StderrCap);
            kill_at = Some(now);
            stdin_open = false;
            stdin = None;
        }
        match kill_reason {
            Some(KillReason::Deadline)
            | Some(KillReason::OutputCap)
            | Some(KillReason::StderrCap) => {
                let killed_at = kill_at.unwrap();
                // Sab band ho gaya to turant niklo; warna reap+drain
                // grace ke baad bhi return (escapee/D-state seam).
                if exit_status.is_some() && out_eof && err_eof {
                    break;
                }
                if exit_status.is_some() && now >= killed_at + KILL_DRAIN_GRACE {
                    break;
                }
                if now >= killed_at + KILL_REAP_GRACE + KILL_DRAIN_GRACE {
                    break;
                }
            }
            Some(KillReason::PipeHeldLeftover) => {
                if out_eof && err_eof {
                    break;
                }
                if now >= kill_at.unwrap() + KILL_DRAIN_GRACE {
                    break;
                }
            }
            None => {
                if exit_status.is_some() {
                    if out_eof && err_eof {
                        break;
                    }
                    // Supervisor gaya par pipe EOF nahi: leftover
                    // descendant pipe pakde hai. Grace ke baad group
                    // saaf karo — deadline ka intezaar bhi nahi, aur
                    // uske baad unbounded join bhi nahi.
                    if now >= exit_at.unwrap() + DRAIN_GRACE_AFTER_EXIT {
                        kill_group(pgid);
                        kill_reason = Some(KillReason::PipeHeldLeftover);
                        kill_at = Some(now);
                        stdin_open = false;
                        stdin = None;
                    }
                } else if now >= deadline {
                    kill_group(pgid);
                    kill_reason = Some(KillReason::Deadline);
                    kill_at = Some(now);
                    stdin_open = false;
                    stdin = None;
                }
            }
        }
        if !progress {
            std::thread::sleep(Duration::from_millis(2));
        }
    }
    drop(stdin);
    drop(stdout);
    drop(stderr);
    match kill_reason {
        Some(KillReason::Deadline) => {
            return Err("js-hard-deadline-killed: supervisor group kill kiya gaya".to_string());
        }
        Some(KillReason::OutputCap) => {
            return Err(format!("js-output-cap-killed: {out_total} byte"));
        }
        Some(KillReason::StderrCap) => {
            return Err(format!("js-stderr-cap-killed: {err_total} byte"));
        }
        Some(KillReason::PipeHeldLeftover) | None => {}
    }
    if out_total > MAX_JS_OUTPUT_BYTES {
        return Err(format!("js-output-cap: {out_total} byte"));
    }
    if err_total > MAX_JS_STDERR_BYTES {
        return Err(format!("js-stderr-cap: {err_total} byte"));
    }
    let text = String::from_utf8(out_buf)
        .map_err(|_| "js-output-invalid-utf8 (fail-closed)".to_string())?;
    let text = text.trim();
    if text.is_empty() {
        // Supervisor stderr verbatim nahi (fix8): usme path/page
        // string ho sakti hai — sirf exit code + byte ginti.
        return Err(format!(
            "js-output-khaali (exit {:?}, stderr {} byte, chhapa nahi)",
            exit_status.and_then(|s| s.code()),
            err_buf.len()
        ));
    }
    // Process sach JSON se upar hai (fix8): supervisor ok chhaap kar
    // signal/exit-nonzero mare to outcome ok nahi bachega.
    use std::os::unix::process::ExitStatusExt;
    let proc_exit = match exit_status {
        Some(s) => match s.signal() {
            Some(n) => ProcExit::Signal(n),
            None => match s.code() {
                Some(0) => ProcExit::Clean,
                Some(c) => ProcExit::Code(c),
                None => ProcExit::Unknown,
            },
        },
        None => ProcExit::Unknown,
    };
    let proc_stderr = String::from_utf8_lossy(&err_buf).into_owned();
    let stderr_oom = err_scanner.finish() || is_oom_text(&proc_stderr);
    let mut outcome = parse_outcome(text, out_total, proc_exit, stderr_oom)?;
    if kill_reason == Some(KillReason::PipeHeldLeftover) {
        outcome.leftover_killed = true;
    }
    // Seedha run_supervisor caller bhi surakshit rahe (fix11):
    // payload ke top-level `url` se wahi scrub yahin lag jata hai;
    // pipeline dobara lagaye to bhi natija wahi (idempotent).
    // Payload me url na ho to scrub ka aadhaar hi nahi — pipeline
    // raasta final_url se hamesha lagata hai.
    if let Some(fields) = top_fields(payload) {
        if let Some(url) = field_string(&fields, "url") {
            scrub_outcome(&mut outcome, &url);
        }
    }
    Ok(outcome)
}

/// Poora process group SIGKILL. pgid supervisor ka pid hai
/// (process_group(0)); pid 1/init ko kabhi nahi, galat pgid par
/// ESRCH chup-chaap (group pehle hi gaya).
#[cfg(unix)]
fn kill_group(pgid: u32) {
    if pgid > 1 && pgid <= i32::MAX as u32 {
        unsafe {
            kill(-(pgid as i32), 9); // SIGKILL: ignore/trap nahi hota
        }
    }
}

/// Bandha reap: grace ke andar try_wait poll, uske baad return
/// (zombie/D-state seam; process SIGKILL kha chuka hai, jeeta
/// orphan nahi hai).
#[cfg(unix)]
fn reap_bounded(child: &mut Child, grace: Duration) {
    let started = Instant::now();
    loop {
        match child.try_wait() {
            Ok(Some(_)) | Err(_) => return,
            Ok(None) => {
                if started.elapsed() >= grace {
                    return;
                }
                std::thread::sleep(Duration::from_millis(2));
            }
        }
    }
}

#[cfg(unix)]
fn set_nonblocking(fd: i32) -> std::io::Result<()> {
    const F_GETFL: i32 = 3;
    const F_SETFL: i32 = 4;
    #[cfg(any(target_os = "linux", target_os = "android"))]
    const O_NONBLOCK: i32 = 0o4000;
    #[cfg(any(
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "netbsd",
        target_os = "openbsd"
    ))]
    const O_NONBLOCK: i32 = 0x0004;
    #[cfg(not(any(
        target_os = "linux",
        target_os = "android",
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "netbsd",
        target_os = "openbsd"
    )))]
    const O_NONBLOCK: i32 = 0o4000;
    unsafe {
        let flags = fcntl(fd, F_GETFL);
        if flags < 0 {
            return Err(std::io::Error::last_os_error());
        }
        if fcntl(fd, F_SETFL, flags | O_NONBLOCK) < 0 {
            return Err(std::io::Error::last_os_error());
        }
    }
    Ok(())
}

// libc dependency bina seedha syscall wrapper: std pehle se libc se
// link hai (unix). Sirf yahi chaar function, sab jagah guard ke saath.
// prctl/getppid/getpid/_exit sirf pre_exec (fork ke baad, exec se
// pehle) me chalte hain — async-signal-safe, allocation nahi.
#[cfg(unix)]
extern "C" {
    fn kill(pid: i32, sig: i32) -> i32;
    fn fcntl(fd: i32, cmd: i32, ...) -> i32;
    #[cfg(any(target_os = "linux", target_os = "android"))]
    fn prctl(option: i32, arg2: usize, arg3: usize, arg4: usize, arg5: usize) -> i32;
    #[cfg(any(target_os = "linux", target_os = "android"))]
    fn getppid() -> i32;
    #[cfg(any(target_os = "linux", target_os = "android"))]
    fn getpid() -> i32;
    #[cfg(any(target_os = "linux", target_os = "android"))]
    fn _exit(status: i32) -> !;
}

// --- Chhota JSON top-level scanner (serde nahi). Input cap ke andar
// hai; string/escape gin kar value span nikaalta hai, poora document
// balanced hona chahiye warna fail-closed. DOM nesting gehri ho
// sakti hai, isliye recursion nahi, gin-ti wala scan hai. ---

fn scan_value(s: &str, start: usize) -> Option<usize> {
    let b = s.as_bytes();
    let mut i = start;
    while i < b.len() && b[i].is_ascii_whitespace() {
        i += 1;
    }
    if i >= b.len() {
        return None;
    }
    match b[i] {
        b'"' => scan_string(s, i),
        b'{' | b'[' => {
            let mut depth = 0usize;
            while i < b.len() {
                match b[i] {
                    b'"' => {
                        i = scan_string(s, i)?;
                        continue;
                    }
                    b'{' | b'[' => depth += 1,
                    b'}' | b']' => {
                        depth -= 1;
                        if depth == 0 {
                            return Some(i + 1);
                        }
                    }
                    _ => {}
                }
                i += 1;
            }
            None
        }
        _ => {
            let begin = i;
            while i < b.len() && !matches!(b[i], b',' | b'}' | b']') {
                i += 1;
            }
            if i == begin {
                None
            } else {
                Some(i)
            }
        }
    }
}

fn scan_string(s: &str, start: usize) -> Option<usize> {
    let b = s.as_bytes();
    let mut i = start + 1;
    while i < b.len() {
        match b[i] {
            b'\\' => i += 2,
            b'"' => return Some(i + 1),
            _ => i += 1,
        }
    }
    None
}

fn unescape_json_string(raw: &str) -> Option<String> {
    let inner = raw.strip_prefix('"')?.strip_suffix('"')?;
    let mut out = String::new();
    let mut chars = inner.chars();
    while let Some(c) = chars.next() {
        if c != '\\' {
            out.push(c);
            continue;
        }
        match chars.next()? {
            '"' => out.push('"'),
            '\\' => out.push('\\'),
            '/' => out.push('/'),
            'b' => out.push('\u{0008}'),
            'f' => out.push('\u{000c}'),
            'n' => out.push('\n'),
            'r' => out.push('\r'),
            't' => out.push('\t'),
            'u' => {
                let hex: String = chars.by_ref().take(4).collect();
                let mut code = u32::from_str_radix(&hex, 16).ok()?;
                if (0xd800..0xdc00).contains(&code) {
                    // Surrogate pair ki koshish; na mile to replacement.
                    let save: String = chars.by_ref().take(6).collect();
                    if let Some(low_hex) = save.strip_prefix("\\u") {
                        if let Ok(low) = u32::from_str_radix(low_hex, 16) {
                            if (0xdc00..0xe000).contains(&low) {
                                code = 0x10000 + ((code - 0xd800) << 10) + (low - 0xdc00);
                            } else {
                                out.push('\u{fffd}');
                                continue;
                            }
                        } else {
                            out.push('\u{fffd}');
                            continue;
                        }
                    } else {
                        out.push('\u{fffd}');
                        out.push_str(&save);
                        continue;
                    }
                }
                out.push(char::from_u32(code).unwrap_or('\u{fffd}'));
            }
            _ => return None,
        }
    }
    Some(out)
}

type TopField = (String, String, usize, usize);

/// Top-level object ke field: naam, raw value, aur value ka span.
/// Span raw correction ke liye hai — nested dom ka "status" kabhi
/// nahi chhoota, sirf top-level wala badalta hai (fix8, verifier R06).
/// Input pehle `validate_strict_json` se guzra hota hai.
fn top_fields(s: &str) -> Option<Vec<TopField>> {
    let b = s.as_bytes();
    let mut i = 0;
    while i < b.len() && b[i].is_ascii_whitespace() {
        i += 1;
    }
    if i >= b.len() || b[i] != b'{' {
        return None;
    }
    // Poora document ek hi value hona chahiye, peeche kachra nahi.
    let doc_end = scan_value(s, i)?;
    if !s[doc_end..].trim().is_empty() {
        return None;
    }
    i += 1;
    let mut fields = Vec::new();
    loop {
        while i < b.len() && b[i].is_ascii_whitespace() {
            i += 1;
        }
        if i < b.len() && b[i] == b'}' {
            return Some(fields);
        }
        if i >= b.len() || b[i] != b'"' {
            return None;
        }
        let key_end = scan_string(s, i)?;
        let key = unescape_json_string(&s[i..key_end])?;
        i = key_end;
        while i < b.len() && b[i].is_ascii_whitespace() {
            i += 1;
        }
        if i >= b.len() || b[i] != b':' {
            return None;
        }
        i += 1;
        while i < b.len() && b[i].is_ascii_whitespace() {
            i += 1;
        }
        let val_start = i;
        let val_end = scan_value(s, i)?;
        fields.push((
            key,
            s[val_start..val_end].trim().to_string(),
            val_start,
            val_end,
        ));
        i = val_end;
        while i < b.len() && b[i].is_ascii_whitespace() {
            i += 1;
        }
        if i < b.len() && b[i] == b',' {
            i += 1;
        }
    }
}

/// Sakht JSON jaanch (fix8): ek hi sachha document — duplicate key
/// kahin bhi (top ya nested, escape-roop samet), trailing comma,
/// galat number/string escape, peeche kachra: sab fail-closed Err.
/// Iterative hai (gehra dom recursion se stack nahi khaayega);
/// depth cap output cap se bandha hai.
fn validate_strict_json(s: &str) -> Result<(), String> {
    fn kharab() -> String {
        "js-output-json-kharab (fail-closed)".to_string()
    }
    enum Frame {
        Obj(std::collections::HashSet<String>),
        Arr,
    }
    #[derive(PartialEq)]
    enum State {
        Value,
        Key,
        AfterValue,
    }
    let b = s.as_bytes();
    let mut i = 0usize;
    let mut stack: Vec<Frame> = Vec::new();
    let mut state = State::Value;
    let skip_ws = |mut i: usize| {
        while i < b.len() && b[i].is_ascii_whitespace() {
            i += 1;
        }
        i
    };
    loop {
        match state {
            State::Value => {
                i = skip_ws(i);
                if i >= b.len() || stack.len() > 200_000 {
                    return Err(kharab());
                }
                match b[i] {
                    b'{' => {
                        i += 1;
                        let j = skip_ws(i);
                        if j < b.len() && b[j] == b'}' {
                            i = j + 1;
                            state = State::AfterValue;
                        } else {
                            stack.push(Frame::Obj(Default::default()));
                            state = State::Key;
                        }
                    }
                    b'[' => {
                        i += 1;
                        let j = skip_ws(i);
                        if j < b.len() && b[j] == b']' {
                            i = j + 1;
                            state = State::AfterValue;
                        } else {
                            stack.push(Frame::Arr);
                            state = State::Value;
                        }
                    }
                    b'"' => {
                        i = scan_string_strict(s, i).ok_or_else(kharab)?;
                        state = State::AfterValue;
                    }
                    b't' if s[i..].starts_with("true") => {
                        i += 4;
                        state = State::AfterValue;
                    }
                    b'f' if s[i..].starts_with("false") => {
                        i += 5;
                        state = State::AfterValue;
                    }
                    b'n' if s[i..].starts_with("null") => {
                        i += 4;
                        state = State::AfterValue;
                    }
                    b'-' | b'0'..=b'9' => {
                        i = scan_number_strict(s, i).ok_or_else(kharab)?;
                        state = State::AfterValue;
                    }
                    _ => return Err(kharab()),
                }
            }
            State::Key => {
                i = skip_ws(i);
                if i >= b.len() || b[i] != b'"' {
                    return Err(kharab());
                }
                let key_end = scan_string_strict(s, i).ok_or_else(kharab)?;
                let key = unescape_json_string(&s[i..key_end]).ok_or_else(kharab)?;
                match stack.last_mut() {
                    Some(Frame::Obj(keys)) => {
                        if !keys.insert(key) {
                            return Err(
                                "js-output-duplicate-key (fail-closed)".to_string()
                            );
                        }
                    }
                    _ => return Err(kharab()),
                }
                i = skip_ws(key_end);
                if i >= b.len() || b[i] != b':' {
                    return Err(kharab());
                }
                i += 1;
                state = State::Value;
            }
            State::AfterValue => {
                if stack.is_empty() {
                    return if skip_ws(i) == b.len() {
                        Ok(())
                    } else {
                        Err(kharab())
                    };
                }
                i = skip_ws(i);
                if i >= b.len() {
                    return Err(kharab());
                }
                match stack.last() {
                    Some(Frame::Obj(_)) => match b[i] {
                        b',' => {
                            i += 1;
                            state = State::Key;
                        }
                        b'}' => {
                            stack.pop();
                            i += 1;
                        }
                        _ => return Err(kharab()),
                    },
                    Some(Frame::Arr) => match b[i] {
                        b',' => {
                            i += 1;
                            state = State::Value;
                        }
                        b']' => {
                            stack.pop();
                            i += 1;
                        }
                        _ => return Err(kharab()),
                    },
                    None => return Err(kharab()),
                }
            }
        }
    }
}

fn scan_string_strict(s: &str, start: usize) -> Option<usize> {
    let b = s.as_bytes();
    let mut i = start + 1;
    while i < b.len() {
        match b[i] {
            b'"' => return Some(i + 1),
            b'\\' => {
                i += 1;
                if i >= b.len() {
                    return None;
                }
                match b[i] {
                    b'"' | b'\\' | b'/' | b'b' | b'f' | b'n' | b'r' | b't' => i += 1,
                    b'u' => {
                        if i + 4 >= b.len()
                            || !b[i + 1..i + 5].iter().all(|c| c.is_ascii_hexdigit())
                        {
                            return None;
                        }
                        i += 5;
                    }
                    _ => return None,
                }
            }
            0x00..=0x1f => return None,
            _ => i += 1,
        }
    }
    None
}

fn scan_number_strict(s: &str, start: usize) -> Option<usize> {
    let b = s.as_bytes();
    let mut i = start;
    if i < b.len() && b[i] == b'-' {
        i += 1;
    }
    if i >= b.len() {
        return None;
    }
    if b[i] == b'0' {
        i += 1;
    } else if b[i].is_ascii_digit() {
        while i < b.len() && b[i].is_ascii_digit() {
            i += 1;
        }
    } else {
        return None;
    }
    if i < b.len() && b[i] == b'.' {
        i += 1;
        if i >= b.len() || !b[i].is_ascii_digit() {
            return None;
        }
        while i < b.len() && b[i].is_ascii_digit() {
            i += 1;
        }
    }
    if i < b.len() && (b[i] == b'e' || b[i] == b'E') {
        i += 1;
        if i < b.len() && (b[i] == b'+' || b[i] == b'-') {
            i += 1;
        }
        if i >= b.len() || !b[i].is_ascii_digit() {
            return None;
        }
        while i < b.len() && b[i].is_ascii_digit() {
            i += 1;
        }
    }
    Some(i)
}

fn field_raw<'a>(fields: &'a [TopField], name: &str) -> Option<&'a str> {
    fields
        .iter()
        .find(|(k, _, _, _)| k == name)
        .map(|(_, v, _, _)| v.as_str())
}

fn field_string(fields: &[TopField], name: &str) -> Option<String> {
    field_raw(fields, name).and_then(unescape_json_string)
}

/// Fix11 evidence jad (supervisor mirror): unicode fold — fullwidth,
/// math/circled/superscript/small-caps, Armenian/Cyrillic/Greek
/// lookalike, accented, ligature; Cf/format/tag/combining hata kar
/// shabd judta hai. Rust ke paas NFKC nahi hai, isliye haath-table
/// hai; supervisor NFKC se aage ka anjaan roop pakde to asal
/// pipeline me wahi pehle downgrade karta hai (seema REPORT me).
fn is_format_char(c: char) -> bool {
    matches!(c,
        '\u{00ad}' | '\u{061c}' | '\u{180e}' | '\u{feff}'
        | '\u{200b}'..='\u{200f}' | '\u{202a}'..='\u{202e}'
        | '\u{2060}'..='\u{2064}' | '\u{2066}'..='\u{206f}'
        | '\u{fff9}'..='\u{fffb}' | '\u{fe00}'..='\u{fe0f}'
        | '\u{0300}'..='\u{036f}' | '\u{1ab0}'..='\u{1aff}'
        | '\u{1dc0}'..='\u{1dff}' | '\u{20d0}'..='\u{20ff}'
        | '\u{fe20}'..='\u{fe2f}' | '\u{e0001}'
        | '\u{e0020}'..='\u{e007f}' | '\u{e0100}'..='\u{e01ef}')
}

fn fold_char(c: char, out: &mut String) {
    if c.is_ascii() {
        out.push(c);
        return;
    }
    if is_format_char(c) {
        return;
    }
    const PAIRS: &[(&str, &str)] = &[
        ("ᴀʙᴄᴅᴇꜰɢʜɪᴊᴋʟᴍɴᴏᴘꞯʀꜱᴛᴜᴠᴡxʏᴢ", "abcdefghijklmnopqrstuvwxyz"),
        ("ᴬᴮᴰᴱᴳᴴᴵᴶᴷᴸᴹᴺᴼᴾᴿᵀᵁⱽᵂ", "ABDEGHIJKLMNOPRTUVW"),
        ("օմո", "omn"),
        ("аеорсхуАЕОРСХУ", "aeopcxyAEOPCXY"),
        ("мМнвктНВКТ", "mMhbktHBKT"),
        ("οαеΟΑΕ", "oaeOAE"),
        ("μΜρτνκχ", "mMptvkx"),
    ];
    for (from, to) in PAIRS {
        if let Some(pos) = from.chars().position(|x| x == c) {
            if let Some(mapped) = to.chars().nth(pos) {
                out.push(mapped);
                return;
            }
        }
    }
    match c {
        'ﬀ' => out.push_str("ff"),
        'ﬁ' => out.push_str("fi"),
        'ﬂ' => out.push_str("fl"),
        'ﬃ' => out.push_str("ffi"),
        'ﬄ' => out.push_str("ffl"),
        'ß' => out.push_str("ss"),
        'À'..='Å' => out.push('A'),
        'È'..='Ë' => out.push('E'),
        'Ì'..='Ï' => out.push('I'),
        'Ò'..='Ö' | 'Ø' => out.push('O'),
        'Ù'..='Ü' => out.push('U'),
        'Ý' => out.push('Y'),
        'Ñ' => out.push('N'),
        'Ç' => out.push('C'),
        'à'..='å' => out.push('a'),
        'è'..='ë' => out.push('e'),
        'ì'..='ï' => out.push('i'),
        'ò'..='ö' | 'ø' => out.push('o'),
        'ù'..='ü' => out.push('u'),
        'ý' | 'ÿ' => out.push('y'),
        'ñ' => out.push('n'),
        'ç' => out.push('c'),
        '\u{ff01}'..='\u{ff5e}' => {
            if let Some(m) = char::from_u32(c as u32 - 0xff01 + 0x21) {
                out.push(m);
            }
        }
        '\u{24b6}'..='\u{24cf}' => {
            if let Some(m) = char::from_u32(c as u32 - 0x24b6 + b'A' as u32) {
                out.push(m);
            }
        }
        '\u{24d0}'..='\u{24e9}' => {
            if let Some(m) = char::from_u32(c as u32 - 0x24d0 + b'a' as u32) {
                out.push(m);
            }
        }
        '\u{2460}'..='\u{2468}' => {
            if let Some(m) = char::from_u32(c as u32 - 0x2460 + b'1' as u32) {
                out.push(m);
            }
        }
        '\u{24ea}' => out.push('0'),
        _ => {
            // Math alphanumeric block (bold/italic/script/fraktur/
            // double-struck/sans/mono, cap+small, digit set).
            const MATH: &[(u32, u32, u32)] = &[
                (0x1d400, b'A' as u32, 26), (0x1d41a, b'a' as u32, 26),
                (0x1d434, b'A' as u32, 26), (0x1d44e, b'a' as u32, 26),
                (0x1d468, b'A' as u32, 26), (0x1d482, b'a' as u32, 26),
                (0x1d49c, b'A' as u32, 26), (0x1d4b6, b'a' as u32, 26),
                (0x1d4d0, b'A' as u32, 26), (0x1d4ea, b'a' as u32, 26),
                (0x1d504, b'A' as u32, 26), (0x1d51e, b'a' as u32, 26),
                (0x1d538, b'A' as u32, 26), (0x1d552, b'a' as u32, 26),
                (0x1d56c, b'A' as u32, 26), (0x1d586, b'a' as u32, 26),
                (0x1d5a0, b'A' as u32, 26), (0x1d5ba, b'a' as u32, 26),
                (0x1d5d4, b'A' as u32, 26), (0x1d5ee, b'a' as u32, 26),
                (0x1d608, b'A' as u32, 26), (0x1d622, b'a' as u32, 26),
                (0x1d63c, b'A' as u32, 26), (0x1d656, b'a' as u32, 26),
                (0x1d670, b'A' as u32, 26), (0x1d68a, b'a' as u32, 26),
                (0x1d7ce, b'0' as u32, 10), (0x1d7d8, b'0' as u32, 10),
                (0x1d7e2, b'0' as u32, 10), (0x1d7ec, b'0' as u32, 10),
                (0x1d7f6, b'0' as u32, 10),
            ];
            let cp = c as u32;
            let mut mapped = false;
            for &(start, base, len) in MATH {
                if cp >= start && cp < start + len {
                    if let Some(m) = char::from_u32(base + (cp - start)) {
                        out.push(m);
                        mapped = true;
                    }
                    break;
                }
            }
            if !mapped {
                out.push(c);
            }
        }
    }
}

fn fold_text(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        fold_char(c, &mut out);
    }
    out
}

/// Khaali-niyam: whitespace/Cf-only string saboot nahi.
fn is_blank(s: &str) -> bool {
    fold_text(s).trim().is_empty()
}

/// Saboot normalize: fold + camel-seema + lowercase, har non-alnum
/// separator ek space. Shabd-seema pakki: `zoom`/`memoryx` alag hai.
fn norm_words(s: &str) -> String {
    let folded: Vec<char> = fold_text(s).chars().collect();
    let mut out = String::new();
    let mut last_space = true;
    for i in 0..folded.len() {
        let ch = folded[i];
        if i > 0 && ch.is_uppercase() {
            let prev = folded[i - 1];
            let next_lower = folded.get(i + 1).map(|n| n.is_lowercase()).unwrap_or(false);
            if prev.is_lowercase() || prev.is_numeric() || (prev.is_uppercase() && next_lower) {
                if !last_space {
                    out.push(' ');
                    last_space = true;
                }
            }
        }
        if ch.is_ascii_alphanumeric() {
            out.push(ch.to_ascii_lowercase());
            last_space = false;
        } else if !last_space {
            out.push(' ');
            last_space = true;
        }
    }
    out.trim_end().to_string()
}

fn norm_token(s: &str) -> String {
    norm_words(s).replace(' ', "-")
}

fn compact_key(s: &str) -> String {
    fold_text(s)
        .chars()
        .filter(|c| c.is_ascii_alphanumeric())
        .map(|c| c.to_ascii_lowercase())
        .collect()
}

/// Fix12 (supervisor mirror): naam-shabd suchi ki jagah aakaar/arth
/// niyam. Stem segmentation glued token (timerspending,
/// errorfreemode, memoryexhausted) todta hai; ek anjaan tukda
/// (>=2) chalega (workererrors), terror (t+error) nahi.
const STEMS: &[&str] = &[
    "error", "errors", "failure", "failures", "exception", "exceptions",
    "rejection", "rejections", "pending", "active", "timer", "timers",
    "async", "callback", "callbacks", "settled", "unsettled",
    "truncated", "truncation", "timeout", "timeouts", "cap", "caps",
    "hit", "hits", "log", "logs", "output", "script", "scripts",
    "status", "state", "free", "less", "no", "not", "never", "without",
    "non", "none", "zero", "cleared", "clean", "has", "have", "is",
    "was", "mode", "count", "total", "remaining", "left",
    "outstanding", "waiting", "queued", "running", "unfinished",
    "incomplete", "unresolved", "task", "tasks", "job", "jobs",
    "promise", "promises", "work", "operation", "operations",
    "handler", "handlers", "handling", "boundary", "reporting",
    "tracking", "level", "policy", "config", "setting", "settings",
    "enabled", "disabled", "max", "maximum", "limit", "limits",
    "allowed", "threshold", "rate", "ratio", "percent", "ms", "delay",
    "duration", "interval", "deadline", "at", "end", "of", "in",
    "flight", "open", "closed", "done", "ready", "loading", "worker",
    "listener", "listeners", "page", "js", "runtime", "execution",
    "snapshot", "children", "child", "node", "nodes", "size",
    "length", "too", "big", "large", "huge", "long", "exceeded",
    "exceed", "exceeds", "reached", "occurred", "failed", "hang",
    "hung", "stalled", "stall", "killed", "denied", "fatal", "crash",
    "uncaught", "unhandled", "unknown", "overflow", "stack", "memory",
    "heap", "ram", "allocation", "allocate", "allocating", "alloc",
    "malloc", "exhausted", "insufficient", "enough", "space", "full",
    "out", "time", "timed", "code", "input", "payload", "oversized",
    "overlong", "call", "signal", "boom", "detail", "message",
    "reason", "result", "value", "name", "type", "kind", "phase",
    "stage", "step", "cannot", "couldnt", "cant", "unable", "fault",
    "faults", "issue", "issues", "problem", "problems", "crashed",
    "awaiting", "scheduled", "deferred", "busy", "live", "request",
    "requests", "took", "load", "wall", "clock", "missed", "pressure",
    "critical", "errored", "failing", "broken", "unhealthy",
    "progress", "processing", "something", "anything", "attempts",
    "attempt", "aborted", "rejected", "severe", "high", "budget",
    "ceiling", "quota", "still", "currently", "remain", "remains",
    "terminated", "navigation", "render", "rendering", "connection",
    "dom", "response", "responses", "results", "data", "body",
    "text", "html", "cut", "cropped", "clipped", "shortened",
    "cancelled", "canceled", "disconnected", "unreachable",
    "unavailable", "closed", "died", "wrong", "went", "session",
    "unexpectedly", "suddenly", "just", "renderer", "tab", "tabs",
    "froze", "frozen", "stuck", "halted", "panicked", "vanished",
    "unresponsive", "missing", "blank", "reset", "abandoned",
    "elided", "dropped", "trimmed", "entry", "entries",
    "allowance", "depleted", "breached", "drained", "saturated",
    "overflowed", "offline", "asleep", "silent", "absent",
    "empty", "exploded", "disappeared", "refused", "omitted",
    "purged", "removed", "discarded", "erased", "deleted",
    "wiped", "incomplete", "follows", "short", "ages", "forever",
    "duration", "response", "reply", "answer", "signal",
    "heartbeat", "alive", "awake", "working", "loaded",
    "completed", "finished", "saved", "succeeded", "resolved",
    "cleared", "delivered", "arrived", "fired", "responded",
    "returned", "connected", "recovered", "restored", "rendered",
    "executed", "success", "successfully", "healthy", "online",
    "ready", "done", "good", "fine", "normal", "welcome",
    "hello", "thanks", "please", "morning", "visitors", "photo",
    "user", "cat", "lunch",
];

fn segment_token(token: &str) -> Option<Vec<String>> {
    if token.len() < 4 || token.len() > 64
        || !token.bytes().all(|b| b.is_ascii_alphabetic())
    {
        return None;
    }
    fn go(
        token: &str,
        i: usize,
        unknown_used: bool,
        memo: &mut std::collections::HashMap<(usize, bool), Option<Vec<String>>>,
    ) -> Option<Vec<String>> {
        if i == token.len() {
            return Some(Vec::new());
        }
        if let Some(hit) = memo.get(&(i, unknown_used)) {
            return hit.clone();
        }
        let mut best: Option<Vec<String>> = None;
        for j in (i + 2..=token.len()).rev() {
            let piece = &token[i..j];
            if STEMS.contains(&piece) {
                if let Some(rest) = go(token, j, unknown_used, memo) {
                    let mut cand = vec![piece.to_string()];
                    cand.extend(rest);
                    if best.as_ref().map(|b| cand.len() < b.len()).unwrap_or(true) {
                        best = Some(cand);
                    }
                }
            }
        }
        if best.is_none() && !unknown_used {
            for j in i + 2..token.len() {
                if let Some(rest) = go(token, j, true, memo) {
                    if !rest.is_empty() {
                        let mut cand = vec![token[i..j].to_string()];
                        cand.extend(rest);
                        best = Some(cand);
                        break;
                    }
                }
            }
        }
        memo.insert((i, unknown_used), best.clone());
        best
    }
    let mut memo = std::collections::HashMap::new();
    match go(token, 0, false, &mut memo) {
        Some(parts) if parts.len() > 1 => Some(parts),
        _ => None,
    }
}

/// Plural ek-roop aakaar se (fix14, supervisor mirror).
fn singular(w: &str) -> String {
    if w.len() > 4 && w.ends_with("ies") {
        return format!("{}y", &w[..w.len() - 3]);
    }
    if w.len() > 4
        && ["ses", "xes", "zes", "ches", "shes"]
            .iter()
            .any(|s| w.ends_with(s))
    {
        return w[..w.len() - 2].to_string();
    }
    if w.len() > 3 && w.ends_with('s')
        && !w.ends_with("ss") && !w.ends_with("us")
        && !w.ends_with("is")
    {
        return w[..w.len() - 1].to_string();
    }
    w.to_string()
}

fn expand_words(words: &[&str]) -> Vec<String> {
    let mut out = Vec::new();
    for w in words {
        if STEMS.contains(w) || w.len() < 5 {
            out.push((*w).to_string());
        } else if let Some(seg) = segment_token(w) {
            // Fix14: morphology predicate anjaan-tukda
            // segmentation se na toote (supervisor mirror).
            if predicate_class(w).is_some()
                && !seg.iter().all(|piece| STEMS.contains(&piece.as_str()))
            {
                out.push((*w).to_string());
            } else {
                out.extend(seg);
            }
        } else {
            out.push((*w).to_string());
        }
    }
    out
}

/// Key ke arth-token (supervisor mirror): (raw, singular).
fn key_tokens(key: &str) -> (Vec<String>, Vec<String>) {
    let norm = norm_words(key);
    let parts: Vec<&str> = norm.split_whitespace().collect();
    let raw = expand_words(&parts);
    let sing = raw
        .iter()
        .map(|t| {
            let mapped = match t.as_str() {
                "errors" => "error", "failures" => "failure",
                "exceptions" => "exception", "rejections" => "rejection",
                "timers" => "timer", "callbacks" => "callback",
                "timeouts" => "timeout", "hits" => "hit", "caps" => "cap",
                "tasks" => "task", "jobs" => "job",
                "promises" => "promise", "operations" => "operation",
                "listeners" => "listener", "scripts" => "script",
                "nodes" => "node", "limits" => "limit",
                "settings" => "setting", "handlers" => "handler",
                "logs" => "log", "faults" => "fault",
                "issues" => "issue", "problems" => "problem",
                "requests" => "request", "attempts" => "attempt",
                "responses" => "response", "results" => "result",
                other => other,
            };
            singular(mapped)
        })
        .collect();
    (raw, sing)
}

/// OOM arth-grammar (supervisor mirror): resource x failure, ya
/// alloc-parivar x negation/failure aas-paas. Phrase-suchi nahi.
fn is_oom_words(words_in: &[&str]) -> bool {
    if words_in.is_empty() {
        return false;
    }
    let words = expand_words(words_in);
    let has = |w: &str| words.iter().any(|x| x == w);
    if ["oom", "oomkilled", "enomem", "badalloc", "outofmemory",
        "outofmemoryerror"].iter().any(|w| has(w))
    {
        return true;
    }
    if has("gc") && has("overhead") {
        return true;
    }
    if has("java") && has("heap") && has("space") {
        return true;
    }
    for i in 0..words.len() {
        let w = words[i].as_str();
        if matches!(w, "memory" | "heap" | "ram") {
            let nxt: Vec<&str> = words[i + 1..(i + 4).min(words.len())]
                .iter().map(|s| s.as_str()).collect();
            if nxt.iter().any(|x| matches!(
                *x, "exhausted" | "full" | "depleted" | "overflow"))
                || (nxt.contains(&"pressure")
                    && nxt.iter().any(|x| matches!(
                        *x, "critical" | "severe" | "high" | "fatal")))
            {
                return true;
            }
            let nxt5: Vec<&str> = words[i + 1..(i + 5).min(words.len())]
                .iter().map(|s| s.as_str()).collect();
            if nxt.contains(&"limit")
                && nxt5.iter().any(|x| matches!(*x, "exceeded" | "reached" | "hit"))
            {
                return true;
            }
            let prev: Vec<&str> = words[i.saturating_sub(3)..i]
                .iter().map(|s| s.as_str()).collect();
            let prev2: Vec<&str> = if prev.len() >= 2 {
                prev[prev.len() - 2..].to_vec()
            } else {
                Vec::new()
            };
            if prev2 == ["out", "of"]
                || prev.contains(&"insufficient")
                || prev2 == ["not", "enough"]
                || prev2 == ["no", "more"]
                || (prev.last() == Some(&"no")
                    && nxt.iter().any(|x| matches!(*x, "left" | "remaining" | "available")))
            {
                return true;
            }
            if nxt.iter().any(|x| matches!(*x, "left" | "remaining"))
                && nxt.iter().any(|x| matches!(*x, "none" | "zero" | "0"))
            {
                return true;
            }
        }
        if matches!(w, "allocate" | "allocating" | "allocation" | "alloc" | "malloc") {
            let prev: Vec<&str> = words[i.saturating_sub(3)..i]
                .iter().map(|s| s.as_str()).collect();
            let nxt: Vec<&str> = words[i + 1..(i + 6).min(words.len())]
                .iter().map(|s| s.as_str()).collect();
            let neg = prev.iter().any(|x| matches!(
                *x, "cannot" | "cant" | "couldnt" | "unable" | "failed" | "bad" | "not"))
                || prev.windows(2).any(|p| p[0].ends_with('n') && p[1] == "t")
                || (prev.len() >= 2 && prev[prev.len() - 2..] == ["not", "able"]);
            let fail_after = nxt.iter().any(|x| matches!(
                *x, "failed" | "failure" | "error" | "exceeded"));
            if neg || fail_after {
                return true;
            }
        }
    }
    false
}

fn is_oom_text(s: &str) -> bool {
    let norm = norm_words(s);
    let words: Vec<&str> = norm.split_whitespace().collect();
    is_oom_words(&words)
}

/// Fix14 structural arth-grammar (supervisor mirror): predicate
/// pehchan morphology se (-ed/-en/-ing/-less, un-/in- + adj-suffix,
/// irregular past/state band varg), polarity negation se ulta
/// (negated bad saaf, negated good/anjaan saboot, affirmed good
/// saaf), plural aakaar se ek-roop. Anjaan predicate structural
/// dava me fail-closed hai; page content scan context me chhootta
/// hai, ye grammar sirf structural/marker/status par hai.
const BAD_PRED: &[&str] = &[
    "error", "failure", "exception", "rejection", "failed",
    "failing", "crashed", "crash", "denied", "aborted", "fatal",
    "uncaught", "unhandled", "killed", "terminated", "hung",
    "hang", "stalled", "stall", "timeout", "overflow", "broken",
    "unhealthy", "fault", "issue", "problem", "rejected",
    "errored", "died", "cancelled", "canceled", "disconnected",
    "unreachable", "unavailable", "closed", "expired", "wrong",
    "froze", "frozen", "stuck", "dead", "gone", "lost", "broke",
    "shut", "cut", "reset", "asleep", "offline", "down", "blank",
    "empty", "absent", "silent", "missing", "defunct", "inert",
    "kaput", "zombie", "truncation", "truncated", "refused",
    "vanished", "disappeared", "exploded", "halted", "panicked",
    "abandoned", "elided", "dropped", "trimmed", "omitted",
    "purged", "removed", "discarded", "shortened", "clipped",
    "cropped", "erased", "deleted", "wiped", "exceeded",
    "breached", "exhausted", "depleted", "drained", "saturated",
    "overflowed", "missed",
];
const GOOD_PRED: &[&str] = &[
    "loaded", "completed", "finished", "saved", "succeeded",
    "success", "successful", "resolved", "cleared", "settled",
    "done", "ready", "healthy", "online", "live", "alive",
    "awake", "working", "passed", "pass", "recovered", "restored",
    "connected", "delivered", "arrived", "fired", "responded",
    "answered", "returned", "rendered", "executed", "ran",
    "present", "visible", "shown", "available", "responsive",
    "load", "fire", "resolve", "settle", "clear", "complete",
    "finish", "respond", "answer", "return", "arrive", "deliver",
    "connect", "recover", "save", "render", "execute", "run",
    "start", "began", "begun", "opened", "established", "ok",
    "good", "fine", "normal", "idle", "clean", "free",
];
const PENDING_PRED: &[&str] = &[
    "pending", "unsettled", "unresolved", "outstanding",
    "awaiting", "deferred", "waiting", "queued", "running",
    "loading", "incomplete", "unfinished", "busy", "processing",
    "progress", "spinning", "hanging",
];
const RUNNER_SUBJECT: &[&str] = &[
    "script", "callback", "async", "timer", "listener", "worker",
    "page", "js", "runtime", "execution", "promise", "operation",
    "task", "job", "request", "response", "snapshot", "dom",
    "process", "run", "load", "navigation", "render", "rendering",
    "connection", "work", "session", "renderer", "tab", "browser",
    "engine", "thread", "socket", "client", "server", "host",
    "guest", "sandbox", "isolate", "context", "frame", "window",
    "document", "element", "node", "queue", "pipeline", "handler",
    "output", "log", "entry", "record", "item", "row", "line",
    "message", "event", "content", "payload", "detail", "info",
    "history", "result", "data", "body", "text", "html", "code",
    "input",
];
const DATA_SUBJECT: &[&str] = &[
    "log", "output", "snapshot", "dom", "data", "result",
    "response", "body", "text", "html", "page", "entry", "record",
    "item", "row", "line", "message", "event", "content",
    "payload", "detail", "info", "history", "queue", "error",
    "callback",
];

fn predicate_class(w: &str) -> Option<&'static str> {
    if BAD_PRED.contains(&w) {
        return Some("bad");
    }
    if GOOD_PRED.contains(&w) {
        return Some("good");
    }
    if PENDING_PRED.contains(&w) {
        return Some("pending");
    }
    if matches!(
        w,
        "occurred" | "happened" | "went" | "took" | "became"
            | "become" | "seems" | "seemed" | "looks" | "looked"
            | "welcome" | "hello" | "hi" | "thanks" | "thank"
            | "please" | "bye" | "goodbye" | "morning"
            | "afternoon" | "evening" | "visitor"
    ) {
        return None;
    }
    if matches!(
        w,
        "frozen" | "broken" | "hidden" | "forgotten" | "stolen"
            | "fallen" | "swollen" | "beaten" | "driven" | "shaken"
            | "written" | "taken" | "given" | "shown" | "drawn"
            | "grown" | "known" | "thrown" | "worn" | "torn" | "born"
    ) {
        return Some("unknown");
    }
    if w.len() >= 5 && w.ends_with("ed") && !w.ends_with("eed")
        && !matches!(w, "indeed" | "hundred" | "sacred" | "kindred")
    {
        return Some("unknown");
    }
    if w.len() >= 6 && w.ends_with("ing")
        && !matches!(
            w,
            "string" | "during" | "morning" | "evening" | "ceiling"
                | "king" | "thing" | "spring"
        )
    {
        return Some("unknown");
    }
    if w.len() >= 6 && w.ends_with("less")
        && !matches!(w, "unless" | "nevertheless")
    {
        return Some("bad");
    }
    for pre in ["un", "in", "im", "ir", "non"] {
        if w.starts_with(pre) && w.len() >= pre.len() + 4
            && ["ive", "able", "ible", "ed", "en", "ing", "ous"]
                .iter()
                .any(|s| w.ends_with(s))
        {
            return Some("bad");
        }
    }
    None
}

fn assertion_label(
    words: &[String],
    classes: &[&str],
) -> (&'static str, &'static str) {
    let has = |w: &str| words.iter().any(|x| x == w);
    if ["killed", "terminated", "dead", "died"].iter().any(|w| has(w)) {
        ("killed", "killed")
    } else if ["hang", "hung", "stalled", "stall", "froze",
               "frozen", "spinning", "stuck"]
        .iter()
        .any(|w| has(w))
    {
        ("hang", "callback-timeout")
    } else if has("timeout") || has("timed") {
        ("timeout", "timeout")
    } else if !classes.is_empty()
        && classes.iter().all(|c| *c == "pending")
    {
        ("error", "unsettled-async")
    } else {
        ("error", "callback-error")
    }
}

/// Chhota structural haalat-dava polarity se (supervisor mirror).
fn assertion_verdict(
    words: &[String],
    bare: bool,
) -> Option<(&'static str, &'static str)> {
    if words.is_empty() || words.len() > 6 {
        return None;
    }
    if words.len() == 1 && !bare {
        return None;
    }
    let neg_idx: Vec<usize> = words
        .iter()
        .enumerate()
        .filter(|(_, w)| {
            matches!(w.as_str(), "no" | "not" | "never" | "without"
                     | "none" | "non")
        })
        .map(|(i, _)| i)
        .collect();
    let free_neg = words.iter().any(|w| w == "free" || w == "less");
    let negated = |i: usize, cls: &str| -> bool {
        neg_idx.iter().any(|j| *j < i)
            || (free_neg && matches!(cls, "bad" | "pending"))
    };
    let preds: Vec<(usize, &str, &'static str)> = words
        .iter()
        .enumerate()
        .filter_map(|(i, w)| {
            predicate_class(w).map(|c| (i, w.as_str(), c))
        })
        .collect();
    let greeting = words.iter().any(|w| {
        matches!(
            w.as_str(),
            "welcome" | "hello" | "hi" | "thanks" | "thank"
                | "please" | "bye" | "goodbye" | "morning"
                | "afternoon" | "evening" | "visitor"
        )
    });
    if greeting
        && !preds.iter().any(|(i, _, c)| {
            matches!(*c, "bad" | "pending") && !negated(*i, c)
        })
        && !preds
            .iter()
            .any(|(i, _, c)| *c == "good" && negated(*i, c))
    {
        return None;
    }
    // Absence: no/without + ummeed-noun.
    for j in &neg_idx {
        if matches!(words[*j].as_str(), "no" | "without" | "none")
            && words[*j + 1..(*j + 3).min(words.len())]
                .iter()
                .any(|w| {
                    matches!(
                        w.as_str(),
                        "response" | "reply" | "answer" | "result"
                            | "output" | "data" | "signal"
                            | "heartbeat" | "connection" | "access"
                            | "permission" | "entry" | "record"
                    )
                })
        {
            return Some(("error", "callback-error"));
        }
    }
    let success_guard =
        words.iter().any(|w| w == "successfully" || w == "success");
    let mut classes: Vec<&'static str> = Vec::new();
    for (i, w, cls) in &preds {
        let neg = negated(*i, cls);
        match (*cls, neg) {
            ("bad" | "pending", false) => {
                if words.len() == 1
                    && matches!(
                        *w,
                        "loading" | "waiting" | "running"
                            | "processing" | "busy" | "hanging"
                            | "spinning"
                    )
                {
                    continue;
                }
                classes.push(cls);
            }
            ("good", true) => classes.push(cls),
            ("unknown", true) => {
                if words.len() >= 2 {
                    classes.push(cls);
                }
            }
            ("unknown", false) => {
                if success_guard {
                    continue;
                }
                if words.len() == 1 && w.ends_with("ing") {
                    continue;
                }
                classes.push(cls);
            }
            _ => {}
        }
    }
    if classes.is_empty() {
        None
    } else {
        Some(assertion_label(words, &classes))
    }
}

/// Marker arth-grammar (fix14 structural, supervisor mirror).
fn marker_verdict(text: &str) -> Option<(&'static str, &'static str)> {
    let norm = norm_words(text);
    let parts: Vec<&str> = norm.split_whitespace().collect();
    let words: Vec<String> = expand_words(&parts)
        .iter()
        .map(|w| singular(w))
        .collect();
    if words.is_empty() || words.len() > 8 {
        return None;
    }
    let has = |w: &str| words.iter().any(|x| x == w);
    let compact: String = words.concat();
    let word_refs: Vec<&str> = words.iter().map(|s| s.as_str()).collect();
    if is_oom_words(&word_refs) {
        return Some(("memory", "heap-out-of-memory"));
    }
    if let Some(rest) = compact.strip_prefix("signal") {
        if !rest.is_empty() && rest.bytes().all(|b| b.is_ascii_digit()) {
            return Some(("killed", "signal"));
        }
    }
    let neg_idx: Vec<usize> = words
        .iter()
        .enumerate()
        .filter(|(_, w)| {
            matches!(w.as_str(), "no" | "not" | "never" | "without"
                     | "none" | "non")
        })
        .map(|(i, _)| i)
        .collect();
    let affirmed = |word: &str| -> bool {
        words.iter().enumerate().any(|(i, w)| {
            w == word && !neg_idx.iter().any(|j| *j < i)
        })
    };
    let any_affirmed = |ws: &[&str]| ws.iter().any(|w| affirmed(w));
    if any_affirmed(&["truncated", "truncation"]) {
        if ["log", "output", "entry", "message"]
            .iter()
            .any(|w| has(w))
        {
            return Some(("error", "log-cap"));
        }
        return Some(("error", "snapshot-truncated"));
    }
    const LOSS: &[&str] = &[
        "elided", "trimmed", "dropped", "omitted", "purged",
        "removed", "discarded", "shortened", "clipped", "cropped",
        "erased", "deleted", "wiped", "lost", "missing",
    ];
    if (affirmed("cut") && (has("short") || has("off")))
        || (any_affirmed(LOSS)
            && words.iter().any(|w| DATA_SUBJECT.contains(&w.as_str())))
    {
        if ["log", "entry", "message", "output"]
            .iter()
            .any(|w| has(w))
        {
            return Some(("error", "log-cap"));
        }
        return Some(("error", "snapshot-truncated"));
    }
    if any_affirmed(&["incomplete", "unfinished"])
        && words.iter().any(|w| DATA_SUBJECT.contains(&w.as_str()))
    {
        return Some(("error", "snapshot-truncated"));
    }
    if affirmed("took")
        && (["age", "ages", "forever", "eternity"]
            .iter()
            .any(|w| has(w))
            || (has("long")
                && (["too", "far", "way", "much", "so", "very",
                     "really"]
                    .iter()
                    .any(|w| has(w))
                    || words.len() <= 4)))
    {
        if has("callback") {
            return Some(("hang", "callback-timeout"));
        }
        if has("snapshot") {
            return Some(("hang", "snapshot-timeout"));
        }
        return Some(("timeout", "timeout"));
    }
    if any_affirmed(&["exceeded", "exceed", "exceeds"])
        && ["duration", "deadline", "window"].iter().any(|w| has(w))
    {
        return Some(("timeout", "timeout"));
    }
    if has("longer")
        && ["allowed", "than", "limit", "expected"]
            .iter()
            .any(|w| has(w))
    {
        return Some(("timeout", "timeout"));
    }
    if affirmed("stack") && (has("overflow") || has("exceeded")) {
        return Some(("error", "stack-overflow"));
    }
    if any_affirmed(&["hang", "hung", "stalled", "stall"])
        && (words
            .iter()
            .any(|w| RUNNER_SUBJECT.contains(&w.as_str()))
            || has("up")
            || words.len() <= 3)
    {
        if has("callback") {
            return Some(("hang", "callback-timeout"));
        }
        if has("snapshot") {
            return Some(("hang", "snapshot-timeout"));
        }
        return Some(("hang", "callback-timeout"));
    }
    const AUX: &[&str] = &[
        "was", "is", "has", "been", "be", "got", "were", "are",
        "the", "a", "an", "of", "for", "after", "before", "during",
        "while", "at", "in", "on", "to", "out", "timed", "time",
        "timeout", "error", "failure", "occurred", "exceeded",
        "reached", "hit",
        "ms", "s", "sec", "second", "minute", "limit", "cap",
    ];
    let timed_out = words.windows(2).any(|w| {
        (w[0] == "timed" || w[0] == "time") && w[1] == "out"
    });
    if (affirmed("timeout") || timed_out)
        && words.iter().all(|w| {
            AUX.contains(&w.as_str())
                || RUNNER_SUBJECT.contains(&w.as_str())
                || w.bytes().all(|b| b.is_ascii_digit())
        })
    {
        if has("callback") {
            return Some(("hang", "callback-timeout"));
        }
        if has("snapshot") {
            return Some(("hang", "snapshot-timeout"));
        }
        return Some(("timeout", "timeout"));
    }
    if affirmed("deadline")
        && ["exceeded", "passed", "expired", "reached", "hit",
            "elapsed", "missed"]
            .iter()
            .any(|w| has(w))
    {
        return Some(("timeout", "timeout"));
    }
    if has("time") && has("limit")
        && any_affirmed(&["exceeded", "reached", "hit"])
    {
        return Some(("timeout", "timeout"));
    }
    if affirmed("expired")
        && words
            .iter()
            .any(|w| RUNNER_SUBJECT.contains(&w.as_str()))
    {
        return Some(("timeout", "timeout"));
    }
    for (core, label, status) in [
        ("log", "log-cap", "error"),
        ("output", "output-cap", "killed"),
    ] {
        if has(core)
            && (has("cap")
                || (has("limit")
                    && ["exceeded", "reached", "hit", "full"]
                        .iter()
                        .any(|w| has(w))))
        {
            return Some((status, label));
        }
    }
    let size_subject: Vec<&str> = ["script", "code", "input",
        "payload", "output", "response", "request"]
        .iter()
        .filter(|w| has(w))
        .cloned()
        .collect();
    let size_core = (has("too")
        && ["big", "large", "huge", "long"].iter().any(|w| has(w)))
        || ((has("size") || has("length"))
            && ["exceeded", "reached", "hit"].iter().any(|w| has(w)))
        || ["huge", "oversized", "overlong"].iter().any(|w| has(w))
        || ((has("big") || has("large")) && words.len() <= 3);
    if !size_subject.is_empty() && size_core {
        if size_subject == ["output"] {
            return Some(("killed", "output-cap"));
        }
        return Some(("error", "script-too-large"));
    }
    // Fallback dava: affirmed predicate + runner/data-vishay, ya
    // negated good + vishay. Negated bad/anjaan marker me benign.
    let subjects: Vec<&str> = words
        .iter()
        .map(|s| s.as_str())
        .filter(|w| RUNNER_SUBJECT.contains(w))
        .collect();
    // User-agent dava page-ghatna hai, runner marker nahi.
    if !subjects.is_empty() && !has("user") {
        let mut classes: Vec<&'static str> = Vec::new();
        for (i, w) in words.iter().enumerate() {
            if matches!(
                w.as_str(),
                "error" | "failure" | "exception" | "fault"
                    | "issue" | "problem" | "rejection"
            ) {
                continue;
            }
            let cls = match predicate_class(w) {
                Some(c) => c,
                None => continue,
            };
            if RUNNER_SUBJECT.contains(&w.as_str())
                && !matches!(cls, "bad" | "pending")
            {
                continue;
            }
            let neg = neg_idx.iter().any(|j| *j < i);
            if matches!(cls, "bad" | "pending" | "unknown") && !neg
                && subjects.iter().any(|s| *s != w.as_str())
            {
                classes.push(cls);
            } else if cls == "good" && neg {
                classes.push(cls);
            }
        }
        if !classes.is_empty() {
            return Some(assertion_label(&words, &classes));
        }
    }
    None
}



/// Stderr rolling OOM khoj (supervisor mirror): poori stream,
/// unicode fold, chunk-seema par kata UTF-8/camel/phrase judta hai.
struct OomScanner {
    tail: String,
    found: bool,
    carry: Vec<u8>,
    pending: Option<char>,
    prev: Option<char>,
}

impl OomScanner {
    fn new() -> Self {
        Self {
            tail: " ".to_string(),
            found: false,
            carry: Vec::new(),
            pending: None,
            prev: None,
        }
    }

    fn emit(&mut self, text: &str) {
        for ch in text.chars() {
            if ch == ' ' {
                if !self.tail.ends_with(' ') {
                    self.tail.push(' ');
                }
            } else {
                self.tail.push(ch);
            }
        }
        let mut words: Vec<&str> = self.tail.split_whitespace().collect();
        if !self.tail.ends_with(' ') && !words.is_empty() {
            words.pop(); // adhura aakhiri shabd, finish jaanchega
        }
        if is_oom_words(&words) {
            self.found = true;
        }
        if self.tail.len() > 256 {
            let cut = self.tail.len() - 256;
            // Shabd-seema par kaato, kata shabd nakli saboot na bane.
            match self.tail[cut..].find(' ') {
                Some(i) => self.tail = self.tail[cut + i..].to_string(),
                // Beech-shabd kata: 'x' nishan, kata suffix nakli
                // akela shabd (oom) na bane.
                None => self.tail = format!("x{}", &self.tail[cut..]),
            }
        }
    }

    fn process_char(&mut self, ch: char, next: Option<char>, out: &mut String) {
        if ch.is_uppercase() {
            if let Some(prev) = self.prev {
                let next_lower = next.map(|n| n.is_lowercase()).unwrap_or(false);
                if prev.is_lowercase() || prev.is_numeric()
                    || (prev.is_uppercase() && next_lower)
                {
                    out.push(' ');
                }
            }
        }
        if ch.is_ascii_alphanumeric() {
            out.push(ch.to_ascii_lowercase());
            self.prev = Some(ch);
        } else {
            out.push(' ');
            self.prev = None;
        }
    }

    fn feed(&mut self, chunk: &[u8]) {
        if self.found {
            return;
        }
        self.carry.extend_from_slice(chunk);
        let mut text = String::new();
        loop {
            match std::str::from_utf8(&self.carry) {
                Ok(s) => {
                    text.push_str(s);
                    self.carry.clear();
                    break;
                }
                Err(e) => {
                    let valid = e.valid_up_to();
                    if valid > 0 {
                        text.push_str(
                            std::str::from_utf8(&self.carry[..valid]).unwrap(),
                        );
                    }
                    match e.error_len() {
                        Some(len) => {
                            text.push('\u{fffd}');
                            self.carry.drain(..valid + len);
                        }
                        None => {
                            self.carry.drain(..valid);
                            break; // adhura UTF-8, agla chunk jodega
                        }
                    }
                }
            }
        }
        // ASCII fast-raasta: stderr flood par fold/vec kharcha nahi.
        if text.is_ascii()
            && self.pending.map(|c| c.is_ascii()).unwrap_or(true)
        {
            let mut bytes: Vec<u8> = Vec::with_capacity(text.len() + 1);
            if let Some(p) = self.pending.take() {
                bytes.push(p as u8);
            }
            bytes.extend_from_slice(text.as_bytes());
            if bytes.is_empty() {
                return;
            }
            self.pending = bytes.pop().map(|b| b as char);
            let mut normalized = String::with_capacity(bytes.len() + 8);
            for i in 0..bytes.len() {
                let next = bytes
                    .get(i + 1)
                    .map(|b| *b as char)
                    .or(self.pending);
                self.process_char(bytes[i] as char, next, &mut normalized);
            }
            self.emit(&normalized);
            return;
        }
        let folded = fold_text(&text);
        let mut chars: Vec<char> = Vec::new();
        if let Some(p) = self.pending.take() {
            chars.push(p);
        }
        chars.extend(folded.chars());
        if chars.is_empty() {
            return;
        }
        self.pending = chars.pop();
        // Ek chunk ek emit: per-char emit stderr flood par O(n^2)
        // tha (js_deadline flood test naapa gaya).
        let mut normalized = String::with_capacity(chars.len() + 8);
        for i in 0..chars.len() {
            let next = chars.get(i + 1).copied().or(self.pending);
            self.process_char(chars[i], next, &mut normalized);
        }
        self.emit(&normalized);
    }

    fn finish(&mut self) -> bool {
        if !self.found {
            if let Some(p) = self.pending.take() {
                let mut normalized = String::new();
                self.process_char(p, None, &mut normalized);
                self.emit(&normalized);
            }
            self.emit(" ");
            let words: Vec<&str> = self.tail.split_whitespace().collect();
            if is_oom_words(&words) {
                self.found = true;
            }
        }
        self.found
    }
}


/// Counter sakht type (fix8): sirf non-negative integer token.
/// String/float/bool/negative/exponent = type confusion, 0 nahi mana
/// jayega. None = field hai hi nahi.
fn strict_counter(fields: &[TopField], name: &str) -> Option<Result<u64, ()>> {
    let raw = field_raw(fields, name)?;
    // Fix9: `-0` ka maan 0 hai; supervisor parat se ek niyam
    // (fix8 verifier divergence note). `-1` aadi counter-type hai.
    if raw == "-0" {
        return Some(Ok(0));
    }
    if raw.is_empty() || !raw.bytes().all(|c| c.is_ascii_digit()) {
        return Some(Err(()));
    }
    Some(raw.parse::<u64>().map_err(|_| ()))
}

fn strict_int_token(raw: &str) -> Option<i64> {
    let digits = raw.strip_prefix('-').unwrap_or(raw);
    if digits.is_empty() || !digits.bytes().all(|c| c.is_ascii_digit()) {
        return None;
    }
    raw.parse::<i64>().ok()
}

/// Array ke element raw tukde (input sakht-jaanch se guzra hai).
fn array_elements(raw: &str) -> Option<Vec<String>> {
    let b = raw.as_bytes();
    let mut i = 0;
    while i < b.len() && b[i].is_ascii_whitespace() {
        i += 1;
    }
    if i >= b.len() || b[i] != b'[' {
        return None;
    }
    i += 1;
    let mut out = Vec::new();
    loop {
        while i < b.len() && b[i].is_ascii_whitespace() {
            i += 1;
        }
        if i < b.len() && b[i] == b']' {
            return Some(out);
        }
        let end = scan_value(raw, i)?;
        out.push(raw[i..end].trim().to_string());
        i = end;
        while i < b.len() && b[i].is_ascii_whitespace() {
            i += 1;
        }
        if i < b.len() && b[i] == b',' {
            i += 1;
        }
    }
}

/// Value ke scalar patte (supervisor mirror), gehrai bandhi.
fn scalar_leaves_raw(raw: &str, out: &mut Vec<String>, depth: usize) {
    if depth > 32 {
        out.push("<deep>".to_string());
        return;
    }
    let raw = raw.trim();
    if let Some(v) = unescape_json_string(raw) {
        if !is_blank(&v) {
            out.push(v);
        }
    } else if raw == "true" {
        out.push("true".to_string());
    } else if raw.starts_with('[') {
        if let Some(elements) = array_elements(raw) {
            for e in &elements {
                scalar_leaves_raw(e, out, depth + 1);
            }
        }
    } else if raw.starts_with('{') {
        if let Some(fields) = top_fields(raw) {
            for (_, v, _, _) in &fields {
                scalar_leaves_raw(v, out, depth + 1);
            }
        }
    } else if let Ok(n) = raw.parse::<f64>() {
        if n != 0.0 {
            out.push(raw.to_string());
        }
    }
}

/// Error-field ka koi bhi gair-khaali roop saboot hai.
fn value_has_evidence_raw(raw: &str, depth: usize) -> bool {
    if depth > 32 {
        return true;
    }
    let raw = raw.trim();
    if raw == "null" || raw == "false" {
        return false;
    }
    if let Some(v) = unescape_json_string(raw) {
        return !is_blank(&v);
    }
    if raw == "true" {
        return true;
    }
    if raw.starts_with('[') {
        return match array_elements(raw) {
            Some(elements) => elements.iter().any(|e| {
                let e = e.trim();
                value_has_evidence_raw(e, depth + 1)
                    || !(e.starts_with('"') || e.starts_with('{') || e.starts_with('['))
            }),
            None => true,
        };
    }
    if raw.starts_with('{') {
        return match top_fields(raw) {
            Some(fields) => fields
                .iter()
                .any(|(_, v, _, _)| value_has_evidence_raw(v, depth + 1)),
            None => true,
        };
    }
    raw.parse::<f64>().map(|n| n != 0.0).unwrap_or(true)
}

/// Known error-list (supervisor mirror): string/dict/nested-list
/// entry, khaali saboot nahi, number/bool/null shape-kharab.
fn err_values(raw: Option<&str>) -> Result<Vec<String>, ()> {
    let raw = match raw {
        None => return Ok(Vec::new()),
        Some(r) => r,
    };
    let elements = array_elements(raw).ok_or(())?;
    let mut vals = Vec::new();
    for e in &elements {
        let e = e.trim();
        if let Some(v) = unescape_json_string(e) {
            if !is_blank(&v) {
                vals.push(v);
            }
        } else if e.starts_with('{') {
            let inner = top_fields(e).ok_or(())?;
            let mut chosen: Option<String> = None;
            for key in ["error", "message"] {
                if field_raw(&inner, key).is_none() {
                    continue;
                }
                match field_string(&inner, key) {
                    Some(v) if !is_blank(&v) => {
                        chosen = Some(v);
                        break;
                    }
                    Some(_) => {}
                    None => return Err(()),
                }
            }
            if let Some(v) = chosen {
                vals.push(v);
            } else {
                scalar_leaves_raw(e, &mut vals, 0);
            }
        } else if e.starts_with('[') {
            scalar_leaves_raw(e, &mut vals, 0);
        } else {
            return Err(());
        }
    }
    Ok(vals)
}

fn error_verdict(err: &str) -> &'static str {
    let t = norm_token(err);
    if t == "supervisor-timeout-kill" || t.starts_with("signal-") {
        "killed"
    } else if t == "rss-cap-kill" || t == "heap-out-of-memory" || is_oom_text(err) {
        "memory"
    } else if let Some((status, _)) = marker_verdict(err) {
        status
    } else if t == "callback-timeout" || t == "snapshot-timeout" {
        "hang"
    } else {
        "error"
    }
}

/// Structural key parivar token-arth se (fix12, supervisor mirror).
fn classify_key(key: &str) -> (Option<&'static str>, Vec<String>) {
    let (raw, tokens) = key_tokens(key);
    if tokens.is_empty() {
        return (None, tokens);
    }
    let has = |w: &str| tokens.iter().any(|t| t == w);
    let any_of = |ws: &[&str]| ws.iter().any(|w| has(w));
    const ERR_WORDS: &[&str] = &[
        "error", "failure", "exception", "rejection", "fault", "issue",
        "problem", "crash", "crashed", "failed", "fatal", "denied",
        "aborted", "hung", "killed", "oom",
    ];
    let errorish = any_of(ERR_WORDS)
        || tokens.iter().any(|t| {
            ERR_WORDS.iter().any(|x| {
                t.starts_with(x) && t.len() - x.len() <= 2
            })
        });
    let negation = any_of(&[
        "no", "not", "never", "without", "non", "none", "zero", "free",
        "less", "cleared", "clean",
    ]);
    // Dohri negation (errorsNotCleared/notErrorFree) ulta arth hai.
    let double_neg = any_of(&["not", "never"])
        && any_of(&["no", "free", "less", "cleared", "clean",
                    "without", "none", "zero"]);
    if errorish && negation && !double_neg {
        return (Some("negated"), tokens);
    }
    // Fix14: negation + pending-head negated (noPending/
    // pendingFree); notSettled settled parivar me hi rehta hai.
    let pending_head = any_of(&[
        "pending", "outstanding", "unresolved", "awaiting",
        "deferred", "waiting", "queued", "unfinished",
        "incomplete", "active", "running", "busy", "live", "hung",
        "stalled",
    ]);
    if pending_head && negation && !double_neg && !has("settled") {
        return (Some("negated"), tokens);
    }
    // Bad-state aakaar: timedOut, memory/heap/ram+exceeded aadi;
    // value sach faisla karega, false/0 benign.
    let timed_out = tokens.windows(2).any(|w| {
        (w[0] == "timed" && w[1] == "out")
            || (w[0] == "out" && w[1] == "timed")
    });
    if timed_out
        || (any_of(&["memory", "heap", "ram"])
            && any_of(&["exceeded", "exhausted", "overflow", "full"]))
    {
        return (Some("error"), tokens);
    }
    // Bound-qualifier wala naam seema hai, asal haalat nahi;
    // exceeded/reached/hit/remaining/left asal ghatna hai.
    // Fix14: bound me cap/allowance bhi; asal-ghatna aakaar se
    // (event-noun ya -ed participle) config chhoot kaatta hai.
    let bound = any_of(&[
        "max", "maximum", "limit", "limits", "threshold", "allowed",
        "budget", "ceiling", "quota", "cap", "allowance",
    ]);
    let event = any_of(&[
        "exceeded", "reached", "hit", "occurred", "remaining",
        "left", "overflow", "breach", "exhaustion", "depletion",
        "saturation", "full", "missed", "dropped", "expired",
    ]) || tokens.iter().any(|t| {
        t.len() >= 5 && t.ends_with("ed") && !t.ends_with("eed")
            && !matches!(
                t.as_str(),
                "allowed" | "enabled" | "disabled" | "configured"
                    | "defined" | "specified" | "seeded"
            )
            && matches!(predicate_class(t), Some("bad" | "unknown"))
    });
    let actual = event;
    if has("truncated") || has("truncation") {
        // Config roop sirf seema-aakaar (truncationLimit);
        // resultTruncatedForOutputCap kata saboot hai.
        let config_shape = tokens.iter().all(|t| {
            matches!(
                t.as_str(),
                "truncated" | "truncation" | "length" | "size"
                    | "byte" | "bytes" | "limit" | "max" | "maximum"
                    | "threshold" | "allowance" | "quota" | "budget"
                    | "ceiling" | "allowed" | "cap"
            )
        });
        if config_shape && (any_of(&["length", "size"]) || bound) {
            return (Some("config"), tokens);
        }
        return (Some("truncated"), tokens);
    }
    if raw.iter().any(|t| t == "timeouts")
        || (has("cap") && has("hit"))
        || (has("timeout") && any_of(&["count", "total", "hit", "occurred"]))
    {
        return (Some("counter"), tokens);
    }
    if bound && event {
        return (Some("error"), tokens);
    }
    let subject = any_of(&[
        "timer", "async", "callback", "task", "job", "promise", "work",
        "operation", "listener", "request",
    ]);
    let in_flight = tokens.windows(2).any(|w| {
        w[0] == "in" && (w[1] == "flight" || w[1] == "progress")
    });
    let settled_kind = has("settled") || has("unsettled")
        || any_of(&["pending", "outstanding", "unresolved",
                    "awaiting", "deferred"])
        || in_flight
        || (any_of(&[
            "waiting", "queued", "unfinished", "incomplete", "active",
            "remaining", "left", "running", "open", "scheduled",
            "live", "busy",
        ]) && subject);
    if settled_kind {
        // Fix13: maxPending/pendingLimit seema hai, config.
        if bound && !actual {
            return (Some("config"), tokens);
        }
        if any_of(&["ms", "delay", "duration", "interval", "timeout", "deadline"])
            && !any_of(&["count", "total", "remaining", "left"])
        {
            return (Some("config"), tokens);
        }
        return (Some("settled"), tokens);
    }
    // Vishay + ghatna naam saboot; vishay + good-completion
    // goodstate (pageLoaded false = saboot, true = saaf).
    let key_subject = tokens
        .iter()
        .any(|t| RUNNER_SUBJECT.contains(&t.as_str()));
    if key_subject && event && !errorish {
        return (Some("error"), tokens);
    }
    if key_subject
        && tokens.iter().any(|t| {
            predicate_class(t) == Some("good")
                && !matches!(t.as_str(), "free" | "clean" | "ok")
        })
        && !any_of(&["status", "state"])
    {
        return (Some("goodstate"), tokens);
    }
    if errorish && any_of(&["status", "state"]) {
        return (Some("error"), tokens);
    }
    if any_of(&["status", "state"]) && tokens.len() <= 3 {
        return (Some("status"), tokens);
    }
    if errorish {
        if any_of(&["exceeded", "reached", "hit"]) {
            return (Some("error"), tokens);
        }
        if any_of(&[
            "handler", "handling", "boundary", "reporting", "tracking",
            "level", "policy", "config", "setting", "enabled",
            "disabled", "mode", "max", "maximum", "limit", "allowed",
            "threshold", "rate", "ratio", "percent", "budget",
            "ceiling", "quota", "cap", "allowance",
        ]) {
            return (Some("config"), tokens);
        }
        return (Some("error"), tokens);
    }
    (None, tokens)
}

fn settled_evidence(tokens: &[String], raw: &str) -> bool {
    let raw = raw.trim();
    if raw == "null" {
        return false;
    }
    let has = |w: &str| tokens.iter().any(|t| t == w);
    if has("unsettled") || (has("not") && has("settled")) {
        if raw == "false" || raw == "0" {
            return false;
        }
        if let Some(v) = unescape_json_string(raw) {
            return !matches!(norm_words(&v).as_str(), "false" | "no" | "0" | "");
        }
        return true;
    }
    if has("settled") {
        // settledCount/settledTotal ginti hai, haalat nahi.
        if has("count") || has("total") {
            if let Ok(n) = raw.parse::<f64>() {
                return n < 0.0;
            }
        }
        return raw != "true";
    }
    if raw == "true" {
        return true;
    }
    if raw == "false" {
        return false;
    }
    if let Some(v) = unescape_json_string(raw) {
        return !matches!(norm_words(&v).as_str(), "false" | "no" | "0" | "");
    }
    if raw.starts_with('[') || raw.starts_with('{') {
        return value_has_evidence_raw(raw, 0) || (raw != "[]" && raw != "{}");
    }
    raw.parse::<f64>().map(|n| n != 0.0).unwrap_or(true)
}

fn truncated_evidence(raw: &str) -> bool {
    let raw = raw.trim();
    if raw == "null" || raw == "false" {
        return false;
    }
    if raw == "true" {
        return true;
    }
    if let Some(v) = unescape_json_string(raw) {
        return !matches!(norm_words(&v).as_str(), "false" | "no" | "0" | "");
    }
    if raw.starts_with('[') || raw.starts_with('{') {
        return raw != "[]" && raw != "{}";
    }
    raw.parse::<f64>().map(|n| n != 0.0).unwrap_or(true)
}

/// Negated-naam ka sach value se (supervisor mirror).
fn negated_evidence_raw(tokens: &[String], raw: &str) -> bool {
    let raw = raw.trim();
    if raw == "null" || raw == "true" {
        return false;
    }
    if raw == "false" {
        return true;
    }
    if let Some(v) = unescape_json_string(raw) {
        return matches!(norm_words(&v).as_str(), "false" | "no" | "0");
    }
    if raw.starts_with('[') || raw.starts_with('{') {
        return value_has_evidence_raw(raw, 0);
    }
    // errorsCleared:0 ginti ho sakti hai; errorFree:0 boolean-jhooth.
    let cleared = tokens.iter().any(|t| t == "cleared" || t == "clean");
    raw.parse::<f64>()
        .map(|n| if cleared { n < 0.0 } else { n <= 0.0 })
        .unwrap_or(false)
}

/// Goodstate-naam ka sach (supervisor mirror): true saaf,
/// false/0 saboot, string dava grammar se.
fn good_evidence_raw(raw: &str) -> bool {
    let raw = raw.trim();
    if raw == "null" || raw == "true" {
        return false;
    }
    if raw == "false" {
        return true;
    }
    if let Some(v) = unescape_json_string(raw) {
        if matches!(norm_words(&v).as_str(), "false" | "no" | "0") {
            return true;
        }
        return unknown_value_verdict_raw(raw, 0, false).is_some();
    }
    if raw.starts_with('[') || raw.starts_with('{') {
        return value_has_evidence_raw(raw, 0);
    }
    raw.parse::<f64>().map(|n| n <= 0.0).unwrap_or(false)
}

/// Status/state value-arth (supervisor mirror).
fn status_verdict_raw(raw: &str) -> Option<(&'static str, &'static str)> {
    let raw = raw.trim();
    if raw.starts_with('[') || raw.starts_with('{') {
        let mut leaves = Vec::new();
        scalar_leaves_raw(raw, &mut leaves, 0);
        for leaf in &leaves {
            let quoted = format!("\"{}\"", leaf.replace('\\', "\\\\").replace('"', "\\\""));
            if let Some(v) = status_verdict_raw(&quoted) {
                return Some(v);
            }
        }
        return None;
    }
    let v = unescape_json_string(raw)?;
    if is_blank(&v) {
        return None;
    }
    if let Some(marker) = marker_verdict(&v) {
        return Some(marker);
    }
    // Status value bhi wahi unknown-value grammar (supervisor mirror).
    if let Some(got) = unknown_str_verdict(&v, true) {
        return Some(got);
    }
    let norm = norm_words(&v);
    let owned: Vec<String> = norm
        .split_whitespace()
        .map(|w| singular(w))
        .collect();
    let words: Vec<&str> = owned.iter().map(|s| s.as_str()).collect();
    if words.len() > 3 {
        return None;
    }
    let has = |w: &str| words.contains(&w);
    let any_of = |ws: &[&str]| ws.iter().any(|w| has(w));
    if words.iter().all(|w| matches!(
        *w, "ok" | "success" | "successful" | "ready" | "complete"
            | "completed" | "done" | "idle" | "settled" | "clean"
            | "passed" | "pass" | "good" | "fine" | "normal"
            | "healthy" | "online" | "live" | "alive" | "working"
            | "active" | "available" | "responsive"))
    {
        return None;
    }
    if any_of(&["timeout", "timed"]) {
        return Some(("timeout", "timeout"));
    }
    if any_of(&["hang", "hung", "stalled"]) {
        return Some(("hang", "callback-timeout"));
    }
    if has("killed") {
        return Some(("killed", "killed"));
    }
    if any_of(&["memory", "oom"]) {
        return Some(("memory", "heap-out-of-memory"));
    }
    if any_of(&[
        "error", "errored", "failed", "failing", "failure",
        "exception", "rejected", "denied", "crash", "crashed",
        "aborted", "fatal", "overflow", "broken", "unhealthy",
        "fault", "issue", "problem",
    ]) {
        return Some(("error", "callback-error"));
    }
    if any_of(&[
        "pending", "loading", "running", "waiting", "queued",
        "unsettled", "incomplete", "unfinished", "progress",
        "processing", "busy", "starting",
    ]) {
        return Some(("error", "unsettled-async"));
    }
    None
}

/// Unknown structural field me error-ish value (fix13 gehrai,
/// supervisor mirror): nested dict/list kitna bhi gehra ho,
/// marker/OOM/subject+bad-state/bare-bad phrase kahin bhi ho to
/// saboot. Iterative span scan; budget paar = evidence-shape.
/// bare=false config/negated value ke liye (akela bad-shabd
/// enum chhoot, subject+bad-state bhes nahi).
fn unknown_value_verdict_raw(
    raw: &str,
    depth: usize,
    bare: bool,
) -> Option<(&'static str, &'static str)> {
    let mut stack: Vec<(usize, usize, usize, bool)> =
        vec![(0, raw.len(), depth, bare)];
    let mut seen = 0usize;
    while let Some((start, end, d, cur_bare)) = stack.pop() {
        seen += 1;
        if seen > 200_000 || d > 2000 {
            return Some(("error", "evidence-shape"));
        }
        let slice = &raw[start..end];
        let trimmed = slice.trim_start();
        if trimmed.starts_with('[') {
            if let Some(spans) = array_element_spans(slice) {
                for (a, b) in spans {
                    stack.push((start + a, start + b, d + 1, cur_bare));
                }
            }
            continue;
        }
        if trimmed.starts_with('{') {
            if let Some(fields) = top_fields(slice) {
                for (key, _, vs, ve) in &fields {
                    // Nested key parivar gehrai par barkarar
                    // (supervisor mirror): config/negated/
                    // goodstate/status ka akela enum overblock
                    // nahi, bhes bare=false se bhi pakda jata hai.
                    let child_bare = match classify_key(key).0 {
                        Some("config" | "negated" | "goodstate"
                             | "status") => false,
                        _ => cur_bare,
                    };
                    stack.push((start + vs, start + ve, d + 1, child_bare));
                }
            }
            continue;
        }
        if let Some(v) = unescape_json_string(trimmed.trim()) {
            if !is_blank(&v) {
                if let Some(got) = unknown_str_verdict(&v, cur_bare) {
                    return Some(got);
                }
            }
        }
    }
    None
}

fn unknown_str_verdict(v: &str, bare: bool) -> Option<(&'static str, &'static str)> {
    if let Some(marker) = marker_verdict(v) {
        return Some(marker);
    }
    if is_oom_text(v) {
        return Some(("memory", "heap-out-of-memory"));
    }
    let norm = norm_words(v);
    let parts: Vec<&str> = norm.split_whitespace().collect();
    let words: Vec<String> = expand_words(&parts)
        .iter()
        .map(|w| singular(w))
        .collect();
    assertion_verdict(&words, bare)
}

fn array_element_spans(raw: &str) -> Option<Vec<(usize, usize)>> {
    let b = raw.as_bytes();
    let mut i = 0;
    while i < b.len() && b[i].is_ascii_whitespace() {
        i += 1;
    }
    if i >= b.len() || b[i] != b'[' {
        return None;
    }
    i += 1;
    let mut out = Vec::new();
    loop {
        while i < b.len() && b[i].is_ascii_whitespace() {
            i += 1;
        }
        if i < b.len() && b[i] == b']' {
            return Some(out);
        }
        let end = scan_value(raw, i)?;
        out.push((i, end));
        i = end;
        while i < b.len() && b[i].is_ascii_whitespace() {
            i += 1;
        }
        if i < b.len() && b[i] == b',' {
            i += 1;
        }
    }
}

#[derive(Clone, Copy, PartialEq)]
enum ScanCtx {
    Root,
    Dom,
    Body,
    BodyChildren,
    Generic,
}

/// Dom/top structural saboot ek jad se (fix12, supervisor mirror):
/// iterative span scan, page content (title/attrs/text/tag/logs/
/// result) saboot nahi, token-arth parivar + dom.error/status
/// value + unknown field error-ish value pakda jata hai.
fn scan_evidence(text: &str) -> Option<(&'static str, String)> {
    let mut candidates: Vec<(u8, &'static str, String)> = Vec::new();
    let mut stack: Vec<(usize, usize, ScanCtx, usize)> =
        vec![(0, text.len(), ScanCtx::Root, 0)];
    let mut seen = 0usize;
    while let Some((start, end, ctx, depth)) = stack.pop() {
        seen += 1;
        if seen > 200_000 || depth > 2000 {
            candidates.push((50, "error", "evidence-shape".to_string()));
            break;
        }
        let slice = &text[start..end];
        let trimmed = slice.trim_start();
        if trimmed.starts_with('[') {
            if let Some(spans) = array_element_spans(slice) {
                let elem_ctx = if ctx == ScanCtx::BodyChildren {
                    ScanCtx::Body
                } else {
                    ScanCtx::Generic
                };
                for (s, e) in spans {
                    stack.push((start + s, start + e, elem_ctx, depth + 1));
                }
            }
            continue;
        }
        if !trimmed.starts_with('{') {
            continue;
        }
        let fields = match top_fields(slice) {
            Some(f) => f,
            None => continue,
        };
        for (key, raw, vs, ve) in &fields {
            let compact = compact_key(key);
            let (abs_s, abs_e) = (start + vs, start + ve);
            let raw_trim = raw.trim();
            let is_container = raw_trim.starts_with('{') || raw_trim.starts_with('[');
            match ctx {
                ScanCtx::Root => {
                    if matches!(
                        compact.as_str(),
                        "status" | "result" | "logs" | "exit" | "elapsedms"
                            | "peakrssmb" | "netns" | "outputbytes"
                            | "snapshotattempts" | "scriptsrun" | "scripterrors"
                            | "callbackerrors" | "error" | "hangreason"
                            | "snapshoterror" | "callbacktimeouts" | "logcaphits"
                            | "logsdropped" | "statuscorrectedfrom" | "statusraw"
                    ) {
                        continue;
                    }
                    if compact == "dom" {
                        if raw_trim.starts_with('{') {
                            stack.push((abs_s, abs_e, ScanCtx::Dom, depth + 1));
                        }
                        continue;
                    }
                    if compact == "seed" {
                        if is_container {
                            stack.push((abs_s, abs_e, ScanCtx::Generic, depth + 1));
                        }
                        continue;
                    }
                }
                ScanCtx::Dom => {
                    if matches!(compact.as_str(), "title" | "nodecount") {
                        continue;
                    }
                    if compact == "body" {
                        if raw_trim.starts_with('{') {
                            stack.push((abs_s, abs_e, ScanCtx::Body, depth + 1));
                        }
                        continue;
                    }
                }
                ScanCtx::Body => {
                    if matches!(compact.as_str(), "tag" | "text" | "attrs") {
                        continue;
                    }
                    if compact == "children" {
                        if raw_trim.starts_with('[') {
                            stack.push((abs_s, abs_e, ScanCtx::BodyChildren, depth + 1));
                        } else if value_has_evidence_raw(raw, 0) {
                            candidates.push((50, "error", "evidence-shape".to_string()));
                        }
                        continue;
                    }
                }
                _ => {}
            }
            let (kind, tokens) = classify_key(key);
            match kind {
                Some("error") => {
                    if value_has_evidence_raw(raw, 0) {
                        let mut leaves = Vec::new();
                        scalar_leaves_raw(raw, &mut leaves, 0);
                        let marker = leaves.iter().find_map(|l| marker_verdict(l));
                        match marker {
                            Some((status, label))
                                if matches!(status, "hang" | "timeout" | "memory" | "killed") =>
                            {
                                let pri = match status {
                                    "timeout" => 10,
                                    "killed" => 12,
                                    "memory" => 15,
                                    _ => 20,
                                };
                                candidates.push((pri, status, label.to_string()));
                            }
                            Some((status, label)) => {
                                candidates.push((45, status, label.to_string()));
                            }
                            None => candidates.push((
                                40,
                                "error",
                                "callback-error".to_string(),
                            )),
                        }
                    }
                    if is_container {
                        stack.push((abs_s, abs_e, ScanCtx::Generic, depth + 1));
                    }
                }
                Some("negated") => {
                    if negated_evidence_raw(&tokens, raw) {
                        candidates.push((40, "error", "callback-error".to_string()));
                    } else if let Some((status, label)) =
                        unknown_value_verdict_raw(raw, 0, false)
                    {
                        // Negation bhes me error-ish value saboot.
                        let pri = match status {
                            "timeout" => 10,
                            "killed" => 12,
                            "memory" => 15,
                            "hang" => 20,
                            _ => 41,
                        };
                        candidates.push((pri, status, label.to_string()));
                    }
                    if is_container {
                        stack.push((abs_s, abs_e, ScanCtx::Generic, depth + 1));
                    }
                }
                Some("goodstate") => {
                    if good_evidence_raw(raw) {
                        candidates.push((40, "error", "callback-error".to_string()));
                    }
                    if is_container {
                        stack.push((abs_s, abs_e, ScanCtx::Generic, depth + 1));
                    }
                }
                Some("status") => {
                    if let Some((status, label)) = status_verdict_raw(raw) {
                        let pri = match status {
                            "timeout" => 10,
                            "killed" => 12,
                            "memory" => 15,
                            "hang" => 20,
                            _ => 41,
                        };
                        candidates.push((pri, status, label.to_string()));
                    }
                    if is_container {
                        stack.push((abs_s, abs_e, ScanCtx::Generic, depth + 1));
                    }
                }
                Some("config") => {
                    // Config seema benign, par value marker/
                    // subject-bad-state ya list/dict saboot ho to
                    // bhes nahi chalega; akela bad-shabd enum chhoot.
                    if let Some((status, label)) =
                        unknown_value_verdict_raw(raw, 0, false)
                    {
                        let pri = match status {
                            "timeout" => 10,
                            "killed" => 12,
                            "memory" => 15,
                            "hang" => 20,
                            _ => 45,
                        };
                        candidates.push((pri, status, label.to_string()));
                    } else if is_container && value_has_evidence_raw(raw, 0) {
                        candidates.push((40, "error", "callback-error".to_string()));
                    }
                    if is_container {
                        stack.push((abs_s, abs_e, ScanCtx::Generic, depth + 1));
                    }
                }
                Some("settled") => {
                    if settled_evidence(&tokens, raw) {
                        let label = if tokens.iter().any(|t| t == "async" || t == "promise") {
                            "unsettled-async"
                        } else {
                            "unsettled-timers"
                        };
                        candidates.push((42, "error", label.to_string()));
                    }
                    if is_container {
                        stack.push((abs_s, abs_e, ScanCtx::Generic, depth + 1));
                    }
                }
                Some("truncated") => {
                    if truncated_evidence(raw) {
                        candidates.push((44, "error", "snapshot-truncated".to_string()));
                    }
                    if is_container {
                        stack.push((abs_s, abs_e, ScanCtx::Generic, depth + 1));
                    }
                }
                Some("counter") => {
                    if raw_trim != "null" {
                        match raw_trim.parse::<f64>() {
                            Ok(n) if n > 0.0 => {
                                if tokens.iter().any(|t| t == "timeout") {
                                    candidates.push((
                                        20,
                                        "hang",
                                        "callback-timeout".to_string(),
                                    ));
                                } else {
                                    candidates.push((43, "error", "log-cap".to_string()));
                                }
                            }
                            Ok(n) if n == 0.0 => {}
                            _ => candidates.push((
                                41,
                                "error",
                                format!("counter-type:{key}"),
                            )),
                        }
                    }
                }
                _ => {
                    // Fix13: unknown field kahin bhi ho, value
                    // recursively scan; page content field context
                    // me hi chhoote hain, yahan aate nahi.
                    if let Some((status, label)) =
                        unknown_value_verdict_raw(raw, 0, true)
                    {
                        let pri = match status {
                            "timeout" => 10,
                            "killed" => 12,
                            "memory" => 15,
                            "hang" => 20,
                            _ => 41,
                        };
                        candidates.push((pri, status, label.to_string()));
                    }
                    if is_container {
                        stack.push((abs_s, abs_e, ScanCtx::Generic, depth + 1));
                    }
                }
            }
        }
    }
    candidates.sort_by_key(|c| c.0);
    candidates.into_iter().next().map(|(_, s, e)| (s, e))
}


/// 'ok' ke saboot ki jaanch (fix11 jad, supervisor mirror).
fn ok_verdict(fields: &[TopField], text: &str) -> Option<(&'static str, String)> {
    if let Some(raw) = field_raw(fields, "exit") {
        if raw != "null" {
            match strict_int_token(raw) {
                None => return Some(("error", "exit-type".to_string())),
                Some(e) if e < 0 => return Some(("killed", format!("signal-{}", -e))),
                Some(e) if e > 0 => return Some(("error", format!("exit-{e}"))),
                _ => {}
            }
        }
    }
    if let Some(raw) = field_raw(fields, "error") {
        if raw != "null" {
            match unescape_json_string(raw) {
                Some(e) if !is_blank(&e) => return Some((error_verdict(&e), e)),
                Some(_) => {}
                None => return Some(("error", "error-type".to_string())),
            }
        }
    }
    let mut callback_timeouts = 0u64;
    let mut log_cap_hits = 0u64;
    let mut logs_dropped = 0u64;
    let mut scripts_run: Option<u64> = None;
    for name in [
        "callbackTimeouts",
        "logCapHits",
        "logsDropped",
        "activeTimersAtEnd",
        "pendingAsyncAtEnd",
        "unhandledRejections",
        "scriptsRun",
    ] {
        match strict_counter(fields, name) {
            Some(Err(())) => {
                // -0 strict_counter me 0 hai; null counter type hai
                // supervisor me null chhodta hai, yahan bhi waisa hi.
                if field_raw(fields, name) == Some("null") {
                    continue;
                }
                return Some(("error", format!("counter-type:{name}")));
            }
            Some(Ok(v)) => match name {
                "callbackTimeouts" => callback_timeouts = v,
                "logCapHits" => log_cap_hits = v,
                "logsDropped" => logs_dropped = v,
                "scriptsRun" => scripts_run = Some(v),
                _ => {}
            },
            None => {}
        }
    }
    if let Some(raw) = field_raw(fields, "settled") {
        if raw != "null" && raw != "true" && raw != "false" {
            return Some(("error", "field-type:settled".to_string()));
        }
    }
    let mut hang_reason: Option<String> = None;
    let mut snap_err: Option<String> = None;
    for name in ["hangReason", "snapshotError"] {
        if let Some(raw) = field_raw(fields, name) {
            if raw != "null" {
                match unescape_json_string(raw) {
                    Some(v) if !is_blank(&v) => {
                        if name == "hangReason" {
                            hang_reason = Some(v);
                        } else {
                            snap_err = Some(v);
                        }
                    }
                    Some(_) => {}
                    None => return Some(("error", format!("field-type:{name}"))),
                }
            }
        }
    }
    let script_vals = match err_values(field_raw(fields, "scriptErrors")) {
        Ok(v) => v,
        Err(()) => return Some(("error", "error-list-type:scriptErrors".to_string())),
    };
    let cb_vals = match err_values(field_raw(fields, "callbackErrors")) {
        Ok(v) => v,
        Err(()) => {
            return Some(("error", "error-list-type:callbackErrors".to_string()));
        }
    };
    if let Some(raw) = field_raw(fields, "logs") {
        match array_elements(raw) {
            Some(elements)
                if elements
                    .iter()
                    .all(|e| unescape_json_string(e).is_some()) => {}
            _ => return Some(("error", "logs-type".to_string())),
        }
    }
    let mut candidates: Vec<(u8, &'static str, String)> = Vec::new();
    for e in &script_vals {
        if let Some((status, label)) = marker_verdict(e) {
            let pri = match status {
                "timeout" => 10,
                "killed" => 12,
                "memory" => 15,
                "hang" => 20,
                _ => 46,
            };
            candidates.push((pri, status, label.to_string()));
        }
    }
    if callback_timeouts > 0 || hang_reason.is_some() {
        candidates.push((
            20,
            "hang",
            hang_reason.unwrap_or_else(|| "callback-timeout".to_string()),
        ));
    }
    if let Some(se) = snap_err {
        if matches!(marker_verdict(&se), Some(("hang", _))) {
            candidates.push((21, "hang", "snapshot-timeout".to_string()));
        } else {
            candidates.push((35, "error", se));
        }
    }
    for e in &cb_vals {
        // callbackErrors host-likha hai: timed-out phrase hang hai,
        // marker timeout se pehle (purana niyam barkarar).
        if norm_words(e) == "guest threw message timeout"
            || format!(" {} ", norm_words(e)).contains(" timed out ")
        {
            candidates.push((22, "hang", "callback-timeout".to_string()));
        } else if let Some((status, label)) = marker_verdict(e) {
            if matches!(status, "hang" | "timeout" | "memory" | "killed") {
                let pri = match status {
                    "timeout" => 10,
                    "killed" => 12,
                    "memory" => 15,
                    _ => 22,
                };
                candidates.push((pri, status, label.to_string()));
            }
        }
    }
    if !cb_vals.is_empty() {
        candidates.push((40, "error", "callback-error".to_string()));
    }
    if log_cap_hits > 0 || logs_dropped > 0 {
        candidates.push((43, "error", "log-cap".to_string()));
    }
    if let Some((status, label)) = scan_evidence(text) {
        let pri = match status {
            "timeout" => 10,
            "killed" => 12,
            "memory" => 15,
            "hang" => 23,
            _ => 41,
        };
        candidates.push((pri, status, label));
    }
    if !script_vals.is_empty() && scripts_run == Some(0) {
        candidates.push((47, "error", "script-error".to_string()));
    }
    if !matches!(field_raw(fields, "dom"), Some(raw) if raw.starts_with('{')) {
        candidates.push((60, "error", "dom-missing".to_string()));
    }
    candidates.sort_by_key(|c| c.0);
    candidates.into_iter().next().map(|(_, s, e)| (s, e))
}


/// Supervisor process ka asal ant (fix8): JSON jo bhi bole, process
/// sach usse upar hai. Ok sirf saaf exit par bachta hai.
#[derive(Clone, Copy, PartialEq)]
enum ProcExit {
    Clean,
    Code(i32),
    Signal(i32),
    Unknown,
}

fn parse_outcome(
    text: &str,
    output_bytes: usize,
    proc_exit: ProcExit,
    stderr_oom: bool,
) -> Result<JsOutcome, String> {
    // Ek hi sachha JSON: duplicate key / kharab grammar fail-closed.
    validate_strict_json(text)?;
    let fields = top_fields(text)
        .ok_or_else(|| "js-output-json-kharab (fail-closed)".to_string())?;
    let get = |name: &str| field_raw(&fields, name).map(|v| v.to_string());
    let get_string = |name: &str| field_string(&fields, name);
    let get_u64 = |name: &str| get(name).and_then(|v| v.parse::<u64>().ok());
    let mut status = get_string("status")
        .ok_or_else(|| "js-output-status-nahi (fail-closed)".to_string())?;
    // Anjaan label = toota trusted layer, fail-closed. 'super-ok'
    // jaisa shabd caller ko gumrah nahi karega.
    if !matches!(
        status.as_str(),
        "ok" | "timeout" | "hang" | "killed" | "error" | "denied" | "memory"
    ) {
        return Err(format!(
            "js-output-status-unknown: {status} (fail-closed)"
        ));
    }
    if proc_exit == ProcExit::Unknown {
        // Supervisor reap hi nahi hua: process sach anjaan, ok ka
        // daava bharose ke layak nahi (fail-closed).
        return Err("js-supervisor-exit-unknown (fail-closed)".to_string());
    }
    let mut error = get_string("error").filter(|e| !e.is_empty());
    let snapshot_error = get_string("snapshotError").filter(|e| !e.is_empty());
    let script_errors_json = get("scriptErrors");
    let callback_errors_json = get("callbackErrors");
    // Teesri parat (fix7 + fix8): process sach sabse upar, phir ok
    // ke saboot. Sirf downgrade, kabhi upgrade nahi; dom/logs
    // chhoote nahi (overblock nahi, sirf sach). Non-ok + nonzero
    // exit barkarar hai (supervisor denied/error par nonzero deta
    // hai), par signal death 'memory' chhod kar har label ko
    // 'killed' karta hai — kill kabhi chhupa nahi.
    let verdict: Option<(&'static str, String)> = match proc_exit {
        ProcExit::Signal(n) if status != "memory" => {
            Some(("killed", format!("signal-{n}")))
        }
        _ if status != "ok" => None,
        ProcExit::Code(c) => Some(("error", format!("exit-{c}"))),
        // Stderr OOM rolling scan se aata hai (8KiB rakhe-buf ke
        // paar wala phrase bhi saboot hai, fix9).
        _ if stderr_oom => {
            Some(("memory", "heap-out-of-memory".to_string()))
        }
        _ => ok_verdict(&fields, text),
    };
    // Raw JSON bhi wahi bole jo status field bolta hai, warna raw
    // padhne wala caller phir jhootha 'ok' dekhega. Badlaav sirf
    // top-level status/error span par hai (nested dom status surakshit).
    let mut raw_json = text.to_string();
    if let Some((new_status, reason)) = verdict {
        status = new_status.to_string();
        error = Some(reason.clone());
        let mut edits: Vec<(usize, usize, String)> = Vec::new();
        if let Some((_, _, start, end)) =
            fields.iter().find(|(k, _, _, _)| k == "status")
        {
            edits.push((*start, *end, json_escape(&status)));
            match fields.iter().find(|(k, _, _, _)| k == "error") {
                Some((_, _, es, ee)) => {
                    edits.push((*es, *ee, json_escape(&reason)));
                }
                None => {
                    edits.push((
                        *end,
                        *end,
                        format!(",\"error\":{}", json_escape(&reason)),
                    ));
                }
            }
        }
        edits.sort_by_key(|(start, _, _)| std::cmp::Reverse(*start));
        for (start, end, replacement) in edits {
            raw_json.replace_range(start..end, &replacement);
        }
    }
    let dom_json = match get("dom") {
        Some(v) if v != "null" => Some(v),
        _ => None,
    };
    // logs: string array scan.
    let mut logs = Vec::new();
    if let Some(raw) = get("logs") {
        let b = raw.as_bytes();
        let mut i = 0;
        while i < b.len() {
            if b[i] == b'"' {
                if let Some(end) = scan_string(&raw, i) {
                    if let Some(s) = unescape_json_string(&raw[i..end]) {
                        if logs.len() < 20_000 {
                            logs.push(s);
                        }
                    }
                    i = end;
                    continue;
                }
            }
            i += 1;
        }
    }
    Ok(JsOutcome {
        status,
        error,
        dom_json,
        snapshot_error,
        snapshot_attempts: get_u64("snapshotAttempts"),
        logs,
        script_errors_json,
        callback_errors_json,
        leftover_killed: false,
        scripts_run: get_u64("scriptsRun"),
        seed_json: get("seed"),
        elapsed_ms: get_u64("elapsedMs"),
        peak_rss_mb: get_u64("peakRssMb"),
        netns: get("netns").map(|v| v == "true"),
        output_bytes,
        raw_json,
    })
}

// Debug bhi log raasta hai (fix8 na-echo niyam): DOM/logs/script
// error/title/final-URL-path-query/content-type value kabhi nahi —
// sirf status/ginti/origin. Asal snapshot data-plane field me hai.
impl std::fmt::Debug for JsConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("JsConfig")
            .field("supervisor_path_set", &self.supervisor_path.is_some())
            .field("timeout", &self.timeout)
            .field("snapshot_timeout", &self.snapshot_timeout)
            .field("heap_mb", &self.heap_mb)
            .field("rss_mb", &self.rss_mb)
            .field("allow_no_netns", &self.allow_no_netns)
            .finish()
    }
}
impl std::fmt::Debug for JsOutcome {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Status sirf allowlist shabd (fix9, fix8 OBSERVE band).
        let status = match self.status.as_str() {
            "ok" | "timeout" | "error" | "denied" | "memory" => self.status.as_str(),
            _ => "<redacted>",
        };
        f.debug_struct("JsOutcome")
            .field("status", &status)
            .field("error", &self.error.as_ref().map(|_| "<redacted>"))
            .field("dom_bytes", &self.dom_json.as_ref().map(|s| s.len()))
            .field("logs", &self.logs.len())
            .field("output_bytes", &self.output_bytes)
            .finish_non_exhaustive()
    }
}
impl std::fmt::Debug for JsStage {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            JsStage::Ran { outcome, stats, title } => f
                .debug_struct("JsStage::Ran")
                .field("outcome", outcome)
                .field("stats", stats)
                .field("title_chars", &title.chars().count())
                .finish(),
            JsStage::Skipped { reason } => {
                // Reason sirf tay allowlist roop (fix9 OBSERVE band).
                let shown: &str = match reason.as_str() {
                    "not-run"
                    | "content-type-unsupported"
                    | "charset-unsupported"
                    | "body-too-large-for-js"
                    | "invalid-utf8" => reason.as_str(),
                    r if r.strip_prefix("status-").is_some_and(|n| {
                        !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit())
                    }) =>
                    {
                        reason.as_str()
                    }
                    _ => "<redacted>",
                };
                f.debug_struct("JsStage::Skipped")
                    .field("reason", &shown)
                    .finish()
            }
            JsStage::Failed { error, stats } => f
                .debug_struct("JsStage::Failed")
                .field("error_bytes", &error.len())
                .field("stats", stats)
                .finish(),
        }
    }
}
impl std::fmt::Debug for PipelineOutcome {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PipelineOutcome")
            .field("status", &self.status)
            .field("final_origin", &crate::redact::safe_url_str(&self.final_url))
            .field("body_bytes", &self.body_bytes)
            .field("wire_bytes", &self.wire_bytes)
            .field("cookies_stored", &self.cookies_stored)
            .field("cookies_refused", &self.cookies_refused)
            .field("js", &self.js)
            .finish()
    }
}
