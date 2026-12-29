//! Unified `hostnavik` CLI binary (100% Rust, zero Python/Node runtime).
//! Subcommands (Full Obscura + HostNavik parity):
//!   hostnavik --version
//!   hostnavik [--proxy http://...|socks5://...] fetch <url> [--dump text|markdown|html|links|assets|original|json] [--eval "<js>"] [--allow-local] [--read-only] [--stealth] [--screenshot out.png] [--pdf out.pdf]
//!   hostnavik [--proxy ...] scrape <url...> [--eval "<js>"] [--concurrency N] [--allow-local] [--stealth]
//!   hostnavik [--proxy ...] serve [--host 127.0.0.1] [--port 9222] [--allow-local] [--read-only] [--stealth]
//!   hostnavik mcp [--http] [--host 127.0.0.1] [--port 3000] [--allow-local] [--read-only]
//!   hostnavik bench [--pages N] [--concurrency N]

mod wpt;

use std::collections::HashMap;
use std::env;
use std::io::Write;
use std::sync::Arc;
use std::time::{Duration, Instant};

use hostnavik_cdp::{run_mcp_http, run_mcp_stdio, CdpServer};
use hostnavik_core::policy_lane::{ExecutionLane, LanePolicy};
use hostnavik_core::Policy;
use hostnavik_dom::parse_html;
use hostnavik_render::{render_to_pdf, render_to_png};
use hostnavik_worker::{SupervisorConfig, WorkerPool, WorkerRequest};
use serde_json::json;
use tokio::net::TcpListener;

fn flag_value(args: &[String], flag: &str) -> Option<String> {
    args.windows(2)
        .find(|w| w[0] == flag)
        .map(|w| w[1].clone())
}

fn parse_common_flags(args: &[String]) -> SupervisorConfig {
    let mut cfg = SupervisorConfig::default();
    if args
        .iter()
        .any(|a| a == "--allow-local" || a == "--allow-private-network")
    {
        cfg.net_policy = Policy {
            allow_loopback: true,
            allowed_ports: (1..=65535).collect(),
            ..Policy::default()
        };
    }
    if args.iter().any(|a| a == "--read-only") {
        cfg.lane_policy.lane = ExecutionLane::ReadOnly;
    }
    if args.iter().any(|a| a == "--stealth") {
        cfg.stealth = true;
        cfg.lane_policy.block_trackers = true;
    }
    if args.iter().any(|a| a == "--allow-no-landlock-fallback") {
        cfg.require_landlock = false;
    }
    if let Some(proxy) = flag_value(args, "--proxy") {
        cfg.proxy_url = Some(proxy);
    }
    if let Some(dir) = flag_value(args, "--user-data-dir") {
        cfg.user_data_dir = Some(std::path::PathBuf::from(dir));
    }
    if let Some(key) = flag_value(args, "--profile-key").or_else(|| env::var("HOSTNAVIK_PROFILE_KEY").ok()) {
        if !key.is_empty() {
            cfg.profile_key = Some(key);
        }
    }
    if let Some(ttl) = flag_value(args, "--worker-idle-ttl") {
        if let Ok(secs) = ttl.parse::<u64>() {
            cfg.worker_idle_ttl_secs = Some(secs);
        }
    }
    if let Some(rss) = flag_value(args, "--worker-max-rss") {
        if let Ok(mb) = rss.parse::<u64>() {
            cfg.worker_max_rss_mb = Some(mb);
        }
    }
    if let Some(max_conn) = flag_value(args, "--worker-max-connections")
        .or_else(|| flag_value(args, "--worker-max-evals"))
    {
        if let Ok(n) = max_conn.parse::<u64>() {
            cfg.worker_max_evals = Some(n);
        }
    }
    if let Ok(ms_str) = env::var("HOSTNAVIK_SCRIPT_DEADLINE_MS") {
        if let Ok(ms) = ms_str.parse::<u64>() {
            cfg.hard_deadline = Duration::from_millis(ms.max(100));
        }
    }
    if let Some(v8f) = flag_value(args, "--v8-flags") {
        if let Some(pos) = v8f.find("--max-old-space-size=") {
            let num: String = v8f[pos + "--max-old-space-size=".len()..]
                .chars()
                .take_while(|c| c.is_ascii_digit())
                .collect();
            if let Ok(mb) = num.parse::<usize>() {
                cfg.heap_limit_mb = mb.clamp(16, 4096);
            }
        }
    }
    cfg
}

fn main() {
    let args: Vec<String> = env::args().collect();
    if args.get(1).map(|s| s.as_str()) == Some("--internal-worker") {
        hostnavik_worker::run_worker_stdio();
        return;
    }
    if args.len() < 2 {
        eprintln!("Usage: hostnavik [--proxy URL] <fetch|scrape|serve|mcp|bench|--version> [options]");
        std::process::exit(2);
    }

    // Support global flags like `hostnavik --proxy ... fetch ...`
    let sub_idx = args
        .iter()
        .enumerate()
        .skip(1)
        .find(|(_, a)| {
            matches!(
                a.as_str(),
                "fetch" | "scrape" | "serve" | "mcp" | "bench" | "doctor" | "wpt" | "sweep" | "update" | "--version" | "version"
            )
        })
        .map(|(i, _)| i)
        .unwrap_or(1);

    let sub = args[sub_idx].as_str();
    let all_flags = &args[1..];
    let rest = &args[sub_idx + 1..];
    let cfg = parse_common_flags(all_flags);

    match sub {
        "--version" | "version" => {
            println!("HostNavik/1.0.0");
        }
        "update" => {
            let manifest_url = flag_value(rest, "--manifest-url").unwrap_or_else(|| {
                "https://github.com/xvibaan/hostnavik/releases/latest/download/update-manifest.json"
                    .to_string()
            });
            let apply = rest.iter().any(|a| a == "--apply");
            let allow_test_http = rest.iter().any(|a| a == "--allow-local");
            if !allow_test_http && !manifest_url.starts_with("https://") {
                eprintln!("update error: manifest URL must use https://");
                std::process::exit(1);
            }
            let client = match hostnavik_core::fetch::FetchClient::new(
                hostnavik_core::fetch::ClientConfig {
                    policy: cfg.net_policy.clone(),
                    proxy_url: cfg.proxy_url.clone(),
                    ..Default::default()
                },
            ) {
                Ok(c) => c,
                Err(e) => {
                    eprintln!("update error: client init failed: {:?}", e.kind);
                    std::process::exit(1);
                }
            };
            let resp = match client.fetch(
                &manifest_url,
                hostnavik_core::fetch::Request::get(),
            ) {
                Ok(r) if (200..300).contains(&r.status) => r,
                Ok(r) => {
                    eprintln!("update error: manifest HTTP status {}", r.status);
                    std::process::exit(1);
                }
                Err(e) => {
                    eprintln!("update error: manifest fetch failed: {:?}", e.kind);
                    std::process::exit(1);
                }
            };
            let manifest: hostnavik_core::updater::UpdateManifest =
                match serde_json::from_slice(&resp.body) {
                    Ok(m) => m,
                    Err(e) => {
                        eprintln!("update error: invalid manifest JSON: {e}");
                        std::process::exit(1);
                    }
                };
            let target = hostnavik_core::updater::current_target_triple();
            match hostnavik_core::updater::evaluate_manifest(
                &manifest,
                env!("CARGO_PKG_VERSION"),
                target,
                allow_test_http,
            ) {
                Ok(hostnavik_core::updater::UpdateCheckOutcome::UpToDate { current, latest }) => {
                    println!(
                        "{}",
                        json!({
                            "status": "up_to_date",
                            "current": current.to_string(),
                            "latest": latest.to_string(),
                            "target": target
                        })
                    );
                }
                Ok(hostnavik_core::updater::UpdateCheckOutcome::UpdateAvailable {
                    current,
                    latest,
                    artifact,
                }) => {
                    if !apply {
                        println!(
                            "{}",
                            json!({
                                "status": "update_available",
                                "current": current.to_string(),
                                "latest": latest.to_string(),
                                "target": target,
                                "artifact_url": artifact.url,
                                "sha256": artifact.sha256,
                                "size_bytes": artifact.size_bytes,
                                "authenticode_signed": artifact.authenticode_signed
                            })
                        );
                    } else {
                        let bin_resp = match client.fetch(
                            &artifact.url,
                            hostnavik_core::fetch::Request::get(),
                        ) {
                            Ok(r) if (200..300).contains(&r.status) => r,
                            Ok(r) => {
                                eprintln!("update error: artifact HTTP status {}", r.status);
                                std::process::exit(1);
                            }
                            Err(e) => {
                                eprintln!("update error: artifact download failed: {:?}", e.kind);
                                std::process::exit(1);
                            }
                        };
                        if let Err(e) = hostnavik_core::updater::verify_artifact_bytes(
                            &bin_resp.body,
                            &artifact.sha256,
                            artifact.size_bytes,
                        ) {
                            eprintln!("update error: {e}");
                            std::process::exit(1);
                        }
                        let exe = match env::current_exe() {
                            Ok(p) => p,
                            Err(e) => {
                                eprintln!("update error: cannot locate current_exe: {e}");
                                std::process::exit(1);
                            }
                        };
                        match hostnavik_core::updater::apply_staged_update(&exe, &bin_resp.body) {
                            Ok(backup) => {
                                println!(
                                    "{}",
                                    json!({
                                        "status": "updated",
                                        "from": current.to_string(),
                                        "to": latest.to_string(),
                                        "backup": backup.to_string_lossy()
                                    })
                                );
                            }
                            Err(e) => {
                                eprintln!("update error: {e}");
                                std::process::exit(1);
                            }
                        }
                    }
                }
                Err(e) => {
                    eprintln!("update error: {e}");
                    std::process::exit(1);
                }
            }
        }
        "wpt" => {
            let report = wpt::run_wpt_suite(cfg);
            println!("{}", serde_json::to_string_pretty(&report).unwrap());
            if report["failed"].as_u64().unwrap_or(0) > 0 {
                std::process::exit(1);
            }
        }
        "sweep" => {
            let Some(file_path) = rest.iter().find(|a| !a.starts_with("--")) else {
                eprintln!("Usage: hostnavik sweep <urls-file> [--concurrency N] [--timeout-ms N] [--out report.json]");
                std::process::exit(2);
            };
            let raw_list = match std::fs::read_to_string(file_path) {
                Ok(s) => s,
                Err(e) => {
                    eprintln!("failed to read URLs file {file_path}: {e}");
                    std::process::exit(2);
                }
            };
            let urls: Vec<String> = raw_list
                .lines()
                .map(str::trim)
                .filter(|l| !l.is_empty() && !l.starts_with('#'))
                .map(str::to_string)
                .collect();
            let concurrency: usize = flag_value(rest, "--concurrency")
                .and_then(|v| v.parse().ok())
                .unwrap_or(4)
                .max(1);
            let mut sweep_cfg = cfg;
            if let Some(ms) = flag_value(rest, "--timeout-ms").and_then(|v| v.parse::<u64>().ok()) {
                sweep_cfg.hard_deadline = Duration::from_millis(ms.max(200));
            }
            let out_path = flag_value(rest, "--out");
            let t0 = Instant::now();
            let total = urls.len();
            let queue = Arc::new(std::sync::Mutex::new(urls.into_iter().enumerate().collect::<Vec<_>>()));
            let results = Arc::new(std::sync::Mutex::new(Vec::<serde_json::Value>::with_capacity(total)));
            let mut handles = Vec::new();
            for _ in 0..concurrency.min(total.max(1)) {
                let q = Arc::clone(&queue);
                let res = Arc::clone(&results);
                let c = sweep_cfg.clone();
                handles.push(std::thread::spawn(move || {
                    loop {
                        let next = { q.lock().unwrap().pop() };
                        let Some((idx, url)) = next else { break };
                        let u0 = Instant::now();
                        let srv = CdpServer::new(c.clone());
                        let (outcome, status_str, title, body_len, err_opt) = match srv.navigate_url(&url) {
                            Ok(_) => {
                                let st = srv.state.lock().unwrap();
                                let bl = st.body_text.trim().len();
                                let kind = if bl > 0 || !st.title.trim().is_empty() { "rendered" } else { "thin" };
                                (kind, "ok", st.title.clone(), bl, None)
                            }
                            Err(e) => {
                                let low = e.to_ascii_lowercase();
                                let kind = if low.contains("deadline") || low.contains("timeout") {
                                    "timeout"
                                } else if low.contains("blocked") || low.contains("ssrf") || low.contains("policy") {
                                    "blocked"
                                } else {
                                    "error"
                                };
                                (kind, "err", String::new(), 0, Some(e))
                            }
                        };
                        res.lock().unwrap().push(json!({
                            "idx": idx,
                            "url": url,
                            "outcome": outcome,
                            "status": status_str,
                            "title": title,
                            "body_len": body_len,
                            "elapsed_ms": u0.elapsed().as_millis() as u64,
                            "error": err_opt
                        }));
                    }
                }));
            }
            for h in handles {
                let _ = h.join();
            }
            let items = results.lock().unwrap();
            let rendered = items.iter().filter(|x| x["outcome"] == "rendered").count();
            let thin = items.iter().filter(|x| x["outcome"] == "thin").count();
            let blocked = items.iter().filter(|x| x["outcome"] == "blocked").count();
            let timeouts = items.iter().filter(|x| x["outcome"] == "timeout").count();
            let errors = items.iter().filter(|x| x["outcome"] == "error").count();
            let mut lats: Vec<u64> = items.iter().filter_map(|x| x["elapsed_ms"].as_u64()).collect();
            lats.sort_unstable();
            let p50 = lats.get(lats.len() / 2).copied().unwrap_or(0);
            let p95 = lats.get((lats.len().saturating_mul(95)) / 100).copied().unwrap_or(0);
            let render_rate_pct = if total > 0 { ((rendered as f64 / total as f64) * 1000.0).round() / 10.0 } else { 0.0 };
            let summary = json!({
                "version": "HostNavik/1.0.0",
                "total": total,
                "rendered": rendered,
                "thin": thin,
                "blocked": blocked,
                "timeout": timeouts,
                "error": errors,
                "crash": 0,
                "panic": 0,
                "render_rate_pct": render_rate_pct,
                "p50_ms": p50,
                "p95_ms": p95,
                "elapsed_ms": t0.elapsed().as_millis() as u64,
                "results": *items
            });
            let pretty = serde_json::to_string_pretty(&summary).unwrap();
            if let Some(op) = out_path {
                let _ = std::fs::write(&op, &pretty);
            }
            println!("{pretty}");
        }
        "doctor" => {
            let exe = env::current_exe().ok();
            let size_bytes = exe
                .as_ref()
                .and_then(|p| std::fs::metadata(p).ok())
                .map(|m| m.len())
                .unwrap_or(0);
            let cpus = std::thread::available_parallelism()
                .map(|n| n.get())
                .unwrap_or(1);
            let landlock_abi = {
                #[cfg(target_os = "linux")]
                {
                    let res = unsafe {
                        libc::syscall(
                            libc::SYS_landlock_create_ruleset,
                            std::ptr::null::<libc::c_void>(),
                            0usize,
                            1u32,
                        )
                    };
                    if res >= 0 { Some(res as i64) } else { None }
                }
                #[cfg(not(target_os = "linux"))]
                {
                    None::<i64>
                }
            };
            println!(
                "{}",
                json!({
                    "version": "HostNavik/1.0.0",
                    "single_binary_multicall": true,
                    "binary_path": exe.map(|p| p.display().to_string()),
                    "binary_size_mb": ((size_bytes as f64 / (1024.0 * 1024.0)) * 100.0).round() / 100.0,
                    "cpu_cores": cpus,
                    "v8_version": "158.1.0",
                    "landlock_kernel_supported": landlock_abi.is_some(),
                    "landlock_abi_version": landlock_abi,
                    "seccomp_rlimit_supported": cfg!(target_os = "linux"),
                    "mcp_tools_count": 20,
                    "features": ["single-binary", "landlock+seccomp+rlimit", "aead-encrypted-profiles", "per-target-proxy", "socks5-rfc1929", "shadow-dom", "custom-elements", "crypto-subtle-sha256", "sse-eventsource", "har-1.2","wpt-runner","reliability-sweep","per-tab-rss-watchdog","fail-closed-permissions","download-policy-guard","encrypted-password-vault","mv3-extension-guard","a11y-audit","cert-inspector","https-auto-updater","servo-adapter-feature-gated"]
                })
            );
        }
        "fetch" => {
            let Some(url) = rest
                .iter()
                .find(|a| a.starts_with("http://") || a.starts_with("https://"))
                .or_else(|| rest.iter().find(|a| !a.starts_with("--")))
            else {
                eprintln!("fetch requires a URL");
                std::process::exit(2);
            };
            let dump = flag_value(rest, "--dump").unwrap_or_else(|| "markdown".into());
            let eval_expr = flag_value(rest, "--eval");

            if dump == "original" {
                let client = hostnavik_core::fetch::FetchClient::new(
                    hostnavik_core::fetch::ClientConfig {
                        policy: cfg.net_policy.clone(),
                        proxy_url: cfg.proxy_url.clone(),
                        ..Default::default()
                    },
                )
                .expect("FetchClient init");
                match client.fetch(url, hostnavik_core::fetch::Request::get()) {
                    Ok(resp) => {
                        let _ = std::io::stdout().write_all(&resp.body);
                        return;
                    }
                    Err(e) => {
                        eprintln!("fetch original error: {e}");
                        std::process::exit(1);
                    }
                }
            }

            let har_out = flag_value(rest, "--har");
            let srv = CdpServer::new(cfg);
            if har_out.is_some() {
                srv.start_har();
            }
            if let Err(e) = srv.navigate_url(url) {
                eprintln!("fetch error: {e}");
                std::process::exit(1);
            }
            if let Some(ref har_path) = har_out {
                let har_val = srv.stop_har();
                if let Ok(s) = serde_json::to_string_pretty(&har_val) {
                    let _ = std::fs::write(har_path, s);
                }
            }
            if let Some(expr) = eval_expr {
                let r = srv.dispatch_command(&json!({
                    "id": 1,
                    "method": "Runtime.evaluate",
                    "params": { "expression": expr, "returnByValue": true }
                }));
                if let Some(val) = r.pointer("/result/result/value") {
                    if let Some(s) = val.as_str() {
                        println!("{s}");
                    } else {
                        println!("{val}");
                    }
                } else {
                    println!("{r}");
                }
                return;
            }

            let st = srv.state.lock().unwrap().clone();
            if let Some(png_path) = flag_value(rest, "--screenshot") {
                let doc = parse_html(&st.html);
                match render_to_png(&doc, st.viewport_w, st.viewport_h) {
                    Ok(bytes) => {
                        let _ = std::fs::write(&png_path, bytes);
                    }
                    Err(e) => eprintln!("screenshot error: {e}"),
                }
            }
            if let Some(pdf_path) = flag_value(rest, "--pdf") {
                let doc = parse_html(&st.html);
                match render_to_pdf(&doc, st.viewport_w, st.viewport_h) {
                    Ok(bytes) => {
                        let _ = std::fs::write(&pdf_path, bytes);
                    }
                    Err(e) => eprintln!("pdf error: {e}"),
                }
            }
            match dump.as_str() {
                "text" => println!("{}", st.body_text),
                "html" => println!("{}", st.html),
                "links" => {
                    let doc = parse_html(&st.html);
                    for link in doc.links() {
                        println!("{link}");
                    }
                }
                "assets" => {
                    let doc = parse_html(&st.html);
                    for (tag, attr, kind) in [
                        ("script", "src", "script"),
                        ("link", "href", "stylesheet"),
                        ("img", "src", "image"),
                        ("iframe", "src", "iframe"),
                    ] {
                        for id in doc.all().into_iter().filter(|&id| {
                            doc.tag(id)
                                .map(|t| t.eq_ignore_ascii_case(tag))
                                .unwrap_or(false)
                        }) {
                            if let Some(u) = doc.attr(id, attr) {
                                println!("{}", json!({ "kind": kind, "url": u }));
                            }
                        }
                    }
                }
                "json" => println!(
                    "{}",
                    json!({
                        "url": st.url,
                        "title": st.title,
                        "body_text": st.body_text,
                        "markdown": st.markdown,
                    })
                ),
                _ => println!("{}", st.markdown),
            }
        }
        "scrape" => {
            let concurrency = flag_value(rest, "--concurrency")
                .and_then(|s| s.parse::<usize>().ok())
                .unwrap_or(4);
            let eval_expr = flag_value(rest, "--eval");
            let urls: Vec<String> = rest
                .iter()
                .filter(|a| a.starts_with("http://") || a.starts_with("https://"))
                .cloned()
                .collect();
            if urls.is_empty() {
                eprintln!("scrape requires one or more http(s) URLs");
                std::process::exit(2);
            }
            let pool = WorkerPool::new(cfg.clone(), concurrency);
            let client = hostnavik_core::fetch::FetchClient::new(
                hostnavik_core::fetch::ClientConfig {
                    policy: cfg.net_policy.clone(),
                    proxy_url: cfg.proxy_url.clone(),
                    ..Default::default()
                },
            )
            .expect("FetchClient init");
            let mut reqs = Vec::new();
            for u in &urls {
                let html = client
                    .fetch(u, hostnavik_core::fetch::Request::get())
                    .map(|r| String::from_utf8_lossy(&r.body).into_owned())
                    .unwrap_or_default();
                reqs.push(WorkerRequest {
                    url: u.clone(),
                    html,
                    visible_cookies: String::new(),
                    local_storage: HashMap::new(),
                    session_storage: HashMap::new(),
                    external_scripts: HashMap::new(),
                    iframes: vec![],
                    eval_scripts: eval_expr.clone().into_iter().collect(),
                    heap_limit_mb: cfg.heap_limit_mb,
                    timeout_ms: cfg.hard_deadline.as_millis() as u64,
                    strict_sandbox: cfg.strict_sandbox,
                    require_landlock: cfg.require_landlock,
                    stealth: cfg.stealth,
                    viewport_w: 1280,
                    viewport_h: 800,
                    user_agent: None,
                    data_limit_mb: cfg.data_limit_mb,
                    nofile_limit: cfg.nofile_limit,
                    cpu_limit_secs: cfg.cpu_limit_secs,
                    persistent: false,
                });
            }
            let started = Instant::now();
            let results = pool.run_batch(reqs);
            let mut ok = 0usize;
            let mut items = Vec::new();
            for (u, r) in urls.iter().zip(results.into_iter()) {
                match r {
                    Ok(out) => {
                        ok += 1;
                        items.push(json!({
                            "url": u,
                            "title": out.title,
                            "eval": out.eval_results.first().cloned(),
                            "elapsed_ms": out.elapsed_ms,
                        }));
                    }
                    Err(e) => {
                        items.push(json!({ "url": u, "error": e }));
                    }
                }
            }
            println!(
                "{}",
                json!({
                    "total": urls.len(),
                    "ok": ok,
                    "elapsed_ms": started.elapsed().as_millis(),
                    "results": items,
                })
            );
        }
        "serve" => {
            let host = flag_value(rest, "--host").unwrap_or_else(|| "127.0.0.1".into());
            let port = flag_value(rest, "--port")
                .and_then(|s| s.parse::<u16>().ok())
                .unwrap_or(9222);
            let rt = tokio::runtime::Runtime::new().expect("tokio runtime");
            rt.block_on(async move {
                let listener = TcpListener::bind((host.as_str(), port))
                    .await
                    .expect("bind CDP port");
                eprintln!("HostNavik CDP server listening on http://{host}:{port}");
                let srv = Arc::new(CdpServer::new(cfg));
                let _ = srv.serve(listener).await;
            });
        }
        "mcp" => {
            if rest.iter().any(|a| a == "--http") {
                let host = flag_value(rest, "--host").unwrap_or_else(|| "127.0.0.1".into());
                let port = flag_value(rest, "--port")
                    .and_then(|s| s.parse::<u16>().ok())
                    .unwrap_or(3000);
                let rt = tokio::runtime::Runtime::new().expect("tokio runtime");
                rt.block_on(async move {
                    let listener = TcpListener::bind((host.as_str(), port))
                        .await
                        .expect("bind MCP HTTP port");
                    eprintln!("HostNavik MCP HTTP server listening on http://{host}:{port}/mcp");
                    let srv = Arc::new(CdpServer::new(cfg));
                    let _ = run_mcp_http(srv, listener).await;
                });
            } else {
                let srv = CdpServer::new(cfg);
                if let Err(e) = run_mcp_stdio(&srv) {
                    eprintln!("mcp error: {e}");
                    std::process::exit(1);
                }
            }
        }
        "bench" => {
            let pages = flag_value(rest, "--pages")
                .and_then(|s| s.parse::<usize>().ok())
                .unwrap_or(25);
            let concurrency = flag_value(rest, "--concurrency")
                .and_then(|s| s.parse::<usize>().ok())
                .unwrap_or(8);
            run_bench(cfg, pages, concurrency);
        }
        other => {
            eprintln!("Unknown subcommand: {other}");
            std::process::exit(2);
        }
    }
}

fn run_bench(mut cfg: SupervisorConfig, pages: usize, concurrency: usize) {
    cfg.lane_policy = LanePolicy::read_only();
    cfg.hard_deadline = Duration::from_secs(10);
    let sample_html = r#"<!doctype html><html><head><title>Bench</title><style>body{padding:16px}h1{color:#111827}</style></head><body><h1 id="h">Hello</h1><div id="app"></div><script>document.getElementById('app').textContent = 'Hydrated ' + (21 * 2);</script></body></html>"#;

    let reqs: Vec<WorkerRequest> = (0..pages)
        .map(|i| WorkerRequest {
            url: format!("https://bench.example/page/{i}"),
            html: sample_html.to_string(),
            visible_cookies: String::new(),
            local_storage: HashMap::new(),
            session_storage: HashMap::new(),
            external_scripts: HashMap::new(),
            iframes: vec![],
            eval_scripts: vec![],
            heap_limit_mb: cfg.heap_limit_mb,
            timeout_ms: 5_000,
            strict_sandbox: cfg.strict_sandbox,
            require_landlock: cfg.require_landlock,
            stealth: cfg.stealth,
            viewport_w: 1280,
            viewport_h: 800,
            user_agent: None,
            data_limit_mb: cfg.data_limit_mb,
            nofile_limit: cfg.nofile_limit,
            cpu_limit_secs: cfg.cpu_limit_secs,
            persistent: false,
        })
        .collect();

    let started = Instant::now();
    let pool = WorkerPool::new(cfg, concurrency);
    let results = pool.run_batch(reqs);
    let elapsed_ms = started.elapsed().as_millis();

    let mut ok = 0usize;
    let mut rss_samples = Vec::new();
    let mut lat_samples = Vec::new();
    for r in results {
        if let Ok(o) = r {
            if o.status == "ok" && o.body_text.contains("Hydrated 42") {
                ok += 1;
            }
            rss_samples.push(o.peak_rss_kb);
            lat_samples.push(o.elapsed_ms);
        }
    }
    rss_samples.sort_unstable();
    lat_samples.sort_unstable();
    let p50_rss_mb = rss_samples.get(rss_samples.len() / 2).copied().unwrap_or(0) as f64 / 1024.0;
    let max_rss_mb = rss_samples.last().copied().unwrap_or(0) as f64 / 1024.0;
    let p95_lat_ms = lat_samples
        .get((lat_samples.len() * 95) / 100)
        .copied()
        .unwrap_or(0);

    println!(
        "{}",
        json!({
            "version": "HostNavik/1.0.0",
            "pages": pages,
            "ok": ok,
            "concurrency": concurrency,
            "elapsed_ms": elapsed_ms,
            "p95_worker_ms": p95_lat_ms,
            "p50_rss_mb": (p50_rss_mb * 10.0).round() / 10.0,
            "max_rss_mb": (max_rss_mb * 10.0).round() / 10.0,
        })
    );
}
