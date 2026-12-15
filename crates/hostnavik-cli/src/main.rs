//! Unified `hostnavik` CLI binary (100% Rust, zero Python/Node runtime).
//! Subcommands:
//!   hostnavik fetch <url> [--dump text|markdown|html|json] [--allow-local] [--read-only] [--stealth] [--screenshot out.png] [--pdf out.pdf]
//!   hostnavik scrape <url...> [--concurrency N] [--allow-local] [--stealth]
//!   hostnavik serve [--port 9222] [--allow-local] [--read-only] [--stealth]
//!   hostnavik mcp [--allow-local] [--read-only]
//!   hostnavik bench [--pages N] [--concurrency N]

use std::collections::HashMap;
use std::env;
use std::sync::Arc;
use std::time::{Duration, Instant};

use hostnavik_cdp::{run_mcp_stdio, CdpServer};
use hostnavik_core::policy_lane::{ExecutionLane, LanePolicy};
use hostnavik_core::Policy;
use hostnavik_dom::parse_html;
use hostnavik_render::{render_to_pdf, render_to_png};
use hostnavik_worker::{SupervisorConfig, WorkerPool, WorkerRequest};
use serde_json::json;
use tokio::net::TcpListener;

fn parse_common_flags(args: &[String]) -> SupervisorConfig {
    let mut cfg = SupervisorConfig::default();
    if args.iter().any(|a| a == "--allow-local" || a == "--allow-private-network") {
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
    cfg
}

fn flag_value(args: &[String], flag: &str) -> Option<String> {
    args.windows(2)
        .find(|w| w[0] == flag)
        .map(|w| w[1].clone())
}

fn main() {
    let args: Vec<String> = env::args().collect();
    if args.len() < 2 {
        eprintln!("Usage: hostnavik <fetch|scrape|serve|mcp|bench> [options]");
        std::process::exit(2);
    }

    let sub = args[1].as_str();
    let rest = &args[2..];
    let cfg = parse_common_flags(rest);

    match sub {
        "--version" | "version" => {
            println!("HostNavik/0.5.0");
        }
        "fetch" => {
            let Some(url) = rest.iter().find(|a| !a.starts_with("--")) else {
                eprintln!("fetch requires a URL");
                std::process::exit(2);
            };
            let dump = flag_value(rest, "--dump").unwrap_or_else(|| "markdown".into());
            let srv = CdpServer::new(cfg);
            if let Err(e) = srv.navigate_url(url) {
                eprintln!("fetch error: {e}");
                std::process::exit(1);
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
                "assets" => {
                    let doc = parse_html(&st.html);
                    for (tag, attr, kind) in [("script", "src", "script"), ("link", "href", "stylesheet"), ("img", "src", "image"), ("iframe", "src", "iframe")] {
                        for id in doc.all().into_iter().filter(|&id| doc.tag(id).map(|t| t.eq_ignore_ascii_case(tag)).unwrap_or(false)) {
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
            let client = hostnavik_core::fetch::FetchClient::new(hostnavik_core::fetch::ClientConfig { policy: cfg.net_policy.clone(), ..Default::default() }).expect("FetchClient init");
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
                    eval_scripts: vec![],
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
            let ok = results.iter().filter(|r| r.is_ok()).count();
            println!(
                "{}",
                json!({
                    "total": urls.len(),
                    "ok": ok,
                    "elapsed_ms": started.elapsed().as_millis(),
                })
            );
        }
        "serve" => {
            let port = flag_value(rest, "--port")
                .and_then(|s| s.parse::<u16>().ok())
                .unwrap_or(9222);
            let rt = tokio::runtime::Runtime::new().expect("tokio runtime");
            rt.block_on(async move {
                let listener = TcpListener::bind(("127.0.0.1", port))
                    .await
                    .expect("bind CDP port");
                eprintln!("HostNavik CDP server listening on http://127.0.0.1:{port}");
                let srv = Arc::new(CdpServer::new(cfg));
                let _ = srv.serve(listener).await;
            });
        }
        "mcp" => {
            let srv = CdpServer::new(cfg);
            if let Err(e) = run_mcp_stdio(&srv) {
                eprintln!("mcp error: {e}");
                std::process::exit(1);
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
            "pages": pages,
            "concurrency": concurrency,
            "ok": ok,
            "wall_ms": elapsed_ms,
            "per_worker_p50_rss_mb": (p50_rss_mb * 100.0).round() / 100.0,
            "per_worker_max_rss_mb": (max_rss_mb * 100.0).round() / 100.0,
            "p95_worker_ms": p95_lat_ms,
        })
    );
}
