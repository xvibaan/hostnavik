//! CLI: `demo` (fixture -> DOM/layout/PNG + CDP/MCP samples),
//! `bench` (sequential vs parallel workers, median of repeats + RSS),
//! `cdp-stdio` (line-delimited JSON-RPC; requires HOSTNAVIK_TOKEN env).

use std::io::{BufRead, Write};
use std::time::Instant;

use hostnavik_stack_spike::*;
use serde_json::{json, Value};

fn median(mut v: Vec<f64>) -> f64 {
    v.sort_by(|a, b| a.partial_cmp(b).unwrap());
    v[v.len() / 2]
}

fn demo() {
    let html = include_str!("../fixtures/page.html");
    let doc = parse_html(html);
    println!("title: {:?}", doc.title());
    println!("elements: {}  quirks: {}", doc.element_count(), doc.quirks);
    println!("links: {:?}", doc.links());
    println!("body_text: {}", doc.body_text());
    let boxes = layout(&doc, 800.0);
    for b in &boxes {
        println!("box {:<8} depth={} x={:.0} y={:.0} w={:.0} h={:.0} text_len={}",
                 b.tag, b.depth, b.x, b.y, b.w, b.h, b.text_len);
    }
    let png = paint_png(&boxes, 800, 600).expect("paint");
    let out = std::env::args().nth(2).unwrap_or_else(|| "spike.png".into());
    std::fs::write(&out, &png).expect("write png");
    println!("png: {} bytes, magic_ok={} -> {out}",
             png.len(), png.starts_with(b"\x89PNG\r\n\x1a\n"));

    // CDP-like surface with token guard
    let mut session = Session::default();
    let token = Some("demo-token");
    for req in [
        json!({"id":1,"method":"Page.navigate","token":"demo-token",
               "params":{"url":"fixture://page.html","html":html}}),
        json!({"id":2,"method":"DOM.getDocument","token":"demo-token","params":{}}),
        json!({"id":3,"method":"Runtime.evaluate","token":"demo-token",
               "params":{"expression":"document.title"}}),
        json!({"id":4,"method":"Page.navigate","token":"wrong","params":{"url":"https://example.org"}}),
        json!({"id":5,"method":"Page.captureScreenshot","token":"demo-token","params":{}}),
    ] {
        let resp = handle_cdp(&mut session, &req, token);
        let s = resp.to_string();
        println!("cdp {} -> {}", req["method"], &s[..s.len().min(220)]);
    }
    println!("mcp tools: {}", mcp_tools_list());
    println!("mcp snapshot: {}", handle_mcp_call(&mut session, "snapshot", &json!({})));
    println!("mcp click: {}", handle_mcp_call(&mut session, "click", &json!({"selector":"a"})));
}

fn bench() {
    let pages_n: usize = std::env::args().nth(2).and_then(|v| v.parse().ok()).unwrap_or(48);
    let sections: usize = std::env::args().nth(3).and_then(|v| v.parse().ok()).unwrap_or(60);
    let repeats: usize = std::env::args().nth(4).and_then(|v| v.parse().ok()).unwrap_or(5);
    let pages: Vec<String> = (0..pages_n).map(|i| synthetic_page(i, sections)).collect();
    println!("pages={pages_n} sections/page={sections} html_bytes/page={} repeats={repeats}",
             pages[0].len());
    println!("rss_start_kib={:?}", rss_kib());

    // warmup
    let _ = process_sequential(&pages[..4.min(pages_n)]);

    let mut seq_ms = Vec::new();
    let mut seq_out = Vec::new();
    for _ in 0..repeats {
        let t = Instant::now();
        seq_out = process_sequential(&pages);
        seq_ms.push(t.elapsed().as_secs_f64() * 1000.0);
    }
    let rss_seq = rss_kib();
    println!("sequential runs_ms={seq_ms:?} median_ms={:.1} rss_kib={rss_seq:?}", median(seq_ms.clone()));

    for workers in [2usize, 4] {
        let mut ms = Vec::new();
        let mut out = Vec::new();
        for _ in 0..repeats {
            let t = Instant::now();
            out = process_parallel(&pages, workers);
            ms.push(t.elapsed().as_secs_f64() * 1000.0);
        }
        let med = median(ms.clone());
        let same = out.len() == seq_out.len()
            && out.iter().zip(&seq_out).all(|(a, b)| {
                a.title == b.title && a.elements == b.elements && a.boxes == b.boxes
                    && a.png_bytes == b.png_bytes
            });
        println!("parallel workers={workers} runs_ms={ms:?} median_ms={med:.1} \
                  speedup_vs_seq={:.2}x results_match_sequential={same} rss_kib={:?}",
                 median(seq_ms.clone()) / med, rss_kib());
    }
    // per-stage sequential breakdown (median of repeats)
    for (name, f) in [
        ("parse_only", &(|p: &String| { std::hint::black_box(parse_html(p).element_count()); }) as &dyn Fn(&String)),
        ("parse+layout", &(|p: &String| { std::hint::black_box(layout(&parse_html(p), 800.0).len()); }) as &dyn Fn(&String)),
    ] {
        let mut ms = Vec::new();
        for _ in 0..repeats {
            let t = Instant::now();
            for p in &pages { f(p); }
            ms.push(t.elapsed().as_secs_f64() * 1000.0);
        }
        println!("stage {name} median_ms={:.1} per_page_ms={:.2}", median(ms.clone()), median(ms) / pages_n as f64);
    }
    println!("sample_summary: {:?}", seq_out[0]);
}

fn cdp_stdio() {
    let token = std::env::var("HOSTNAVIK_TOKEN").unwrap_or_default();
    if token.is_empty() {
        eprintln!("HOSTNAVIK_TOKEN env required (token guard); refusing to serve unauthenticated");
        std::process::exit(2);
    }
    let mut session = Session::default();
    let stdin = std::io::stdin();
    for line in stdin.lock().lines() {
        let Ok(line) = line else { break };
        if line.trim().is_empty() { continue; }
        let req: Value = serde_json::from_str(&line)
            .unwrap_or_else(|e| json!({"id": null, "parse_error": e.to_string()}));
        let resp = if req.get("parse_error").is_some() {
            json!({"id": null, "error": {"code": -32700, "message": "parse error"}})
        } else {
            handle_cdp(&mut session, &req, Some(&token))
        };
        println!("{resp}");
        std::io::stdout().flush().ok();
    }
}

fn js_eval() {
    // js-eval [repeats]: cold isolate create + bench expression eval.
    // Expression mirrors bench js.html workload shape (200k loop +
    // 500-row string build) but WITHOUT DOM binding: engine-only naap,
    // Obscura page naap se barabar tulna nahi, label saaf hai.
    let repeats: usize = std::env::args().nth(2).and_then(|v| v.parse().ok()).unwrap_or(5);
    let expr = "let s=0; for(let i=0;i<200000;i++){s+=i;} \
                let h=''; for(let r=0;r<500;r++){h+='<div>row '+r+'</div>';} \
                s + ':' + h.length";
    println!("engine_real={} repeats={repeats} rss_start_kib={:?}", js::HAS_REAL_ENGINE, rss_kib());
    let mut cold_ms = Vec::new();
    let mut warm_ms = Vec::new();
    for _ in 0..repeats {
        let t = Instant::now();
        let mut iso = js::new_isolate();
        let out = iso.eval(expr);
        cold_ms.push(t.elapsed().as_secs_f64() * 1000.0);
        match &out {
            Ok(v) => println!("result={v}"),
            Err(e) => println!("error={e}"),
        }
        let t = Instant::now();
        let _ = iso.eval(expr);
        warm_ms.push(t.elapsed().as_secs_f64() * 1000.0);
        drop(iso);
    }
    println!("cold_create_eval median_ms={:.2} runs_ms={cold_ms:?}", median(cold_ms.clone()));
    println!("warm_eval median_ms={:.2} runs_ms={warm_ms:?}", median(warm_ms.clone()));
    println!("rss_end_kib={:?}", rss_kib());
}

fn run_page_file() {
    // run [--allow-local] <file.html | http://host/page>:
    // a URL target is fetched over HTTP (SSRF-guarded, see fetch.rs;
    // --allow-local opens loopback only, for localhost probes), a
    // file target is read from disk. Either way the HTML then runs
    // through the DOM pipeline: inline scripts via the DOM binding
    // with `--features v8`; without v8 the DOM is parsed and printed
    // with JS honestly labelled as not run.
    let mut allow_local = false;
    let mut target: Option<String> = None;
    for arg in std::env::args().skip(2) {
        match arg.as_str() {
            "--allow-local" => allow_local = true,
            _ if target.is_none() => target = Some(arg),
            _ => {
                eprintln!("usage: run [--allow-local] <file.html | http://host/page>");
                std::process::exit(2);
            }
        }
    }
    let target = target.unwrap_or_else(|| {
        eprintln!("usage: run [--allow-local] <file.html | http://host/page>");
        std::process::exit(2);
    });
    let html = if target.contains("://") {
        let opts = fetch::FetchOptions { allow_local, ..Default::default() };
        match fetch::fetch_url(&target, &opts) {
            Ok(page) => {
                println!("fetched: {} status={} bytes={} redirects={}",
                         page.final_url, page.status, page.body_bytes, page.redirects);
                page.body
            }
            Err(e) => {
                eprintln!("fetch {target}: {e}");
                std::process::exit(1);
            }
        }
    } else {
        std::fs::read_to_string(&target).unwrap_or_else(|e| {
            eprintln!("read {target}: {e}");
            std::process::exit(2);
        })
    };
    #[cfg(feature = "v8")]
    {
        let mut iso = js_v8::V8Isolate::new();
        match iso.run_page(&html) {
            Ok(out) => {
                println!("title: {}", out.title);
                println!("elements: {}", out.elements);
                println!("body_text: {}", out.body_text);
                for line in &out.console { println!("console {line}"); }
                for err in &out.script_errors { println!("script_error: {err}"); }
                if !out.script_errors.is_empty() { std::process::exit(1); }
            }
            Err(e) => { eprintln!("run_page error: {e}"); std::process::exit(1); }
        }
    }
    #[cfg(not(feature = "v8"))]
    {
        let doc = parse_html(&html);
        println!("title: {}", doc.title());
        println!("elements: {}", doc.element_count());
        println!("body_text: {}", doc.body_text());
        println!("js: not run (stub build; rebuild with --features v8 for page JS)");
    }
}

fn main() {
    match std::env::args().nth(1).as_deref() {
        Some("demo") => demo(),
        Some("bench") => bench(),
        Some("cdp-stdio") => cdp_stdio(),
        Some("js-eval") => js_eval(),
        Some("run") => run_page_file(),
        _ => {
            eprintln!("usage: hostnavik-stack-spike <demo [png-path]|bench [pages] [sections] [repeats]|cdp-stdio|js-eval [repeats]|run [--allow-local] <file.html|http://host/page>>");
            std::process::exit(2);
        }
    }
}
