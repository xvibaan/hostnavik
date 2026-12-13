//! Fix5 Team4 saboot: fetch -> JS -> DOM snapshot ek pipeline, asal
//! local dummy server par. External script fetch nahi hota, cookie JS
//! ko dikhti nahi, timeout/cap/fail-closed seema barkarar.
//! Dummy/local hi, koi asal site/cookie nahi, zero spend.

use std::io::{Read, Write};
use std::net::TcpListener;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use hostnavik_combined::fetch::{ClientConfig, FetchClient, Request};
use hostnavik_combined::js::{fetch_and_run_js, JsConfig, JsStage};
use hostnavik_combined::page::parse_html;

fn page(body: &str, ctype: &str, extra: &str) -> Vec<u8> {
    format!(
        "HTTP/1.1 200 OK\r\nContent-Type: {ctype}\r\n{extra}Content-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    )
    .into_bytes()
}

/// Server: path ke hisaab se jawab, hit path record.
fn serve(n: usize) -> (u16, Arc<Mutex<Vec<String>>>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let hits = Arc::new(Mutex::new(Vec::new()));
    let hits2 = hits.clone();
    thread::spawn(move || {
        for _ in 0..n {
            let (mut sock, _) = listener.accept().unwrap();
            let mut buf = Vec::new();
            let mut chunk = [0u8; 4096];
            loop {
                let r = sock.read(&mut chunk).unwrap();
                if r == 0 {
                    break;
                }
                buf.extend_from_slice(&chunk[..r]);
                if buf.windows(4).any(|w| w == b"\r\n\r\n") {
                    break;
                }
            }
            let text = String::from_utf8_lossy(&buf).into_owned();
            let path = text
                .lines()
                .next()
                .and_then(|l| l.split_whitespace().nth(1))
                .unwrap_or("/")
                .to_string();
            let cookie = text
                .lines()
                .find(|l| l.to_ascii_lowercase().starts_with("cookie:"))
                .map(|l| l.to_string())
                .unwrap_or_default();
            hits2.lock().unwrap().push(format!("{path} {cookie}"));
            let resp: Vec<u8> = match path.as_str() {
                "/page" => page(
                    "<!doctype html><html><head><title>Dummy &amp; Page</title>\
                     <script src=\"/evil.js\"></script></head><body>\
                     <div id=\"msg\" class=\"box\" onclick=\"evil()\">purana</div>\
                     <p>static text</p>\
                     <script>document.getElementById('msg').textContent='badla';\
                     var d=document.createElement('span');d.textContent='naya';\
                     document.body.appendChild(d);\
                     console.log('cookie-type:'+typeof document.cookie);\
                     console.log('href:'+location.href);</script>\
                     <script>throw new Error('dusri-script');</script>\
                     <script>setTimeout(function(){console.log('timer-chala');},10);</script>\
                     </body></html>",
                    "text/html; charset=utf-8",
                    "Set-Cookie: sess=dummyvalue; Path=/; HttpOnly\r\n",
                ),
                "/loop" => page(
                    "<html><head><title>Loop</title></head><body><div id=\"x\">seed-bacha</div>\
                     <script>while(true){}</script>\
                     <script>console.log('ye-nahi-chalna');</script></body></html>",
                    "text/html",
                    "",
                ),
                "/plain" => page("sirf text", "text/plain", ""),
                "/charset" => page(
                    "<html><body><script>console.log('x')</script></body></html>",
                    "text/html; charset=shift_jis",
                    "",
                ),
                "/missing" => {
                    let body = "<html><body><script>console.log('x')</script></body></html>";
                    format!(
                        "HTTP/1.1 404 Not Found\r\nContent-Type: text/html\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    )
                    .into_bytes()
                }
                "/bigscript" => {
                    let big = "x".repeat(300_000);
                    page(
                        &format!(
                            "<html><body><div id=\"y\">chhota</div><script>/*{big}*/console.log('bada')</script>\
                             <script>console.log('chhoti-chali')</script></body></html>"
                        ),
                        "text/html",
                        "",
                    )
                }
                "/manynodes" => {
                    let mut body = String::from("<html><body>");
                    for i in 0..600 {
                        body.push_str(&format!("<div>n{i}</div>"));
                    }
                    body.push_str("<script>console.log('nodes-ok')</script></body></html>");
                    page(&body, "text/html", "")
                }
                "/tamper" => page(
                    "<html><body><div id=\"t\">tamper-seed</div><script>\
                     for(var i=0;i<50;i++){var d=document.createElement('div');\
                     d.textContent='d'+i;document.body.appendChild(d);}\
                     Object.defineProperty(Object.prototype,'0',{get:function(){while(true){}}});\
                     console.log('tamper-laga');</script></body></html>",
                    "text/html",
                    "",
                ),
                _ => page("nahi mila", "text/plain", ""),
            };
            let _ = sock.write_all(&resp);
            let _ = sock.flush();
        }
    });
    (port, hits)
}

fn client(port: u16, allow_loopback: bool) -> FetchClient {
    let mut cfg = ClientConfig::default();
    cfg.policy.allow_loopback = allow_loopback;
    cfg.policy.allowed_ports.push(port);
    cfg.total_timeout = Duration::from_secs(10);
    FetchClient::new(cfg).unwrap()
}

fn js_cfg() -> JsConfig {
    JsConfig {
        timeout: Duration::from_millis(3000),
        ..JsConfig::default()
    }
}

#[test]
fn pipeline_page_seed_script_snapshot() {
    let (port, hits) = serve(2);
    let client = client(port, true);
    let url = format!("http://127.0.0.1:{port}/page");
    let out = fetch_and_run_js(&client, &url, Request::get(), &js_cfg()).unwrap();
    assert_eq!(out.status, 200);
    assert_eq!(out.cookies_stored, 1);
    let JsStage::Ran { outcome, stats, title } = &out.js else {
        panic!("js ran hona chahiye: {:?}", out.js);
    };
    assert_eq!(title, "Dummy & Page");
    assert_eq!(outcome.status, "ok", "raw: {}", outcome.raw_json);
    assert_eq!(outcome.netns, Some(true), "netns bandish lagi honi chahiye");
    assert_eq!(stats.scripts_inline, 3);
    assert_eq!(stats.scripts_external_skipped, 1);
    assert!(stats.attrs_stripped >= 1, "onclick strip hona chahiye");
    let dom = outcome.dom_json.clone().expect("dom snapshot");
    assert!(dom.contains("\"title\": \"Dummy & Page\""), "dom: {dom}");
    assert!(dom.contains("badla"), "script ne seed DOM badla: {dom}");
    assert!(dom.contains("naya"), "script ka naya element: {dom}");
    assert!(dom.contains("static text"), "seed text: {dom}");
    assert!(!dom.contains("onclick"), "on* attr snapshot me nahi: {dom}");
    assert!(
        outcome.logs.iter().any(|l| l == "cookie-type:undefined"),
        "document.cookie JS ko nahi dikhni chahiye: {:?}",
        outcome.logs
    );
    assert!(
        outcome.logs.iter().any(|l| l.starts_with("href:http://127.0.0.1:")),
        "location.href asal URL: {:?}",
        outcome.logs
    );
    assert!(
        outcome.logs.iter().any(|l| l == "timer-chala"),
        "timer: {:?}",
        outcome.logs
    );
    let errs = outcome.script_errors_json.clone().unwrap_or_default();
    assert!(errs.contains("dusri-script"), "script error saaf: {errs}");
    // Dusri baar fetch: jar wali cookie wapas jaye (ek jar pipeline me).
    let out2 = fetch_and_run_js(&client, &url, Request::get(), &js_cfg()).unwrap();
    assert_eq!(out2.status, 200);
    let hits = hits.lock().unwrap();
    assert_eq!(hits.len(), 2, "external script fetch nahi hua: {hits:?}");
    assert!(
        hits.iter().all(|h| !h.starts_with("/evil.js")),
        "evil.js hit nahi: {hits:?}"
    );
    assert!(
        hits[1].contains("sess=dummyvalue"),
        "dusre fetch me cookie gayi: {hits:?}"
    );
}

#[test]
fn pipeline_loop_timeout_dom_bacha() {
    let (port, _hits) = serve(1);
    let client = client(port, true);
    let mut cfg = js_cfg();
    cfg.timeout = Duration::from_millis(800);
    let started = Instant::now();
    let out = fetch_and_run_js(
        &client,
        &format!("http://127.0.0.1:{port}/loop"),
        Request::get(),
        &cfg,
    )
    .unwrap();
    assert!(started.elapsed() < Duration::from_secs(10), "wall bandha");
    let JsStage::Ran { outcome, .. } = &out.js else {
        panic!("ran: {:?}", out.js);
    };
    assert_eq!(outcome.status, "timeout", "raw: {}", outcome.raw_json);
    let dom = outcome.dom_json.clone().expect("timeout par bhi dom");
    assert!(dom.contains("seed-bacha"), "dom: {dom}");
    assert!(
        !outcome.logs.iter().any(|l| l == "ye-nahi-chalna"),
        "timeout ke baad script band"
    );
}

#[test]
fn pipeline_gate_skip_saaf() {
    let (port, _hits) = serve(3);
    let client = client(port, true);
    for (path, want) in [
        ("/plain", "content-type-unsupported"), // fix8: server header value reason me nahi chhapta
        ("/charset", "charset-unsupported"), // fix8: wahi niyam
        ("/missing", "status-404"),
    ] {
        let out = fetch_and_run_js(
            &client,
            &format!("http://127.0.0.1:{port}{path}"),
            Request::get(),
            &js_cfg(),
        )
        .unwrap();
        match &out.js {
            JsStage::Skipped { reason } => assert_eq!(reason, want, "{path}"),
            other => panic!("{path} skipped hona chahiye: {other:?}"),
        }
    }
}

#[test]
fn pipeline_cap_oversize_script_aur_nodes() {
    let (port, _hits) = serve(2);
    let client = client(port, true);
    let out = fetch_and_run_js(
        &client,
        &format!("http://127.0.0.1:{port}/bigscript"),
        Request::get(),
        &js_cfg(),
    )
    .unwrap();
    let JsStage::Ran { outcome, stats, .. } = &out.js else {
        panic!("ran: {:?}", out.js);
    };
    assert_eq!(stats.scripts_oversize_skipped, 1);
    assert_eq!(stats.scripts_inline, 1);
    assert!(outcome.logs.iter().any(|l| l == "chhoti-chali"));
    assert!(!outcome.logs.iter().any(|l| l == "bada"));

    let out = fetch_and_run_js(
        &client,
        &format!("http://127.0.0.1:{port}/manynodes"),
        Request::get(),
        &js_cfg(),
    )
    .unwrap();
    let JsStage::Ran { outcome, stats, .. } = &out.js else {
        panic!("ran: {:?}", out.js);
    };
    assert!(stats.seed_truncated, "node cap kata saaf bataye");
    assert!(outcome.dom_json.is_some(), "kata dom bhi snapshot de");
    assert!(outcome.logs.iter().any(|l| l == "nodes-ok"));
}

#[test]
fn pipeline_snapshot_tamper_kinara() {
    // Snapshot timeout wala kinara: prototype hang accessor ke baad
    // ya to dom bane (null-prototype fix) ya snapshotError saaf aaye.
    // Chup-chaap dom=null bina wajah kabhi nahi.
    let (port, _hits) = serve(1);
    let client = client(port, true);
    let started = Instant::now();
    let out = fetch_and_run_js(
        &client,
        &format!("http://127.0.0.1:{port}/tamper"),
        Request::get(),
        &js_cfg(),
    )
    .unwrap();
    assert!(started.elapsed() < Duration::from_secs(15), "wall bandha");
    let JsStage::Ran { outcome, .. } = &out.js else {
        panic!("ran: {:?}", out.js);
    };
    assert!(
        outcome.dom_json.is_some() || outcome.snapshot_error.is_some(),
        "dom ya snapshotError, ek saaf: {}",
        outcome.raw_json
    );
    if outcome.dom_json.is_none() {
        assert_eq!(outcome.snapshot_error.as_deref(), Some("snapshot-timeout"));
        assert_eq!(outcome.snapshot_attempts, Some(2), "ek retry hua");
    }
}

#[test]
fn pipeline_ssrf_bina_loopback_band() {
    let (port, hits) = serve(1);
    let client = client(port, false);
    let r = fetch_and_run_js(
        &client,
        &format!("http://127.0.0.1:{port}/page"),
        Request::get(),
        &js_cfg(),
    );
    assert!(r.is_err(), "loopback bina ijazat fetch band");
    assert!(hits.lock().unwrap().is_empty(), "server hit 0");
    // Server thread accept par atka rahega; test process ke saath jayega.
}

#[test]
fn pipeline_supervisor_na_mile_fail_closed() {
    let (port, _hits) = serve(1);
    let client = client(port, true);
    let mut cfg = js_cfg();
    cfg.supervisor_path = Some(PathBuf::from("/nonexistent/supervisor.py"));
    let out = fetch_and_run_js(
        &client,
        &format!("http://127.0.0.1:{port}/page"),
        Request::get(),
        &cfg,
    )
    .unwrap();
    assert_eq!(out.status, 200, "fetch natija phir bhi mila");
    match &out.js {
        JsStage::Failed { error, .. } => {
            assert!(error.contains("fail-closed"), "{error}")
        }
        other => panic!("failed hona chahiye: {other:?}"),
    }
}

#[test]
fn parser_unit_kinare() {
    // Comment ke andar nakli script, entity, void, unclosed, dup attr,
    // module/json type skip, javascript: href strip.
    let html = "<html><head><title>T&#65;</title><!-- <script>nakli()</script> --></head>\
        <body><div id=\"a\" id=\"b\"><br><img src=\"x.png\">\
        <a href=\"javascript:evil()\">link &lt;tag&gt;</a>\
        <script type=\"module\">m()</script>\
        <script type=\"application/json\">{\"a\":1}</script>\
        <script>asli()</script><span>unclosed";
    let page = parse_html(html);
    assert_eq!(page.title, "TA");
    assert_eq!(page.scripts.len(), 1);
    assert_eq!(page.scripts[0], "asli()");
    assert_eq!(page.stats.scripts_type_skipped, 2);
    assert!(page.seed_json.contains("\"id\",\"a\""), "dup attr pehla: {}", page.seed_json);
    assert!(!page.seed_json.contains("javascript:"), "{}", page.seed_json);
    assert!(page.seed_json.contains("link <tag>"), "entity: {}", page.seed_json);
    assert!(page.seed_json.contains("unclosed"), "unclosed band: {}", page.seed_json);
    assert!(!page.seed_json.contains("nakli"), "comment script nahi");
}
