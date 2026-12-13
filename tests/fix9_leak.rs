//! Fix9 HN-P24 bache 3 leak class ke unit/pipeline saboot.
//! Marker nakli dummy hai. Non-UTF8 argv wala hissa bin-probe me hai
//! (evidence/run_proof_fix9.py) kyunki woh process-level hai.

use std::io::{Read, Write};
use std::net::TcpListener;
use std::thread;
use std::time::Duration;

use hostnavik_combined::fetch::{ClientConfig, FetchClient, FetchResponse, Request};
use hostnavik_combined::js::{fetch_and_run_js, JsConfig, JsOutcome, JsStage};
use hostnavik_combined::redact::{safe_header_name, scrub_url_secrets};

const MARKER: &str = "DUMMYMARKER9x7";

#[test]
fn debug_header_naam_hash_verbatim_nahi() {
    let mut req = Request::get();
    req.method = MARKER.to_string();
    req.headers
        .push((format!("X-{MARKER}"), "benign".into()));
    req.headers.push(("Content-Type".into(), "text/plain".into()));
    let shown = format!("{req:?}");
    assert!(!shown.to_ascii_lowercase().contains("dummymarker9x7"), "{shown}");
    assert!(shown.contains("header-"), "{shown}");
    assert!(shown.contains("<redacted>"), "method allowlist: {shown}");
    // Ginti + pehchan barkarar: do alag header, do alag hash.
    assert!(shown.contains(&safe_header_name("content-type")), "{shown}");
    assert_ne!(
        safe_header_name("content-type"),
        safe_header_name(&format!("x-{MARKER}"))
    );

    let resp = FetchResponse {
        status: 200,
        headers: vec![
            (format!("x-{}", MARKER.to_ascii_lowercase()), "benign".into()),
            ("content-type".into(), "text/html".into()),
        ],
        body: b"ok".to_vec(),
        wire_bytes: 2,
        content_encoding: "identity".into(),
        final_url: "http://127.0.0.1:8123/".into(),
        redirect_chain: vec![],
        cookies_stored: 0,
        cookies_refused: 0,
        cookie_names_sent: vec![],
    };
    let shown = format!("{resp:?}");
    assert!(!shown.to_ascii_lowercase().contains("dummymarker9x7"), "{shown}");
    assert_eq!(shown.matches("header-").count(), 2, "{shown}");
    // Data-plane me asal naam barkarar (bartav nahi badla).
    assert!(resp.header("content-type").is_some());
}

#[test]
fn scrub_url_secrets_logs() {
    let url = format!("http://127.0.0.1:8123/p/{MARKER}?token={MARKER}#f-{MARKER}");
    assert_eq!(
        scrub_url_secrets(&format!("href:{url}"), &url),
        "href:http://127.0.0.1:8123"
    );
    for log in [
        format!("t={MARKER}"),
        format!("token={MARKER}"),
        format!("lower {}", MARKER.to_ascii_lowercase()),
    ] {
        assert!(
            !scrub_url_secrets(&log, &url)
                .to_ascii_lowercase()
                .contains("dummymarker9x7"),
            "{log}"
        );
    }
    // Benign overblock nahi.
    assert_eq!(
        scrub_url_secrets("timer-chala href:http://127.0.0.1:8123 ok", &url),
        "timer-chala href:http://127.0.0.1:8123 ok"
    );
}

#[test]
fn js_debug_status_reason_allowlist() {
    let outcome = JsOutcome {
        status: MARKER.to_string(),
        error: Some(MARKER.to_string()),
        dom_json: None,
        snapshot_error: None,
        snapshot_attempts: None,
        logs: vec![MARKER.to_string()],
        script_errors_json: None,
        // Fix10 merge: JS-shakha ke 2 naye field (team2 test me nahi the).
        // Marker bhar kar Debug na-echo jaanch in par bhi lagti hai.
        callback_errors_json: Some(MARKER.to_string()),
        leftover_killed: false,
        scripts_run: None,
        seed_json: None,
        elapsed_ms: None,
        peak_rss_mb: None,
        netns: None,
        output_bytes: 0,
        raw_json: MARKER.to_string(),
    };
    assert!(!format!("{outcome:?}").contains(MARKER));
    let skipped = JsStage::Skipped {
        reason: MARKER.to_string(),
    };
    assert!(!format!("{skipped:?}").contains(MARKER));
    let benign = JsStage::Skipped {
        reason: "status-404".to_string(),
    };
    assert!(format!("{benign:?}").contains("status-404"));
}

#[test]
fn js_pipeline_console_log_href_query_scrub_benign_barkarar() {
    let body = "<html><head><title>Dummy9</title></head><body><div id=\"x\">seed</div>\
        <script>console.log('href:'+location.href);\
        console.log('tok:'+location.href.split('token=')[1]);\
        console.log('benign-log');</script>\
        <script>throw new Error('err:'+location.href);</script>\
        </body></html>";
    let resp = format!(
        "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nX-{MARKER}: benign\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    thread::spawn(move || {
        let (mut sock, _) = listener.accept().unwrap();
        let mut buf = [0u8; 4096];
        let _ = sock.read(&mut buf);
        let _ = sock.write_all(resp.as_bytes());
        let _ = sock.flush();
    });
    let mut cfg = ClientConfig::default();
    cfg.policy.allow_loopback = true;
    cfg.policy.allowed_ports.push(port);
    cfg.total_timeout = Duration::from_secs(10);
    let client = FetchClient::new(cfg).unwrap();
    let url = format!("http://127.0.0.1:{port}/page?token={MARKER}");
    let out = fetch_and_run_js(
        &client,
        &url,
        Request::get(),
        &JsConfig {
            timeout: Duration::from_millis(3000),
            ..JsConfig::default()
        },
    )
    .unwrap();
    let JsStage::Ran { outcome, title, .. } = &out.js else {
        panic!("js ran hona chahiye: {:?}", out.js);
    };
    assert_eq!(title, "Dummy9");
    let logs = outcome.logs.join("\n");
    assert!(
        !logs.to_ascii_lowercase().contains("dummymarker9x7"),
        "logs me marker: {logs}"
    );
    assert!(
        outcome
            .logs
            .iter()
            .any(|l| l == &format!("href:http://127.0.0.1:{port}")),
        "href origin roop me: {:?}",
        outcome.logs
    );
    assert!(outcome.logs.iter().any(|l| l == "benign-log"), "{:?}", outcome.logs);
    let errs = outcome.script_errors_json.clone().unwrap_or_default();
    assert!(
        !errs.to_ascii_lowercase().contains("dummymarker9x7"),
        "scriptErrors me marker: {errs}"
    );
    assert!(
        !outcome
            .raw_json
            .to_ascii_lowercase()
            .contains("dummymarker9x7"),
        "raw_json me marker"
    );
}
