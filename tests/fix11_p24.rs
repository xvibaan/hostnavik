//! Fix11 Team1 HN-P24: chhota token (6/5 akshar) har jagah se,
//! dom error-array har roop se, percent-encoded roop — sab band;
//! aam shabd (search/home/hindi/delhi) bare vaakya me barkarar.
//! Marker nakli dummy hai, asal secret nahi. Staging hi.

use std::fs;
use std::io::{Read, Write};
use std::net::TcpListener;
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::thread;
use std::time::Duration;

use hostnavik_combined::fetch::{ClientConfig, FetchClient, Request};
use hostnavik_combined::js::{fetch_and_run_js, run_supervisor, JsConfig, JsStage};
use hostnavik_combined::redact::scrub_url_secrets;

const TOK6: &str = "ab12cd";
const TOK5: &str = "x9k2m";

fn band(log: &str, url: &str, token: &str) {
    let shown = scrub_url_secrets(log, url);
    assert!(
        !shown.to_ascii_lowercase().contains(&token.to_ascii_lowercase()),
        "leak: log={log:?} url={url} shown={shown:?}"
    );
}

#[test]
fn segment_only_6akshar_exact_upper_mixed_band() {
    // Fix10 verifier ka asal kinara: token sirf path segment me.
    let url = format!("http://127.0.0.1:8123/{TOK6}");
    for log in [
        TOK6.to_string(),
        TOK6.to_ascii_uppercase(),
        "Ab12Cd".to_string(),
        "aB12cD".to_string(),
        format!("seg:{TOK6} end"),
        format!("/{TOK6}"),
        format!("x-{TOK6}-y"),
        format!("pre{TOK6}post"),
        format!("{TOK6}.html"),
    ] {
        band(&log, &url, TOK6);
    }
}

#[test]
fn query_key_host_label_fragment_5akshar_upper_band() {
    // Query key me token, value benign.
    let url = format!("http://127.0.0.1:8123/page?{TOK6}=ok");
    band(TOK6, &url, TOK6);
    band(&TOK6.to_ascii_uppercase(), &url, TOK6);
    band(&format!("{TOK6}=ok"), &url, TOK6);
    // Host label me token.
    let url = format!("https://{TOK6}.example.com/page");
    band(TOK6, &url, TOK6);
    band(&TOK6.to_ascii_uppercase(), &url, TOK6);
    band(&format!("host {TOK6}.example.com"), &url, TOK6);
    // Fragment me token (bare bhi, # ke saath bhi).
    let url = format!("http://127.0.0.1:8123/page#{TOK6}");
    band(TOK6, &url, TOK6);
    band(&format!("#{TOK6}"), &url, TOK6);
    band(&TOK6.to_ascii_uppercase(), &url, TOK6);
    // Fragment key=value roop.
    let url = format!("http://127.0.0.1:8123/page#k={TOK6}");
    band(TOK6, &url, TOK6);
    // 5-akshar token: exact + upper + mixed, segment aur value dono.
    let url = format!("http://127.0.0.1:8123/{TOK5}");
    band(TOK5, &url, TOK5);
    band(&TOK5.to_ascii_uppercase(), &url, TOK5);
    band("X9k2M", &url, TOK5);
    let url = format!("http://127.0.0.1:8123/page?t={TOK5}");
    band(&TOK5.to_ascii_uppercase(), &url, TOK5);
    // 4-akshar ank+akshar bhi band.
    band("A1B2", "http://127.0.0.1:8123/a1b2", "a1b2");
    // Bina-vowel akshar-token aur mixed-case token bhi band.
    band("XKQVBN", "http://127.0.0.1:8123/xkqvbn", "xkqvbn");
    band("aBcDeF", "http://127.0.0.1:8123/aBcDeF", "abcdef");
}

#[test]
fn percent_encoded_token_band() {
    let url = format!("http://127.0.0.1:8123/{TOK6}");
    for log in [
        "%61b12cd".to_string(),       // pehla akshar encoded
        "ab%31%32cd".to_string(),     // ank encoded
        "%61%62%31%32%63%64".to_string(), // poora encoded
        "%41B12CD".to_string(),       // encoded + upper
        "%2561b12cd".to_string(),     // double-encoded
        "\\u0061b12cd".to_string(),   // JSON escape
        "&#97;b12cd".to_string(),     // HTML entity
        "&#x61;b12cd".to_string(),
        "%252561b12cd".to_string(),   // triple-encoded
        "ab-12-cd".to_string(),       // tod kar log
        "a b 1 2 c d".to_string(),
        "\u{ff41}\u{ff42}12cd".to_string(), // fullwidth akshar
    ] {
        let shown = scrub_url_secrets(&log, &url);
        assert!(
            !shown.to_ascii_lowercase().contains("b12cd")
                && !shown.contains("%61")
                && !shown.contains("2561"),
            "encoded leak: {log} -> {shown}"
        );
    }
    let shown = scrub_url_secrets("\u{ff41}\u{ff42}12cd", &url);
    assert!(!shown.contains("12cd"), "fullwidth leak: {shown}");
    // URL me encoded, log me decoded (aur ulta bhi).
    let url_enc = "http://127.0.0.1:8123/%61b12cd";
    band(TOK6, url_enc, TOK6);
    band(&TOK6.to_ascii_uppercase(), url_enc, TOK6);
    let shown = scrub_url_secrets("%61b12cd", url_enc);
    assert!(!shown.contains("%61"), "{shown}");
    // Query value me space-encoded token, log me space wala roop.
    let url = "http://127.0.0.1:8123/?t=ab12%20cd34";
    band("ab12 cd34", url, "ab12");
    band("ab12+cd34", url, "ab12");
}

#[test]
fn benign_aam_shabd_bare_barkarar_url_context_band() {
    // Har aam shabd: bare, vaakya me, Capitalized, UPPER — barkarar.
    // Ginati: 12 shabd x 4 roop = 48 benign case, overblock 0 hona
    // chahiye. URL-context roop (`/search`, `search=`) katega —
    // woh echo hai, benign vaakya nahi.
    let shabd = [
        "search", "home", "hindi", "delhi", "login", "profile", "settings", "dashboard",
        "welcome", "india", "mumbai", "namaste",
    ];
    let mut ginati = 0usize;
    for w in shabd {
        let url = format!("http://127.0.0.1:8123/{w}");
        for log in [
            w.to_string(),
            format!("{w} results aaye"),
            format!("{} gaya", {
                let mut c = w.chars();
                c.next().unwrap().to_ascii_uppercase().to_string() + c.as_str()
            }),
            w.to_ascii_uppercase(),
        ] {
            assert_eq!(
                scrub_url_secrets(&log, &url),
                log,
                "benign overblock: {log} (url {url})"
            );
            ginati += 1;
        }
        // URL-context echo band hai.
        for log in [format!("/{w}"), format!("?{w}"), format!("#{w}"), format!("{w}/results")] {
            let shown = scrub_url_secrets(&log, &url);
            assert!(
                !shown.to_ascii_lowercase().contains(w),
                "context echo leak: {log} -> {shown}"
            );
        }
    }
    assert_eq!(ginati, 48);
    // Jude shabd ke andar aam tukda nahi katega; chhota pair aur
    // origin barkarar.
    let url = "http://127.0.0.1:8123/search?ok=1&page=2";
    for log in [
        "research chal raha hai",
        "homepage bana",
        "ok=1 page=2",
        "href:http://127.0.0.1:8123 timer-chala",
        "home.",
        "Delhi me Hindi search",
    ] {
        assert_eq!(scrub_url_secrets(log, url), log, "benign overblock: {log}");
    }
}

static COUNTER: AtomicUsize = AtomicUsize::new(0);

fn fake_supervisor(json_line: &str) -> PathBuf {
    let n = COUNTER.fetch_add(1, Ordering::SeqCst);
    let dir = std::env::temp_dir().join(format!(
        "hostnavik-fix11-p24-{}-{n}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    fs::write(
        dir.join("supervisor.py"),
        format!("import sys\nsys.stdin.read()\nprint({json_line:?}, flush=True)\n"),
    )
    .unwrap();
    fs::write(dir.join("runner.js"), "// dummy runner\n").unwrap();
    dir
}

#[test]
fn dom_error_array_har_roop_band_benign_dom_barkarar() {
    // Dom ke andar error kis bhi roop me ho — mixed-type,
    // array-of-objects, object-field, ajnabi field-naam, nested —
    // token nahi bachega. Benign dom text (search/home) barkarar.
    let payload = format!(
        "{{\"scripts\":[],\"seed\":{{}},\"url\":\"http://127.0.0.1:8123/{TOK6}\"}}"
    );
    let dom_roop = [
        format!("{{\"title\":\"search home\",\"timerErrors\":[123,\"{TOK6}\"]}}"),
        format!("{{\"title\":\"search home\",\"timerErrors\":[{{\"error\":\"{TOK6}\"}}]}}"),
        format!("{{\"title\":\"search home\",\"listenerErrors\":{{\"x\":\"{TOK6}\"}}}}"),
        format!("{{\"title\":\"search home\",\"weirdErrors\":[\"{TOK6}\"]}}"),
        format!(
            "{{\"title\":\"search home\",\"nested\":{{\"deep\":[{{\"message\":\"{}\"}}]}}}}",
            TOK6.to_ascii_uppercase()
        ),
        format!("{{\"title\":\"search home\",\"timerErrors\":\"{TOK6}\"}}"),
        format!("{{\"title\":\"{TOK6}\",\"body\":{{\"text\":\"delhi hindi\"}}}}"),
    ];
    for dom in &dom_roop {
        let json = format!(
            "{{\"status\":\"ok\",\"logs\":[\"benign-log\"],\"dom\":{dom}}}"
        );
        let dir = fake_supervisor(&json);
        let cfg = JsConfig {
            supervisor_path: Some(dir.join("supervisor.py")),
            timeout: Duration::from_millis(500),
            snapshot_timeout: Duration::from_millis(100),
            ..JsConfig::default()
        };
        let out = run_supervisor(&cfg, &payload).expect("outcome");
        let dom_shown = out.dom_json.clone().unwrap_or_default();
        assert!(
            !dom_shown.to_ascii_lowercase().contains(TOK6),
            "dom leak: {dom_shown}"
        );
        assert!(
            !out.raw_json.to_ascii_lowercase().contains(TOK6),
            "raw leak: {}",
            out.raw_json
        );
        assert!(out.logs.iter().any(|l| l == "benign-log"), "{:?}", out.logs);
        if dom.contains("search home") {
            assert!(dom_shown.contains("search home"), "benign dom kata: {dom_shown}");
        }
    }
    // callbackErrors / snapshotError / scriptErrors / logs bhi wahi
    // scrub: object-roop aur percent-encoded roop samet.
    let json = format!(
        "{{\"status\":\"ok\",\"logs\":[\"%61b12cd\",\"sahi\"],\
         \"scriptErrors\":[{{\"error\":\"{TOK6}\"}}],\
         \"callbackErrors\":[123,\"{TOK6}\"],\
         \"snapshotError\":\"snap {TOK6}\",\
         \"dom\":{{\"title\":\"home\"}}}}"
    );
    let dir = fake_supervisor(&json);
    let cfg = JsConfig {
        supervisor_path: Some(dir.join("supervisor.py")),
        timeout: Duration::from_millis(500),
        snapshot_timeout: Duration::from_millis(100),
        ..JsConfig::default()
    };
    let out = run_supervisor(&cfg, &payload).expect("outcome");
    for (naam, surface) in [
        ("logs", out.logs.join(" ")),
        ("scriptErrors", out.script_errors_json.clone().unwrap_or_default()),
        ("callbackErrors", out.callback_errors_json.clone().unwrap_or_default()),
        ("snapshotError", out.snapshot_error.clone().unwrap_or_default()),
        ("dom", out.dom_json.clone().unwrap_or_default()),
        ("raw", out.raw_json.clone()),
    ] {
        assert!(
            !surface.to_ascii_lowercase().contains(TOK6)
                && !surface.contains("%61"),
            "{naam} leak: {surface}"
        );
    }
    assert!(out.logs.iter().any(|l| l == "sahi"), "{:?}", out.logs);
}

#[test]
fn pipeline_log_timer_dom_token_band_benign_barkarar() {
    // Asal pipeline: script segment ko upper/encoded log kare,
    // timer me throw kare — log/dom/raw kahin token nahi; benign
    // log aur title barkarar.
    let body = "<html><head><title>Search Home</title></head><body>\
        <div>delhi hindi</div><script>\
        var seg=location.href.split('/').pop();\
        console.log('upper:'+seg.toUpperCase());\
        console.log('enc:'+encodeURIComponent(seg));\
        console.log('benign-log');\
        setTimeout(function(){throw new Error('timer:'+seg.toUpperCase());},1);\
        </script></body></html>";
    let resp = format!(
        "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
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
    let url = format!("http://127.0.0.1:{port}/{TOK6}");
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
    assert_eq!(title, "Search Home");
    assert!(outcome.logs.iter().any(|l| l == "benign-log"), "status={} logs={:?} raw={}", outcome.status, outcome.logs, outcome.raw_json);
    for (naam, surface) in [
        ("logs", outcome.logs.join("\n")),
        ("dom", outcome.dom_json.clone().unwrap_or_default()),
        ("raw", outcome.raw_json.clone()),
        (
            "scriptErrors",
            outcome.script_errors_json.clone().unwrap_or_default(),
        ),
        (
            "callbackErrors",
            outcome.callback_errors_json.clone().unwrap_or_default(),
        ),
    ] {
        assert!(
            !surface.to_ascii_lowercase().contains(TOK6),
            "{naam} me token leak: {surface}"
        );
    }
    let dom = outcome.dom_json.clone().unwrap_or_default();
    assert!(dom.contains("delhi hindi"), "benign dom text kata: {dom}");
}

#[test]
fn probe_ginati_print_marker_bina() {
    // Evidence probe: sirf ginati chhapti hai, marker kabhi nahi.
    let leak_url_log: Vec<(String, String)> = vec![
        (format!("http://127.0.0.1:8123/{TOK6}"), TOK6.into()),
        (format!("http://127.0.0.1:8123/{TOK6}"), TOK6.to_ascii_uppercase()),
        (format!("http://127.0.0.1:8123/{TOK6}"), "Ab12Cd".into()),
        (format!("http://127.0.0.1:8123/{TOK6}"), "%61b12cd".into()),
        (format!("http://127.0.0.1:8123/{TOK6}"), "%2561b12cd".into()),
        (format!("http://127.0.0.1:8123/{TOK6}"), "ab-12-cd".into()),
        (format!("http://127.0.0.1:8123/page?{TOK6}=ok"), TOK6.into()),
        (format!("https://{TOK6}.example.com/"), TOK6.to_ascii_uppercase()),
        (format!("http://127.0.0.1:8123/page#{TOK6}"), TOK6.into()),
        (format!("http://127.0.0.1:8123/{TOK5}"), TOK5.to_ascii_uppercase()),
        (format!("http://127.0.0.1:8123/page?t={TOK5}"), TOK5.into()),
        ("http://127.0.0.1:8123/xkqvbn".into(), "XKQVBN".into()),
    ];
    let mut band_ginati = 0usize;
    for (url, log) in &leak_url_log {
        let shown = scrub_url_secrets(log, url);
        if !shown.to_ascii_lowercase().contains(TOK6)
            && !shown.to_ascii_lowercase().contains(TOK5)
            && !shown.to_ascii_lowercase().contains("xkqvbn")
            && !shown.contains("%61")
        {
            band_ginati += 1;
        }
    }
    let shabd = [
        "search", "home", "hindi", "delhi", "login", "profile", "settings",
        "dashboard", "welcome", "india", "mumbai", "namaste", "python",
        "results", "products", "account", "message", "gallery", "pricing",
        "features",
    ];
    let mut benign_kul = 0usize;
    let mut overblock = 0usize;
    for w in shabd {
        let url = format!("http://127.0.0.1:8123/{w}");
        for log in [
            w.to_string(),
            format!("{w} results aaye"),
            w.to_ascii_uppercase(),
        ] {
            benign_kul += 1;
            if scrub_url_secrets(&log, &url) != log {
                overblock += 1;
            }
        }
    }
    println!(
        "PROBE leak_band={band_ginati}/{} benign_kul={benign_kul} overblock={overblock}",
        leak_url_log.len()
    );
    assert_eq!(band_ginati, leak_url_log.len());
    assert_eq!(overblock, 0);
}
