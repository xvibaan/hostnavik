//! Fix13 Team1 HN-P24: any-entity decoder jad fix.
//! Fix12 verifier FAIL ki jad: any-`&naam;` niyam sirf upar
//! wali parat par tha, dohari parat (synthetic decoder) par
//! suchi-bahar naam leak tha; naam/zero-kadi/brace cap
//! fail-open the; octal lalchi 3-ank tha; colon/semicolon/@
//! ko URL-context manna benign overblock tha.
//! Niyam ab: ek hi canonical decoder har parat par — koi bhi
//! `&naam;`/`&#ank;`/`&#xhex;`/octal/percent/backslash roop,
//! naam/zero kitne bhi lambe, body akshar encoded bhi hon,
//! placeholder arth ke saath fail-closed. Benign `key:value`
//! aam log format hai, URL-context nahi.
//! Marker nakli dummy hai (`q7z2w9`), asal secret nahi.
//! Probe is builder ke apne naye kinare hain. Staging hi.

use std::io::{Read, Write};
use std::net::TcpListener;
use std::thread;
use std::time::Duration;

use hostnavik_combined::fetch::{ClientConfig, FetchClient, Request};
use hostnavik_combined::js::{fetch_and_run_js, JsConfig, JsStage};
use hostnavik_combined::redact::scrub_url_secrets;

const TOK: &str = "q7z2w9";

fn har_akshar(sep: &str) -> String {
    TOK.chars()
        .map(|c| c.to_string())
        .collect::<Vec<_>>()
        .join(sep)
}

fn joda(sep: &str) -> String {
    format!("q7{sep}z2{sep}w9")
}

fn band_naapo(url: &str, seps: &[String], label: &str) -> (usize, usize) {
    let mut kul = 0usize;
    let mut band = 0usize;
    for sep in seps {
        for log in [har_akshar(sep), joda(sep)] {
            kul += 1;
            let shown = scrub_url_secrets(&log, url);
            assert_eq!(shown, "<redacted>", "{label} leak: sep={sep:?} log={log:?} shown={shown:?}");
            band += 1;
        }
    }
    println!("PROBE13_{label} kul={kul} band={band} leak={}", kul - band);
    (kul, band)
}

#[test]
fn dohari_triple_parat_any_entity_band() {
    // Suchi-bahar naam har introducer-encoding ke peeche, aur
    // triple parat par bhi. Ek parat band aur dusri khuli
    // rahe to wahi leak hai.
    let url = format!("http://127.0.0.1:8123/{TOK}");
    let seps: Vec<String> = [
        // Ek parat suchi-bahar / asal HTML naam.
        "&fjlig;", "&ThickSpace;", "&ZeroWidthSpace;", "&zqxjkv;", "&CounterClockwiseContourIntegral;",
        // Dohari parat: introducer har roop se encoded.
        "&amp;fjlig;", "&amp;ThickSpace;", "&AMP;zqxjkv;", "&#38;fjlig;", "&#x26;fjlig;",
        "&#X26;zqxjkv;", "%26fjlig%3B", "%26%66jlig%3B", "\\u0026fjlig;", "\\x26fjlig;",
        "\\u0026fjlig\\u003b", "&#38;fjlig&#59;", "&amp;%66jlig;", "&amp;fjlig%3B",
        "&%66jlig;", "&fjlig%3B", "&#37;3A", "&percnt;3A", "\\u00253A", "%2526fjlig%253B",
        // Andar legacy bina-semicolon.
        "&amp;amp", "&amp;copy", "&amp;lt", "&#38;amp", "%26amp",
        // Triple parat.
        "&amp;amp;fjlig;", "&#38;#38;ThickSpace;", "&amp;amp;amp", "%26amp%3Bfjlig%3B",
        "&amp;&#38;fjlig;", "\\\\u0026fjlig;",
        // Fullwidth introducer.
        "\u{ff06}fjlig\u{ff1b}", "\u{ff05}3A", "\u{ff3c}u003a",
        // Akshar-entity/encoded akshar separator arth me.
        "&#969;", "&omega;", "%61", "\\u0061", "&#945;",
    ]
    .iter()
    .map(|s| s.to_string())
    .collect();
    band_naapo(&url, &seps, "PARAT_ANY_ENTITY");

    // Token akshar dohari/triple parat me.
    let mut kul = 0usize;
    for log in [
        "&amp;#113;7z2w9",
        "&#38;#113;7z2w9",
        "&amp;amp;#113;7z2w9",
        "%26%23113%3B7z2w9",
        "\\\\u00717z2w9",
        "\\u005cu00717z2w9",
        "&#92;u00717z2w9",
        "%5C%7500717z2w9",
    ] {
        kul += 1;
        assert_eq!(scrub_url_secrets(log, &url), "<redacted>", "parati akshar leak: {log}");
    }
    println!("PROBE13_PARAT_AKSHAR kul={kul} band={kul} leak=0");
}

#[test]
fn lamba_naam_zero_kadi_cap_fail_closed_band() {
    // Naam/zero-kadi lambai cap fail-open nahi: 90-akshar naam,
    // 30-zero entity, 20-zero brace, sab band — dohari parat
    // par bhi.
    let url = format!("http://127.0.0.1:8123/{TOK}");
    let lamba_naam = format!("&{};", "zqxjkv".repeat(15));
    let lamba_naam_dohari = format!("&amp;{};", "zqxjkv".repeat(15));
    let lamba_naam_percent = format!("%26{}%3B", "zqxjkv".repeat(15));
    let seps: Vec<String> = vec![
        lamba_naam,
        lamba_naam_dohari,
        lamba_naam_percent,
        format!("&#{}58;", "0".repeat(30)),
        format!("&#x{}3a;", "0".repeat(30)),
        format!("\\u{{{}3a}}", "0".repeat(20)),
        format!("&amp;#{}58;", "0".repeat(30)),
        format!("&#{};", "9".repeat(40)), // aseemit bada codepoint: placeholder
        format!("\\u{{{}110000}}", "0".repeat(10)),
    ];
    band_naapo(&url, &seps, "LAMBA_CAP");

    // Token akshar lambi zero-kadi me.
    let mut kul = 0usize;
    for log in [
        format!("&#{}113;7z2w9", "0".repeat(30)),
        format!("&#x{}71;7z2w9", "0".repeat(30)),
        format!("\\u{{{}71}}7z2w9", "0".repeat(20)),
        format!("\\u{}717z2w9", "0".repeat(8)),
        format!("&amp;#{}113;7z2w9", "0".repeat(20)),
    ] {
        kul += 1;
        assert_eq!(scrub_url_secrets(&log, &url), "<redacted>", "zero-kadi akshar leak: {log}");
    }
    // Crafted lambi kadi: band bhi, dheema bhi nahi.
    let lamba_sep = format!("q7{}z2w9", format!("&{};", "a".repeat(2000)));
    assert_eq!(scrub_url_secrets(&lamba_sep, &url), "<redacted>");
    let encoded_run = format!("q7{}z2w9", "%3A".repeat(500));
    assert_eq!(scrub_url_secrets(&encoded_run, &url), "<redacted>");
    let entity_run = format!("q7{}z2w9", "&amp;fjlig;".repeat(200));
    assert_eq!(scrub_url_secrets(&entity_run, &url), "<redacted>");
    let crafted = "&a".repeat(2000);
    assert_eq!(scrub_url_secrets(&crafted, &url), crafted);
    println!("PROBE13_ZERO_AKSHAR kul={kul} band={kul} leak=0");
}

#[test]
fn octal_aur_numeric_prefix_kinara_band() {
    // Lalchi parse kinara: separator/letter escape ke turant
    // baad ank token akshar ho to chhota arth bhi band hai.
    let url = format!("http://127.0.0.1:8123/{TOK}");
    let seps: Vec<String> = ["\\72", "\\53", "\\174", "\\072"].iter().map(|s| s.to_string()).collect();
    band_naapo(&url, &seps, "OCTAL_SEP");

    let mut kul = 0usize;
    for log in [
        // \72 = ':' phir token ank 7; \53 = '+' phir 7.
        "q\\727z2w9",
        "q\\537z2w9",
        "q7z\\532w9",
        // Octal akshar: \161 = 'q' phir 7; \172 = 'z' phir 2.
        "\\1617z2w9",
        "q7\\1722w9",
        // Numeric entity bina-semicolon prefix arth.
        "q&#587z2w9",
        "&#1137z2w9",
        "q7z&#432w9",
        "q&#x3a7z2w9",
        // Escape body akshar encoded.
        "q\\%75003a7z2w9",
        "q%25%33%417z2w9",
    ] {
        kul += 1;
        assert_eq!(scrub_url_secrets(log, &url), "<redacted>", "prefix kinara leak: {log}");
    }
    println!("PROBE13_PREFIX kul={kul} band={kul} leak=0");
}

#[test]
fn benign_colon_aam_text_barkarar_url_context_band() {
    // Benign overblock naap: key:value / key;value / user@value
    // aam log format barkarar; asal URL-context ab bhi band.
    let url = "http://127.0.0.1:8123/delhi?city=jaipur&lang=hindi&page=home&mode=search";
    let benign = [
        "city:delhi",
        "lang:hindi",
        "page:home",
        "mode:search",
        "city;delhi",
        "user@delhi",
        "city: delhi",
        "time:10:30 city:delhi",
        "{\"city\":\"delhi\",\"lang\":\"hindi\"}",
        "delhi gaya, hindi boli",
        "search results aaye",
        "fish &fjlig; chips",
        "price &dollar;499 &copy; 2026",
        "timer: ok | status + done",
        "hello: world | namaste + dost",
        "search:home",
        "delhi:jaipur",
        "delhi;jaipur",
        "delhi@jaipur",
        "user:delhi",
    ];
    let mut overblock = 0usize;
    for log in benign {
        if scrub_url_secrets(log, url) != log {
            overblock += 1;
            eprintln!("benign overblock: {log} -> {}", scrub_url_secrets(log, url));
        }
    }
    let url_slug = "http://127.0.0.1:8123/hello-world";
    for log in ["hello:world", "hello-world", "hello world"] {
        if scrub_url_secrets(log, url_slug) != log {
            overblock += 1;
            eprintln!("benign slug overblock: {log}");
        }
    }
    println!(
        "PROBE13_BENIGN kul={} overblock={overblock}",
        benign.len() + 3
    );
    assert_eq!(overblock, 0, "benign overblock badha");

    // URL-context echo ab bhi band.
    let mut kul = 0usize;
    for log in [
        "/delhi",
        "?delhi",
        "#delhi",
        "delhi.example",
        "www.delhi",
        "delhi/results",
        "&delhi=jaipur",
        "user:delhi@example.com",
        "href:http://127.0.0.1:8123/delhi",
    ] {
        kul += 1;
        let shown = scrub_url_secrets(log, url);
        assert!(
            !shown.to_ascii_lowercase().contains("delhi"),
            "url-context leak: {log} -> {shown}"
        );
    }
    println!("PROBE13_URL_CONTEXT kul={kul} band={kul} leak=0");
}

#[test]
fn pipeline_dohari_entity_log_raw_band_benign_barkarar() {
    // Asal pipeline: script segment ko dohari-parat suchi-bahar
    // entity se tod kar log kare aur timer error me bhi —
    // logs/dom/raw/scriptErrors/callbackErrors kahin token
    // nahi bachega; benign colon log/title/dom barkarar.
    let body = "<html><head><title>Search Home</title></head><body>\
        <div>delhi hindi</div><script>\
        var seg=location.href.split('/').pop().split('?')[0]; var amp=String.fromCharCode(38);\
        console.log('ent:'+seg.split('').join(amp+'amp;fjlig;'));\
        console.log('ent2:'+seg.split('').join(amp+'#38;ThickSpace;'));\
        console.log('city:delhi');\
        setTimeout(function(){throw new Error('timer:'+seg.split('').join(amp+'amp;zqxjkv;'));},1);\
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
    let url = format!("http://127.0.0.1:{port}/{TOK}?city=delhi");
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
    assert!(
        outcome.logs.iter().any(|l| l == "city:delhi"),
        "benign colon log kata: logs={:?} raw={}",
        outcome.logs, outcome.raw_json
    );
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
        let low = surface.to_ascii_lowercase();
        for forb in [TOK, "q&amp;", "fjlig", "thickspace", "zqxjkv"] {
            assert!(
                !low.contains(forb),
                "{naam} me leak {forb}: {surface}"
            );
        }
    }
    let dom = outcome.dom_json.clone().unwrap_or_default();
    assert!(dom.contains("delhi hindi"), "benign dom text kata: {dom}");
    println!("PROBE13_PIPELINE leak=0 benign_barkarar=1");
}
