//! Fix13 Team2 HN-P24: URL-piece struct separator jad fix.
//! Fix12 verifier class 2: URL piece ke andar struct separator
//! (`: = @ &`) aur chhote tukde hon to joda/dusra-separator log
//! leak hota tha; saath me benign `key:value` log overblock tha.
//! Niyam ab: URL piece-wise parse, har piece ke andar separator/
//! escape canonical, tukdo ka joda kram token-jaisa ho to strong
//! (structural seema paar kata ho tab bhi), saare tukde aam shabd
//! hon to composite benign, aur akela `:`/`;`/`@` log me
//! URL-context nahi hai. Marker nakli dummy hai, asal secret
//! nahi. Staging hi, Chromium hataya nahi.

use std::io::{Read, Write};
use std::net::TcpListener;
use std::thread;
use std::time::Duration;

use hostnavik_combined::fetch::{ClientConfig, FetchClient, Request};
use hostnavik_combined::js::{fetch_and_run_js, JsConfig, JsStage};
use hostnavik_combined::redact::scrub_url_secrets;

const TOK: &str = "r7t2p9";

fn joda(sep: &str) -> String {
    format!("r7{sep}t2{sep}p9")
}

#[test]
fn struct_piece_chhote_tukde_har_surface_band() {
    // Har surface par struct/encoded separator se kata token:
    // segment, query key/value/pair-seema, fragment, userinfo,
    // host label, path segment-seema. Log me joda, colon, pipe,
    // space aur encoded separator — sab band.
    let urls: Vec<String> = vec![
        "http://127.0.0.1:8123/r7:t2:p9".into(),
        "http://127.0.0.1:8123/r7=t2=p9".into(),
        "http://127.0.0.1:8123/r7@t2@p9".into(),
        "http://127.0.0.1:8123/r7&t2&p9".into(),
        "http://127.0.0.1:8123/r7;t2;p9".into(),
        "http://127.0.0.1:8123/r7%3At2%3Ap9".into(),
        "http://127.0.0.1:8123/r7%7Ct2%7Cp9".into(),
        "http://127.0.0.1:8123/r7%253At2%253Ap9".into(),
        "http://127.0.0.1:8123/r7&colon;t2&colon;p9".into(),
        "http://127.0.0.1:8123/r7&verbar;t2&verbar;p9".into(),
        "http://127.0.0.1:8123/r7&amp;verbar;t2&amp;verbar;p9".into(),
        format!(
            "http://127.0.0.1:8123/r7&{};t2&{};p9",
            "a".repeat(40),
            "a".repeat(40)
        ),
        "http://127.0.0.1:8123/r7\\u003at2\\u003ap9".into(),
        "http://127.0.0.1:8123/r7\\u{0000003a}t2\\u{0000003a}p9".into(),
        "http://127.0.0.1:8123/p#r7&#58;t2&#58;p9".into(),
        "http://127.0.0.1:8123/p#r7&#00000000000058;t2&#00000000000058;p9".into(),
        "http://127.0.0.1:8123/r7\\72t2\\72p9".into(),
        "http://127.0.0.1:8123/p#&#114;7:t2:p9".into(),
        "http://127.0.0.1:8123/%727:t2:p9".into(),
        "http://127.0.0.1:8123/p?t=r7:t2:p9".into(),
        "http://127.0.0.1:8123/p?r7:t2:p9=ok".into(),
        "http://127.0.0.1:8123/p?r7=t2=p9".into(),
        "http://127.0.0.1:8123/p?x=r7&t2&p9".into(),
        "http://127.0.0.1:8123/p?x=r7;t2;p9".into(),
        "http://127.0.0.1:8123/p?nagaar=r7&t2&p9".into(),
        "http://127.0.0.1:8123/p#r7:t2:p9".into(),
        "http://127.0.0.1:8123/p#r7&t2&p9".into(),
        "http://127.0.0.1:8123/p#r7=t2=p9".into(),
        "http://127.0.0.1:8123/p#nagar/r7/t2/p9".into(),
        "https://r7:t2:p9@example.com/p".into(),
        "https://user:r7:t2:p9@example.com/p".into(),
        "https://r7.t2.p9.example.com/p".into(),
        "http://127.0.0.1:8123/p/r7/t2/p9".into(),
        "http://127.0.0.1:8123/p/r7-t2/p9".into(),
        "http://127.0.0.1:8123/p-r7-t2-p9".into(),
        "http://127.0.0.1:8123/nagar:r7:t2:p9".into(),
    ];
    let logs = [
        TOK.to_string(),
        joda(":"),
        joda("|"),
        joda(" "),
        joda("%3A"),
        joda("\\u003a"),
        joda("::"),
        "R7::T2::P9".to_string(),
    ];
    let mut kul = 0usize;
    let mut band = 0usize;
    for url in &urls {
        for log in &logs {
            kul += 1;
            let shown = scrub_url_secrets(log, url);
            assert_eq!(shown, "<redacted>", "struct-piece leak: url={url} log={log} shown={shown}");
            band += 1;
        }
    }
    // Akshar-matra aur ank-matra kata token bhi wahi niyam.
    for (url, log) in [
        ("http://127.0.0.1:8123/xk:qv:bn", "xkqvbn"),
        ("http://127.0.0.1:8123/xk:qv:bn", "xk|qv|bn"),
        ("http://127.0.0.1:8123/p/xk/qv/bn", "xkqvbn"),
        ("http://127.0.0.1:8123/s:9:d:4:f:6", "s9d4f6"),
        ("http://127.0.0.1:8123/p/s/9/d/4/f/6", "s9d4f6"),
        ("http://127.0.0.1:8123/12:34:56", "123456"),
    ] {
        kul += 1;
        let shown = scrub_url_secrets(log, url);
        assert_eq!(shown, "<redacted>", "kata-token leak: url={url} log={log} shown={shown}");
        band += 1;
    }
    // Shabd ke saath kata token, scheme/hostport token: poora
    // kram band, sirf token-tukda nahi.
    for (url, log) in [
        ("http://127.0.0.1:8123/search/r7/t2/p9", "searchr7t2p9"),
        ("http://127.0.0.1:8123/p?x=search&r7&t2", "searchr7t2"),
        ("r7:t2:p9://example.com/p", TOK),
        ("https://example.com:r7t2/p", "r7t2"),
        ("http://127.0.0.1:8123/r7&amp;amp;t2&amp;amp;p9", TOK),
    ] {
        kul += 1;
        let shown = scrub_url_secrets(log, url);
        assert_eq!(shown, "<redacted>", "kinara leak: url={url} log={log} shown={shown}");
        band += 1;
    }
    println!("PROBE13_STRUCT kul={kul} band={band} leak={}", kul - band);
    assert_eq!(band, kul);
}

#[test]
fn separator_fresh_regression_band() {
    // Fix12 separator band tha (fresh 358/358); use toda nahi.
    // Yahan usi class ka apna naap hai: saada token, har kism ka
    // separator har-akshar aur joda roop me.
    let url = format!("http://127.0.0.1:8123/{TOK}");
    let mut seps: Vec<String> = Vec::new();
    for c in "!\"#$%&'()*+,-./:;<=>?@[\\]^_`{|}~ \t\n".chars() {
        seps.push(c.to_string());
    }
    for s in [
        "\u{2022}", "\u{2014}", "\u{1f525}", "\u{200b}", "\u{00a0}", "\u{ff1a}",
        "\u{2605}", "\u{2192}", "::", "||", " + ", "%3A", "\\u003a", "&#58;",
        "&colon;", "&verbar;",
    ] {
        seps.push(s.to_string());
    }
    let mut kul = 0usize;
    let mut band = 0usize;
    for sep in &seps {
        let har = TOK
            .chars()
            .map(|c| c.to_string())
            .collect::<Vec<_>>()
            .join(sep);
        for log in [har, joda(sep)] {
            kul += 1;
            let shown = scrub_url_secrets(&log, &url);
            assert_eq!(shown, "<redacted>", "separator leak: sep={sep:?} shown={shown}");
            band += 1;
        }
    }
    println!("PROBE13_SEP kul={kul} band={band} leak={}", kul - band);
    assert_eq!(band, kul);
}

#[test]
fn benign_colon_pair_overblock_ghata() {
    // Aam shabd URL piece hon aur log key:value / key;value /
    // key@value / key&value / key=value aaye to barkarar — ye
    // aam log format hai, URL-context nahi.
    let url = "http://127.0.0.1:8123/nagar/jaipur?bhasha=hindi&menu=settings&page=3&saal=2027#ghar";
    let mut kul = 0usize;
    let mut overblock = 0usize;
    for log in [
        "nagar:jaipur",
        "bhasha:hindi",
        "menu:settings",
        "page:3",
        "saal:2027",
        "nagar;jaipur",
        "bhasha;hindi",
        "user@jaipur",
        "nagar@jaipur",
        "nagar&jaipur",
        "bhasha&hindi",
        "nagar=jaipur",
        "bhasha=hindi",
        "menu=settings",
        "page=3",
        "saal=2027",
        "bhasha=hindi&menu=settings",
        "nagar:jaipur | bhasha:hindi + menu:settings",
        "nagar jaipur gaya",
        "Jaipur me hindi boli jaati hai",
        "time 10:30",
        "date 2027-01-15",
        "version 1.2.3",
        "status: ok | page: 3",
        "{\"nagar\":\"jaipur\",\"bhasha\":\"hindi\"}",
        "href:http://127.0.0.1:8123 timer-chala ok=1",
    ] {
        kul += 1;
        if scrub_url_secrets(log, url) != log {
            overblock += 1;
            eprintln!("benign overblock: {log} -> {}", scrub_url_secrets(log, url));
        }
    }
    // Aam slug har separator roop me bare barkarar.
    let url_slug = "http://127.0.0.1:8123/hello-world";
    for log in [
        "hello:world",
        "hello;world",
        "hello@world",
        "hello&world",
        "hello world",
        "helloworld",
        "hello-world",
    ] {
        kul += 1;
        if scrub_url_secrets(log, url_slug) != log {
            overblock += 1;
            eprintln!("benign slug overblock: {log}");
        }
    }
    // Benign host: label bare barkarar, key:value bhi.
    let url_host = "https://www.jaipur.example.com/nagar";
    for log in ["jaipur", "nagar:jaipur", "user@jaipur", "jaipur gaya"] {
        kul += 1;
        if scrub_url_secrets(log, url_host) != log {
            overblock += 1;
            eprintln!("benign host overblock: {log}");
        }
    }
    // Version/slug/aam shabd wale benign kram bare barkarar.
    for (url_b, log) in [
        ("http://127.0.0.1:8123/v2/api/users", "v2 api users"),
        ("http://127.0.0.1:8123/hello-world-2027", "hello:world:2027"),
        ("http://127.0.0.1:8123/hello-world-2027", "helloworld2027"),
        ("http://127.0.0.1:8123/top-10-list", "top:10:list"),
        ("http://127.0.0.1:8123/do-it-now", "do:it:now"),
        ("http://127.0.0.1:8123/area", "area gaya"),
        ("http://127.0.0.1:8123/aaya", "aaya tha"),
        ("http://127.0.0.1:8123/oauth", "oauth chala"),
        ("http://127.0.0.1:8123/birthday", "birthday hai"),
    ] {
        kul += 1;
        if scrub_url_secrets(log, url_b) != log {
            overblock += 1;
            eprintln!("benign kinara overblock: {log} url={url_b}");
        }
    }
    println!("PROBE13_BENIGN kul={kul} overblock={overblock}");
    assert_eq!(overblock, 0, "benign overblock badha");
}

#[test]
fn url_context_weak_shabd_barkarar_band() {
    // Benign chhoot ke saath asal URL-context me aam shabd ab bhi
    // katega — chhoot sirf akela `:`/`;`/`@`/`&` par hai.
    let url = "http://127.0.0.1:8123/jaipur";
    for log in ["/jaipur", "?jaipur", "#jaipur", "jaipur.example", "www.jaipur"] {
        let shown = scrub_url_secrets(log, url);
        assert!(
            !shown.contains("jaipur"),
            "url-context leak: {log} -> {shown}"
        );
    }
    let shown = scrub_url_secrets("user:jaipur@example.com", url);
    assert!(!shown.contains("jaipur"), "userinfo context leak: {shown}");
    let url_q = "http://127.0.0.1:8123/p?bhasha=hindi";
    assert_eq!(scrub_url_secrets("?bhasha=hindi", url_q), "?<redacted>");
    assert_eq!(scrub_url_secrets("bhasha=hindi", url_q), "bhasha=hindi");
    assert_eq!(scrub_url_secrets("bhasha:hindi", url_q), "bhasha:hindi");
    let url_path = "http://127.0.0.1:8123/nagar/jaipur";
    assert_eq!(
        scrub_url_secrets("/nagar/jaipur", url_path),
        "/<redacted>"
    );
    let shown = scrub_url_secrets("?x=jaipur", url);
    assert!(!shown.contains("jaipur"), "query value context leak: {shown}");
    println!("PROBE13_CONTEXT band=1 benign_barkarar=1");
}

#[test]
fn pipeline_struct_segment_log_dom_raw_band_benign_barkarar() {
    // Asal pipeline, ek hi niyam har raaste par: script segment
    // ko jod kar, pipe se tod kar log kare aur timer error me
    // joda roop de — logs/dom/raw/scriptErrors/callbackErrors
    // kahin token nahi; benign key:value log aur title/dom
    // barkarar.
    let body = "<html><head><title>Nagar Jaipur</title></head><body>\
        <div>jaipur hindi</div><script>\
        var seg=location.href.split('/').pop().split('?')[0];\
        console.log('joda:'+seg.split(':').join(''));\
        console.log('pipe:'+seg.split(':').join('|'));\
        console.log('nagar:jaipur');\
        setTimeout(function(){throw new Error('timer:'+seg.split(':').join(''));},1);\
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
    let url = format!("http://127.0.0.1:{port}/r7:t2:p9?nagar=jaipur");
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
    assert_eq!(title, "Nagar Jaipur");
    assert!(
        outcome.logs.iter().any(|l| l == "nagar:jaipur"),
        "benign log kata: logs={:?}",
        outcome.logs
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
        for forb in [TOK, "r7|t2", "r7:t2", "r7 t2"] {
            assert!(!low.contains(forb), "{naam} me leak {forb}: {surface}");
        }
    }
    let dom = outcome.dom_json.clone().unwrap_or_default();
    assert!(dom.contains("jaipur hindi"), "benign dom text kata: {dom}");
    println!("PROBE13_PIPELINE leak=0 benign_barkarar=1");
}
