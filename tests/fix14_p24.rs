//! Fix14 Team1 HN-P24: entity decoder jad fix (fix13 verifier FAIL).
//! Jad teen thi: (1) canonical roop sirf literal text par tha,
//! decoded akshar par nahi — encoded fullwidth/small-form
//! introducer (`&#xff06;naam;`, `&#xfe60;naam&#xfe54;`,
//! `&#xff05;3A`) agli parat me introducer nahi mana jata tha;
//! (2) bina-semicolon ajnabi naam (`&qwzxplk` agle token
//! akshar se juda) separator unit nahi tha, sirf legacy naam
//! band tha; (3) naam-parser bindu/colon par ruk jata tha
//! (`&a.b;`, `&a:b;` leak).
//! Niyam ab jad se: har decoded akshar canonical hai
//! (fullwidth/small-form `&`/`%`/`\`/`;`/`#`/`:`/`.` ASCII
//! roop me, parat koi bhi ho); bina-semicolon naam ke har
//! prefix par placeholder arth hai; naam-body me whitespace/
//! `&`/`;` chhod kar koi bhi akshar chalega. Suchi nahi,
//! siddhant hai — isliye probe me bindu/colon ke alawa slash/
//! plus/barabar/@/#/% wale naam bhi hain.
//! Marker nakli dummy hai (`x4k9m2`), asal secret nahi.
//! Probe is builder ke apne naye kinare hain (burned probe
//! copy nahi). Staging hi.

use std::io::{Read, Write};
use std::net::TcpListener;
use std::thread;
use std::time::{Duration, Instant};

use hostnavik_combined::fetch::{ClientConfig, FetchClient, Request};
use hostnavik_combined::js::{fetch_and_run_js, JsConfig, JsStage};
use hostnavik_combined::redact::scrub_url_secrets;

const TOK: &str = "x4k9m2";

fn har_akshar(sep: &str) -> String {
    TOK.chars()
        .map(|c| c.to_string())
        .collect::<Vec<_>>()
        .join(sep)
}

fn joda(sep: &str) -> String {
    format!("x4{sep}k9{sep}m2")
}

fn band_naapo(url: &str, seps: &[String], label: &str) -> (usize, usize) {
    let mut kul = 0usize;
    let mut band = 0usize;
    for sep in seps {
        for log in [har_akshar(sep), joda(sep)] {
            kul += 1;
            let shown = scrub_url_secrets(&log, url);
            assert_eq!(
                shown, "<redacted>",
                "{label} leak: sep={sep:?} log={log:?} shown={shown:?}"
            );
            band += 1;
        }
    }
    println!("PROBE14_{label} kul={kul} band={band} leak={}", kul - band);
    (kul, band)
}

#[test]
fn encoded_fullwidth_smallform_introducer_band() {
    // Decoded introducer canonical hai: fullwidth/small-form
    // `&`/`%`/`\`/`;` kisi bhi encoding se aaye, agli parat
    // wahi khulti hai jo literal par khulti hai.
    let url = format!("http://127.0.0.1:8123/{TOK}");
    let seps: Vec<String> = [
        // Encoded fullwidth ampersand/semicolon.
        "&#xff06;qwzxplk;",
        "&#65286;qwzxplk;",
        "\\uff06qwzxplk;",
        "\\u{ff06}qwzxplk;",
        "%EF%BC%86qwzxplk%EF%BC%9B",
        "&#xff06;qwzxplk&#xff1b;",
        "&qwzxplk&#xff1b;",
        // Small-form literal + encoded.
        "\u{fe60}qwzxplk\u{fe54}",
        "\u{fe60}qwzxplk;",
        "&qwzxplk\u{fe54}",
        "&#xfe60;qwzxplk&#xfe54;",
        "&#65120;qwzxplk&#65108;",
        "\\u{fe60}qwzxplk\\u{fe54}",
        // Encoded fullwidth/small-form percent + backslash.
        "&#xff05;3A",
        "\\u{ff05}3A",
        "%EF%BC%853A",
        "&#xfe6a;3A",
        "\u{fe6a}3A",
        "\u{ff05}3A",
        "&#xff3c;u003a",
        "&#xfe68;u003a",
        "\u{ff3c}u003a",
        "\u{fe68}u003a",
        // Triple parat: encoded introducer ke peeche encoded
        // fullwidth introducer.
        "&amp;#xff06;qwzxplk;",
        "&#38;#xfe60;qwzxplk;",
        "%26%23xff06%3Bqwzxplk;",
        "&amp;#xff05;3A",
        // Fullwidth naam-akshar, literal aur encoded body me.
        "\u{ff06}\u{ff51}\u{ff57}\u{ff5a}\u{ff58}\u{ff1b}",
        "&\u{ff51}\u{ff57}\u{ff5a}\u{ff58};",
        "&#xff51;&#xff57;&#xff5a;&#xff58;;",
        // Encoded fullwidth colon separator arth me.
        "&#xff1a;",
        "&#xfe55;",
        "\u{fe55}",
        // Literal fullwidth hash numeric body kholta hai.
        "&\u{ff03}xff06;qwzxplk;",
        "&\u{fe5f}xff06;qwzxplk;",
    ]
    .iter()
    .map(|s| s.to_string())
    .collect();
    band_naapo(&url, &seps, "ENCODED_FULLWIDTH_SMALLFORM");

    // Token akshar khud encoded fullwidth / literal fullwidth.
    let mut kul = 0usize;
    for log in [
        "&#xff58;4k9m2",
        "\u{ff58}4k9m2",
        "%EF%BD%984k9m2",
        "x&#xff14;k9m2",
        "x4&#xff4b;9m2",
        "x4k9m&#xff12;",
        "&amp;#xff58;4k9m2",
    ] {
        kul += 1;
        assert_eq!(
            scrub_url_secrets(log, &url),
            "<redacted>",
            "fullwidth akshar leak: {log}"
        );
    }
    println!("PROBE14_FULLWIDTH_AKSHAR kul={kul} band={kul} leak=0");
}

#[test]
fn bina_semicolon_ajnabi_naam_separator_band() {
    // Bina-semicolon naam separator unit hai, naam suchi me
    // ho ya na ho, agle token akshar se juda ho tab bhi —
    // har prefix arth se matcher sahi ant chunta hai.
    let url = format!("http://127.0.0.1:8123/{TOK}");
    let seps: Vec<String> = [
        "&qwzxplk",
        "&mnbvtr",
        "&Tab",
        "&colon",
        "&semi",
        "&trade",
        "&apos",
        "&a",
        "&qw9zx",
        // Dohari parat bina-semicolon.
        "&amp;qwzxplk",
        "&#38;qwzxplk",
        "%26qwzxplk",
        "\\u0026qwzxplk",
        "&amp;Tab",
        "&#38;colon",
        "%26semi",
        // Triple parat.
        "&amp;amp;qwzxplk",
        // Fullwidth/small-form introducer bina-semicolon.
        "\u{ff06}qwzxplk",
        "\u{fe60}qwzxplk",
        "&#xff06;qwzxplk",
        "&#xfe60;qwzxplk",
        // Bina-semicolon naam me bindu/colon.
        "&a.b",
        "&a:b",
        "&qw.zx:plk",
    ]
    .iter()
    .map(|s| s.to_string())
    .collect();
    band_naapo(&url, &seps, "BINA_SEMICOLON");

    // Lamba bina-semicolon naam, cap ke paar bhi (joda roop).
    let lamba = format!("x4&{}k9m2", "a".repeat(9000));
    assert_eq!(scrub_url_secrets(&lamba, &url), "<redacted>");
    let lamba_semi = format!("x4&{};k9m2", "a.".repeat(5000));
    assert_eq!(scrub_url_secrets(&lamba_semi, &url), "<redacted>");
    println!("PROBE14_BINA_SEMI_LAMBA kul=2 band=2 leak=0");
}

#[test]
fn naam_me_bindu_colon_aur_any_body_band() {
    // Naam-body me whitespace/`&`/`;` chhod kar koi bhi
    // akshar: bindu/colon jad hai, baaki usi siddhant ke
    // kinare hain (suchi par tuning nahi).
    let url = format!("http://127.0.0.1:8123/{TOK}");
    let seps: Vec<String> = [
        "&a.b;",
        "&a:b;",
        "&a.b:c;",
        "&.a;",
        "&:a;",
        "&a/b;",
        "&a+b;",
        "&a=b;",
        "&a@b;",
        "&a#b;",
        "&a~b;",
        "&a!b;",
        "&a?b;",
        "&123;",
        "&#abc;",
        "&#xzz;",
        "&%zz;",
        "&a%zz;",
        "&qw.zx:plk;",
        // Dohari parat bindu/colon naam.
        "&amp;a.b;",
        "&amp;a:b;",
        "%26a%3Ab%3B",
        "%26a.b%3B",
        "&#38;a.b;",
        // Fullwidth/small-form bindu/colon naam ke andar.
        "&a\u{ff1a}b\u{ff1b}",
        "&a\u{ff0e}b\u{ff1b}",
        "&a\u{fe55}b\u{fe54}",
        "&a\u{fe52}b;",
        // Encoded bindu/colon naam ke andar.
        "&a&#46;b;",
        "&a&#58;b;",
        "&a%2Eb;",
        "&a%3Ab;",
        // Naam ke beech encoded unit / dusri entity.
        "&a&amp;b;",
        "&a&#xfffd;b;",
        "&a&b;",
        "&a&qwzxplk;",
        // Poori-unit placeholder naam ke beech (prefix
        // placeholder se naam-jump band hai, ye band rahe).
        "&a%FFb;",
        "&a&semi;b;",
    ]
    .iter()
    .map(|s| s.to_string())
    .collect();
    band_naapo(&url, &seps, "NAAM_ANY_BODY");
}

#[test]
fn benign_overblock_naap_barkarar() {
    // Benign overblock naap: aam log format, entity jaisa
    // benign text, fullwidth/small-form benign — sab
    // barkarar. Separator arth sirf strong token kram ke
    // beech lagta hai, aam vaakya nahi katta.
    let url_aam = "http://127.0.0.1:8123/delhi?city=jaipur&lang=hindi&page=home&mode=search";
    let benign_aam = [
        "city:delhi",
        "city\u{ff1a}delhi",
        "city\u{fe55}delhi",
        "delhi;jaipur",
        "delhi\u{ff1b}jaipur",
        "delhi\u{fe54}jaipur",
        "user@delhi",
        "user\u{ff20}delhi",
        "fish &chips; delhi",
        "fish &chips delhi",
        "R&D; delhi",
        "AT&T delhi gaya",
        "Tom & Jerry; delhi gaya",
        "price &dollar;499 city:delhi",
        "a & b; c delhi",
        "&amp; chips delhi",
        "\u{fe60}chips\u{fe54} delhi",
        "\u{ff06}chips\u{ff1b} delhi",
        "delhi &qwzxplk; jaipur",
        "delhi &qwzxplk jaipur",
        "delhi &a.b; jaipur",
        "delhi &a:b jaipur",
        "search home; delhi gaya",
        "train: delhi to jaipur",
        "{\"city\":\"delhi\",\"lang\":\"hindi\"}",
        "100% sure delhi",
        "C:\\delhi\\jaipur",
        "time 10:30 delhi",
        "hello: world | namaste",
        "delhi gaya, hindi boli",
    ];
    let url_tok = format!("http://127.0.0.1:8123/{TOK}");
    let benign_tok = [
        "status ok &chips; done",
        "&qwzxplk; sirf separator, token nahi",
        "\u{fe60}qwzxplk\u{fe54} sirf separator",
        "x4k9 aadha hissa alag",
        "timer: ok | status + done",
        "fish &chips; khaya",
    ];
    let mut overblock = 0usize;
    for log in benign_aam {
        if scrub_url_secrets(log, url_aam) != log {
            overblock += 1;
            eprintln!(
                "benign overblock: {log:?} -> {:?}",
                scrub_url_secrets(log, url_aam)
            );
        }
    }
    for log in benign_tok {
        if scrub_url_secrets(log, &url_tok) != log {
            overblock += 1;
            eprintln!(
                "benign tok overblock: {log:?} -> {:?}",
                scrub_url_secrets(log, &url_tok)
            );
        }
    }
    let kul = benign_aam.len() + benign_tok.len();
    println!("PROBE14_BENIGN kul={kul} overblock={overblock}");
    assert_eq!(overblock, 0, "benign overblock badha");

    // Canonical URL-context ab bhi band (aam shabd).
    let mut kul2 = 0usize;
    for log in [
        "\u{ff0f}delhi",
        "delhi\u{ff0e}example",
        "\u{fe5f}delhi",
        "\u{ff1f}delhi",
        "delhi\u{ff0f}results",
        "www\u{ff0e}delhi",
        "user\u{ff1a}delhi\u{ff20}example.com",
        "/delhi",
        "delhi.example",
    ] {
        kul2 += 1;
        let shown = scrub_url_secrets(log, url_aam);
        assert!(
            !shown.to_ascii_lowercase().contains("delhi"),
            "canonical url-context leak: {log:?} -> {shown:?}"
        );
    }
    println!("PROBE14_URL_CONTEXT kul={kul2} band={kul2} leak=0");
}

#[test]
fn crafted_lambi_kadi_band_benign_barkarar() {
    // Crafted kadi: band bhi, aur benign lambi kadi barkarar
    // bhi. Samay sirf naapa jata hai, sakht seema assert
    // nahi (load par flake na bane).
    let url = format!("http://127.0.0.1:8123/{TOK}");
    let shuru = Instant::now();
    let encoded_run = format!("x4{}k9m2", "&#xff06;qwzxplk;".repeat(200));
    assert_eq!(scrub_url_secrets(&encoded_run, &url), "<redacted>");
    let bina_semi_run = format!("x4{}k9m2", "&qwzxplk".repeat(200));
    assert_eq!(scrub_url_secrets(&bina_semi_run, &url), "<redacted>");
    let crafted_benign = "&a".repeat(2000);
    assert_eq!(scrub_url_secrets(&crafted_benign, &url), crafted_benign);
    let crafted_benign2 = "&qwzxplk ".repeat(500);
    assert_eq!(scrub_url_secrets(&crafted_benign2, &url), crafted_benign2);
    println!(
        "PROBE14_CRAFTED kul=4 band=2 benign_barkarar=2 samay_ms={}",
        shuru.elapsed().as_millis()
    );
}

#[test]
fn pipeline_encoded_fullwidth_bina_semi_bindu_band() {
    // Asal pipeline: script segment ko encoded-fullwidth
    // introducer, bina-semicolon naam aur bindu-naam se tod
    // kar log kare, timer error me small-form encoded —
    // logs/dom/raw/scriptErrors/callbackErrors kahin token
    // nahi bachega; benign colon log/title/dom barkarar.
    let body = "<html><head><title>Search Home</title></head><body>\
        <div>delhi hindi</div><script>\
        var seg=location.href.split('/').pop().split('?')[0];\
        console.log('fw:'+seg.split('').join('&#xff06;qwzxplk;'));\
        console.log('bs:'+seg.split('').join('&qwzxplk'));\
        console.log('bd:'+seg.split('').join('&a.b;'));\
        console.log('city:delhi');\
        setTimeout(function(){throw new Error('timer:'+seg.split('').join('&#xfe60;qwzxplk&#xfe54;'));},1);\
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
        outcome.logs,
        outcome.raw_json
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
        for forb in [TOK, "qwzxplk", "ff06", "fe60", "x&a"] {
            assert!(!low.contains(forb), "{naam} me leak {forb}: {surface}");
        }
    }
    let dom = outcome.dom_json.clone().unwrap_or_default();
    assert!(dom.contains("delhi hindi"), "benign dom text kata: {dom}");
    println!("PROBE14_PIPELINE leak=0 benign_barkarar=1");
}
