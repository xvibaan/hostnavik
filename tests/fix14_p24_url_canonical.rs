//! Fix14 Team2 HN-P24: URL separator jad fix, dusra charan.
//! Fix13 verifier ke 4 leak class: (1) pair-value seema paar
//! chuninda jod — key tukde canonical kram me beech me aa jate
//! the; (2) path->query/fragment akhiri tukda — separator wala
//! piece akshar-ginati me barabar hokar aadha match jeet jata
//! tha; (3) benign filler beech me; (4) dohari numeric entity
//! (`&amp;#58;`) me `58` tukda ban jata tha. Saath me camelCase
//! aam shabd overblock. Fix: value/key alag canonical stream,
//! filler chhod kar chuninda jod, alphanumeric-ginati kram,
//! dohari entity ek jad se. Marker nakli dummy hai (`k7m4x9`
//! aadi), asal secret nahi. Staging hi, Chromium hataya nahi,
//! burned probe par tuning nahi — marker aur roop naye hain.

use std::io::{Read, Write};
use std::net::TcpListener;
use std::thread;
use std::time::Duration;

use hostnavik_combined::fetch::{ClientConfig, FetchClient, Request};
use hostnavik_combined::js::{fetch_and_run_js, JsConfig, JsStage};
use hostnavik_combined::redact::scrub_url_secrets;

const TOK: &str = "k7m4x9";

fn band(url: &str, log: &str) -> bool {
    scrub_url_secrets(log, url) == "<redacted>"
}

#[test]
fn pair_value_key_canonical_kram_band() {
    // Token tukde alag pair ke value/key hon — key beech me
    // ho, lamba key ho, matrix/fragment/semicolon ho, tukda
    // 1-akshar/ank-matra/lamba ho, ya ek value ke andar hi
    // separator se kata ho. Log joda/colon/pipe/space/encoded.
    let urls = [
        "https://example.com/p?a=k7&b=m4&c=x9",
        "https://example.com/p?aa=k7&bb=m4&cc=x9",
        "https://example.com/p?nagar=k7&shahar=m4&gaon=x9",
        "https://example.com/p?a=k7;b=m4;c=x9",
        "https://example.com/p;a=k7;b=m4;c=x9",
        "https://example.com/p#a=k7&b=m4&c=x9",
        "https://example.com/p#route?a=k7&b=m4&c=x9",
        "https://example.com/p?k7=a&m4=b&x9=c",
        "https://example.com/p?k7=nagar&m4=jaipur&x9=hindi",
        "https://example.com/p?a=k7:m4&b=x9",
        "https://example.com/p?a=k7&b=m4:x9",
        "https://example.com/k7/m4?a=x9",
        "https://example.com/p?a=k7&b=m4#x9",
        "https://example.com/p?a=k7&b=m4&c=x9&nagar=jaipur",
        "https://example.com/p?nagar=jaipur&a=k7&b=m4&c=x9",
    ];
    let logs = [
        TOK.to_string(),
        "k7:m4:x9".to_string(),
        "k7|m4|x9".to_string(),
        "k7 m4 x9".to_string(),
        "k7%3Am4%3Ax9".to_string(),
        "K7::M4::X9".to_string(),
    ];
    let mut kul = 0usize;
    let mut band_ginati = 0usize;
    for url in urls {
        for log in &logs {
            kul += 1;
            assert!(band(url, log), "pair leak: url={url} log={log} shown={}", scrub_url_secrets(log, url));
            band_ginati += 1;
        }
    }
    // 1-akshar, ank-matra, lamba kata, akshar-matra token.
    for (url, log) in [
        ("https://example.com/p?a=k&b=7&c=m&d=4", "k7m4"),
        ("https://example.com/p?a=73&b=19&c=42", "731942"),
        ("https://example.com/p?a=k7&b=m4&c=x9&d=q2&e=w5", "k7m4x9q2w5"),
        ("https://example.com/p?a=xk&b=qv&c=bn", "xkqvbn"),
        ("https://example.com/p?xk=a&qv=b&bn=c", "xkqvbn"),
        ("https://example.com/p?a=k7&x9=m4&b=x9", TOK),
    ] {
        kul += 1;
        assert!(band(url, log), "pair kinara leak: url={url} log={log} shown={}", scrub_url_secrets(log, url));
        band_ginati += 1;
    }
    println!("PROBE14_PAIR kul={kul} band={band_ginati} leak={}", kul - band_ginati);
    assert_eq!(band_ginati, kul);
}

#[test]
fn path_query_fragment_akhiri_tukda_band() {
    // Token path se query/fragment me jaaye aur uske baad ek
    // aur tukda ho — akhiri token tukda khula na rahe.
    let mut kul = 0usize;
    for url in [
        "https://example.com/k7/m4?x9=q2",
        "https://example.com/k7/m4?x9",
        "https://example.com/k7/m4#x9",
        "https://example.com/k7/m4#x9=q2",
        "https://example.com/k7?m4=x9",
        "https://example.com/p/k7?x=m4&y=x9",
        "https://k7.example.com/m4?x=x9",
        "https://example.com/k7/m4/x9?q2=w5",
    ] {
        for log in [TOK, "k7:m4:x9", "k7|m4|x9"] {
            kul += 1;
            assert!(band(url, log), "akhiri tukda leak: url={url} log={log} shown={}", scrub_url_secrets(log, url));
        }
    }
    println!("PROBE14_AKHIRI kul={kul} band={kul} leak=0");
}

#[test]
fn benign_filler_beech_me_band() {
    // Ek ya zyada benign tukda/pair token tukdo ke beech me
    // ho — path, fragment, host, query har jagah.
    let mut kul = 0usize;
    for url in [
        "https://example.com/k7/nagar/m4/x9",
        "https://example.com/k7/nagar/jaipur/m4/x9",
        "https://example.com/p#k7/nagar/m4/x9",
        "https://k7.nagar.m4.x9.example.com/p",
        "https://example.com/p?a=k7&nagar=jaipur&b=m4&c=x9",
        "https://example.com/p?a=k7&nagar=jaipur&bhasha=hindi&b=m4&c=x9",
        "https://example.com/k7/v2/m4/x9",
        "https://example.com/k7/settings/m4/x9",
    ] {
        for log in [TOK, "k7:m4:x9", "k7 m4 x9"] {
            kul += 1;
            assert!(band(url, log), "filler leak: url={url} log={log} shown={}", scrub_url_secrets(log, url));
        }
    }
    println!("PROBE14_FILLER kul={kul} band={kul} leak=0");
}

#[test]
fn dohari_numeric_entity_band() {
    // Dohari/tehari parat numeric entity separator aur akshar
    // dono roop me; hex, lambi zero-kadi, percent/&#38;
    // introducer bhi wahi jad.
    let mut kul = 0usize;
    for url in [
        "https://example.com/p#k7&amp;#58;m4&amp;#58;x9",
        "https://example.com/p#k7&amp;#x3a;m4&amp;#x3A;x9",
        "https://example.com/p#k7&amp;#00000000000058;m4&amp;#58;x9",
        "https://example.com/p#k7&#38;#58;m4&#38;#58;x9",
        "https://example.com/p#k7%26#58;m4%26#58;x9",
        "https://example.com/p#k7&amp;amp;#58;m4&amp;amp;#58;x9",
        "https://example.com/p#&amp;#107;7:m4:x9",
        "https://example.com/k7&amp;#58;m4&amp;#58;x9",
    ] {
        for log in [TOK, "k7:m4:x9", "k7|m4|x9"] {
            kul += 1;
            assert!(band(url, log), "dohari numeric leak: url={url} log={log} shown={}", scrub_url_secrets(log, url));
        }
    }
    println!("PROBE14_DOHARI kul={kul} band={kul} leak=0");
}

#[test]
fn benign_overblock_naap() {
    // Benign pair-value/key joda, camelCase, slug, version,
    // key:value log, ank pair — barkarar rehna chahiye.
    let cases: &[(&str, &str)] = &[
        ("https://example.com/p?mode=dark&sort=price", "darkprice"),
        ("https://example.com/p?mode=dark&sort=price", "dark price"),
        ("https://example.com/p?mode=dark&theme=light", "darklight"),
        ("https://example.com/p?bhasha=hindi&nagar=jaipur", "hindijaipur"),
        ("https://example.com/p?bhasha=hindi&nagar=jaipur", "hindi jaipur"),
        ("https://example.com/p?page=2&size=20", "page 2 size 20"),
        ("https://example.com/p?page=12&size=34", "1234"),
        ("https://example.com/userProfile/settings", "userProfile settings"),
        ("https://example.com/userProfile/settings", "userProfile"),
        ("https://example.com/myAccount/dashboard", "myAccount dashboard"),
        ("https://example.com/hello-world-2027", "helloworld2027"),
        ("https://example.com/hello-world", "hello world"),
        ("https://example.com/v2/api/users", "v2 api users"),
        ("https://example.com/v2/api/users", "v2 users"),
        ("https://example.com/css3/html", "css3 html"),
        ("https://example.com/nagar/jaipur?bhasha=hindi", "nagar:jaipur"),
        ("https://example.com/nagar/jaipur?bhasha=hindi", "bhasha=hindi"),
        ("https://example.com/nagar/jaipur?bhasha=hindi", "nagar jaipur gaya"),
        ("https://www.jaipur.example.com/nagar", "jaipur gaya"),
        ("https://example.com/top-10-list", "top:10:list"),
        ("https://example.com/p?saal=2027", "saal:2027"),
        ("https://example.com/p?time=1030", "time 10:30"),
        ("https://example.com/search/home", "search home"),
        ("https://example.com/p?menu=settings&page=3", "menu=settings page=3"),
        ("https://example.com/p?nagar=jaipur&bhasha=hindi", "nagar=jaipur&bhasha=hindi"),
        ("https://example.com/best-laptop-deals-2026", "best laptop deals 2026"),
        ("https://example.com/api/v3/docs", "api v3 docs"),
        ("https://example.com/p?mode=dark", "mode:dark"),
        ("https://example.com/shahar/delhi", "shahar:delhi"),
        ("https://example.com/p?year=2026", "year:2026"),
    ];
    let mut overblock = 0usize;
    for (url, log) in cases {
        if scrub_url_secrets(log, url) != *log {
            overblock += 1;
            eprintln!("benign overblock: url={url} log={log} shown={}", scrub_url_secrets(log, url));
        }
    }
    println!("PROBE14_BENIGN kul={} overblock={overblock}", cases.len());
    assert_eq!(overblock, 0, "benign overblock badha");
}

#[test]
fn pipeline_pair_value_log_dom_raw_band_benign_barkarar() {
    // Asal pipeline: script query ke value jod kar log kare —
    // logs/dom/raw/scriptErrors/callbackErrors kahin token
    // nahi; benign key:value log aur title barkarar.
    let body = "<html><head><title>Nagar Jaipur</title></head><body>\
        <div>jaipur hindi</div><script>\
        var q=location.href.split('?')[1].split('#')[0];\
        var vals=q.split('&').map(function(p){return p.split('=')[1];});\
        console.log('joda:'+vals.join(''));\
        console.log('nagar:jaipur');\
        setTimeout(function(){throw new Error('timer:'+vals.slice(0,3).join(''));},1);\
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
    let url = format!("http://127.0.0.1:{port}/p?a=k7&b=m4&c=x9&nagar=jaipur");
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
        for forb in [TOK, "k7:m4", "k7|m4", "k7 m4"] {
            assert!(!low.contains(forb), "{naam} me leak {forb}: {surface}");
        }
    }
    println!("PROBE14_PIPELINE leak=0 benign_barkarar=1");
}
