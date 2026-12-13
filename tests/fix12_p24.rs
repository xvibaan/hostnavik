//! Fix12 Team1 HN-P24: separator matcher jad fix + escape
//! case-insensitive. Fix11 fresh verifier FAIL ki do jad:
//! (1) separator suchi aadhi thi (colon/pipe/plus samet 26/27
//! leak), (2) JSON/JS/HTML escape sirf chhote akshar par
//! pehchanta tha (bade akshar 5/9 leak).
//! Niyam ab: token-jaisa (strong) hissa koi-bhi-ek aur lagatar
//! non-alphanumeric separator se toda ho to bhi wahi token hai;
//! escape roop bade/chhote dono akshar par wahi akshar hai.
//! Benign overblock naap saath me hai, badhna nahi chahiye.
//! Marker nakli dummy hai, asal secret nahi. Staging hi.

use std::io::{Read, Write};
use std::net::TcpListener;
use std::thread;
use std::time::Duration;

use hostnavik_combined::fetch::{ClientConfig, FetchClient, Request};
use hostnavik_combined::js::{fetch_and_run_js, JsConfig, JsStage};
use hostnavik_combined::redact::scrub_url_secrets;

const TOK: &str = "m8k3x7";

fn har_akshar(sep: &str) -> String {
    TOK.chars()
        .map(|c| c.to_string())
        .collect::<Vec<_>>()
        .join(sep)
}

fn joda(sep: &str) -> String {
    format!("m8{sep}k3{sep}x7")
}

#[test]
fn separator_har_non_alnum_band() {
    // ASCII ke saare punctuation + whitespace + unicode separator:
    // suchi matcher me nahi hai, parikshan me hai — har ek band
    // hona chahiye, har-akshar toda aur joda-toda dono roop me.
    let url = format!("http://127.0.0.1:8123/{TOK}");
    let mut seps: Vec<String> = Vec::new();
    for c in "!\"#$%&'()*+,-./:;<=>?@[\\]^_`{|}~ \t\n\r".chars() {
        seps.push(c.to_string());
    }
    for s in [
        "\u{2022}", "\u{00b7}", "\u{2014}", "\u{2013}", "\u{2026}", "\u{00ab}", "\u{00bb}",
        "\u{00a1}", "\u{00bf}", "\u{00d7}", "\u{00f7}", "\u{00a7}", "\u{00b6}", "\u{00a9}",
        "\u{00ae}", "\u{00b0}", "\u{00b1}", "\u{1f525}", "\u{200b}", "\u{00a0}", "\u{3000}",
        "\u{ff1a}", "\u{0964}", "\u{061f}", "\u{3002}", "\u{3001}", "\u{2605}", "\u{2665}",
        "\u{2713}", "\u{2192}", "\u{2010}", "\u{ff3f}", "\u{fe0f}", "\u{200d}", "\u{2060}",
    ] {
        seps.push(s.to_string());
    }
    let mut kul = 0usize;
    let mut band = 0usize;
    for sep in &seps {
        for log in [har_akshar(sep), joda(sep)] {
            kul += 1;
            let shown = scrub_url_secrets(&log, &url);
            if shown == "<redacted>" {
                band += 1;
            } else {
                panic!("separator leak: sep={sep:?} log={log:?} shown={shown:?}");
            }
        }
    }
    println!("PROBE12_SEP kul={kul} band={band} leak={}", kul - band);
    assert_eq!(band, kul);
}

#[test]
fn separator_lagatar_mixed_encoded_band() {
    // Lagatar separator (double/triple/lamba/mixed) aur encoded
    // separator roop (%3A, \u003a, &#58; aadi) bhi wahi separator
    // hai. Fix11 me double-separator ghoshit seam tha; ab band.
    let url = format!("http://127.0.0.1:8123/{TOK}");
    let runs = [
        "--", "::", "||", "++", "..", "  ", "\t\t", "\n\n", "-_-", " : ", "| |", "...",
        "///", "\\\\", "&&", "%%", "===", "-:|-", "\u{1f525}\u{1f525}", "\u{200b}\u{200b}",
        " - - ", "----------", "::::::::::::::::", "_-_-", "|::|", " + + ", "\r\n",
        "\r\n\r\n", "\u{2022} \u{2022}", "\u{2014} \u{2014}", ":|:", "==::==",
    ];
    let encoded = [
        "%3A", "%3a", "%20", "%7C", "%2B", "\\u003a", "\\u003A", "\\x3a", "\\x3A",
        "&#58;", "&#x3a;", "&#X3A;", "%253A", "%25253A", "%2525253A", "-%3A-", ":%20:",
        "\\:", "\\/", "\\|", "\\u007c", "&#124;", "%3a%3a", "\\u003a\\u003a",
        "&#58;&#58;", "\\n", "\\t",
        "&colon;", "&sol;", "&Tab;", "&COLON;", "&period;", "&vert;",
    ];
    let mut kul = 0usize;
    let mut band = 0usize;
    for sep in runs.iter().chain(encoded.iter()) {
        for log in [har_akshar(sep), joda(sep)] {
            kul += 1;
            let shown = scrub_url_secrets(&log, &url);
            if shown == "<redacted>" {
                band += 1;
            } else {
                panic!("lagatar/encoded separator leak: sep={sep:?} shown={shown:?}");
            }
        }
    }
    // Kuch gap me hi separator, baaki jude hue.
    for log in ["m8k3:x7", "m8:k3x7", "m:8k3x7", "m8k3x:7", "m8||k3x7", "M8::K3::X7"] {
        kul += 1;
        let shown = scrub_url_secrets(log, &url);
        assert_eq!(shown, "<redacted>", "partial-gap leak: {log} -> {shown}");
        band += 1;
    }
    // Encoded separator ke ank hi agla token akshar hon to aadha
    // match na bane (`%7C` ke baad `7` upar har-akshar me hai;
    // `&#58;` ke baad `5` yahan hai).
    assert_eq!(
        scrub_url_secrets("m8k3&#58;5x", "http://127.0.0.1:8123/m8k35x"),
        "<redacted>"
    );
    assert_eq!(
        scrub_url_secrets("m8k\\x3a3x7", &url),
        "<redacted>"
    );
    // Lamba run aur crafted dohraav: band bhi, dheema bhi nahi.
    let lamba = format!("m8{}k3x7", ":".repeat(5000));
    assert_eq!(scrub_url_secrets(&lamba, &url), "<redacted>");
    let crafted = "m:".repeat(5000);
    assert_eq!(scrub_url_secrets(&crafted, &url), crafted);
    println!("PROBE12_SEP_RUN kul={kul} band={band} leak={}", kul - band);
    assert_eq!(band, kul);
}

#[test]
fn separator_har_surface_aur_swap_band() {
    // Segment hi nahi: query value/key, host label, fragment,
    // userinfo — har jagah ka token separator-toda roop me band.
    // URL me hyphen/underscore se toda token log me dusre
    // separator se ya jod kar aaye to bhi band (tukde chhote hon
    // tab bhi, kyunki piece ke andar ka separator bhi separator
    // hi hai, akshar nahi).
    let cases: Vec<(String, String)> = vec![
        (format!("http://127.0.0.1:8123/p?t={TOK}"), joda(":")),
        (format!("http://127.0.0.1:8123/p?t={TOK}"), joda("||")),
        (format!("http://127.0.0.1:8123/p?{TOK}=ok"), joda("+")),
        (format!("https://{TOK}.example.com/p"), joda("::")),
        (format!("http://127.0.0.1:8123/p#{TOK}"), joda("++")),
        (format!("https://user:{TOK}@example.com/p"), joda("|")),
        ("http://127.0.0.1:8123/m8-k3-x7".into(), joda(":")),
        ("http://127.0.0.1:8123/m8-k3-x7".into(), joda("|")),
        ("http://127.0.0.1:8123/m8-k3-x7".into(), TOK.into()),
        ("http://127.0.0.1:8123/m8-k3-x7".into(), joda("--")),
        ("http://127.0.0.1:8123/m8_k3_x7".into(), joda(":")),
        ("http://127.0.0.1:8123/m8_k3_x7".into(), TOK.into()),
        ("https://m8-k3.example.com/p".into(), "m8:k3".into()),
        ("https://m8-k3.example.com/p".into(), "m8k3".into()),
        ("http://127.0.0.1:8123/p?t=m8-k3".into(), "m8:k3".into()),
        ("http://127.0.0.1:8123/p?t=m8-k3".into(), "m8k3".into()),
    ];
    let mut band = 0usize;
    for (url, log) in &cases {
        let shown = scrub_url_secrets(log, url);
        assert_eq!(shown, "<redacted>", "surface/swap leak: url={url} log={log} shown={shown}");
        band += 1;
    }
    println!("PROBE12_SURFACE kul={} band={band}", cases.len());
}

#[test]
fn escape_case_insensitive_band() {
    // Escape roop me akshar bada ho ya chhota, hex ank bade hon
    // ya chhote, introducer bada ho — wahi akshar hai. URL token
    // chhota + escape bada, aur ulta bhi.
    let url = format!("http://127.0.0.1:8123/{TOK}");
    let logs = [
        "\\u004D8k3x7", "\\u004d8k3x7", "\\u006D8k3x7", "\\U004D8k3x7",
        "\\u{4D}8k3x7", "\\u{006d}8k3x7",
        "\\x4D8k3x7", "\\x4d8k3x7", "\\X4D8k3x7", "\\x6D8k3x7",
        "&#77;8k3x7", "&#x4D;8k3x7", "&#X4D;8k3x7", "&#x4d;8k3x7", "&#109;8k3x7",
        "\\u004D\\u0038\\u004B\\u0033\\u0058\\u0037",
        "&#77;&#56;&#75;&#51;&#88;&#55;",
        "\\x4D\\x38\\x4B\\x33\\x58\\x37",
        "\\u004D8\\u004B3&#88;7",
        "\\1158k3x7", "\\1558k3x7",
        "\\M8k3x7", "\\m8k3x7",
        "&#77:8:k3:x7",
        "\\u004D:8|K3+X7", "M:8:\\u004B:3:X:7", "&#77;::8||k3++x7",
    ];
    let mut kul = 0usize;
    let mut band = 0usize;
    for log in logs {
        kul += 1;
        let shown = scrub_url_secrets(log, &url);
        assert_eq!(shown, "<redacted>", "escape leak: {log} -> {shown}");
        band += 1;
    }
    // Ulta: URL me bada token, log me chhote akshar ka escape.
    let url_upper = format!("http://127.0.0.1:8123/{}", TOK.to_ascii_uppercase());
    for log in [
        "\\u006d8k3x7", "&#109;8k3x7", "\\x6d8k3x7",
        "\\u006d\\u0038\\u006b\\u0033\\u0078\\u0037",
        "&#109;&#56;&#107;&#51;&#120;&#55;",
    ] {
        kul += 1;
        let shown = scrub_url_secrets(log, &url_upper);
        assert_eq!(shown, "<redacted>", "ulta escape leak: {log} -> {shown}");
        band += 1;
    }
    // Aam shabd: escape-bada roop URL-context me band, bare
    // vaakya me barkarar (overblock nahi).
    let url_word = "http://127.0.0.1:8123/search";
    assert_eq!(scrub_url_secrets("/\\u0053earch", url_word), "/<redacted>");
    assert_eq!(scrub_url_secrets("/&#83;earch", url_word), "/<redacted>");
    assert_eq!(
        scrub_url_secrets("\\u0053earch results aaye", url_word),
        "\\u0053earch results aaye"
    );
    assert_eq!(scrub_url_secrets("Search results aaye", url_word), "Search results aaye");
    println!("PROBE12_ESCAPE kul={kul} band={band} leak={}", kul - band);
    assert_eq!(band, kul);
}

#[test]
fn benign_overblock_naap() {
    // Benign naap: aam shabd har roop me + benign pair/structured
    // log. Overblock 0 hona chahiye — separator/escape chauda
    // karne se ye nahi badhna chahiye. (Fix11 verifier me
    // lang=hindi pair 1/185 overblock tha; woh bhi ab barkarar.)
    let shabd = [
        "search", "home", "hindi", "delhi", "login", "profile", "settings", "dashboard",
        "welcome", "india", "mumbai", "namaste", "jaipur", "cricket", "railway",
        "festival", "library", "kavita", "sangeet", "bazaar", "mausam", "weather",
        "ticket", "language", "morning", "evening", "kitchen", "garden", "travel",
        "school", "college", "market", "village", "river", "mountain", "parivaar",
        "shahar",
    ];
    let mut kul = 0usize;
    let mut overblock = 0usize;
    for w in shabd {
        let url = format!("http://127.0.0.1:8123/{w}");
        let cap = {
            let mut c = w.chars();
            c.next().unwrap().to_ascii_uppercase().to_string() + c.as_str()
        };
        for log in [
            w.to_string(),
            format!("{w} ke baare me baat hui"),
            format!("{cap} gaya"),
            w.to_ascii_uppercase(),
            format!("{w}."),
            format!("({w})"),
        ] {
            kul += 1;
            if scrub_url_secrets(&log, &url) != log {
                overblock += 1;
                eprintln!("benign overblock: {log} (url {url})");
            }
        }
    }
    let url = "http://127.0.0.1:8123/search?lang=hindi&search=home&page=2&year=2026";
    for log in [
        "lang=hindi",
        "search=home",
        "page=2",
        "ok=1 page=2",
        "year=2026",
        "saal 2026 aaya",
        "date 2026-12-13",
        "time 10:30",
        "version 1.2.3",
        "price 499 rupees",
        "order 1234 done",
        "Delhi, Mumbai: Jaipur | Hindi + English",
        "hello-world slug",
        "my-home-page bana",
        "a-b testing chala",
        "timer: ok | status + done",
        "{\"title\":\"search home\",\"page\":2}",
        "href:http://127.0.0.1:8123 timer-chala",
        "research chal raha hai",
        "homepage bana",
        "fish &amp; chips",
        "a &lt; b &gt; c",
    ] {
        kul += 1;
        if scrub_url_secrets(log, url) != log {
            overblock += 1;
            eprintln!("benign structured overblock: {log}");
        }
    }
    // Token URL ke saath benign structured log (token akshar-kram
    // nahi hai to kata nahi).
    let url_tok = format!("http://127.0.0.1:8123/{TOK}");
    for log in [
        "timer: ok | status + done",
        "a:1, b:2",
        "10:30 | 12-13",
        "status=ok page=2",
        "count: 8 | total + 3",
        "hello: world | namaste + dost",
    ] {
        kul += 1;
        if scrub_url_secrets(log, &url_tok) != log {
            overblock += 1;
            eprintln!("benign token-url overblock: {log}");
        }
    }
    // Aam slug: hyphen/space/joda roop bare barkarar.
    let url_slug = "http://127.0.0.1:8123/hello-world";
    for log in ["hello-world", "hello world", "helloworld"] {
        kul += 1;
        if scrub_url_secrets(log, url_slug) != log {
            overblock += 1;
            eprintln!("benign slug overblock: {log}");
        }
    }
    println!("PROBE12_BENIGN kul={kul} overblock={overblock}");
    assert_eq!(overblock, 0, "benign overblock badha");
}

#[test]
fn pipeline_separator_escape_log_dom_band_benign_barkarar() {
    // Asal pipeline: script segment ko colon/double-pipe/plus se
    // tod kar, bade-akshar escape roop me, aur timer error me
    // pipe-toda log kare — log/dom/raw kahin token nahi bachega;
    // benign log/title/dom barkarar.
    let body = "<html><head><title>Search Home</title></head><body>\
        <div>delhi hindi</div><script>\
        var seg=location.href.split('/').pop();\
        console.log('colon:'+seg.split('').join(':'));\
        console.log('pipe:'+seg.split('').join('||'));\
        console.log('plus:'+seg.split('').join(' + '));\
        console.log('esc:'+seg.toUpperCase().split('').map(function(c){return '\\\\u00'+c.charCodeAt(0).toString(16).toUpperCase();}).join(''));\
        console.log('benign-log');\
        setTimeout(function(){throw new Error('timer:'+seg.split('').join('|'));},1);\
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
    let url = format!("http://127.0.0.1:{port}/{TOK}");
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
        outcome.logs.iter().any(|l| l == "benign-log"),
        "status={} logs={:?} raw={}",
        outcome.status, outcome.logs, outcome.raw_json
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
        for forb in [TOK, "m:8", "m||8", "m + 8", "m|8", "u004d", "u0038"] {
            assert!(
                !low.contains(forb),
                "{naam} me leak {forb}: {surface}"
            );
        }
    }
    let dom = outcome.dom_json.clone().unwrap_or_default();
    assert!(dom.contains("delhi hindi"), "benign dom text kata: {dom}");
    println!("PROBE12_PIPELINE leak=0 benign_barkarar=1");
}

#[test]
fn escape_dohari_parat_named_entity_band_benign_barkarar() {
    // Dohari parat aur suchi-bahar named entity: separator bhi,
    // token akshar bhi. Ek parat band ho aur dusri khuli rahe to
    // wahi leak hai, isliye introducer encoded roop bhi band.
    let url = format!("http://127.0.0.1:8123/{TOK}");
    let sep_cases = [
        "&amp;#58;", "&#38;#58;", "&AMP;#58;", "&amp;colon;", "&amp;#x3a;",
        "\\\\u003a", "\\\\x3a", "%26%2358%3B", "%26colon%3B", "%5Cu003a",
        "%5Cx3A", "\\u0026#58;", "&#92;u003a",
        "&verbar;", "&dash;", "&hearts;", "&alpha;", "&unknownname;",
        "&amp", "&copy", "&lt", "&NewLine;", "&sol;&sol;",
    ];
    let mut kul = 0usize;
    let mut band = 0usize;
    for sep in sep_cases {
        for log in [har_akshar(sep), joda(sep)] {
            kul += 1;
            let shown = scrub_url_secrets(&log, &url);
            assert_eq!(shown, "<redacted>", "parati/named separator leak: sep={sep} shown={shown}");
            band += 1;
        }
    }
    // Token akshar dohari parat / naye roop me.
    for log in [
        "&amp;#77;8k3x7", "&#38;#77;8k3x7", "\\\\u004D8k3x7", "\\\\x4D8k3x7",
        "%26%2377%3B8k3x7", "%5Cu004D8k3x7", "%u004D8k3x7", "%U006D8k3x7",
        "\\U0000004D8k3x7", "&#000000000077;8k3x7", "&#x0000004D;8k3x7",
        "&amp;#77;&amp;#56;&amp;#75;&amp;#51;&amp;#88;&amp;#55;",
    ] {
        kul += 1;
        let shown = scrub_url_secrets(log, &url);
        assert_eq!(shown, "<redacted>", "parati escape leak: {log} -> {shown}");
        band += 1;
    }
    // Benign: entity/backslash aam log me barkarar, token kram
    // na ho to kata nahi; aam shabd dohari parat me bhi bare
    // barkarar (sirf URL-context me katega).
    let mut benign_kul = 0usize;
    let mut overblock = 0usize;
    for log in [
        "fish &amp; chips",
        "fish &unknown; chips",
        "price &dollar;499 &copy; 2026",
        "a &verbar; b &dash; c",
        "path C:\\\\users\\\\delhi",
        "timer: ok &amp; status + done",
    ] {
        benign_kul += 1;
        if scrub_url_secrets(log, &url) != log {
            overblock += 1;
            eprintln!("benign parati overblock: {log}");
        }
    }
    let url_word = "http://127.0.0.1:8123/search";
    for log in ["\\\\u0053earch results aaye", "&amp;#83;earch results aaye"] {
        benign_kul += 1;
        if scrub_url_secrets(log, url_word) != log {
            overblock += 1;
            eprintln!("benign parati shabd overblock: {log}");
        }
    }
    assert_eq!(
        scrub_url_secrets("/\\\\u0053earch", url_word),
        "/<redacted>"
    );
    println!(
        "PROBE12_LAYER kul={kul} band={band} leak={} benign_kul={benign_kul} overblock={overblock}",
        kul - band
    );
    assert_eq!(band, kul);
    assert_eq!(overblock, 0);
}
