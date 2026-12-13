//! Fix14 Team2 fresh jaanch (naya dummy marker r3t8y5, purane
//! probe se alag kinare): pair-value canonical, path->query/
//! fragment akhiri, benign filler beech, dohari numeric entity,
//! benign overblock naap.
use hostnavik_combined::redact::scrub_url_secrets;

fn band(url: &str, log: &str) -> bool {
    scrub_url_secrets(log, url) == "<redacted>"
}

#[test]
fn fresh_pair_akhiri_filler_dohari() {
    let urls = [
        // pair-value, benign pair beech me bhi
        "https://example.com/p?x=r3&mode=dark&y=t8&sort=price&z=y5",
        "https://example.com/p?r3=aa&t8=bb&y5=cc",
        "https://example.com/p?a=r3.t8&b=y5",
        "https://example.com/p?a=r3_t8&b=y5",
        "https://example.com/p?a=r3%2Et8&b=y5",
        "https://example.com/p#x=r3&y=t8&z=y5",
        "https://example.com/p;x=r3;y=t8;z=y5",
        // path -> query/fragment akhiri tukda
        "https://example.com/r3/t8?y5=q1",
        "https://example.com/r3?x=t8&y=y5#z9",
        "https://example.com/r3/t8#y5",
        "https://example.com/p/r3?x=t8#y5",
        // benign filler beech me
        "https://example.com/r3/home/t8/settings/y5",
        "https://example.com/p?a=r3&nagar=jaipur&bhasha=hindi&b=t8&c=y5",
        "https://example.com/p?a=r3&mode=dark&b=t8&sort=price&c=y5",
        "https://example.com/r3/v10/t8/y5",
        // dohari numeric entity (pipe/underscore/dot/akshar)
        "https://example.com/p#r3&amp;#124;t8&amp;#124;y5",
        "https://example.com/p#r3&amp;#95;t8&amp;#95;y5",
        "https://example.com/p#r3&amp;#x2e;t8&amp;#x2e;y5",
        "https://example.com/p#&amp;#114;3:t8:y5",
        "https://example.com/p#r3&amp;amp;#58;t8&amp;amp;#58;y5",
    ];
    let logs = ["r3t8y5", "r3:t8:y5", "r3|t8|y5", "r3 t8 y5"];
    let mut kul = 0usize;
    let mut leak = 0usize;
    for url in urls {
        for log in logs {
            kul += 1;
            if !band(url, log) {
                leak += 1;
                eprintln!("FRESH leak url={url} log={log} shown={}", scrub_url_secrets(log, url));
            }
        }
    }
    // Version tukda token ka hissa ho to bhi band (chuninda jod).
    for (url, log) in [
        ("https://example.com/r3/v10/y5", "r3v10y5"),
        ("https://example.com/p?a=r3&b=css3&c=y5", "r3css3y5"),
    ] {
        kul += 1;
        if !band(url, log) {
            leak += 1;
            eprintln!("FRESH leak url={url} log={log} shown={}", scrub_url_secrets(log, url));
        }
    }
    println!("FRESH14 kul={kul} band={} leak={leak}", kul - leak);
    assert_eq!(leak, 0);
}

#[test]
fn fresh_benign_overblock() {
    let cases: &[(&str, &str)] = &[
        ("https://example.com/p?mode=light&sort=name", "lightname"),
        ("https://example.com/p?mode=light&sort=name", "light name"),
        ("https://example.com/profileSettings/home", "profileSettings home"),
        ("https://example.com/best-phone-2026", "best phone 2026"),
        ("https://example.com/api/v10/docs", "api v10 docs"),
        ("https://example.com/p?page=3&size=25", "page 3 size 25"),
        ("https://example.com/nagar/jaipur?bhasha=hindi", "nagar jaipur hindi"),
        ("https://example.com/hello-world", "helloworld"),
        ("https://example.com/p?saal=2026&mahina=12", "saal 2026 mahina 12"),
        ("https://example.com/top-20-list", "top 20 list"),
        ("https://example.com/myOrders/history", "myOrders history"),
        ("https://example.com/p?theme=dark&lang=hindi", "darkhindi"),
    ];
    let mut over = 0usize;
    for (url, log) in cases {
        if scrub_url_secrets(log, url) != *log {
            over += 1;
            eprintln!("FRESH overblock url={url} log={log} shown={}", scrub_url_secrets(log, url));
        }
    }
    println!("FRESH14_BENIGN kul={} overblock={over}", cases.len());
    assert_eq!(over, 0);
}
