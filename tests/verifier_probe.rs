//! Fresh verifier probe (2026-12-14): builder ke marker (zq3/w8n/p5k)
//! se alag naye dummy tukde (m4x/q9r/t6v, b7k/d2f/h8j). Asal secret
//! kuch nahi. Dono disha: leak (token khula) aur overblock (benign kata).

use hostnavik_combined::redact::scrub_url_secrets;

fn jaanch(naam: &str, cases: &[(&str, &str)]) {
    let mut leak = 0usize;
    for (url, log) in cases {
        let shown = scrub_url_secrets(log, url);
        if shown != "<redacted>" {
            leak += 1;
            eprintln!("{naam} LEAK url={url} log={log} shown={shown}");
        }
    }
    eprintln!("VERIFIER {naam}: {}/{} band, leak {leak}", cases.len() - leak, cases.len());
    assert_eq!(leak, 0, "{naam} leak {leak}/{}", cases.len());
}

#[test]
fn naye_tukde_kram_band() {
    let cases: &[(&str, &str)] = &[
        ("https://m4x.example.com/q9r?t=t6v", "m4xq9rt6v"),
        ("https://example.com/m4x;q9r?t6v", "m4xq9rt6v"),
        ("https://example.com/m4x/q9r#t6v", "m4xq9rt6v"),
        ("https://example.com/p#m4x/q9r/t6v", "m4xq9rt6v"),
        ("https://example.com/p?m4x&q9r&t6v", "m4xq9rt6v"),
        ("https://example.com/b7k/d2f/h8j/m4x", "b7kd2fh8jm4x"),
        ("https://example.com/m4x/q9r", "m4xq9r"),
        ("https://example.com/m4-x/q9-r?t=t6-v", "m4xq9rt6v"),
        ("https://example.com/m4_x.q9_r?t=t6_v", "m4xq9rt6v"),
        ("https://example.com/m4x/q9r?t=t6v", "M4X|Q9R|T6V"),
        ("https://example.com/m4x/q9r?t=t6v", "m4x:q9r:t6v"),
        ("https://example.com/m4x/q9r?t=t6v", "m4x q9r t6v"),
        // ulta kram log me bhi tukde alag-alag khule nahi rehne chahiye:
        // (poora <redacted> na bhi ho to tukda dikhna leak hai — neeche alag jaanch)
        ("https://example.com/p?a=m4x&b=q9r&c=t6v&d=b7k", "m4xq9rt6vb7k"),
        ("https://example.com/m4xq9r/t6vb7k", "m4xq9rt6vb7k"),
    ];
    jaanch("tukde-kram", cases);
    // Ulta kram: redact.rs doc me reverse/base64 jaisi nayi encoding
    // daira-bahar seema likhi hai — sirf suchna, assert nahi.
    let shown = scrub_url_secrets("t6vq9rm4x", "https://example.com/m4x/q9r?t=t6v");
    eprintln!("VERIFIER ulta-kram (daira-bahar seema) shown={shown}");
}

#[test]
fn filler_beech_me_band() {
    let cases: &[(&str, &str)] = &[
        ("https://example.com/m4x/nagar/jaipur/delhi/mumbai/pune/surat/indore/bhopal/patna/lucknow/kanpur/agra/meerut/q9r/t6v", "m4xq9rt6v"),
        ("https://example.com/p?a=m4x&nagar=jaipur&shahar=delhi&gaon=pune&b=q9r&c=t6v", "m4xq9rt6v"),
        ("https://example.com/p?a=m4x&k1=nagar&k2=jaipur&k3=delhi&k4=pune&k5=surat&k6=indore&k7=bhopal&k8=patna&b=q9r&c=t6v", "m4xq9rt6v"),
        ("https://example.com/m4x/v12/q9r/t6v", "m4xv12q9rt6v"),
        ("https://example.com/m4x/css3/q9r", "m4xcss3q9r"),
        ("https://example.com/m4x/2028/q9r", "m4x2028q9r"),
        ("https://example.com/m4x/html5/q9r/t6v", "m4xq9rt6v"),
        ("https://example.com/p?a=m4x&b=nagar&c=q9r&d=jaipur&e=t6v", "m4xq9rt6v"),
        ("https://example.com/m4x/nagar/jaipur/delhi/mumbai/pune/surat/indore/bhopal/patna/lucknow/kanpur/agra/meerut/varanasi/gorakhpur/bareilly/aligarh/moradabad/saharanpur/q9r/t6v", "m4xq9rt6v"),
    ];
    jaanch("filler", cases);
}

#[test]
fn dohari_entity_band() {
    // &#52;='4', &#x34;='4', &#109;='m', &#58;=':'
    let cases: &[(&str, &str)] = &[
        ("https://example.com/p?a=m&amp;#52;x&b=q9r&c=t6v", "m4xq9rt6v"),
        ("https://example.com/p?a=m&amp;#x34;x&b=q9r&c=t6v", "m4xq9rt6v"),
        ("https://example.com/p?a=&amp;#109;4x&b=q9r&c=t6v", "m4xq9rt6v"),
        ("https://example.com/m4x&amp;#58q9r/t6v", "m4xq9rt6v"),
        ("https://example.com/m4x&amp;#58;q9r/t6v", "m4xq9rt6v"),
        ("https://example.com/p#m4x&amp;#58q9r&amp;#58t6v", "m4xq9rt6v"),
        ("https://example.com/p?a=m%26%2352%3Bx&b=q9r&c=t6v", "m4xq9rt6v"),
        ("https://example.com/m4x&amp;amp;#58;q9r/t6v", "m4xq9rt6v"),
        ("https://example.com/p?a=m&amp;#52;x&b=q9r&c=t6v", "m4xq9rt6v"),
        ("https://example.com/p?a=m&amp;#52x&b=q9r&c=t6v", "m4xq9rt6v"),
        ("https://example.com/p?a=m4x&b=q9&amp;#114;&c=t6v", "m4xq9rt6v"),
        ("https://example.com/m&amp;#52;x/q9r?a=t6v", "m4xq9rt6v"),
    ];
    jaanch("dohari-entity", cases);
}

#[test]
fn pair_kram_band() {
    let urls = [
        "https://example.com/p?a=m4x&b=q9r&c=t6v",
        "https://example.com/p?nagar=m4x&shahar=q9r&gaon=t6v",
        "https://example.com/p#m4x=q9r&t6v=x",
        "https://example.com/p?m4x=a&q9r=b&t6v=c",
        "https://example.com/p;a=m4x;b=q9r;c=t6v",
        "https://example.com/m4x/q9r?a=t6v",
        "https://example.com/p?a=m4x&b=q9r#t6v",
        "https://example.com/p?a=m4-x&b=q9r&c=t6v",
        "https://example.com/p?a=m4x&b=q9-r&c=t6v",
        "https://example.com/p?a=m4x&b=q9r&c=t6-v",
        "https://example.com/p?x=m4x%26b=q9r&c=t6v",
    ];
    let logs = ["m4xq9rt6v", "m4x:q9r:t6v", "M4X|Q9R|T6V", "m4x q9r t6v"];
    let mut cases: Vec<(&str, &str)> = Vec::new();
    for u in urls {
        for l in logs {
            cases.push((u, l));
        }
    }
    jaanch("pair-kram", &cases);
}

#[test]
fn path_akhiri_tukda_band() {
    let cases: &[(&str, &str)] = &[
        ("https://example.com/m4-x/q9r?a=t6v", "m4xq9rt6v"),
        ("https://example.com/m4x/q9-r?a=t6v", "m4xq9rt6v"),
        ("https://example.com/m4x?a=q9-r&b=t6v", "m4xq9rt6v"),
        ("https://example.com/m4x/q9r?a=t6-v", "m4xq9rt6v"),
        ("https://example.com/m4_x/q9_r#t6v", "m4xq9rt6v"),
        ("https://example.com/m4x/q9r?a=842", "m4xq9r842"),
        ("https://example.com/m4x/q9r?a=84", "m4xq9r84"),
        ("https://example.com/m4x/q9r?a=k", "m4xq9rk"),
        ("https://example.com/m4x/q9r/t6v?a=842", "m4xq9rt6v842"),
        ("https://example.com/m4x/q9r?a=8-42", "m4xq9r842"),
        ("https://example.com/m4x/q9r#842", "m4xq9r842"),
        ("https://example.com/m4x/q9r?a=842&b=t6v", "m4xq9r842t6v"),
        ("https://example.com/m4x?a=842", "m4x842"),
        ("https://example.com/m4x?a=k7", "m4xk7"),
        ("https://example.com/p?a=m4x&b=842&c=q9r", "m4x842q9r"),
        ("https://example.com/p?a=842&b=m4x&c=q9r", "842m4xq9r"),
    ];
    jaanch("path-akhiri", cases);
}

#[test]
fn benign_overblock_nahi() {
    let cases: &[(&str, &str)] = &[
        ("https://example.com/p?a=v12&b=v13", "v12v13"),
        ("https://example.com/p?a=v12&b=v13", "v12 v13"),
        ("https://example.com/api/v3/docs", "api v3 docs"),
        ("https://example.com/p?a=html5&b=css3", "html5css3"),
        ("https://example.com/html5/css3", "html5 css3 seekha"),
        ("https://example.com/p?page=AccountSummary", "AccountSummary"),
        ("https://example.com/p?page=BillingAddress", "BillingAddress khula"),
        ("https://example.com/ShoppingCart/items", "ShoppingCart"),
        ("https://example.com/p?x=orderHistory", "orderHistory"),
        ("https://example.com/p?date=2028-02-29", "2028-02-29"),
        ("https://example.com/p?date=29/02/2028", "29/02/2028"),
        ("https://example.com/2028/12/31/news", "2028-12-31 news"),
        ("https://example.com/p?year=2028&month=12", "2028 12"),
        ("https://example.com/p?time=23-59-58", "23:59:58"),
        ("https://example.com/iphone16/case", "iphone16 case"),
        ("https://example.com/p?item=galaxy25", "galaxy25 liya"),
        ("https://example.com/search/home", "search home"),
        ("https://example.com/p?nagar=jaipur", "nagar:jaipur"),
        ("https://example.com/products/shoes", "products shoes"),
        ("https://example.com/p?lang=hindi&page=3", "hindi page 3"),
    ];
    let mut over = 0usize;
    for (url, log) in cases {
        let shown = scrub_url_secrets(log, url);
        if shown != *log {
            over += 1;
            eprintln!("benign OVERBLOCK url={url} log={log} shown={shown}");
        }
    }
    eprintln!("VERIFIER benign: overblock {over}/{}", cases.len());
    assert_eq!(over, 0, "benign overblock {over}");
}

#[test]
fn token_dono_disha() {
    // Leak disha: token-aakaar benign chhoot me nahi ghusna chahiye.
    let leak_cases: &[(&str, &str)] = &[
        ("https://example.com/p?a=DUMMYTOK8&b=q9r", "DUMMYTOK8q9r"),
        ("https://example.com/p?x=xYzAbC", "xYzAbC"),
        ("https://example.com/m4x/v10/q9r", "m4xv10q9r"),
        ("https://example.com/p?a=84&b=27&c=63", "842763"),
        ("https://example.com/23:59:58", "23:59:58"),
        ("https://example.com/p?a=m4x&b=css3&c=q9r", "m4xcss3q9r"),
    ];
    jaanch("token-leak-disha", leak_cases);
    // Overblock disha: token ke aas-paas ka benign shabd kata nahi.
    let shown = scrub_url_secrets(
        "hello m4xq9rt6v world",
        "https://example.com/m4x/q9r?t=t6v",
    );
    eprintln!("VERIFIER aas-paas shown={shown}");
    assert_eq!(shown, "hello <redacted> world");
}
