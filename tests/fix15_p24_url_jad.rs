//! Fix15 Team2 HN-P24: URL separator jad, teesra charan.
//! Fix14 verifier ke bache kinare: path->query/fragment akhiri
//! tukda (separator-inside piece, ank-matra/chhota tail), dohari
//! numeric entity (query me ank-akshar head, path me
//! bina-semicolon), benign filler cap-paar, aur benign overblock
//! (version joda, PascalCase, tareekh/samay, product-ank).
//! Marker nakli dummy hai (`zq3w8np5k` aadi, naye roop), asal
//! secret nahi. Staging hi, Chromium hataya nahi, burned probe
//! par tuning nahi — marker aur sanyojan naye hain.

use hostnavik_combined::redact::scrub_url_secrets;

fn band(url: &str, log: &str) -> bool {
    scrub_url_secrets(log, url) == "<redacted>"
}

fn jaanch(naam: &str, cases: &[(&str, &str)]) {
    let mut leak = 0usize;
    for (url, log) in cases {
        if !band(url, log) {
            leak += 1;
            eprintln!(
                "{naam} leak: url={url} log={log} shown={}",
                scrub_url_secrets(log, url)
            );
        }
    }
    eprintln!("PROBE15 {naam}: {}/{} band, leak {leak}", cases.len() - leak, cases.len());
    assert_eq!(leak, 0, "{naam} leak {leak}");
}

#[test]
fn pair_value_canonical_kram_band() {
    // Key tukde beech me: value/key alag canonical stream.
    let urls = [
        "https://example.com/p?a=zq3&b=w8n&c=p5k",
        "https://example.com/p?nagar=zq3&shahar=w8n&gaon=p5k",
        "https://example.com/p#zq3=w8n&p5k=x",
        "https://example.com/p?zq3=a&w8n=b&p5k=c",
        "https://example.com/p;a=zq3;b=w8n;c=p5k",
        "https://example.com/zq3/w8n?a=p5k",
        "https://example.com/p?a=zq3&b=w8n#p5k",
        "https://example.com/p?a=zq-3&b=w8n&c=p5k",
        "https://example.com/p?a=zq3&b=w8-n&c=p5k",
        "https://example.com/p?a=zq3&b=w8n&c=p5-k",
    ];
    let logs = ["zq3w8np5k", "zq3:w8n:p5k", "ZQ3|W8N|P5K", "zq3 w8n p5k"];
    let mut cases: Vec<(&str, &str)> = Vec::new();
    for u in urls {
        for l in logs {
            cases.push((u, l));
        }
    }
    jaanch("pair-value", &cases);
}

#[test]
fn path_query_akhiri_tukda_band() {
    // Separator-inside piece ke baad tail, ank-matra tail,
    // chhota tail, filler ke baad tail — poora joda katega,
    // aadha match tail khula nahi chhodega.
    let cases: &[(&str, &str)] = &[
        ("https://example.com/zq-3/w8n?a=p5k", "zq3w8np5k"),
        ("https://example.com/zq3/w8-n?a=p5k", "zq3w8np5k"),
        ("https://example.com/zq3?a=w8-n&b=p5k", "zq3w8np5k"),
        ("https://example.com/zq3/w8n?a=p5-k", "zq3w8np5k"),
        ("https://example.com/zq_3/w8_n#p5k", "zq3w8np5k"),
        ("https://example.com/zq.3/w8.n?a=p5k", "zq3w8np5k"),
        ("https://example.com/zq3/w8n?a=731", "zq3w8n731"),
        ("https://example.com/zq3/w8n?a=73", "zq3w8n73"),
        ("https://example.com/zq3/w8n?a=g", "zq3w8ng"),
        ("https://example.com/zq3/w8n/p5k?a=731", "zq3w8np5k731"),
        ("https://example.com/zq3/w8n?a=7-31", "zq3w8n731"),
        ("https://example.com/zq3/w8n#731", "zq3w8n731"),
        ("https://example.com/zq3/w8n?a=731&b=p5k", "zq3w8n731p5k"),
        ("https://example.com/zq3/nagar/w8n?a=731", "zq3w8n731"),
        ("https://example.com/zq3?a=nagar&b=w8n&c=731", "zq3w8n731"),
        ("https://example.com/zq3/w8n?a=731", "zq3:w8n:731"),
        ("https://example.com/zq-3/w8n?a=731", "zq3w8n731"),
        ("https://example.com/zq3?a=731", "zq3731"),
        ("https://example.com/zq3?a=g7", "zq3g7"),
        ("https://example.com/p?a=zq3&b=731&c=w8n", "zq3731w8n"),
        ("https://example.com/p?a=731&b=zq3&c=w8n", "731zq3w8n"),
    ];
    jaanch("path-tail", cases);
}

#[test]
fn benign_filler_beech_me_band() {
    // Benign filler beech me, cap-paar lamba filler bhi:
    // token tukdo ka chuninda jod filler ginati se nahi rukega.
    let cases: &[(&str, &str)] = &[
        ("https://example.com/zq3/nagar/w8n/p5k", "zq3w8np5k"),
        ("https://example.com/zq3/nagar/jaipur/hindi/delhi/mumbai/home/search/w8n/p5k", "zq3w8np5k"),
        ("https://example.com/zq3/nagar/jaipur/hindi/delhi/mumbai/home/search/results/page/user/profile/w8n/p5k", "zq3w8np5k"),
        ("https://example.com/p?a=zq3&nagar=jaipur&shahar=delhi&gaon=hindi&b=w8n&c=p5k", "zq3w8np5k"),
        ("https://example.com/p?a=zq3&k1=nagar&k2=jaipur&k3=hindi&k4=delhi&k5=mumbai&k6=home&k7=search&b=w8n&c=p5k", "zq3w8np5k"),
        ("https://example.com/zq3/v10/w8n/p5k", "zq3v10w8np5k"),
        ("https://example.com/zq3/css3/w8n", "zq3css3w8n"),
        ("https://example.com/zq3/2027/w8n", "zq32027w8n"),
        ("https://example.com/p?a=zq3&b=nagar&c=w8n&d=jaipur&e=p5k", "zq3w8np5k"),
    ];
    jaanch("filler", cases);
}

#[test]
fn dohari_numeric_entity_band() {
    // Dohari entity: query me ank-akshar head, path me
    // bina-semicolon, tehari, hex, percent introducer.
    let cases: &[(&str, &str)] = &[
        ("https://example.com/p?a=zq&amp;#51;&b=w8n&c=p5k", "zq3w8np5k"),
        ("https://example.com/p?a=zq3&amp;#58;w8n&b=p5k", "zq3w8np5k"),
        ("https://example.com/zq3&amp;#58w8n/p5k", "zq3w8np5k"),
        ("https://example.com/zq3&amp;#58;w8n/p5k", "zq3w8np5k"),
        ("https://example.com/p#zq3&amp;#58w8n&amp;#58p5k", "zq3w8np5k"),
        ("https://example.com/p?a=zq&amp;#x33;&b=w8n&c=p5k", "zq3w8np5k"),
        ("https://example.com/p?a=zq&amp;#00051;&b=w8n&c=p5k", "zq3w8np5k"),
        ("https://example.com/p?a=zq%26%2351%3B&b=w8n&c=p5k", "zq3w8np5k"),
        ("https://example.com/zq3&amp;amp;#58;w8n/p5k", "zq3w8np5k"),
        ("https://example.com/p?a=zq&amp;#51&b=w8n&c=p5k", "zq3w8np5k"),
        ("https://example.com/p?a=zq3&b=w8&amp;#110;&c=p5k", "zq3w8np5k"),
        ("https://example.com/zq&amp;#51;/w8n?a=p5k", "zq3w8np5k"),
    ];
    jaanch("dohari-entity", cases);
}

#[test]
fn benign_overblock_nahi() {
    let cases: &[(&str, &str)] = &[
        ("https://example.com/p?a=html5&b=css3", "html5 css3 seekha"),
        ("https://example.com/p?a=html5&b=css3", "html5css3"),
        ("https://example.com/p?html5=css3", "html5css3"),
        ("https://example.com/html5/css3", "html5 css3"),
        ("https://example.com/p?a=v10&b=v11", "v10v11"),
        ("https://example.com/p?a=v10&b=v11", "v10 v11"),
        ("https://example.com/api/v10/docs", "api v10 docs"),
        ("https://example.com/p?page=OrderDetails", "OrderDetails"),
        ("https://example.com/p?page=PaymentHistory", "PaymentHistory khula"),
        ("https://example.com/UserSettings/profile", "UserSettings"),
        ("https://example.com/p?x=DeliveryAddress", "DeliveryAddress"),
        ("https://example.com/p?x=userProfile", "userProfile"),
        ("https://example.com/p?date=2027-01-05", "2027-01-05"),
        ("https://example.com/p?time=09-45-12", "09:45:12"),
        ("https://example.com/p?date=05/01/2027", "05/01/2027"),
        ("https://example.com/2027/01/05/news", "2027-01-05 news"),
        ("https://example.com/iphone15/case", "iphone15 case"),
        ("https://example.com/p?item=galaxy24", "galaxy24 liya"),
        ("https://example.com/p?item=pixel9", "pixel9"),
        ("https://example.com/search/home", "search home"),
        ("https://example.com/p?nagar=jaipur", "nagar:jaipur"),
        ("https://example.com/p?a=dark&b=price", "darkprice"),
        ("https://example.com/p?lang=hindi&page=2", "hindi page 2"),
        ("https://example.com/products/shoes", "products shoes"),
        ("https://example.com/p?year=2027&month=01", "2027 01"),
    ];
    let mut over = 0usize;
    for (url, log) in cases {
        if scrub_url_secrets(log, url) != *log {
            over += 1;
            eprintln!(
                "benign overblock: url={url} log={log} shown={}",
                scrub_url_secrets(log, url)
            );
        }
    }
    eprintln!("PROBE15 benign: overblock {over}/{}", cases.len());
    assert_eq!(over, 0);
}
