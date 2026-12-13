use hostnavik_combined::cookie::{CookieError, CookieJar, ReceiveOutcome};
use hostnavik_combined::encoding::{decode_content_encoding, EncodingError};
use std::io::Write;

const NOW: u64 = 1_700_000_000;

fn jar_with(header: &str) -> CookieJar {
    let mut j = CookieJar::new("session-test");
    j.receive(header, "www.example.com", "/", true, NOW).unwrap();
    j
}

#[test]
fn host_only_cookie_subdomain_ko_nahi_jaati() {
    let mut j = jar_with("sid=abc; Path=/; Secure; HttpOnly");
    assert_eq!(
        j.header_for("www.example.com", "/", true, false, false, NOW).as_deref(),
        Some("sid=abc")
    );
    assert_eq!(j.header_for("api.example.com", "/", true, false, false, NOW), None);
    assert_eq!(j.header_for("example.com", "/", true, false, false, NOW), None);
}

#[test]
fn domain_cookie_subdomain_ko_jaati_hai_lookalike_ko_nahi() {
    let mut j = jar_with("sid=abc; Domain=example.com; Path=/");
    assert!(j.header_for("api.example.com", "/", true, false, false, NOW).is_some());
    assert_eq!(j.header_for("evilexample.com", "/", true, false, false, NOW), None);
    assert_eq!(j.header_for("example.com.evil.com", "/", true, false, false, NOW), None);
}

#[test]
fn poison_domain_refuse() {
    let mut j = CookieJar::new("session-test");
    // Dusra domain
    assert_eq!(
        j.receive("a=1; Domain=other.com", "www.example.com", "/", true, NOW),
        Err(CookieError::DomainMismatch)
    );
    // Sibling subdomain
    assert_eq!(
        j.receive("a=1; Domain=api.example.com", "www.example.com", "/", true, NOW),
        Err(CookieError::DomainMismatch)
    );
    // Public suffix
    assert_eq!(
        j.receive("a=1; Domain=co.in", "www.example.co.in", "/", true, NOW),
        Err(CookieError::PublicSuffix)
    );
    assert_eq!(j.len(), 0);
}

#[test]
fn secure_cookie_http_par_nahi_jaati_overwrite_bhi_nahi() {
    let mut j = jar_with("sid=real; Path=/; Secure");
    assert_eq!(j.header_for("www.example.com", "/", false, false, false, NOW), None);
    // http se overwrite poison
    assert_eq!(
        j.receive("sid=fake; Path=/", "www.example.com", "/", false, NOW),
        Err(CookieError::SecureOverwrite)
    );
    // http se delete poison
    assert_eq!(
        j.receive("sid=; Path=/; Max-Age=0", "www.example.com", "/", false, NOW),
        Err(CookieError::SecureOverwrite)
    );
    assert_eq!(
        j.header_for("www.example.com", "/", true, false, false, NOW).as_deref(),
        Some("sid=real")
    );
}

#[test]
fn prefix_niyam() {
    let mut j = CookieJar::new("session-test");
    assert_eq!(
        j.receive("__Host-sid=1; Path=/", "www.example.com", "/", true, NOW),
        Err(CookieError::PrefixViolation)
    );
    assert_eq!(
        j.receive("__Host-sid=1; Path=/; Secure; Domain=example.com", "www.example.com", "/", true, NOW),
        Err(CookieError::PrefixViolation)
    );
    assert_eq!(j
        .receive("__Host-sid=1; Path=/; Secure", "www.example.com", "/", true, NOW)
        .unwrap(), ReceiveOutcome::Stored);
    assert_eq!(
        j.receive("__Secure-x=1; Secure", "www.example.com", "/", false, NOW),
        Err(CookieError::PrefixViolation)
    );
}

#[test]
fn samesite_niyam() {
    let mut j = CookieJar::new("session-test");
    assert_eq!(
        j.receive("a=1; SameSite=None", "www.example.com", "/", true, NOW),
        Err(CookieError::SameSiteNoneInsecure)
    );
    j.receive("strict_c=1; Path=/; SameSite=Strict", "www.example.com", "/", true, NOW).unwrap();
    j.receive("lax_c=1; Path=/; SameSite=Lax", "www.example.com", "/", true, NOW).unwrap();
    j.receive("none_c=1; Path=/; SameSite=None; Secure", "www.example.com", "/", true, NOW).unwrap();
    // Cross-site POST: sirf None wala
    assert_eq!(
        j.header_for("www.example.com", "/", true, true, false, NOW).as_deref(),
        Some("none_c=1")
    );
    // Cross-site top-level GET: Lax + None, Strict nahi
    let h = j.header_for("www.example.com", "/", true, true, true, NOW).unwrap();
    assert!(h.contains("lax_c=1") && h.contains("none_c=1") && !h.contains("strict_c"));
}

#[test]
fn expiry_max_age_aur_expires() {
    let mut j = jar_with("a=1; Path=/; Max-Age=60");
    assert!(j.header_for("www.example.com", "/", true, false, false, NOW + 59).is_some());
    assert_eq!(j.header_for("www.example.com", "/", true, false, false, NOW + 61), None);
    // Expires purani date = delete
    let mut j2 = jar_with("b=1; Path=/");
    assert_eq!(j2
        .receive("b=; Path=/; Expires=Thu, 01 Jan 1970 00:00:00 GMT", "www.example.com", "/", true, NOW)
        .unwrap(), ReceiveOutcome::Deleted);
    assert_eq!(j2.len(), 0);
    // Expires aage ki date (NOW=2023-11-14; ye 2030 hai)
    let mut j3 = CookieJar::new("session-test");
    assert_eq!(j3
        .receive("c=1; Path=/; Expires=Tue, 01 Jan 2030 00:00:00 GMT", "www.example.com", "/", true, NOW)
        .unwrap(), ReceiveOutcome::Stored);
    assert!(j3.header_for("www.example.com", "/", true, false, false, NOW).is_some());
}

#[test]
fn path_match_aur_kram() {
    let mut j = CookieJar::new("session-test");
    j.receive("root=1; Path=/", "www.example.com", "/", true, NOW).unwrap();
    j.receive("deep=1; Path=/app", "www.example.com", "/app", true, NOW).unwrap();
    // /apple par /app cookie nahi (seema niyam)
    assert_eq!(
        j.header_for("www.example.com", "/apple", true, false, false, NOW).as_deref(),
        Some("root=1")
    );
    // Lamba path pehle
    assert_eq!(
        j.header_for("www.example.com", "/app/page", true, false, false, NOW).as_deref(),
        Some("deep=1; root=1")
    );
}

#[test]
fn cap_aur_malformed_refuse() {
    let mut j = CookieJar::new("session-test");
    let bada = format!("a={}", "x".repeat(5000));
    assert_eq!(
        j.receive(&bada, "www.example.com", "/", true, NOW),
        Err(CookieError::TooLarge)
    );
    assert_eq!(
        j.receive("bina-barabar", "www.example.com", "/", true, NOW),
        Err(CookieError::Malformed)
    );
    assert_eq!(
        j.receive("bad name=1", "www.example.com", "/", true, NOW),
        Err(CookieError::BadName)
    );
    // IP host par Domain attribute refuse
    assert_eq!(
        j.receive("a=1; Domain=127.0.0.1", "127.0.0.1", "/", false, NOW),
        Err(CookieError::IpDomainAttr)
    );
}

#[test]
fn debug_me_value_nahi() {
    let j = jar_with("sid=gupt-token-value; Path=/; Secure");
    let dbg = format!("{:?}", j);
    assert!(!dbg.contains("gupt-token-value"), "Debug leak: {dbg}");
}

fn gzip(data: &[u8]) -> Vec<u8> {
    let mut e = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
    e.write_all(data).unwrap();
    e.finish().unwrap()
}

#[test]
fn gzip_roundtrip() {
    let asal = b"<html><title>HostNavik</title>namaste duniya</html>".repeat(50);
    let band = gzip(&asal);
    let khula = decode_content_encoding(Some("gzip"), &band, 1_000_000).unwrap();
    assert_eq!(khula, asal);
}

#[test]
fn gzip_bomb_cap_par_ruka() {
    // 10 MB zero ~ kuch KB gzip; cap 1 MB par TooLarge, aadha data nahi.
    let bomb = gzip(&vec![0u8; 10_000_000]);
    assert!(bomb.len() < 100_000);
    assert_eq!(
        decode_content_encoding(Some("gzip"), &bomb, 1_000_000),
        Err(EncodingError::TooLarge)
    );
}

#[test]
fn deflate_zlib_aur_raw() {
    let asal = b"deflate parikshan ".repeat(100);
    let mut e = flate2::write::ZlibEncoder::new(Vec::new(), flate2::Compression::default());
    e.write_all(&asal).unwrap();
    let zlib = e.finish().unwrap();
    assert_eq!(decode_content_encoding(Some("deflate"), &zlib, 1_000_000).unwrap(), asal);
    let mut e2 = flate2::write::DeflateEncoder::new(Vec::new(), flate2::Compression::default());
    e2.write_all(&asal).unwrap();
    let raw = e2.finish().unwrap();
    assert_eq!(decode_content_encoding(Some("deflate"), &raw, 1_000_000).unwrap(), asal);
}

#[test]
fn unknown_encoding_fail_closed_identity_pass() {
    // fix4: br ab ek decoder me hai; ajnabee zstd fail-closed hai,
    // kharab br Corrupt hai (chup pass nahi).
    assert_eq!(
        decode_content_encoding(Some("zstd"), b"xyz", 100),
        Err(EncodingError::Unsupported("zstd".to_string()))
    );
    assert_eq!(
        decode_content_encoding(Some("br"), b"xyz", 100),
        Err(EncodingError::Truncated)
    );
    assert_eq!(
        decode_content_encoding(Some("identity"), b"xyz", 100).unwrap(),
        b"xyz".to_vec()
    );
    assert_eq!(decode_content_encoding(None, b"xyz", 100).unwrap(), b"xyz".to_vec());
    assert_eq!(
        decode_content_encoding(None, b"xyz", 2),
        Err(EncodingError::TooLarge)
    );
    // Kharab gzip = Corrupt, panic nahi
    assert_eq!(
        decode_content_encoding(Some("gzip"), b"ye gzip nahi hai", 1000),
        Err(EncodingError::Corrupt)
    );
}

#[test]
fn double_encoding_ulta_kram() {
    let asal = b"do parat wala page";
    let dohra = gzip(&gzip(asal));
    assert_eq!(
        decode_content_encoding(Some("gzip, gzip"), &dohra, 1000).unwrap(),
        asal.to_vec()
    );
}

#[test]
fn same_site_registrable_domain_pehchan() {
    use hostnavik_combined::cookie::{registrable_domain, same_site};
    // Subdomain redirect same-site (purani host-barabar pehchan yahan galat thi)
    assert!(same_site("www.example.com", "api.example.com"));
    assert!(same_site("example.com", "deep.a.example.com"));
    assert!(same_site("WWW.Example.COM.", "api.example.com"));
    // Multi-label public suffix: co.in ke neeche alag site alag hai
    assert!(same_site("www.foo.co.in", "api.foo.co.in"));
    assert!(!same_site("www.foo.co.in", "www.bar.co.in"));
    assert_eq!(registrable_domain("www.foo.co.in").as_deref(), Some("foo.co.in"));
    // Private suffix andaaz: github.io par har user alag site
    assert!(!same_site("alice.github.io", "bob.github.io"));
    assert!(same_site("alice.github.io", "www.alice.github.io"));
    // Lookalike / dusra domain cross-site
    assert!(!same_site("www.example.com", "evilexample.com"));
    assert!(!same_site("www.example.com", "example.com.evil.com"));
    assert!(!same_site("www.example.com", "www.other.org"));
    // Suffix khud site nahi; IP sirf exact; khali kabhi same nahi
    assert_eq!(registrable_domain("co.in"), None);
    assert!(!same_site("co.in", "foo.co.in"));
    assert!(same_site("127.0.0.1", "127.0.0.1"));
    assert!(!same_site("127.0.0.1", "127.0.0.2"));
    assert!(!same_site("", ""));
    // Strict cookie subdomain redirect par jaani chahiye jab caller
    // same_site se cross_site=false nikale (wiring ka asal natija)
    let mut j = CookieJar::new("session-test");
    j.receive("s=1; Domain=example.com; Path=/; SameSite=Strict",
                      "www.example.com", "/", true, NOW).unwrap();
    let cross = !same_site("www.example.com", "api.example.com");
    assert_eq!(j.header_for("api.example.com", "/", true, cross, true, NOW).as_deref(),
               Some("s=1"));
    let cross2 = !same_site("www.example.com", "www.other.org");
    assert!(cross2);
}
