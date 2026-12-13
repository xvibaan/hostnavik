//! Fix2 Team3 saboot (persistence): team5-verifier C1 (prefix case
//! bypass) + P5 (import guard adhoora) + team1 kami-1 (Secure http
//! set). Sirf dummy host/value, koi asal data nahi.

use std::path::PathBuf;

use hostnavik_combined::cookie::*;

const NOW: u64 = 1_700_000_000;
const KEY: [u8; 32] = [7u8; 32];

fn tmp_profile(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("hnvk-fix2-team3-{}-{tag}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    dir.join("profile.bin")
}

#[test]
fn prefix_case_bypass_band() {
    // C1 asal probe: ye sab bina Secure pehle accept hote the.
    for name in ["__host-a", "__HOST-a", "__HoSt-a", "__secure-a", "__SECURE-a"] {
        let r = parse_set_cookie(&format!("{name}=1; Path=/"), "app.example.test", true, NOW);
        assert!(r.is_err(), "name={name} refuse hona chahiye tha: {r:?}");
    }
    // __Host- case-variant par Path=/ aur Domain niyam bhi.
    assert!(parse_set_cookie("__HOST-a=1; Secure; Path=/x", "app.example.test", true, NOW).is_err());
    assert!(parse_set_cookie(
        "__host-a=1; Secure; Path=/; Domain=example.test",
        "app.example.test",
        true,
        NOW
    )
    .is_err());
    // Secure ke saath bhi http origin se prefix refuse.
    assert!(parse_set_cookie("__HOST-a=1; Secure; Path=/", "app.example.test", false, NOW).is_err());
    // Sahi case-variant accept (overblock nahi).
    assert!(parse_set_cookie("__HOST-a=1; Secure; Path=/", "app.example.test", true, NOW)
        .unwrap()
        .is_some());
    assert!(parse_set_cookie("__SeCuRe-a=1; Secure; Path=/", "app.example.test", true, NOW)
        .unwrap()
        .is_some());
}

#[test]
fn secure_http_set_refuse_default_sakht() {
    // Public IP par pehle chhoot thi — ab wo bhi band, loopback bhi
    // default band (chhoot sirf test opt-in).
    for host in ["app.example.test", "127.0.0.1", "localhost", "203.0.113.10", "192.168.1.1"] {
        let r = parse_set_cookie("sid=dummy; Secure; Path=/", host, false, NOW);
        assert_eq!(r.unwrap_err().code(), "secure_cookie_from_http", "host={host}");
    }
    // https se set + send sahi; http par send nahi.
    let mut jar = CookieJar::new("agent-a");
    jar.receive("sid=dummy; Secure; Path=/", "app.example.test", "/", true, NOW).unwrap();
    assert!(jar.header_for("app.example.test", "/", true, false, true, NOW).unwrap_or_default().contains("sid=dummy"));
    assert!(!jar.header_for("app.example.test", "/", false, false, true, NOW).unwrap_or_default().contains("sid="));
    // http plant koshish jar me ghusti hi nahi.
    assert!(jar.receive("plant=1; Secure; Path=/", "app.example.test", "/", false, NOW).is_err());
    assert!(!jar.header_for("app.example.test", "/", true, false, true, NOW).unwrap_or_default().contains("plant="));
}

#[test]
fn loopback_chhoot_sirf_test_optin_par() {
    // Parse-parat opt-in: loopback haan, baaki sab naa.
    assert!(parse_set_cookie_with_options("s=1; Secure; Path=/", "127.0.0.1", false, NOW, true)
        .unwrap()
        .is_some());
    assert!(parse_set_cookie_with_options("s=1; Secure; Path=/", "localhost", false, NOW, true)
        .unwrap()
        .is_some());
    for host in ["app.example.test", "203.0.113.10", "localhost.evil.test"] {
        assert!(
            parse_set_cookie_with_options("s=1; Secure; Path=/", host, false, NOW, true).is_err(),
            "host={host}"
        );
    }
    // Jar opt-in: set+send loopback http par; default jar me dono band.
    let mut jar = CookieJar::new("agent-a");
    assert!(jar.receive("s=dummy; Secure; Path=/", "127.0.0.1", "/", false, NOW).is_err());
    jar.set_allow_loopback_secure_cookies_test_only(true);
    jar.receive("s=dummy; Secure; Path=/", "127.0.0.1", "/", false, NOW).unwrap();
    assert!(jar.header_for("127.0.0.1", "/", false, false, true, NOW).unwrap_or_default().contains("s=dummy"));
    jar.set_allow_loopback_secure_cookies_test_only(false);
    assert!(!jar.header_for("127.0.0.1", "/", false, false, true, NOW).unwrap_or_default().contains("s="));
}

/// Benign cookie jise mutate karke poison banaya jata hai.
fn base_cookie() -> Cookie {
    Cookie {
        name: "sess".into(),
        value: "dummy".into(),
        domain: "app.example.test".into(),
        host_only: true,
        path: "/".into(),
        secure: true,
        http_only: true,
        same_site: SameSite::Lax,
        expires_at: 0,
        origin_host: "app.example.test".into(),
        origin_https: true,
        created_seq: 0,
    }
}

fn sealed_load(c: Cookie, tag: &str) -> WResult<CookieJar> {
    // Key-holder ke haath-bane snapshot jaisa blob test khud seal
    // karta hai (fix5: jar field private hai, poison cookie push
    // karke save_profile se seal karne ka raasta hi band hai — ye
    // usse sakht saboot hai, asal hamlaawar snapshot aisa hi hoga).
    // Load par import guard har case refuse karega.
    use chacha20poly1305::aead::{Aead, KeyInit, Payload};
    use chacha20poly1305::{ChaCha20Poly1305, Key, Nonce};
    let plain = format!(
        "{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\n",
        c.name, c.value, c.domain, c.host_only as u8, c.path,
        c.secure as u8, c.http_only as u8, c.same_site.as_str(), c.expires_at,
        c.origin_host, c.origin_https as u8
    );
    let cipher = ChaCha20Poly1305::new(&Key::try_from(&KEY[..]).unwrap());
    let nonce = [3u8; 12];
    let sealed = cipher
        .encrypt(&Nonce::try_from(&nonce[..]).unwrap(), Payload { msg: plain.as_bytes(), aad: b"agent-a" })
        .unwrap();
    let mut blob = b"HNVKTEAM5\x01".to_vec();
    blob.extend_from_slice(&nonce);
    blob.extend_from_slice(&sealed);
    let path = tmp_profile(tag);
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    std::fs::write(&path, &blob).unwrap();
    let r = load_profile(&path, "agent-a", &KEY, NOW);
    let _ = std::fs::remove_dir_all(path.parent().unwrap());
    r
}

#[test]
fn import_guard_poison_sab_refuse() {
    let mut cases: Vec<(&str, Cookie)> = Vec::new();
    // P5 asal: __Host- bina Secure + SameSite=None
    let mut c = base_cookie();
    c.name = "__Host-x".into();
    c.secure = false;
    c.same_site = SameSite::None;
    cases.push(("p5-host-bina-secure-none", c));
    // Case-variant prefix bina Secure
    let mut c = base_cookie();
    c.name = "__HOST-x".into();
    c.secure = false;
    cases.push(("host-case-bina-secure", c));
    let mut c = base_cookie();
    c.name = "__secure-x".into();
    c.secure = false;
    cases.push(("secure-case-bina-secure", c));
    // SameSite=None bina Secure (prefix bina bhi)
    let mut c = base_cookie();
    c.secure = false;
    c.same_site = SameSite::None;
    cases.push(("none-bina-secure", c));
    // __Host- Secure par Path=/ nahi
    let mut c = base_cookie();
    c.name = "__Host-x".into();
    c.path = "/x".into();
    cases.push(("host-path-galath", c));
    // __Host- Secure par Domain cookie (host_only=false, parent domain)
    let mut c = base_cookie();
    c.name = "__Host-x".into();
    c.host_only = false;
    c.domain = "example.test".into();
    cases.push(("host-domain-cookie", c));
    // Plain Secure par origin http (plant snapshot)
    let mut c = base_cookie();
    c.origin_https = false;
    cases.push(("secure-http-origin", c));
    // __Secure- Secure par origin http
    let mut c = base_cookie();
    c.name = "__Secure-x".into();
    c.origin_https = false;
    cases.push(("prefix-secure-http-origin", c));
    // Host-only jhooth: domain parent, host_only=1
    let mut c = base_cookie();
    c.domain = "example.test".into();
    cases.push(("host-only-jhooth", c));
    // Uppercase domain (suffix jaanch bypass koshish)
    let mut c = base_cookie();
    c.domain = "APP.EXAMPLE.TEST".into();
    c.origin_host = "APP.EXAMPLE.TEST".into();
    cases.push(("uppercase-domain", c));
    // Public suffix domain
    let mut c = base_cookie();
    c.host_only = false;
    c.domain = "github.io".into();
    c.origin_host = "alice.github.io".into();
    cases.push(("public-suffix", c));
    // SameSite ajnabee value ("Nonee") ab enum type se ban hi nahi
    // sakti; profile plaintext me aaye to load parse refuse karta hai
    // (SameSite::parse jaanch unified test me). Yahan path-shape case:
    let mut c = base_cookie();
    c.path = "bina-slash".into();
    cases.push(("path-shape", c));
    // Dusre domain ki cookie
    let mut c = base_cookie();
    c.domain = "evil.test".into();
    cases.push(("dusra-domain", c));

    for (tag, cookie) in cases {
        let r = sealed_load(cookie, tag);
        let e = r.expect_err(&format!("{tag}: import refuse hona chahiye tha"));
        assert!(
            e.0.starts_with("profile_cookie_poison_refuse"),
            "{tag}: galat error {e}"
        );
    }
}

#[test]
fn import_benign_roundtrip_overblock_zero() {
    let path = tmp_profile("benign");
    let mut jar = CookieJar::new("agent-a");
    // Benign set: sahi __Host-, SameSite=None+Secure, plain Secure,
    // http plain loopback, parent Domain cookie — sab load hone chahiye.
    jar.receive("__Host-sess=dummy; Secure; Path=/", "app.example.test", "/", true, NOW).unwrap();
    jar.receive("cross=1; Secure; SameSite=None; Path=/", "app.example.test", "/", true, NOW).unwrap();
    jar.receive("plain=1; Path=/; Max-Age=3600", "127.0.0.1", "/", false, NOW).unwrap();
    jar.receive("dom=2; Domain=example.test; Path=/", "app.example.test", "/", true, NOW).unwrap();
    jar.receive("httpplain=3; Path=/", "app.example.test", "/", false, NOW).unwrap();
    save_profile(&path, "agent-a", &KEY, &jar).unwrap();
    let mut loaded = load_profile(&path, "agent-a", &KEY, NOW).unwrap();
    assert_eq!(loaded.len(), 5);
    let h = loaded.header_for("app.example.test", "/", true, false, true, NOW).unwrap_or_default();
    assert!(h.contains("__Host-sess=dummy") && h.contains("cross=1") && h.contains("dom=2"), "{h}");
    assert!(loaded.header_for("127.0.0.1", "/", false, false, true, NOW).unwrap_or_default().contains("plain=1"));
    let _ = std::fs::remove_dir_all(path.parent().unwrap());
}

#[test]
fn import_loopback_secure_default_refuse_optin_load() {
    let path = tmp_profile("loopback-secure");
    let mut jar = CookieJar::new("agent-a");
    jar.set_allow_loopback_secure_cookies_test_only(true);
    jar.receive("s=dummy; Secure; Path=/", "127.0.0.1", "/", false, NOW).unwrap();
    save_profile(&path, "agent-a", &KEY, &jar).unwrap();
    // Default sakht load refuse; test-opt-in load accept + send.
    assert!(load_profile(&path, "agent-a", &KEY, NOW).is_err());
    let mut loaded = load_profile_with_options(&path, "agent-a", &KEY, NOW, true).unwrap();
    assert!(loaded.header_for("127.0.0.1", "/", false, false, true, NOW).unwrap_or_default().contains("s=dummy"));
    let _ = std::fs::remove_dir_all(path.parent().unwrap());
}

#[test]
fn benign_parse_overblock_zero() {
    let benign: &[(&str, &str, bool)] = &[
        ("a=1; Path=/", "app.example.test", false),
        ("b=1; Path=/; Secure", "app.example.test", true),
        ("__Host-c=1; Path=/; Secure", "app.example.test", true),
        ("__Secure-d=1; Path=/; Secure", "app.example.test", true),
        ("e=1; Path=/; SameSite=None; Secure", "app.example.test", true),
        ("f=1; Path=/; SameSite=Lax", "app.example.test", false),
        ("g=1; Domain=example.test; Path=/", "app.example.test", true),
        ("h=1; Path=/", "127.0.0.1", false),
        ("i=1; Path=/", "localhost", false),
    ];
    for (header, host, https) in benign {
        assert!(
            parse_set_cookie(header, host, *https, NOW).unwrap().is_some(),
            "benign refuse: {header}"
        );
    }
}
