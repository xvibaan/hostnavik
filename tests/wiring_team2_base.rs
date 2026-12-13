use hostnavik_combined::cookie::*;
use hostnavik_combined::encoding::*;

fn unhex(s: &str) -> Vec<u8> {
    (0..s.len() / 2)
        .map(|i| u8::from_str_radix(&s[i * 2..i * 2 + 2], 16).unwrap())
        .collect()
}

// Python brotli (quality=5) se bana vector: "HostNavik brotli wiring saboot\n" x20
const BR_HEX: &str = "1b6b0200c4ced695742d4a42a7ddd86cd87f6a22516369715ed1de337f4cc4f415f1991bd6f7fe8010";

#[test]
fn brotli_decode_exact() {
    let body = decode_content_encoding(Some("br"), &unhex(BR_HEX), 8192).unwrap();
    assert_eq!(body, b"HostNavik brotli wiring saboot\n".repeat(20));
}

#[test]
fn brotli_stacked_identity_br() {
    let body = decode_content_encoding(Some("identity, br"), &unhex(BR_HEX), 8192).unwrap();
    assert_eq!(body.len(), 620);
}

#[test]
fn brotli_decoded_cap_bomb_reject() {
    // 41 wire bytes -> 620 decoded; cap 100 par pura reject, aadha nahi.
    assert_eq!(
        decode_content_encoding(Some("br"), &unhex(BR_HEX), 100).unwrap_err().code(),
        "decoded_cap_exceeded"
    );
}

#[test]
fn brotli_corrupt_and_truncated_reject() {
    let mut bad = unhex(BR_HEX);
    bad[10] ^= 0xff;
    assert!(decode_content_encoding(Some("br"), &bad, 8192).is_err());
    let trunc = &unhex(BR_HEX)[..8];
    // Truncated stream: ya error, ya adhoora body — dono me exact body nahi.
    match decode_content_encoding(Some("br"), trunc, 8192) {
        Err(_) => {}
        Ok(b) => assert_ne!(b.len(), 620),
    }
    assert!(decode_content_encoding(Some("br"), b"", 8192).is_err());
}

#[test]
fn unknown_encoding_fail_closed() {
    assert!(decode_content_encoding(Some("zstd"), b"hello", 8192).is_err());
    assert!(decode_content_encoding(Some("br, zstd"), &unhex(BR_HEX), 8192).is_err());
    assert_eq!(decode_content_encoding(None, b"hello", 8192).unwrap(), b"hello");
}

#[test]
fn cookie_poison_guard_subset() {
    let now = 1_700_000_000;
    // Sahi: host-only + parent domain
    assert!(parse_set_cookie("a=1; Path=/", "app.example.test", true, now).unwrap().is_some());
    assert!(parse_set_cookie("a=1; Domain=example.test", "app.example.test", true, now).unwrap().is_some());
    // Poison: dusra domain, sibling, lookalike, public suffix, TLD
    for h in [
        "a=1; Domain=evil.test",
        "a=1; Domain=other.example.test",
        "a=1; Domain=example.test.evil.test",
        "a=1; Domain=github.io",
        "a=1; Domain=test",
    ] {
        assert!(parse_set_cookie(h, "app.example.test", true, now).is_err(), "{h}");
    }
    // Prefix / SameSite niyam
    assert!(parse_set_cookie("__Host-a=1; Path=/", "app.example.test", true, now).is_err());
    assert!(parse_set_cookie("__Host-a=1; Secure; Path=/", "app.example.test", true, now).unwrap().is_some());
    assert!(parse_set_cookie("a=1; SameSite=None", "app.example.test", true, now).is_err());
    assert!(parse_set_cookie("a=1; SameSite=None; Secure", "app.example.test", true, now).unwrap().is_some());
}

#[test]
fn cookie_header_domain_path_secure_expiry() {
    let now = 1_700_000_000;
    let mut jar = CookieJar::new("agent-a");
    jar.receive("hostonly=1; Path=/", "app.example.test", "/", true, now).unwrap();
    jar.receive("dom=2; Domain=example.test; Path=/x", "app.example.test", "/", true, now).unwrap();
    jar.receive("sec=3; Secure; Path=/", "app.example.test", "/", true, now).unwrap();
    jar.receive("gone=4; Max-Age=10; Path=/", "app.example.test", "/", true, now).unwrap();
    // Subdomain: host-only nahi, domain cookie path-match par hi
    let h = jar.header_for("other.example.test", "/x/y", true, false, true, now).unwrap_or_default();
    assert!(h.contains("dom=2") && !h.contains("hostonly"), "{h}");
    // http par Secure nahi jaati
    let h = jar.header_for("app.example.test", "/", false, false, true, now).unwrap_or_default();
    assert!(h.contains("hostonly=1") && !h.contains("sec=3"), "{h}");
    // Expiry ke baad gone gayab
    let h = jar.header_for("app.example.test", "/", true, false, true, now + 11).unwrap_or_default();
    assert!(!h.contains("gone=4"), "{h}");
}

#[test]
fn secure_cookie_overwrite_poison_band() {
    let now = 1_700_000_000;
    let mut jar = CookieJar::new("agent-a");
    jar.receive("s=orig; Secure; Path=/", "app.example.test", "/", true, now).unwrap();
    // http se bina-Secure overwrite koshish = reject, purani barkarar
    assert!(jar.receive("s=evil; Path=/", "app.example.test", "/", false, now).is_err());
    assert!(jar.header_for("app.example.test", "/", true, false, true, now).unwrap_or_default().contains("s=orig"));
}

#[test]
fn profile_persistence_sealed_roundtrip() {
    let now = 1_700_000_000;
    let dir = std::env::temp_dir().join(format!("hnvk-team5-{}", std::process::id()));
    let path = dir.join("profile.bin");
    let key = [7u8; 32];
    let mut jar = CookieJar::new("agent-a");
    jar.receive("sess=dummy-value-123; Path=/; Max-Age=3600", "127.0.0.1", "/", false, now).unwrap();
    jar.receive("dom=2; Domain=example.test; Path=/", "app.example.test", "/", true, now).unwrap();
    save_profile(&path, "agent-a", &key, &jar).unwrap();
    // Disk par plaintext cookie value nahi
    let raw = std::fs::read(&path).unwrap();
    assert!(!raw.windows(15).any(|w| w == b"dummy-value-123"));
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(std::fs::metadata(&path).unwrap().permissions().mode() & 0o777, 0o600);
    }
    let mut loaded = load_profile(&path, "agent-a", &key, now).unwrap();
    assert_eq!(loaded.len(), 2);
    assert!(loaded.header_for("127.0.0.1", "/", false, false, true, now).unwrap_or_default().contains("sess=dummy-value-123"));
    // host_only barkarar: dom subdomain ko, sess sirf apne host ko
    assert!(loaded.header_for("x.example.test", "/", true, false, true, now).unwrap_or_default().contains("dom=2"));
    // Galat key / dusra agent (AAD transplant) / tamper = refuse
    assert!(load_profile(&path, "agent-a", &[8u8; 32], now).is_err());
    assert!(load_profile(&path, "agent-b", &key, now).is_err());
    let mut tampered = raw.clone();
    let last = tampered.len() - 1;
    tampered[last] ^= 1;
    std::fs::write(&path, &tampered).unwrap();
    assert!(load_profile(&path, "agent-a", &key, now).is_err());
    let _ = std::fs::remove_dir_all(&dir);
}
