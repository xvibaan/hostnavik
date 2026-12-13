//! Fix2 Team3 saboot (session jar): team1-verifier kami-1 +
//! team5-verifier C1 ka session-parat hissa. Dummy host hi hain,
//! koi asal site/cookie nahi.

use hostnavik_combined::cookie::{CookieError, CookieJar, ReceiveOutcome};

const NOW: u64 = 1_700_000_000;

#[test]
fn http_origin_se_secure_set_refuse_default_sakht() {
    // Default sakht: loopback/localhost par bhi refuse (chhoot opt-in hai).
    for host in [
        "example.com",
        "app.example.com",
        "127.0.0.1",
        "127.5.0.9",
        "localhost",
        "sub.localhost",
        "::1",
        "203.0.113.10",
    ] {
        let mut jar = CookieJar::new("session-test");
        let r = jar.receive("sid=dummy; Path=/; Secure", host, "/", false, NOW);
        assert_eq!(r, Err(CookieError::SecureFromInsecureOrigin), "host={host}");
        assert_eq!(jar.len(), 0, "host={host} jar khaali rehna chahiye");
    }
}

#[test]
fn https_se_secure_set_aur_send_sahi() {
    let mut jar = CookieJar::new("session-test");
    assert_eq!(
        jar.receive("sid=dummy; Path=/; Secure; HttpOnly", "app.example.com", "/", true, NOW),
        Ok(ReceiveOutcome::Stored)
    );
    // https par jaati hai, http par kabhi nahi.
    let h = jar.header_for("app.example.com", "/", true, false, true, NOW).unwrap();
    assert!(h.contains("sid=dummy"), "{h}");
    assert!(jar.header_for("app.example.com", "/", false, false, true, NOW).is_none());
    // https overwrite sahi chalta hai (benign flow band nahi).
    assert_eq!(
        jar.receive("sid=dummy2; Path=/; Secure", "app.example.com", "/", true, NOW),
        Ok(ReceiveOutcome::Stored)
    );
    let h = jar.header_for("app.example.com", "/", true, false, true, NOW).unwrap();
    assert!(h.contains("sid=dummy2"), "{h}");
}

#[test]
fn http_plant_overwrite_delete_teeno_band() {
    let mut jar = CookieJar::new("session-test");
    // Plant: http se set karke https par bhejna band (jar me hi nahi gayi).
    assert!(jar
        .receive("sid=plant; Path=/; Secure", "app.example.com", "/", false, NOW)
        .is_err());
    assert!(jar.header_for("app.example.com", "/", true, false, true, NOW).is_none());

    // Asal https Secure cookie ke baad http hamle:
    jar.receive("sid=real; Path=/; Secure", "app.example.com", "/", true, NOW)
        .unwrap();
    // http + Secure overwrite
    assert_eq!(
        jar.receive("sid=evil; Path=/; Secure", "app.example.com", "/", false, NOW),
        Err(CookieError::SecureFromInsecureOrigin)
    );
    // http + bina-Secure overwrite
    assert_eq!(
        jar.receive("sid=evil; Path=/", "app.example.com", "/", false, NOW),
        Err(CookieError::SecureOverwrite)
    );
    // http delete (Secure ke saath aur bina, dono)
    assert!(jar
        .receive("sid=; Path=/; Secure; Max-Age=0", "app.example.com", "/", false, NOW)
        .is_err());
    assert_eq!(
        jar.receive("sid=; Path=/; Max-Age=0", "app.example.com", "/", false, NOW),
        Err(CookieError::SecureOverwrite)
    );
    let h = jar.header_for("app.example.com", "/", true, false, true, NOW).unwrap();
    assert!(h.contains("sid=real"), "asal cookie barkarar: {h}");
}

#[test]
fn prefix_case_insensitive_jaanch() {
    // Bina Secure: har case-variant refuse.
    for name in ["__host-a", "__HOST-a", "__HoSt-a", "__secure-a", "__SECURE-a", "__SeCuRe-a"] {
        let mut jar = CookieJar::new("session-test");
        assert_eq!(
            jar.receive(&format!("{name}=1; Path=/"), "app.example.com", "/", true, NOW),
            Err(CookieError::PrefixViolation),
            "name={name}"
        );
        assert_eq!(jar.len(), 0);
    }
    // __Host- ke baaki niyam case-variant par bhi: Path=/ lazmi, Domain mana.
    let mut jar = CookieJar::new("session-test");
    assert_eq!(
        jar.receive("__HOST-a=1; Path=/x; Secure", "app.example.com", "/x", true, NOW),
        Err(CookieError::PrefixViolation)
    );
    assert_eq!(
        jar.receive(
            "__host-a=1; Path=/; Secure; Domain=example.com",
            "app.example.com",
            "/",
            true,
            NOW
        ),
        Err(CookieError::PrefixViolation)
    );
    // Secure ke saath bhi http origin se prefix cookie refuse.
    assert_eq!(
        jar.receive("__HOST-a=1; Path=/; Secure", "app.example.com", "/", false, NOW),
        Err(CookieError::PrefixViolation)
    );
    // Sahi case-variant accept hota hai (overblock nahi).
    assert_eq!(
        jar.receive("__HOST-a=1; Path=/; Secure", "app.example.com", "/", true, NOW),
        Ok(ReceiveOutcome::Stored)
    );
    assert_eq!(
        jar.receive("__SeCuRe-b=1; Path=/; Secure", "app.example.com", "/", true, NOW),
        Ok(ReceiveOutcome::Stored)
    );
    let h = jar.header_for("app.example.com", "/", true, false, true, NOW).unwrap();
    assert!(h.contains("__HOST-a=1") && h.contains("__SeCuRe-b=1"), "{h}");
    assert!(jar.header_for("app.example.com", "/", false, false, true, NOW).is_none());
}

#[test]
fn loopback_chhoot_sirf_test_optin_par() {
    let mut jar = CookieJar::new("session-test");
    assert!(!jar.allow_loopback_secure_cookies_test_only());
    assert!(jar
        .receive("sid=dummy; Path=/; Secure", "127.0.0.1", "/", false, NOW)
        .is_err());

    jar.set_allow_loopback_secure_cookies_test_only(true);
    // Opt-in par loopback/localhost set+send chalta hai (dummy test flow).
    assert_eq!(
        jar.receive("sid=dummy; Path=/; Secure", "127.0.0.1", "/", false, NOW),
        Ok(ReceiveOutcome::Stored)
    );
    let h = jar.header_for("127.0.0.1", "/", false, false, true, NOW).unwrap();
    assert!(h.contains("sid=dummy"), "{h}");
    assert_eq!(
        jar.receive("sid2=dummy; Path=/; Secure", "localhost", "/", false, NOW),
        Ok(ReceiveOutcome::Stored)
    );
    // Opt-in par bhi gair-loopback http refuse hi hai.
    for host in ["example.com", "192.168.1.1", "203.0.113.10", "localhost.evil.com"] {
        assert_eq!(
            jar.receive("x=1; Path=/; Secure", host, "/", false, NOW),
            Err(CookieError::SecureFromInsecureOrigin),
            "host={host}"
        );
    }
    // Opt-in band karte hi http par send bhi band.
    jar.set_allow_loopback_secure_cookies_test_only(false);
    assert!(jar.header_for("127.0.0.1", "/", false, false, true, NOW).is_none());
}

#[test]
fn benign_flow_overblock_zero() {
    // Har benign case accept hona chahiye; ek bhi refuse = overblock.
    let benign: &[(&str, &str, bool)] = &[
        ("a=1; Path=/", "example.com", false),                       // http plain
        ("b=1; Path=/", "example.com", true),                        // https plain
        ("c=1; Path=/; Secure", "example.com", true),                // https Secure
        ("__Host-d=1; Path=/; Secure", "example.com", true),         // sahi __Host-
        ("__Secure-e=1; Path=/; Secure", "example.com", true),       // sahi __Secure-
        ("f=1; Path=/; SameSite=None; Secure", "example.com", true), // None+Secure
        ("g=1; Path=/; SameSite=Lax", "example.com", false),         // http Lax
        ("h=1; Path=/; SameSite=Strict", "example.com", false),      // http Strict
        ("i=1; Path=/; Domain=example.com", "app.example.com", true), // parent Domain
        ("j=1; Path=/admin", "example.com", false),                  // path cookie
        ("k=1; Path=/; Max-Age=3600", "example.com", false),         // expiry wala
        ("l=1; Path=/", "127.0.0.1", false),                         // loopback plain
        ("m=1; Path=/", "localhost", false),                         // localhost plain
    ];
    let mut jar = CookieJar::new("session-test");
    for (header, host, https) in benign {
        assert_eq!(
            jar.receive(header, host, "/", *https, NOW),
            Ok(ReceiveOutcome::Stored),
            "benign refuse hua: {header} host={host} https={https}"
        );
    }
    // Overwrite + apni plain cookie delete bhi benign hai.
    assert_eq!(jar.receive("a=2; Path=/", "example.com", "/", false, NOW), Ok(ReceiveOutcome::Stored));
    assert_eq!(
        jar.receive("a=; Path=/; Max-Age=0", "example.com", "/", false, NOW),
        Ok(ReceiveOutcome::Deleted)
    );
}
