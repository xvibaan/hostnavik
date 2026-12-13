use hostnavik_combined::env::{parse_testing_env, parse_timeout_env, plan_fetch};
use std::time::Duration;

#[test]
fn timeout_default_aur_env() {
    assert_eq!(parse_timeout_env(None).unwrap(), Duration::from_millis(15_000));
    assert_eq!(parse_timeout_env(Some("400")).unwrap(), Duration::from_millis(400));
    assert_eq!(parse_timeout_env(Some(" 5000 ")).unwrap(), Duration::from_millis(5_000));
}

#[test]
fn timeout_galat_fail_closed() {
    assert!(parse_timeout_env(Some("abc")).is_err());
    assert!(parse_timeout_env(Some("0")).is_err());
    assert!(parse_timeout_env(Some("49")).is_err());
    assert!(parse_timeout_env(Some("120001")).is_err());
    assert!(parse_timeout_env(Some("-5")).is_err());
}

#[test]
fn testing_sirf_exact_1() {
    assert!(!parse_testing_env(None).unwrap());
    assert!(!parse_testing_env(Some("0")).unwrap());
    assert!(parse_testing_env(Some("1")).unwrap());
    assert!(parse_testing_env(Some("yes")).is_err());
    assert!(parse_testing_env(Some("true")).is_err());
    assert!(parse_testing_env(Some("")).is_err());
}

#[test]
fn localhost_testing_me_map_hota_hai() {
    let p = plan_fetch("http://localhost:8123/fast", true).unwrap();
    assert_eq!(p.fetch_url, "http://127.0.0.1:8123/fast");
    assert!(p.localhost_mapped);
    assert!(p.allow_loopback);
    assert_eq!(p.extra_allowed_port, Some(8123));
}

#[test]
fn localhost_bina_testing_koi_chhoot_nahi() {
    let p = plan_fetch("http://localhost:8123/fast", false).unwrap();
    assert_eq!(p.fetch_url, "http://localhost:8123/fast");
    assert!(!p.localhost_mapped);
    assert!(!p.allow_loopback);
    assert_eq!(p.extra_allowed_port, None);
}

#[test]
fn loopback_ip_testing_me_khulta_hai() {
    let p = plan_fetch("http://127.0.0.1:8123/slow", true).unwrap();
    assert!(p.allow_loopback);
    assert_eq!(p.extra_allowed_port, Some(8123));
    let p = plan_fetch("http://127.0.0.1:8123/slow", false).unwrap();
    assert!(!p.allow_loopback);
    assert_eq!(p.extra_allowed_port, None);
}

#[test]
fn private_lan_testing_me_bhi_chhoot_nahi() {
    // Testing mode sirf localhost ke liye hai; LAN ko plan chhoot nahi deta,
    // net parat use block karegi.
    let p = plan_fetch("http://10.0.0.1/", true).unwrap();
    assert!(!p.allow_loopback);
    assert_eq!(p.extra_allowed_port, None);
    let p = plan_fetch("http://169.254.169.254/", true).unwrap();
    assert!(!p.allow_loopback);
}

#[test]
fn public_url_testing_me_bhi_waisa_hi() {
    let p = plan_fetch("https://example.com/", true).unwrap();
    assert_eq!(p.fetch_url, "https://example.com/");
    assert!(!p.allow_loopback);
    assert_eq!(p.extra_allowed_port, None);
}
