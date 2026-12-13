//! Team2 fix saboot: C3/C4/C5/C6/P3 + benign flow overblock nahi.
use hostnavik_combined::cookie::*;
use std::path::PathBuf;

const NOW: u64 = 1_700_000_000;

fn tmpdir(tag: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("hnvk-t2fix-{}-{}", std::process::id(), tag));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

// ---------- C3 cookie tossing ----------
#[test]
fn c3_tossing_reject_orig_bacha() {
    let mut jar = CookieJar::new("a");
    jar.receive("sess=orig; Path=/", "example.test", "/", true, NOW).unwrap();
    let r = jar.receive("sess=tossed; Domain=example.test; Path=/", "app.example.test", "/", true, NOW);
    assert_eq!(r.unwrap_err().code(), "host_only_cookie_tossing_reject");
    assert!(jar.header_for("example.test", "/", true, false, true, NOW).unwrap_or_default().contains("sess=orig"));
    assert!(!jar.header_for("other.example.test", "/", true, false, true, NOW).unwrap_or_default().contains("tossed"));
    assert_eq!(jar.len(), 1);
}

#[test]
fn c3_benign_parent_apni_hostonly_chauda_kar_sakta() {
    // Khud parent Domain=parent set kare = apni cookie, overblock nahi.
    let mut jar = CookieJar::new("a");
    jar.receive("sess=orig; Path=/", "example.test", "/", true, NOW).unwrap();
    jar.receive("sess=wide; Domain=example.test; Path=/", "example.test", "/", true, NOW).unwrap();
    assert!(jar.header_for("app.example.test", "/", true, false, true, NOW).unwrap_or_default().contains("sess=wide"));
    // Same host host-only overwrite bhi benign.
    jar.receive("x=1; Path=/", "app.example.test", "/", true, NOW).unwrap();
    jar.receive("x=2; Path=/", "app.example.test", "/", true, NOW).unwrap();
    assert!(jar.header_for("app.example.test", "/", true, false, true, NOW).unwrap_or_default().contains("x=2"));
}

#[test]
fn benign_domain_cookie_flow() {
    // Subdomain ka Domain cookie sibling ko jata hai, sibling overwrite
    // aur delete kar sakta hai (SSO jaisa benign flow).
    let mut jar = CookieJar::new("a");
    jar.receive("sso=1; Domain=example.test; Path=/", "app.example.test", "/", true, NOW).unwrap();
    assert!(jar.header_for("other.example.test", "/", true, false, true, NOW).unwrap_or_default().contains("sso=1"));
    jar.receive("sso=2; Domain=example.test; Path=/", "other.example.test", "/", true, NOW).unwrap();
    assert!(jar.header_for("example.test", "/", true, false, true, NOW).unwrap_or_default().contains("sso=2"));
    // Subdomain Domain=parent delete: domain cookie maregi.
    assert_eq!(jar.receive("sso=; Domain=example.test; Path=/; Max-Age=0", "app.example.test", "/", true, NOW).unwrap(), ReceiveOutcome::Deleted);
    assert!(!jar.header_for("example.test", "/", true, false, true, NOW).unwrap_or_default().contains("sso="));
    // Parent bina Domain delete: domain cookie maregi.
    jar.receive("sso=3; Domain=example.test; Path=/", "app.example.test", "/", true, NOW).unwrap();
    assert_eq!(jar.receive("sso=; Path=/; Max-Age=0", "example.test", "/", true, NOW).unwrap(), ReceiveOutcome::Deleted);
    assert_eq!(jar.len(), 0);
}

// ---------- C4/C5/C6 delete jaanch ----------
#[test]
fn c4_subdomain_hostonly_parent_delete_band() {
    let mut jar = CookieJar::new("a");
    jar.receive("sess=orig; Path=/", "example.test", "/", true, NOW).unwrap();
    let r = jar.receive("sess=; Domain=example.test; Path=/; Max-Age=0", "app.example.test", "/", true, NOW).unwrap();
    assert_eq!(r, ReceiveOutcome::Noop, "blocked delete par Noop");
    assert!(jar.header_for("example.test", "/", true, false, true, NOW).unwrap_or_default().contains("sess=orig"));
    // Parent khud Domain=parent ya bina Domain delete kar sakta hai.
    assert_eq!(jar.receive("sess=; Domain=example.test; Path=/; Max-Age=0", "example.test", "/", true, NOW).unwrap(), ReceiveOutcome::Deleted);
    jar.receive("sess=orig; Path=/", "example.test", "/", true, NOW).unwrap();
    assert_eq!(jar.receive("sess=; Path=/; Max-Age=0", "example.test", "/", true, NOW).unwrap(), ReceiveOutcome::Deleted);
    // App apni host-only Domain=app se delete kar sakta hai.
    jar.receive("y=1; Path=/", "app.example.test", "/", true, NOW).unwrap();
    assert_eq!(jar.receive("y=; Domain=app.example.test; Path=/; Max-Age=0", "app.example.test", "/", true, NOW).unwrap(), ReceiveOutcome::Deleted);
}

#[test]
fn c5_delete_path_mismatch_preserves_sahi_path_marta() {
    let mut jar = CookieJar::new("a");
    jar.receive("adm=1; Path=/admin", "app.example.test", "/", true, NOW).unwrap();
    assert_eq!(jar.receive("adm=; Path=/; Max-Age=0", "app.example.test", "/", true, NOW).unwrap(), ReceiveOutcome::Noop);
    assert_eq!(jar.receive("adm=; Max-Age=0", "app.example.test", "/", true, NOW).unwrap(), ReceiveOutcome::Noop);
    assert!(jar.header_for("app.example.test", "/admin/x", true, false, true, NOW).unwrap_or_default().contains("adm=1"));
    assert_eq!(jar.receive("adm=; Path=/admin; Max-Age=0", "app.example.test", "/", true, NOW).unwrap(), ReceiveOutcome::Deleted);
    assert!(!jar.header_for("app.example.test", "/admin/x", true, false, true, NOW).unwrap_or_default().contains("adm=1"));
}

#[test]
fn c6_uppercase_origin_delete_chalta() {
    let mut jar = CookieJar::new("a");
    jar.receive("x=1; Path=/", "app.example.test", "/", true, NOW).unwrap();
    assert_eq!(jar.receive("x=; Path=/; Max-Age=0", "APP.EXAMPLE.TEST", "/", true, NOW).unwrap(), ReceiveOutcome::Deleted);
    assert!(!jar.header_for("app.example.test", "/", true, false, true, NOW).unwrap_or_default().contains("x=1"));
    // Uppercase origin + uppercase Domain se domain-cookie delete bhi.
    jar.receive("d=1; Domain=example.test; Path=/", "app.example.test", "/", true, NOW).unwrap();
    assert_eq!(jar.receive("d=; Domain=EXAMPLE.TEST; Path=/; Max-Age=0", "APP.EXAMPLE.TEST.", "/", true, NOW).unwrap(), ReceiveOutcome::Deleted);
    assert_eq!(jar.len(), 0);
    // Par uppercase subdomain bhi host-only parent nahi maar sakta.
    jar.receive("sess=orig; Path=/", "example.test", "/", true, NOW).unwrap();
    assert_eq!(jar.receive("sess=; Domain=EXAMPLE.TEST; Path=/; Max-Age=0", "APP.EXAMPLE.TEST", "/", true, NOW).unwrap(), ReceiveOutcome::Noop);
    assert!(jar.header_for("example.test", "/", true, false, true, NOW).unwrap_or_default().contains("sess=orig"));
}

#[test]
fn delete_alag_path_domain_cookie_hostonly_bacha() {
    // Host-only Path=/ + domain Path=/app ek saath; domain delete se
    // sirf domain wali mare, host-only bache.
    let mut jar = CookieJar::new("a");
    jar.receive("sess=orig; Path=/", "example.test", "/", true, NOW).unwrap();
    jar.receive("sess=app; Domain=example.test; Path=/app", "app.example.test", "/", true, NOW).unwrap();
    assert_eq!(jar.receive("sess=; Domain=example.test; Path=/app; Max-Age=0", "app.example.test", "/", true, NOW).unwrap(), ReceiveOutcome::Deleted);
    assert!(jar.header_for("example.test", "/", true, false, true, NOW).unwrap_or_default().contains("sess=orig"));
    assert_eq!(jar.len(), 1);
}

// ---------- P3 tmp symlink ----------
#[cfg(unix)]
#[test]
fn p3_tmp_symlink_victim_bacha_final_regular_0600() {
    use std::os::unix::fs::PermissionsExt;
    let dir = tmpdir("p3");
    let victim = dir.join("victim.txt");
    std::fs::write(&victim, "VICTIM-ORIGINAL").unwrap();
    std::os::unix::fs::symlink(&victim, dir.join("profile.tmp")).unwrap();
    let path = dir.join("profile.bin");
    let mut jar = CookieJar::new("agent-a");
    jar.receive("sess=dummy; Path=/", "app.example.test", "/", true, NOW).unwrap();
    save_profile(&path, "agent-a", &[9u8; 32], &jar).unwrap();
    assert_eq!(std::fs::read_to_string(&victim).unwrap(), "VICTIM-ORIGINAL");
    let md = std::fs::symlink_metadata(&path).unwrap();
    assert!(!md.file_type().is_symlink(), "final profile symlink nahi");
    assert_eq!(md.permissions().mode() & 0o777, 0o600);
    assert_eq!(load_profile(&path, "agent-a", &[9u8; 32], NOW).unwrap().len(), 1);
    // Koi random tmp leftover nahi.
    let leftovers: Vec<_> = std::fs::read_dir(&dir).unwrap()
        .filter_map(|e| e.ok())
        .filter(|e| e.file_name().to_string_lossy().contains(".tmp-"))
        .collect();
    assert!(leftovers.is_empty(), "tmp leftover: {leftovers:?}");
    let _ = std::fs::remove_dir_all(&dir);
}

#[cfg(unix)]
#[test]
fn p3_final_path_symlink_victim_bacha() {
    use std::os::unix::fs::PermissionsExt;
    let dir = tmpdir("p3final");
    let victim = dir.join("victim.txt");
    std::fs::write(&victim, "VICTIM-ORIGINAL").unwrap();
    let path = dir.join("profile.bin");
    std::os::unix::fs::symlink(&victim, &path).unwrap();
    let jar = CookieJar::new("agent-a");
    save_profile(&path, "agent-a", &[9u8; 32], &jar).unwrap();
    assert_eq!(std::fs::read_to_string(&victim).unwrap(), "VICTIM-ORIGINAL");
    let md = std::fs::symlink_metadata(&path).unwrap();
    assert!(!md.file_type().is_symlink());
    assert_eq!(md.permissions().mode() & 0o777, 0o600);
    let _ = std::fs::remove_dir_all(&dir);
}

#[cfg(unix)]
#[test]
fn p4_preexisting_tmp_0666_achhoota_final_0600_dobara_save() {
    use std::os::unix::fs::PermissionsExt;
    let dir = tmpdir("p4");
    let path = dir.join("profile.bin");
    std::fs::write(dir.join("profile.tmp"), "purana").unwrap();
    std::fs::set_permissions(dir.join("profile.tmp"), std::fs::Permissions::from_mode(0o666)).unwrap();
    let mut jar = CookieJar::new("agent-a");
    jar.receive("sess=dummy; Path=/", "app.example.test", "/", true, NOW).unwrap();
    save_profile(&path, "agent-a", &[9u8; 32], &jar).unwrap();
    save_profile(&path, "agent-a", &[9u8; 32], &jar).unwrap(); // dobara save benign
    assert_eq!(std::fs::read_to_string(dir.join("profile.tmp")).unwrap(), "purana");
    assert_eq!(std::fs::metadata(&path).unwrap().permissions().mode() & 0o777, 0o600);
    assert_eq!(load_profile(&path, "agent-a", &[9u8; 32], NOW).unwrap().len(), 1);
    let _ = std::fs::remove_dir_all(&dir);
}
