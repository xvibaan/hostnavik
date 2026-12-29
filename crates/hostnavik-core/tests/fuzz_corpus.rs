//! Deterministic high-iteration fuzz corpus tests for `hostnavik-core`.
//! Exercises SSRF/URL parsing, HN-P24 secret redaction, DownloadPolicy path/filename
//! sanitization, and auto-updater SemVer/SHA-256 verification across 10,000+ adversarial inputs.

use hostnavik_core::permissions::{DownloadPolicy, PermissionDecision, PermissionKind, PermissionPolicy};
use hostnavik_core::redact::scrub_url_secrets;
use hostnavik_core::updater::{evaluate_manifest, sha256_hex, ReleaseArtifact, SemVer, UpdateManifest};
use std::path::{Path, PathBuf};

fn fuzz_scale() -> usize {
    std::env::var("HOSTNAVIK_FUZZ_SCALE")
        .ok()
        .and_then(|v| v.parse::<usize>().ok())
        .unwrap_or(1)
        .max(1)
}

struct XorShift64(u64);
impl XorShift64 {
    fn next(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.0 = x;
        x
    }
    fn gen_string(&mut self, max_len: usize, alphabet: &[u8]) -> String {
        let len = (self.next() as usize) % (max_len + 1);
        let mut out = Vec::with_capacity(len);
        for _ in 0..len {
            let idx = (self.next() as usize) % alphabet.len();
            out.push(alphabet[idx]);
        }
        String::from_utf8_lossy(&out).into_owned()
    }
}

#[test]
fn fuzz_download_policy_4000_adversarial_inputs() {
    let mut rng = XorShift64(0x9E37_79B9_7F4A_7C15);
    let alphabet = b"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789._-/\\:\0\r\n %$#@!~";
    let mut dl = DownloadPolicy::default();
    dl.enabled = true;
    dl.max_bytes = 1024 * 1024;
    dl.allowed_dir = Some(PathBuf::from("/tmp/hn-fuzz-dl"));
    let dest = Path::new("/tmp/hn-fuzz-dl");

    for _ in 0..(4000 * fuzz_scale()) {
        let name = rng.gen_string(96, alphabet);
        let size = rng.next() % (2 * 1024 * 1024);
        if let Ok(resolved) = dl.validate_download(&name, size, dest) {
            // Structural invariants: if allowed, MUST stay inside dest, MUST be <= max_bytes,
            // MUST NOT contain traversal or NUL, and MUST NOT end with a blocked executable ext.
            assert!(size <= dl.max_bytes);
            assert_eq!(resolved.parent(), Some(dest));
            let s = resolved.to_string_lossy();
            assert!(!s.contains(".."));
            assert!(!s.contains('\0'));
            if let Some(ext) = resolved.extension().and_then(|e| e.to_str()) {
                let low = ext.to_ascii_lowercase();
                assert!(!dl.blocked_extensions.iter().any(|b| b == &low));
            }
        }
    }
}

#[test]
fn fuzz_secret_redaction_3000_inputs_never_echoes_secret() {
    let mut rng = XorShift64(0xD1B5_4A32_D192_ED03);
    let alphabet = b"abcdefghijklmnopqrstuvwxyz0123456789-_";
    for _ in 0..(3000 * fuzz_scale()) {
        let secret = format!("tok9X{}", rng.gen_string(24, alphabet));
        if secret.len() < 12 {
            continue;
        }
        let url = format!("https://api.example.com/v1/items?access_token={secret}&page=1");
        let log_line = format!("request failed for {url} with token={secret}");
        let scrubbed = scrub_url_secrets(&log_line, &url);
        assert!(
            !scrubbed.contains(&secret),
            "HN-P24 violation: secret leaked in scrubbed output"
        );
    }
}

#[test]
fn fuzz_semver_and_updater_manifest_3000_inputs() {
    let mut rng = XorShift64(0xA5A5_5A5A_1234_5678);
    let alphabet = b"0123456789.v-+abcxyz_ \t\0";
    for _ in 0..(3000 * fuzz_scale()) {
        let raw = rng.gen_string(24, alphabet);
        let _ = SemVer::parse(&raw);
    }

    // Verify SHA-256 never panics on varied payload sizes and always emits 64 lowercase hex chars
    for len in [0usize, 1, 55, 56, 63, 64, 65, 128, 1024, 4097] {
        let buf: Vec<u8> = (0..len).map(|i| (i.wrapping_mul(31) & 0xFF) as u8).collect();
        let h = sha256_hex(&buf);
        assert_eq!(h.len(), 64);
        assert!(h.bytes().all(|b| b.is_ascii_hexdigit()));
    }

    // Verify updater blocks non-HTTPS & malformed SHA-256
    let bad_manifest = UpdateManifest {
        version: "9.9.9".into(),
        published_at: "2026-12-29T00:00:00Z".into(),
        notes: String::new(),
        artifacts: vec![ReleaseArtifact {
            target: "x86_64-pc-windows-msvc".into(),
            url: "http://insecure.example/hostnavik.exe".into(),
            sha256: "not-a-sha256".into(),
            size_bytes: 100,
            authenticode_signed: false,
        }],
    };
    assert!(evaluate_manifest(&bad_manifest, "1.0.0", "x86_64-pc-windows-msvc", false).is_err());
}

#[test]
fn fuzz_permission_policy_origin_normalization_1000_inputs() {
    let mut rng = XorShift64(0x1337_CAFE_BEEF_4242);
    let alphabet = b"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789.:/- ";
    let mut pol = PermissionPolicy::new();
    pol.set_permission("https://trusted.example", PermissionKind::Camera, PermissionDecision::Allow);

    for _ in 0..(1000 * fuzz_scale()) {
        let origin = rng.gen_string(48, alphabet);
        if PermissionPolicy::normalize_origin(&origin) != "https://trusted.example" {
            assert_eq!(pol.decision(&origin, PermissionKind::Camera), PermissionDecision::Deny);
            assert_eq!(pol.decision(&origin, PermissionKind::Microphone), PermissionDecision::Deny);
        }
    }
}
