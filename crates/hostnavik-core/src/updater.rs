//! Pure-Rust, fail-closed auto-updater for HostNavik.
//!
//! Security invariants:
//! - Manifest and artifact URLs MUST be `https://` (unless explicitly enabled for
//!   loopback unit tests via `allow_insecure_test_http`).
//! - Strict SemVer anti-downgrade: refuses any version `<= current_version`.
//! - Pure-Rust FIPS 180-4 SHA-256 verification of the downloaded binary before staging.
//! - Atomic staging (`<exe>.new`) + rollback backup (`<exe>.bak`).

use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct SemVer {
    pub major: u64,
    pub minor: u64,
    pub patch: u64,
}

impl SemVer {
    pub fn parse(raw: &str) -> Result<Self, String> {
        let s = raw.trim().strip_prefix('v').unwrap_or(raw.trim());
        let core = s.split(['-', '+']).next().unwrap_or(s);
        let mut parts = core.split('.');
        let major = parts
            .next()
            .ok_or("missing major")?
            .parse::<u64>()
            .map_err(|_| "invalid major")?;
        let minor = parts
            .next()
            .ok_or("missing minor")?
            .parse::<u64>()
            .map_err(|_| "invalid minor")?;
        let patch = parts
            .next()
            .ok_or("missing patch")?
            .parse::<u64>()
            .map_err(|_| "invalid patch")?;
        if parts.next().is_some() {
            return Err("unexpected extra SemVer component".into());
        }
        Ok(Self {
            major,
            minor,
            patch,
        })
    }
}

impl std::fmt::Display for SemVer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}.{}.{}", self.major, self.minor, self.patch)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReleaseArtifact {
    pub target: String,
    pub url: String,
    pub sha256: String,
    pub size_bytes: u64,
    #[serde(default)]
    pub authenticode_signed: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UpdateManifest {
    pub version: String,
    pub published_at: String,
    #[serde(default)]
    pub notes: String,
    pub artifacts: Vec<ReleaseArtifact>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UpdateCheckOutcome {
    UpToDate {
        current: SemVer,
        latest: SemVer,
    },
    UpdateAvailable {
        current: SemVer,
        latest: SemVer,
        artifact: ReleaseArtifact,
    },
}

/// Current host target triple used to select the matching release artifact.
pub fn current_target_triple() -> &'static str {
    #[cfg(all(target_os = "windows", target_arch = "x86_64"))]
    {
        "x86_64-pc-windows-msvc"
    }
    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    {
        "x86_64-unknown-linux-gnu"
    }
    #[cfg(all(target_os = "linux", target_arch = "aarch64"))]
    {
        "aarch64-unknown-linux-gnu"
    }
    #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
    {
        "aarch64-apple-darwin"
    }
    #[cfg(not(any(
        all(target_os = "windows", target_arch = "x86_64"),
        all(target_os = "linux", target_arch = "x86_64"),
        all(target_os = "linux", target_arch = "aarch64"),
        all(target_os = "macos", target_arch = "aarch64")
    )))]
    {
        "unknown"
    }
}

/// Validate a parsed `UpdateManifest` against `current_version` and `target`.
/// Enforces strict HTTPS URLs, valid 64-hex SHA-256, and anti-downgrade SemVer checks.
pub fn evaluate_manifest(
    manifest: &UpdateManifest,
    current_version: &str,
    target: &str,
    allow_insecure_test_http: bool,
) -> Result<UpdateCheckOutcome, String> {
    let current = SemVer::parse(current_version)
        .map_err(|e| format!("updater: invalid current version '{current_version}': {e}"))?;
    let latest = SemVer::parse(&manifest.version)
        .map_err(|e| format!("updater: invalid manifest version '{}': {e}", manifest.version))?;

    if latest <= current {
        return Ok(UpdateCheckOutcome::UpToDate { current, latest });
    }

    let artifact = manifest
        .artifacts
        .iter()
        .find(|a| a.target.eq_ignore_ascii_case(target))
        .cloned()
        .ok_or_else(|| format!("updater: no artifact for target '{target}'"))?;

    if !allow_insecure_test_http && !artifact.url.starts_with("https://") {
        return Err("updater: artifact URL must use https:// (downgrade blocked)".into());
    }
    if !is_valid_sha256_hex(&artifact.sha256) {
        return Err("updater: artifact sha256 is not a valid 64-char hex digest".into());
    }
    if artifact.size_bytes == 0 || artifact.size_bytes > 512 * 1024 * 1024 {
        return Err("updater: artifact size_bytes out of safe bounds (1..=512 MiB)".into());
    }

    Ok(UpdateCheckOutcome::UpdateAvailable {
        current,
        latest,
        artifact,
    })
}

/// Verify downloaded artifact bytes against the expected size and SHA-256 hex digest.
pub fn verify_artifact_bytes(bytes: &[u8], expected_sha256: &str, expected_size: u64) -> Result<(), String> {
    if bytes.len() as u64 != expected_size {
        return Err(format!(
            "updater: size mismatch (expected {} bytes, got {} bytes)",
            expected_size,
            bytes.len()
        ));
    }
    let actual = sha256_hex(bytes);
    if !constant_time_eq_ascii(&actual, &expected_sha256.trim().to_ascii_lowercase()) {
        return Err(format!(
            "updater: SHA-256 mismatch (expected {}, got {})",
            expected_sha256.trim().to_ascii_lowercase(),
            actual
        ));
    }
    Ok(())
}

/// Atomically stage verified bytes alongside `current_exe`, creating a `.bak` rollback copy.
pub fn apply_staged_update(current_exe: &Path, verified_bytes: &[u8]) -> Result<PathBuf, String> {
    let parent = current_exe
        .parent()
        .ok_or("updater: current_exe has no parent directory")?;
    let name = current_exe
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or("updater: invalid current_exe filename")?;
    let staged = parent.join(format!("{name}.new"));
    let backup = parent.join(format!("{name}.bak"));

    std::fs::write(&staged, verified_bytes)
        .map_err(|e| format!("updater: failed writing staged binary: {e}"))?;

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(&staged, std::fs::Permissions::from_mode(0o755));
    }

    if current_exe.exists() {
        let _ = std::fs::remove_file(&backup);
        std::fs::rename(current_exe, &backup)
            .map_err(|e| format!("updater: failed moving current binary to backup: {e}"))?;
    }
    if let Err(e) = std::fs::rename(&staged, current_exe) {
        // Attempt rollback on swap failure
        if backup.exists() {
            let _ = std::fs::rename(&backup, current_exe);
        }
        return Err(format!("updater: failed activating staged binary: {e}"));
    }
    Ok(backup)
}

pub fn is_valid_sha256_hex(s: &str) -> bool {
    let t = s.trim();
    t.len() == 64 && t.bytes().all(|b| b.is_ascii_hexdigit())
}

fn constant_time_eq_ascii(a: &str, b: &str) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.bytes().zip(b.bytes()) {
        diff |= x ^ y;
    }
    diff == 0
}

/// Pure-Rust FIPS 180-4 SHA-256 returning lowercase 64-character hex string.
pub fn sha256_hex(data: &[u8]) -> String {
    const K: [u32; 64] = [
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
        0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
        0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
        0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
        0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
        0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
        0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
        0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
    ];
    let mut h: [u32; 8] = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
        0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
    ];

    let bit_len = (data.len() as u64).wrapping_mul(8);
    let mut msg = data.to_vec();
    msg.push(0x80);
    while (msg.len() % 64) != 56 {
        msg.push(0x00);
    }
    msg.extend_from_slice(&bit_len.to_be_bytes());

    for chunk in msg.chunks_exact(64) {
        let mut w = [0u32; 64];
        for i in 0..16 {
            w[i] = u32::from_be_bytes([
                chunk[4 * i],
                chunk[4 * i + 1],
                chunk[4 * i + 2],
                chunk[4 * i + 3],
            ]);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }
        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh] = h;
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let t1 = hh
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(K[i])
                .wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let t2 = s0.wrapping_add(maj);

            hh = g;
            g = f;
            f = e;
            e = d.wrapping_add(t1);
            d = c;
            c = b;
            b = a;
            a = t1.wrapping_add(t2);
        }
        h[0] = h[0].wrapping_add(a);
        h[1] = h[1].wrapping_add(b);
        h[2] = h[2].wrapping_add(c);
        h[3] = h[3].wrapping_add(d);
        h[4] = h[4].wrapping_add(e);
        h[5] = h[5].wrapping_add(f);
        h[6] = h[6].wrapping_add(g);
        h[7] = h[7].wrapping_add(hh);
    }

    let mut out = String::with_capacity(64);
    for word in h {
        out.push_str(&format!("{word:08x}"));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sha256_matches_fips_vector() {
        assert_eq!(
            sha256_hex(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        assert_eq!(
            sha256_hex(b""),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
    }

    #[test]
    fn manifest_enforces_https_semver_and_sha256() {
        let payload = b"hostnavik-v1.1.0-binary";
        let digest = sha256_hex(payload);
        let manifest = UpdateManifest {
            version: "1.1.0".into(),
            published_at: "2026-12-29T00:00:00Z".into(),
            notes: "Security release".into(),
            artifacts: vec![ReleaseArtifact {
                target: "x86_64-pc-windows-msvc".into(),
                url: "https://github.com/xvibaan/hostnavik/releases/download/v1.1.0/hostnavik.exe".into(),
                sha256: digest.clone(),
                size_bytes: payload.len() as u64,
                authenticode_signed: true,
            }],
        };

        let res = evaluate_manifest(&manifest, "1.0.0", "x86_64-pc-windows-msvc", false).unwrap();
        assert!(matches!(res, UpdateCheckOutcome::UpdateAvailable { .. }));
        assert!(verify_artifact_bytes(payload, &digest, payload.len() as u64).is_ok());

        // Tampered payload rejected
        assert!(verify_artifact_bytes(b"hostnavik-v1.1.0-TAMPER", &digest, payload.len() as u64).is_err());

        // Downgrade / same version returns UpToDate
        let same = evaluate_manifest(&manifest, "1.1.0", "x86_64-pc-windows-msvc", false).unwrap();
        assert!(matches!(same, UpdateCheckOutcome::UpToDate { .. }));
        let down = evaluate_manifest(&manifest, "2.0.0", "x86_64-pc-windows-msvc", false).unwrap();
        assert!(matches!(down, UpdateCheckOutcome::UpToDate { .. }));

        // HTTP URL blocked fail-closed
        let mut http_m = manifest.clone();
        http_m.artifacts[0].url = "http://evil.example/hostnavik.exe".into();
        assert!(evaluate_manifest(&http_m, "1.0.0", "x86_64-pc-windows-msvc", false).is_err());
    }

    #[test]
    fn staged_update_swaps_and_creates_backup() {
        let dir = std::env::temp_dir().join(format!("hostnavik-upd-{}", std::process::id()));
        let _ = std::fs::create_dir_all(&dir);
        let exe = dir.join("hostnavik");
        std::fs::write(&exe, b"old-binary").unwrap();
        let bak = apply_staged_update(&exe, b"new-binary").unwrap();
        assert_eq!(std::fs::read(&exe).unwrap(), b"new-binary");
        assert_eq!(std::fs::read(&bak).unwrap(), b"old-binary");
        let _ = std::fs::remove_dir_all(&dir);
    }
}
