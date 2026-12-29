//! Fail-closed browser permission & download security policy for HostNavik.
//!
//! All sensitive capabilities (camera, microphone, geolocation, notifications,
//! clipboard, MIDI, downloads) default to **Deny** unless explicitly granted
//! for a specific normalized origin. Download paths are validated against
//! traversal, absolute paths, NUL/control characters, Windows reserved device
//! names, dangerous executable extensions, and hard byte caps.

use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::path::{Component, Path, PathBuf};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum PermissionKind {
    Camera,
    Microphone,
    Geolocation,
    Notifications,
    ClipboardRead,
    ClipboardWrite,
    Midi,
    Download,
}

impl PermissionKind {
    pub fn from_cdp_name(name: &str) -> Option<Self> {
        match name.trim().to_ascii_lowercase().as_str() {
            "camera" | "videocapture" | "video-capture" => Some(Self::Camera),
            "microphone" | "audiocapture" | "audio-capture" => Some(Self::Microphone),
            "geolocation" => Some(Self::Geolocation),
            "notifications" => Some(Self::Notifications),
            "clipboard-read" | "clipboardreadwrite" | "clipboard-read-write" => {
                Some(Self::ClipboardRead)
            }
            "clipboard-write" | "clipboardsanitizedwrite" | "clipboard-sanitized-write" => {
                Some(Self::ClipboardWrite)
            }
            "midi" | "midisysex" => Some(Self::Midi),
            "download" | "downloads" => Some(Self::Download),
            _ => None,
        }
    }

    pub fn web_name(self) -> &'static str {
        match self {
            Self::Camera => "camera",
            Self::Microphone => "microphone",
            Self::Geolocation => "geolocation",
            Self::Notifications => "notifications",
            Self::ClipboardRead => "clipboard-read",
            Self::ClipboardWrite => "clipboard-write",
            Self::Midi => "midi",
            Self::Download => "download",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum PermissionDecision {
    Allow,
    Deny,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DownloadPolicy {
    /// Fail-closed default: downloads are disabled unless explicitly enabled.
    pub enabled: bool,
    /// Hard maximum allowed single-file download size in bytes (default: 10 MiB).
    pub max_bytes: u64,
    /// Optional root directory where downloads are strictly confined.
    pub allowed_dir: Option<PathBuf>,
    /// Blocked lowercase file extensions (without leading dot).
    pub blocked_extensions: Vec<String>,
}

impl Default for DownloadPolicy {
    fn default() -> Self {
        Self {
            enabled: false,
            max_bytes: 10 * 1024 * 1024,
            allowed_dir: None,
            blocked_extensions: vec![
                "exe", "bat", "cmd", "ps1", "psm1", "msi", "msp", "vbs", "vbe", "js", "jse",
                "wsf", "wsh", "scr", "com", "pif", "dll", "cpl", "hta", "lnk", "jar", "sh",
                "bash", "zsh", "appimage", "deb", "rpm", "dmg", "pkg", "reg",
            ]
            .into_iter()
            .map(String::from)
            .collect(),
        }
    }
}

impl DownloadPolicy {
    /// Validate a download destination directory (used by `Browser.setDownloadBehavior`).
    pub fn validate_download_dir(&self, raw_dir: &str) -> Result<PathBuf, String> {
        let trimmed = raw_dir.trim();
        if trimmed.is_empty() {
            return Err("download-policy: empty downloadPath".into());
        }
        if trimmed.contains('\0') || trimmed.chars().any(|c| c.is_control()) {
            return Err("download-policy: control or NUL byte in downloadPath".into());
        }
        let p = Path::new(trimmed);
        for comp in p.components() {
            if matches!(comp, Component::ParentDir) {
                return Err("download-policy: path traversal ('..') blocked in downloadPath".into());
            }
        }
        if let Some(ref root) = self.allowed_dir {
            let root_norm = normalize_lexical(root);
            let cand_norm = normalize_lexical(p);
            if !cand_norm.starts_with(&root_norm) {
                return Err("download-policy: downloadPath escapes allowed_dir".into());
            }
        }
        Ok(PathBuf::from(trimmed))
    }

    /// Validate a candidate download filename, size, and destination directory.
    /// Returns the safe resolved output path inside `dest_dir` on success.
    pub fn validate_download(
        &self,
        filename: &str,
        size_bytes: u64,
        dest_dir: &Path,
    ) -> Result<PathBuf, String> {
        if !self.enabled {
            return Err("download-policy: downloads disabled by default-deny policy".into());
        }
        if size_bytes > self.max_bytes {
            return Err(format!(
                "download-policy: size {} bytes exceeds limit {} bytes",
                size_bytes, self.max_bytes
            ));
        }

        let clean_name = sanitize_download_filename(filename)?;

        // Check final extension (and double-extension right-most segment) case-insensitively.
        if let Some(ext) = Path::new(&clean_name)
            .extension()
            .and_then(|e| e.to_str())
        {
            let ext_lower = ext.trim().trim_end_matches('.').to_ascii_lowercase();
            if self
                .blocked_extensions
                .iter()
                .any(|b| b.eq_ignore_ascii_case(&ext_lower))
            {
                return Err(format!(
                    "download-policy: blocked dangerous file extension '.{ext_lower}'"
                ));
            }
        }

        let base_dir = self.validate_download_dir(&dest_dir.to_string_lossy())?;
        let candidate = base_dir.join(&clean_name);
        if candidate.parent() != Some(base_dir.as_path()) {
            return Err("download-policy: resolved path escaped destination directory".into());
        }
        Ok(candidate)
    }
}

/// Fail-closed browser permission manager keyed by `(normalized_origin, PermissionKind)`.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct PermissionPolicy {
    grants: HashMap<(String, PermissionKind), PermissionDecision>,
    pub downloads: DownloadPolicy,
}

impl PermissionPolicy {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn normalize_origin(origin: &str) -> String {
        origin.trim().trim_end_matches('/').to_ascii_lowercase()
    }

    /// Explicitly grant or deny a permission for a specific origin.
    pub fn set_permission(
        &mut self,
        origin: &str,
        kind: PermissionKind,
        decision: PermissionDecision,
    ) {
        let key = (Self::normalize_origin(origin), kind);
        self.grants.insert(key, decision);
    }

    /// Revoke any explicit decision for `(origin, kind)` (reverts to default-deny).
    pub fn revoke(&mut self, origin: &str, kind: PermissionKind) -> bool {
        let key = (Self::normalize_origin(origin), kind);
        self.grants.remove(&key).is_some()
    }

    /// List all explicit origin permission grants for Permission Center UI rendering.
    pub fn list_grants(&self) -> Vec<(String, PermissionKind, PermissionDecision)> {
        let mut rows: Vec<_> = self
            .grants
            .iter()
            .map(|((o, k), d)| (o.clone(), *k, *d))
            .collect();
        rows.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.web_name().cmp(b.1.web_name())));
        rows
    }

    /// Reset all explicit grants back to default-deny.
    pub fn reset_all(&mut self) {
        self.grants.clear();
    }

    /// Check whether `origin` is permitted to use `kind`. Default is ALWAYS `Deny`.
    pub fn decision(&self, origin: &str, kind: PermissionKind) -> PermissionDecision {
        let key = (Self::normalize_origin(origin), kind);
        self.grants
            .get(&key)
            .copied()
            .unwrap_or(PermissionDecision::Deny)
    }

    pub fn check(&self, origin: &str, kind: PermissionKind) -> Result<(), String> {
        match self.decision(origin, kind) {
            PermissionDecision::Allow => Ok(()),
            PermissionDecision::Deny => Err(format!(
                "permission-policy: '{}' denied for origin '{}'",
                kind.web_name(),
                Self::normalize_origin(origin)
            )),
        }
    }
}

fn sanitize_download_filename(raw: &str) -> Result<String, String> {
    let name = raw.trim();
    if name.is_empty() {
        return Err("download-policy: empty filename".into());
    }
    if name.len() > 255 {
        return Err("download-policy: filename exceeds 255 bytes".into());
    }
    if name.contains('\0') || name.chars().any(|c| c.is_control()) {
        return Err("download-policy: control or NUL byte in filename".into());
    }
    if name.contains('/') || name.contains('\\') || name.contains("..") {
        return Err("download-policy: path separator or traversal blocked in filename".into());
    }
    if name == "." || name.starts_with('.') || name.ends_with('.') || name.ends_with(' ') {
        return Err("download-policy: hidden or trailing-dot/space filename blocked".into());
    }
    // Reject Windows reserved device names (CON, PRN, AUX, NUL, COM1..COM9, LPT1..LPT9)
    let stem = name.split('.').next().unwrap_or("").to_ascii_uppercase();
    let is_reserved = matches!(
        stem.as_str(),
        "CON"
            | "PRN"
            | "AUX"
            | "NUL"
            | "COM1"
            | "COM2"
            | "COM3"
            | "COM4"
            | "COM5"
            | "COM6"
            | "COM7"
            | "COM8"
            | "COM9"
            | "LPT1"
            | "LPT2"
            | "LPT3"
            | "LPT4"
            | "LPT5"
            | "LPT6"
            | "LPT7"
            | "LPT8"
            | "LPT9"
    );
    if is_reserved {
        return Err(format!(
            "download-policy: reserved OS device filename '{stem}' blocked"
        ));
    }
    Ok(name.to_string())
}

fn normalize_lexical(path: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for comp in path.components() {
        match comp {
            Component::CurDir => {}
            other => out.push(other),
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_deny_camera_mic_geo_download() {
        let pol = PermissionPolicy::new();
        for kind in [
            PermissionKind::Camera,
            PermissionKind::Microphone,
            PermissionKind::Geolocation,
            PermissionKind::Notifications,
            PermissionKind::ClipboardRead,
            PermissionKind::Midi,
            PermissionKind::Download,
        ] {
            assert_eq!(pol.decision("https://example.com", kind), PermissionDecision::Deny);
            assert!(pol.check("https://example.com", kind).is_err());
        }
    }

    #[test]
    fn origin_scoped_grant_and_reset() {
        let mut pol = PermissionPolicy::new();
        pol.set_permission("https://App.Example.com/", PermissionKind::Camera, PermissionDecision::Allow);
        assert!(pol.check("https://app.example.com", PermissionKind::Camera).is_ok());
        assert!(pol.check("https://evil.example.com", PermissionKind::Camera).is_err());
        assert!(pol.check("https://app.example.com", PermissionKind::Microphone).is_err());
        pol.reset_all();
        assert!(pol.check("https://app.example.com", PermissionKind::Camera).is_err());
    }

    #[test]
    fn download_blocks_traversal_reserved_oversize_and_executables() {
        let mut dl = DownloadPolicy::default();
        let dir = Path::new("/tmp/hostnavik-dl");
        // Disabled by default
        assert!(dl.validate_download("report.pdf", 1024, dir).is_err());

        dl.enabled = true;
        dl.max_bytes = 1024 * 1024; // 1 MiB
        dl.allowed_dir = Some(PathBuf::from("/tmp/hostnavik-dl"));

        assert!(dl.validate_download("report.pdf", 500_000, dir).is_ok());
        assert!(dl.validate_download("report.pdf", 2_000_000, dir).is_err());
        assert!(dl.validate_download("../../etc/passwd", 10, dir).is_err());
        assert!(dl.validate_download("subdir/file.txt", 10, dir).is_err());
        assert!(dl.validate_download("sub\\file.txt", 10, dir).is_err());
        assert!(dl.validate_download("payload.exe", 10, dir).is_err());
        assert!(dl.validate_download("payload.PS1", 10, dir).is_err());
        assert!(dl.validate_download("CON.txt", 10, dir).is_err());
        assert!(dl.validate_download(".bashrc", 10, dir).is_err());
        assert!(dl.validate_download_dir("/tmp/hostnavik-dl/../escape").is_err());
        assert!(dl.validate_download_dir("/etc").is_err());
    }
}
