//! Fail-closed Manifest V3 extension foundation for HostNavik.
//!
//! Only safe, allowlisted permissions are permitted by default. High-risk
//! capabilities (`debugger`, `nativeMessaging`, `proxy`, `management`, `privacy`)
//! are rejected fail-closed at manifest validation time.

use serde::{Deserialize, Serialize};
use std::collections::HashMap;

const ALLOWED_SAFE_PERMISSIONS: &[&str] = &[
    "activeTab",
    "alarms",
    "contextMenus",
    "scripting",
    "storage",
];

const BLOCKED_DANGEROUS_PERMISSIONS: &[&str] = &[
    "debugger",
    "management",
    "nativeMessaging",
    "privacy",
    "proxy",
    "webRequestBlocking",
];

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ExtensionManifest {
    pub id: String,
    pub name: String,
    pub version: String,
    pub manifest_version: u8,
    #[serde(default)]
    pub permissions: Vec<String>,
    #[serde(default)]
    pub host_permissions: Vec<String>,
}

impl ExtensionManifest {
    pub fn validate(&self) -> Result<(), String> {
        if self.manifest_version != 3 {
            return Err("extension: only Manifest V3 (manifest_version == 3) supported".into());
        }
        if self.id.trim().is_empty() || self.name.trim().is_empty() {
            return Err("extension: id and name are required".into());
        }
        for p in &self.permissions {
            if BLOCKED_DANGEROUS_PERMISSIONS.iter().any(|b| b == p) {
                return Err(format!("extension: blocked dangerous permission '{p}'"));
            }
            if !ALLOWED_SAFE_PERMISSIONS.iter().any(|a| a == p) {
                return Err(format!("extension: unsupported permission '{p}' (default-deny)"));
            }
        }
        for h in &self.host_permissions {
            if h.trim() == "<all_urls>" {
                return Err("extension: wildcard '<all_urls>' host permission denied by default".into());
            }
            if !h.starts_with("https://") {
                return Err(format!("extension: host_permission must use https:// ('{h}')"));
            }
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InstalledExtension {
    pub manifest: ExtensionManifest,
    pub enabled: bool,
}

#[derive(Debug, Clone, Default)]
pub struct ExtensionRegistry {
    exts: HashMap<String, InstalledExtension>,
}

impl ExtensionRegistry {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn install(&mut self, manifest: ExtensionManifest) -> Result<(), String> {
        manifest.validate()?;
        let id = manifest.id.clone();
        self.exts.insert(
            id,
            InstalledExtension {
                manifest,
                enabled: false, // fail-closed: user must explicitly enable
            },
        );
        Ok(())
    }

    pub fn set_enabled(&mut self, id: &str, enabled: bool) -> bool {
        if let Some(ext) = self.exts.get_mut(id) {
            ext.enabled = enabled;
            true
        } else {
            false
        }
    }

    pub fn remove(&mut self, id: &str) -> bool {
        self.exts.remove(id).is_some()
    }

    pub fn has_permission(&self, id: &str, permission: &str) -> bool {
        self.exts
            .get(id)
            .filter(|e| e.enabled)
            .map(|e| e.manifest.permissions.iter().any(|p| p == permission))
            .unwrap_or(false)
    }

    pub fn list(&self) -> Vec<&InstalledExtension> {
        self.exts.values().collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extension_blocks_v2_dangerous_perms_and_all_urls() {
        let mut reg = ExtensionRegistry::new();
        let bad_v2 = ExtensionManifest {
            id: "ext-1".into(),
            name: "Legacy".into(),
            version: "1.0.0".into(),
            manifest_version: 2,
            permissions: vec!["storage".into()],
            host_permissions: vec![],
        };
        assert!(reg.install(bad_v2).is_err());

        let bad_perm = ExtensionManifest {
            id: "ext-2".into(),
            name: "Spy".into(),
            version: "1.0.0".into(),
            manifest_version: 3,
            permissions: vec!["debugger".into()],
            host_permissions: vec![],
        };
        assert!(reg.install(bad_perm).is_err());

        let bad_host = ExtensionManifest {
            id: "ext-3".into(),
            name: "Wild".into(),
            version: "1.0.0".into(),
            manifest_version: 3,
            permissions: vec!["activeTab".into()],
            host_permissions: vec!["<all_urls>".into()],
        };
        assert!(reg.install(bad_host).is_err());

        let good = ExtensionManifest {
            id: "ext-ok".into(),
            name: "Reader".into(),
            version: "1.0.0".into(),
            manifest_version: 3,
            permissions: vec!["activeTab".into(), "storage".into()],
            host_permissions: vec!["https://example.com/*".into()],
        };
        reg.install(good).unwrap();
        assert!(!reg.has_permission("ext-ok", "storage")); // disabled by default
        assert!(reg.set_enabled("ext-ok", true));
        assert!(reg.has_permission("ext-ok", "storage"));
    }
}
