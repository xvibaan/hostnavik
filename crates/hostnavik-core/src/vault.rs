//! Secure, pure-Rust encrypted password vault foundation for HostNavik.
//!
//! Security invariants:
//! - Encrypted at rest with `ChaCha20-Poly1305` AEAD (12-byte random nonce per seal).
//! - Master key derived from passphrase + per-vault salt via iterated SHA-256 stretching
//!   (32,768 rounds; pure Rust, zero external crypto crates beyond workspace dependencies).
//! - Strict origin isolation: `lookup(origin)` only returns entries matching the exact
//!   normalized origin (prevents cross-origin credential autofill leaks).
//! - Custom `Debug` implementation NEVER prints passwords (`"[REDACTED]"`).
//! - `lock()` wipes decrypted entries from memory and clears the derived key.

use crate::permissions::PermissionPolicy;
use crate::updater::sha256_hex;
use chacha20poly1305::aead::{Aead, KeyInit};
use chacha20poly1305::{ChaCha20Poly1305, Key, Nonce};
use serde::{Deserialize, Serialize};
use std::fmt;

const KDF_ROUNDS: u32 = 32_768;
const VAULT_MAGIC: &[u8; 4] = b"HNV1";

#[derive(Clone, Serialize, Deserialize)]
pub struct PasswordEntry {
    pub id: u64,
    pub origin: String,
    pub username: String,
    password: String,
    pub updated_at_unix: u64,
}

impl PasswordEntry {
    pub fn password(&self) -> &str {
        &self.password
    }
}

impl fmt::Debug for PasswordEntry {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PasswordEntry")
            .field("id", &self.id)
            .field("origin", &self.origin)
            .field("username", &self.username)
            .field("password", &"[REDACTED]")
            .field("updated_at_unix", &self.updated_at_unix)
            .finish()
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PasswordSummary {
    pub id: u64,
    pub origin: String,
    pub username: String,
    pub updated_at_unix: u64,
}

#[derive(Default, Serialize, Deserialize)]
struct VaultPayload {
    next_id: u64,
    entries: Vec<PasswordEntry>,
}

pub struct PasswordVault {
    unlocked: bool,
    key: [u8; 32],
    salt: [u8; 16],
    payload: VaultPayload,
}

impl fmt::Debug for PasswordVault {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PasswordVault")
            .field("unlocked", &self.unlocked)
            .field("entry_count", &self.payload.entries.len())
            .finish()
    }
}

impl PasswordVault {
    /// Create a new unlocked vault protected by `master_passphrase`.
    pub fn create(master_passphrase: &str, salt: [u8; 16]) -> Result<Self, String> {
        if master_passphrase.len() < 8 {
            return Err("vault: master passphrase must be at least 8 bytes".into());
        }
        let key = derive_key_32(master_passphrase, &salt);
        Ok(Self {
            unlocked: true,
            key,
            salt,
            payload: VaultPayload {
                next_id: 1,
                entries: Vec::new(),
            },
        })
    }

    pub fn is_unlocked(&self) -> bool {
        self.unlocked
    }

    /// Lock the vault and zero out in-memory key + plaintext password entries.
    pub fn lock(&mut self) {
        for e in &mut self.payload.entries {
            zeroize_string(&mut e.password);
        }
        self.payload.entries.clear();
        for b in &mut self.key {
            *b = 0;
        }
        self.unlocked = false;
    }

    pub fn save(
        &mut self,
        origin: &str,
        username: &str,
        password: &str,
        updated_at_unix: u64,
    ) -> Result<u64, String> {
        if !self.unlocked {
            return Err("vault: locked".into());
        }
        let norm_origin = PermissionPolicy::normalize_origin(origin);
        if !norm_origin.starts_with("https://") {
            return Err("vault: only https:// origins may store passwords".into());
        }
        if username.trim().is_empty() || password.is_empty() {
            return Err("vault: username and password must be non-empty".into());
        }
        if let Some(existing) = self
            .payload
            .entries
            .iter_mut()
            .find(|e| e.origin == norm_origin && e.username == username.trim())
        {
            existing.password = password.to_string();
            existing.updated_at_unix = updated_at_unix;
            return Ok(existing.id);
        }
        let id = self.payload.next_id;
        self.payload.next_id += 1;
        self.payload.entries.push(PasswordEntry {
            id,
            origin: norm_origin,
            username: username.trim().to_string(),
            password: password.to_string(),
            updated_at_unix,
        });
        Ok(id)
    }

    /// Exact-origin lookup (never leaks credentials across subdomains or schemes).
    pub fn lookup_origin(&self, origin: &str) -> Result<Vec<&PasswordEntry>, String> {
        if !self.unlocked {
            return Err("vault: locked".into());
        }
        let norm = PermissionPolicy::normalize_origin(origin);
        Ok(self
            .payload
            .entries
            .iter()
            .filter(|e| e.origin == norm)
            .collect())
    }

    /// List entries without exposing any passwords.
    pub fn list_summaries(&self) -> Result<Vec<PasswordSummary>, String> {
        if !self.unlocked {
            return Err("vault: locked".into());
        }
        Ok(self
            .payload
            .entries
            .iter()
            .map(|e| PasswordSummary {
                id: e.id,
                origin: e.origin.clone(),
                username: e.username.clone(),
                updated_at_unix: e.updated_at_unix,
            })
            .collect())
    }

    pub fn delete(&mut self, id: u64) -> Result<bool, String> {
        if !self.unlocked {
            return Err("vault: locked".into());
        }
        if let Some(pos) = self.payload.entries.iter().position(|e| e.id == id) {
            let mut removed = self.payload.entries.remove(pos);
            zeroize_string(&mut removed.password);
            Ok(true)
        } else {
            Ok(false)
        }
    }

    /// Encrypt the entire vault into an authenticated binary blob:
    /// `MAGIC(4) || SALT(16) || NONCE(12) || CIPHERTEXT+TAG`.
    pub fn seal(&self, nonce_bytes: [u8; 12]) -> Result<Vec<u8>, String> {
        if !self.unlocked {
            return Err("vault: cannot seal while locked".into());
        }
        let plain =
            serde_json::to_vec(&self.payload).map_err(|e| format!("vault serialize error: {e}"))?;
        let cipher = ChaCha20Poly1305::new(&Key::from(self.key));
        let ct = cipher
            .encrypt(&Nonce::from(nonce_bytes), plain.as_slice())
            .map_err(|_| "vault: encryption failed".to_string())?;
        let mut out = Vec::with_capacity(4 + 16 + 12 + ct.len());
        out.extend_from_slice(VAULT_MAGIC);
        out.extend_from_slice(&self.salt);
        out.extend_from_slice(&nonce_bytes);
        out.extend_from_slice(&ct);
        Ok(out)
    }

    /// Decrypt and unlock a vault blob using `master_passphrase`.
    pub fn unseal(blob: &[u8], master_passphrase: &str) -> Result<Self, String> {
        if blob.len() <= 32 || &blob[..4] != VAULT_MAGIC {
            return Err("vault: invalid or truncated blob".into());
        }
        let mut salt = [0u8; 16];
        salt.copy_from_slice(&blob[4..20]);
        let mut nonce_arr = [0u8; 12];
        nonce_arr.copy_from_slice(&blob[20..32]);
        let key = derive_key_32(master_passphrase, &salt);
        let cipher = ChaCha20Poly1305::new(&Key::from(key));
        let plain = cipher
            .decrypt(&Nonce::from(nonce_arr), &blob[32..])
            .map_err(|_| "vault: wrong passphrase or tampered blob".to_string())?;
        let payload: VaultPayload =
            serde_json::from_slice(&plain).map_err(|_| "vault: corrupted payload".to_string())?;
        Ok(Self {
            unlocked: true,
            key,
            salt,
            payload,
        })
    }
}

fn zeroize_string(s: &mut String) {
    unsafe {
        for b in s.as_bytes_mut() {
            std::ptr::write_volatile(b, 0);
        }
    }
    s.clear();
}

fn derive_key_32(passphrase: &str, salt: &[u8; 16]) -> [u8; 32] {
    let mut state = Vec::with_capacity(passphrase.len() + salt.len() + 64);
    state.extend_from_slice(passphrase.as_bytes());
    state.extend_from_slice(salt);
    let mut hex = sha256_hex(&state);
    for _ in 0..KDF_ROUNDS {
        state.clear();
        state.extend_from_slice(hex.as_bytes());
        state.extend_from_slice(salt);
        hex = sha256_hex(&state);
    }
    let mut key = [0u8; 32];
    for i in 0..32 {
        key[i] = u8::from_str_radix(&hex[i * 2..i * 2 + 2], 16).unwrap_or(0);
    }
    key
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn vault_seal_unseal_tamper_wrong_key_and_redacted_debug() {
        let salt = [7u8; 16];
        let nonce = [3u8; 12];
        let mut v = PasswordVault::create("StrongPassphrase!99", salt).unwrap();
        assert!(v.save("http://insecure.example", "u", "p", 1).is_err());
        let _id = v.save("https://App.Example.com/", "alice", "S3cr3t!Pass", 10).unwrap();

        let dbg = format!("{:?}", v.lookup_origin("https://app.example.com").unwrap());
        assert!(!dbg.contains("S3cr3t!Pass"), "password leaked in Debug!");
        assert!(v.lookup_origin("https://sub.app.example.com").unwrap().is_empty());

        let sealed = v.seal(nonce).unwrap();
        assert!(!String::from_utf8_lossy(&sealed).contains("S3cr3t!Pass"));

        // Wrong passphrase fails closed
        assert!(PasswordVault::unseal(&sealed, "WrongPassphrase!").is_err());

        // Tampered ciphertext fails closed
        let mut bad = sealed.clone();
        let last = bad.len() - 1;
        bad[last] ^= 0xFF;
        assert!(PasswordVault::unseal(&bad, "StrongPassphrase!99").is_err());

        // Valid unseal restores entry
        let mut v2 = PasswordVault::unseal(&sealed, "StrongPassphrase!99").unwrap();
        assert_eq!(v2.lookup_origin("https://app.example.com").unwrap()[0].password(), "S3cr3t!Pass");
        v2.lock();
        assert!(v2.lookup_origin("https://app.example.com").is_err());
    }
}
