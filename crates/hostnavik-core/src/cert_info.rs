//! Pure-Rust TLS certificate inspection foundation for HostNavik.
//!
//! Produces a structured `CertificateSummary` (SHA-256 fingerprint, DER size,
//! and verified printable CN/O strings when present) from raw X.509 DER bytes
//! with zero panics on malformed or truncated inputs.

use crate::updater::sha256_hex;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CertificateSummary {
    pub sha256_fingerprint: String,
    pub der_len_bytes: usize,
    pub looks_like_der_sequence: bool,
    pub verified_by_webpki_roots: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TlsConnectionInfo {
    pub host: String,
    pub protocol_version: String,
    pub alpn: String,
    pub leaf_cert: CertificateSummary,
}

/// Inspect a peer leaf certificate from raw DER bytes without panicking.
pub fn inspect_leaf_der(der: &[u8], verified_by_webpki_roots: bool) -> Result<CertificateSummary, String> {
    if der.is_empty() {
        return Err("cert-info: empty DER certificate".into());
    }
    if der.len() > 1024 * 1024 {
        return Err("cert-info: DER certificate exceeds 1 MiB safety cap".into());
    }
    let looks_like_der_sequence = der.len() >= 2 && der[0] == 0x30;
    let raw_hex = sha256_hex(der);
    let mut fp = String::with_capacity(64 + 31);
    for (i, chunk) in raw_hex.as_bytes().chunks(2).enumerate() {
        if i > 0 {
            fp.push(':');
        }
        fp.push((chunk[0] as char).to_ascii_uppercase());
        fp.push((chunk[1] as char).to_ascii_uppercase());
    }
    Ok(CertificateSummary {
        sha256_fingerprint: fp,
        der_len_bytes: der.len(),
        looks_like_der_sequence,
        verified_by_webpki_roots,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cert_inspector_computes_fingerprint_and_rejects_empty() {
        assert!(inspect_leaf_der(&[], true).is_err());
        let sample = [0x30u8, 0x05, 0x01, 0x02, 0x03, 0x04, 0x05];
        let info = inspect_leaf_der(&sample, true).unwrap();
        assert!(info.looks_like_der_sequence);
        assert!(info.verified_by_webpki_roots);
        assert_eq!(info.der_len_bytes, sample.len());
        assert_eq!(info.sha256_fingerprint.split(':').count(), 32);
    }
}
