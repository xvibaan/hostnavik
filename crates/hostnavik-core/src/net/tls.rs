//! TLS layer: rustls (pure Rust, Chromium/OpenSSL nahi).
//!
//! - Certificate verification HAMESHA on hai. "Insecure skip verify" wala
//!   koi option is code me hai hi nahi — galti se on ho hi nahi sakta.
//! - Protocol versions strictly pinned to TLS 1.3 and TLS 1.2 only (no TLS 1.0/1.1).
//! - Roots: Mozilla root store (webpki-roots). Extra root sirf explicit
//!   config se jud sakta hai (enterprise CA / local test CA), default khaali.
//! - SNI + hostname verification asli hostname par hota hai, jabki TCP
//!   connection policy-validated IP par pinned hota hai (DNS rebinding band,
//!   cert check phir bhi sahi naam par).
//! - ALPN sirf http/1.1 (HTTP/2 abhi nahi; imaandari se ghoshit).

use std::net::TcpStream;
use std::sync::Arc;

use rustls::pki_types::{CertificateDer, ServerName};
use rustls::{ClientConfig, ClientConnection, RootCertStore, StreamOwned};

use crate::net::error::{ErrorKind, NetError, NetResult};

pub(crate) struct TlsConnector {
    config: Arc<ClientConfig>,
}

impl TlsConnector {
    /// `extra_roots_der`: extra CA certificates (DER). Default khaali bhejo.
    pub(crate) fn new(extra_roots_der: &[Vec<u8>]) -> NetResult<Self> {
        let mut roots = RootCertStore::empty();
        roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        for der in extra_roots_der {
            roots
                .add(CertificateDer::from(der.clone()))
                .map_err(|_| NetError::new(ErrorKind::Tls, "extra root CA galat hai (detail chhapa nahi)"))?;
        }
        // ring provider: halka, aarch64 par bhi chalta hai. Deprecated
        // warning sirf post-quantum na hone par hai; jaan-bujh kar chuna hai.
        #[allow(deprecated)]
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let mut config = ClientConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13, &rustls::version::TLS12])
            .map_err(|e| NetError::new(ErrorKind::Tls, e.to_string()))?
            .with_root_certificates(roots)
            .with_no_client_auth();
        config.alpn_protocols = vec![b"http/1.1".to_vec()];
        Ok(Self { config: Arc::new(config) })
    }

    /// Pinned-IP TCP socket ke upar TLS handshake karo.
    /// `server_name` asli hostname / IP literal hai (SNI + cert check ke liye).
    pub(crate) fn wrap(
        &self,
        socket: TcpStream,
        server_name: &str,
    ) -> NetResult<StreamOwned<ClientConnection, TcpStream>> {
        let name = ServerName::try_from(server_name.to_string())
            .map_err(|_| NetError::new(ErrorKind::Tls, "galat server name (value chhapi nahi)".to_string()))?;
        let conn = ClientConnection::new(self.config.clone(), name)
            .map_err(|e| NetError::new(ErrorKind::Tls, e.to_string()))?;
        let mut stream = StreamOwned::new(conn, socket);
        // Handshake abhi pura karo taaki cert error yahin pakda jaye,
        // request bhejne ke baad nahi. Socket timeouts pehle se lage hain.
        while stream.conn.is_handshaking() {
            match stream.conn.complete_io(&mut stream.sock) {
                Ok(_) => {}
                Err(e) => {
                    let kind = if e.kind() == std::io::ErrorKind::TimedOut
                        || e.kind() == std::io::ErrorKind::WouldBlock
                    {
                        ErrorKind::Timeout
                    } else {
                        ErrorKind::Tls
                    };
                    return Err(NetError::new(kind, format!("TLS handshake fail (kind: {:?}, detail chhapa nahi)", e.kind())));
                }
            }
        }
        Ok(stream)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_malformed_extra_root_ca_fail_closed() {
        let res = TlsConnector::new(&[vec![0xDE, 0xAD, 0xBE, 0xEF]]);
        assert!(res.is_err());
    }

    #[test]
    fn rejects_plain_tcp_server_on_tls_handshake() {
        use std::io::Write;
        use std::net::TcpListener;
        use std::time::Duration;

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        std::thread::spawn(move || {
            if let Ok((mut s, _)) = listener.accept() {
                let _ = s.write_all(b"HTTP/1.1 200 OK\r\n\r\nplain");
            }
        });

        let sock = TcpStream::connect(addr).unwrap();
        let _ = sock.set_read_timeout(Some(Duration::from_secs(2)));
        let _ = sock.set_write_timeout(Some(Duration::from_secs(2)));
        let tls = TlsConnector::new(&[]).unwrap();
        let res = tls.wrap(sock, "example.com");
        assert!(res.is_err(), "TLS handshake must fail closed against non-TLS peer");
    }
}
