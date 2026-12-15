//! Error types. Har error ka `kind()` hai taaki upar wala layer bina string
//! match kiye decision le sake (retry / block / user ko dikhao).

use std::fmt;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ErrorKind {
    InvalidUrl,
    BlockedScheme,
    BlockedHost,
    BlockedIp,
    BlockedPort,
    Dns,
    Connect,
    Tls,
    Timeout,
    TooManyRedirects,
    RedirectLoop,
    DowngradeBlocked,
    /// Credential body wala request cross-origin redirect par body
    /// dobara bhejne se roka gaya (fix6 HN-P24 kinara, fix7 merge).
    CredentialRedirectBlocked,
    HeadersTooLarge,
    BodyTooLarge,
    BadResponse,
    UnsupportedEncoding,
    Io,
}

#[derive(Debug)]
pub struct NetError {
    pub kind: ErrorKind,
    pub message: String,
}

impl NetError {
    pub fn new(kind: ErrorKind, message: impl Into<String>) -> Self {
        Self { kind, message: message.into() }
    }
}

impl fmt::Display for NetError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{:?}: {}", self.kind, self.message)
    }
}

impl std::error::Error for NetError {}

impl From<std::io::Error> for NetError {
    fn from(e: std::io::Error) -> Self {
        let kind = match e.kind() {
            std::io::ErrorKind::TimedOut | std::io::ErrorKind::WouldBlock => ErrorKind::Timeout,
            _ => ErrorKind::Io,
        };
        Self::new(kind, e.to_string())
    }
}

pub type NetResult<T> = Result<T, NetError>;
