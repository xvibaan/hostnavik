//! HostNavik Core: unified Rust networking (`rustls` HTTPS/TLS), DNS-pinned SSRF
//! policy, CookieJar + sealed profile storage (`chacha20poly1305`), encoding,
//! form handling, `HN-P24` secret redaction, tracker blocking, and agent
//! read/write lane policy gating. Zero Python/Node dependencies.

pub mod cookie;
pub mod dump;
pub mod encoding;
pub mod env;
pub mod fetch;
pub mod form;
pub mod page;
pub mod policy_lane;
pub mod redact;

pub(crate) mod net;

pub use net::error::{ErrorKind, NetError, NetResult};
pub use net::policy::Policy;
