//! HostNavik Core: unified Rust networking (`rustls` HTTPS/TLS), DNS-pinned SSRF
//! policy, CookieJar + sealed profile storage (`chacha20poly1305`), encoding,
//! form handling, `HN-P24` secret redaction, tracker blocking, agent
//! read/write lane policy gating, fail-closed permission/download policy,
//! and pure-Rust auto-updater. Zero Python/Node dependencies.

pub mod browser_data;
pub mod cert_info;
pub mod cookie;
pub mod extensions;
pub mod dump;
pub mod encoding;
pub mod env;
pub mod fetch;
pub mod form;
pub mod page;
pub mod permissions;
pub mod policy_lane;
pub mod redact;
pub mod updater;
pub mod vault;

pub(crate) mod net;

pub use net::error::{ErrorKind, NetError, NetResult};
pub use net::policy::Policy;
pub use permissions::{DownloadPolicy, PermissionDecision, PermissionKind, PermissionPolicy};
