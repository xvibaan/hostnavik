//! HostNavik HN-P42: Env timeout / localhost testing.
//!
//! Freeze shart (PARITY_FREEZE_45.md): "Env se timeout lage,
//! localhost sirf testing mode me khule".
//!
//! Niyam (original code, staging):
//! - `HOSTNAVIK_TIMEOUT_MS`: env se total/read/connect timeout.
//!   Na ho to default 15000ms. Galat value (number nahi, 50 se kam,
//!   120000 se zyada) = config error, fetch hota hi nahi (fail-closed).
//! - `HOSTNAVIK_TESTING_LOCALHOST`: sirf exact "1" par testing mode.
//!   Absent/"0" = band. Koi aur value = config error (fail-closed,
//!   galti se "yes"/"true" likhne par localhost nahi khulta).
//! - Testing mode me sirf loopback khulta hai (127.0.0.0/8, ::1,
//!   aur `localhost` naam). Private LAN/metadata/reserved phir bhi
//!   band — net parat ki policy kamzor nahi ki gayi.
//! - `localhost` naam DNS par nahi bheja jata: testing mode me use
//!   seedha 127.0.0.1 map kiya jata hai (DNS-rebinding raasta band,
//!   natija tay). Testing mode band ho to localhost naam parat ki
//!   hostname blocklist se hi rukta hai.
//! - Testing mode me loopback URL ka port allowlist me judta hai
//!   (dummy server ephemeral port par hota hai); public URL ka port
//!   niyam (sirf 80/443) nahi badalta.

use std::net::IpAddr;
use std::time::Duration;

use crate::net::url::{Host, Url};

pub const TIMEOUT_ENV: &str = "HOSTNAVIK_TIMEOUT_MS";
pub const TESTING_ENV: &str = "HOSTNAVIK_TESTING_LOCALHOST";
pub const DEFAULT_TIMEOUT_MS: u64 = 15_000;
pub const MIN_TIMEOUT_MS: u64 = 50;
pub const MAX_TIMEOUT_MS: u64 = 120_000;

/// Env timeout parse. None = default. Galat = Err (fetch band).
pub fn parse_timeout_env(raw: Option<&str>) -> Result<Duration, String> {
    let Some(raw) = raw else {
        return Ok(Duration::from_millis(DEFAULT_TIMEOUT_MS));
    };
    let raw = raw.trim();
    // Di gayi value error me echo nahi (fix6: galti se secret wahan
    // aa jaye to log me na jaye) — sirf env ka naam.
    let ms: u64 = raw
        .parse()
        .map_err(|_| format!("{TIMEOUT_ENV} number nahi hai"))?;
    if !(MIN_TIMEOUT_MS..=MAX_TIMEOUT_MS).contains(&ms) {
        return Err(format!(
            "{TIMEOUT_ENV} seema {MIN_TIMEOUT_MS}..={MAX_TIMEOUT_MS}ms se bahar hai (value chhapi nahi)"
        ));
    }
    Ok(Duration::from_millis(ms))
}

/// Testing mode parse. Sirf exact "1" = on. Galat value = Err.
pub fn parse_testing_env(raw: Option<&str>) -> Result<bool, String> {
    match raw {
        None => Ok(false),
        Some("0") => Ok(false),
        Some("1") => Ok(true),
        Some(_) => Err(format!(
            "{TESTING_ENV} samajh nahi aaya; sirf 1 (on) ya 0/absent (band) chalega"
        )),
    }
}

fn is_localhost_name(name: &str) -> bool {
    name.trim_end_matches('.').eq_ignore_ascii_case("localhost")
}

fn is_loopback_ip(ip: &IpAddr) -> bool {
    ip.is_loopback()
}

/// Ek URL ke liye fetch plan: asal fetch URL, loopback ijazat, extra port.
#[derive(Clone, PartialEq, Eq)]
pub struct FetchPlan {
    /// Jo URL asal me fetch hoga (localhost -> 127.0.0.1 sirf testing me).
    pub fetch_url: String,
    /// localhost naam ko 127.0.0.1 map kiya gaya?
    pub localhost_mapped: bool,
    /// Policy me allow_loopback on karna hai?
    pub allow_loopback: bool,
    /// Allowlist me judne wala port (sirf testing loopback URL par).
    pub extra_allowed_port: Option<u16>,
}

/// URL + testing mode se plan banao. URL galat ho to Err string.
pub fn plan_fetch(url_str: &str, testing_localhost: bool) -> Result<FetchPlan, String> {
    let url = Url::parse(url_str).map_err(|e| e.to_string())?;
    let loopback_target = match &url.host {
        Host::Name(name) => is_localhost_name(name),
        Host::Ip(ip) => is_loopback_ip(ip),
    };
    if testing_localhost && loopback_target {
        // localhost naam -> tay 127.0.0.1, DNS nahi. Baaki loopback IP
        // jaisa hai waisa (127.x / ::1), policy phir bhi check karegi.
        let (fetch_url, mapped) = match &url.host {
            Host::Name(_) => {
                let port_part = if url.explicit_port {
                    format!(":{}", url.port)
                } else {
                    String::new()
                };
                (
                    format!(
                        "{}://127.0.0.1{}{}",
                        url.scheme.as_str(),
                        port_part,
                        url.request_target()
                    ),
                    true,
                )
            }
            Host::Ip(_) => (url_str.trim().to_string(), false),
        };
        Ok(FetchPlan {
            fetch_url,
            localhost_mapped: mapped,
            allow_loopback: true,
            extra_allowed_port: Some(url.port),
        })
    } else {
        // Testing band, ya public/private target: koi chhoot nahi.
        // localhost/loopback/private sab net parat ki default policy
        // se rukenge; public 80/443 chalega.
        Ok(FetchPlan {
            fetch_url: url_str.trim().to_string(),
            localhost_mapped: false,
            allow_loopback: false,
            extra_allowed_port: None,
        })
    }
}

// ------------------------------------------------------- lib-level config
//
// Fix3 me env sirf `env-fetch` bin me wired tha; direct/combined-fetch
// raaste env ko jaante hi nahi the. Fix4: env padhna + plan lagana lib
// ka kaam hai (`FetchConfig`), bin sirf `FetchClient::from_env` bulata
// hai. Ek fetch raasta hai, isliye env har fetch par lagta hai.

use crate::fetch::ClientConfig;

/// Env se bani fetch config: timeout + testing-localhost mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FetchConfig {
    pub timeout: Duration,
    pub testing_localhost: bool,
}

impl FetchConfig {
    /// Asal process env se padho. Galat value = Err, fetch hota hi nahi
    /// (fail-closed, bin exit 2 deta hai).
    pub fn from_env() -> Result<Self, String> {
        Self::from_values(
            std::env::var(TIMEOUT_ENV).ok().as_deref(),
            std::env::var(TESTING_ENV).ok().as_deref(),
        )
    }

    /// Test ke liye injection: env chhue bina wahi parse niyam.
    pub fn from_values(timeout_raw: Option<&str>, testing_raw: Option<&str>) -> Result<Self, String> {
        Ok(Self {
            timeout: parse_timeout_env(timeout_raw)?,
            testing_localhost: parse_testing_env(testing_raw)?,
        })
    }

    /// Ek URL ke liye base config par env lagao: timeout teeno ghadiyon
    /// par (connect/read/total), loopback chhoot + extra port sirf
    /// testing mode ke loopback target par (plan_fetch ka niyam).
    /// Redirect hop par policy dobara check hoti hai; public URL se
    /// loopback redirect testing me bhi nahi khulta kyunki chhoot
    /// sirf pehle URL ke plan se aati hai.
    pub fn apply(&self, base: &ClientConfig, url_str: &str) -> Result<(ClientConfig, FetchPlan), String> {
        let plan = plan_fetch(url_str, self.testing_localhost)?;
        let mut config = base.clone();
        config.connect_timeout = self.timeout;
        config.read_timeout = self.timeout;
        config.total_timeout = self.timeout;
        if plan.allow_loopback {
            config.policy.allow_loopback = true;
        }
        if let Some(port) = plan.extra_allowed_port {
            if !config.policy.allowed_ports.contains(&port) {
                config.policy.allowed_ports.push(port);
            }
        }
        Ok((config, plan))
    }
}

/// Debug me fetch_url ka path/query kabhi nahi (fix8 na-echo niyam).
impl std::fmt::Debug for FetchPlan {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FetchPlan")
            .field("fetch_origin", &crate::redact::safe_url_str(&self.fetch_url))
            .field("localhost_mapped", &self.localhost_mapped)
            .field("allow_loopback", &self.allow_loopback)
            .field("extra_allowed_port", &self.extra_allowed_port)
            .finish()
    }
}
