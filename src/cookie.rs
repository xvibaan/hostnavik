//! HostNavik ek CookieJar (fix4 Team4, 2026-12-13 IST).
//!
//! Fix3 me do jar type the: `session::CookieJar` (direct fetch, SameSite
//! enum, Expires, default-path, per-domain cap, cross-site header) aur
//! `wiring::CookieJar` (sealed profile persistence, origin record,
//! C3 tossing / C4-C6 delete pehchan, import guard). Ye module dono ka
//! ek hi type hai — koi niyam phenka nahi gaya, takraav par sakht wala
//! niyam jeeta hai:
//! - Secure cookie http origin se set refuse (default sakht, loopback
//!   bhi); sirf saaf-label test opt-in par loopback chhoot.
//! - `__Host-`/`__Secure-` prefix case-insensitive, secure-context se juda.
//! - Cookie tossing (C3): subdomain Domain=parent se parent ki host-only
//!   cookie overwrite nahi kar sakta. Delete (C4/C5/C6): host-only+path+
//!   normalized origin pehchan; Secure cookie http delete se nahi marti
//!   (session wala sakht raasta: saaf error, chup retain nahi).
//! - Domain poison: public-suffix (dono list ka union), IP Domain attr,
//!   dusra/sibling/lookalike domain refuse.
//! - SameSite enum + cross-site/top-level-GET header niyam (session),
//!   Expires + Max-Age (Max-Age jeet-ta hai), default-path directory.
//! - Cap: per-domain 50 (session) + total 3000 (wiring persistence;
//!   session ka total 300 isse supersede hai — per-domain cap barkarar
//!   hai, isliye ek domain jar nahi bhar sakta; REPORT me likha hai).
//! - Sealed profile (ChaCha20-Poly1305, 11-field, import par poora
//!   guard dobara, tmp O_EXCL/O_NOFOLLOW 0600 atomic) isi jar par hai:
//!   fetch wala jar hi save/load hota hai, dusra type nahi.
//! - Cookie value Debug/log me kabhi nahi.
//!
//! Seema: public-suffix list subset hai (poori PSL nahi), purani
//! 10-field profile fail-closed refuse hai (migration nahi).

use std::collections::BTreeMap;
use std::fs;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{ChaCha20Poly1305, Key, Nonce};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WiringError(pub String);
impl std::fmt::Display for WiringError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.0)
    }
}
impl std::error::Error for WiringError {}
fn err<T>(msg: impl Into<String>) -> Result<T, WiringError> {
    Err(WiringError(msg.into()))
}
pub type WResult<T> = Result<T, WiringError>;

// ------------------------------------------------------------------ types

pub const MAX_COOKIE_BYTES: usize = 4096;
pub const MAX_PER_DOMAIN: usize = 50;
pub const MAX_TOTAL: usize = 3000;
pub const MAX_COOKIES: usize = MAX_TOTAL;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum SameSite {
    Strict,
    Lax,
    None,
}

impl SameSite {
    pub fn as_str(&self) -> &'static str {
        match self {
            SameSite::Strict => "Strict",
            SameSite::Lax => "Lax",
            SameSite::None => "None",
        }
    }
    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "Strict" => Some(SameSite::Strict),
            "Lax" => Some(SameSite::Lax),
            "None" => Some(SameSite::None),
            _ => None,
        }
    }
}

#[derive(Clone)]
pub struct Cookie {
    pub name: String,
    pub value: String,
    pub domain: String, // lowercase, bina leading dot
    pub host_only: bool,
    pub path: String,
    pub secure: bool,
    pub http_only: bool,
    pub same_site: SameSite,
    pub expires_at: u64, // unix secs; 0 = session cookie
    pub origin_host: String,
    /// Set karne wala origin https tha ya nahi — import guard isi se
    /// Secure-cookie-plant (http se set) pakadta hai.
    pub origin_https: bool,
    pub created_seq: u64,
}

impl std::fmt::Debug for Cookie {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Value kabhi Debug me nahi — session token leak ka raasta band.
        write!(
            f,
            "Cookie {{ name: <redacted>, domain: {}, path: <redacted>, secure: {}, http_only: {}, value: <redacted> }}",
            crate::redact::safe_host_name(&self.domain),
            self.secure,
            self.http_only
        )
    }
}

/// Chhoti public-suffix list (poori PSL nahi — seema report me hai).
/// Session + wiring dono list ka union. In par Domain cookie poison hai.
const PUBLIC_SUFFIXES: &[&str] = &[
    "com", "net", "org", "io", "in", "co.in", "org.in", "net.in", "ac.in",
    "gov.in", "github.io", "gitlab.io", "appspot.com", "herokuapp.com",
    "netlify.app", "vercel.app", "co.uk", "org.uk", "com.au", "co.jp",
    "com.br", "firebaseapp.com", "azurewebsites.net", "s3.amazonaws.com",
];

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CookieError {
    Malformed,
    TooLarge,
    BadName,
    DomainMismatch, // dusra domain / sibling / lookalike
    PublicSuffix,   // Domain=co.in jaisa poison
    IpDomainAttr,   // IP host/domain par Domain attribute
    PrefixViolation, // __Host- / __Secure- niyam toota
    SameSiteNoneInsecure,
    SecureFromInsecureOrigin, // http origin se Secure set (plant hamla)
    SecureOverwrite, // http/bina-Secure set purani Secure badle/mitaye
    HostOnlyTossing, // subdomain Domain=parent se host-only overwrite (C3)
    CapExceeded,
}

impl CookieError {
    /// Purane wiring string code — saboot/report me wahi pehchan.
    pub fn code(&self) -> &'static str {
        match self {
            CookieError::Malformed => "cookie_malformed",
            CookieError::TooLarge => "cookie_too_large",
            CookieError::BadName => "cookie_name_invalid",
            CookieError::DomainMismatch => "cookie_domain_not_origin_or_parent",
            CookieError::PublicSuffix => "cookie_domain_public_suffix_or_tld",
            CookieError::IpDomainAttr => "cookie_domain_on_ip",
            CookieError::PrefixViolation => "cookie_prefix_violation",
            CookieError::SameSiteNoneInsecure => "samesite_none_needs_secure",
            CookieError::SecureFromInsecureOrigin => "secure_cookie_from_http",
            CookieError::SecureOverwrite => "secure_cookie_overwrite_poison",
            CookieError::HostOnlyTossing => "host_only_cookie_tossing_reject",
            CookieError::CapExceeded => "cookie_total_cap",
        }
    }
}

impl std::fmt::Display for CookieError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.code())
    }
}
impl std::error::Error for CookieError {}

pub fn now_secs() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

fn is_ip(host: &str) -> bool {
    host.parse::<std::net::IpAddr>().is_ok()
}

/// Loopback host pehchan (sirf test-chhoot ke liye): `localhost`,
/// `*.localhost`, 127.0.0.0/8, `::1`. Koi aur IP/host loopback nahi.
pub fn is_loopback_host(host: &str) -> bool {
    let h = host.trim().trim_matches(['[', ']']).trim_end_matches('.').to_ascii_lowercase();
    if h == "localhost" || h.ends_with(".localhost") {
        return true;
    }
    match h.parse::<std::net::IpAddr>() {
        Ok(ip) => ip.is_loopback(),
        Err(_) => false,
    }
}

/// Origin Secure cookie set/send ke layak hai? https hamesha; http sirf
/// saaf-label test opt-in + loopback par (default sakht).
fn secure_context(host: &str, https: bool, allow_loopback_secure_test_only: bool) -> bool {
    https || (allow_loopback_secure_test_only && is_loopback_host(host))
}

fn valid_name(name: &str) -> bool {
    !name.is_empty()
        && name.bytes().all(|b| b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b))
}

/// host == domain ya host domain ka subdomain hai (dot seema ke saath).
fn domain_match(host: &str, domain: &str) -> bool {
    host == domain
        || (host.len() > domain.len()
            && host.ends_with(domain)
            && host.as_bytes()[host.len() - domain.len() - 1] == b'.')
}

fn path_match(req_path: &str, cookie_path: &str) -> bool {
    if req_path == cookie_path {
        return true;
    }
    if req_path.starts_with(cookie_path) {
        return cookie_path.ends_with('/')
            || req_path.as_bytes().get(cookie_path.len()) == Some(&b'/');
    }
    false
}

/// Registrable domain (eTLD+1 andaaz) chhoti PUBLIC_SUFFIXES list par.
/// Host khud public suffix ho to None. IP/single-label = wahi host.
pub fn registrable_domain(host: &str) -> Option<String> {
    let host = host.trim().trim_matches(['[', ']']).trim_end_matches('.').to_ascii_lowercase();
    if host.is_empty() {
        return None;
    }
    if is_ip(&host) || !host.contains('.') {
        return Some(host);
    }
    let suffix = PUBLIC_SUFFIXES
        .iter()
        .filter(|s| host == **s || domain_match(&host, s))
        .max_by_key(|s| s.len());
    match suffix {
        Some(s) => {
            if host == *s {
                return None;
            }
            let left = &host[..host.len() - s.len() - 1];
            let label = left.rsplit('.').next().unwrap_or(left);
            if label.is_empty() {
                None
            } else {
                Some(format!("{label}.{s}"))
            }
        }
        None => {
            let labels: Vec<&str> = host.split('.').filter(|l| !l.is_empty()).collect();
            if labels.len() < 2 {
                Some(host)
            } else {
                Some(format!("{}.{}", labels[labels.len() - 2], labels[labels.len() - 1]))
            }
        }
    }
}

/// Same-site pehchan: subdomain same-site, dusra registrable domain
/// cross-site. Pehchan na bane to sirf exact host barabar (fail-closed).
pub fn same_site(a: &str, b: &str) -> bool {
    let na = a.trim().trim_matches(['[', ']']).trim_end_matches('.').to_ascii_lowercase();
    let nb = b.trim().trim_matches(['[', ']']).trim_end_matches('.').to_ascii_lowercase();
    if na == nb {
        return !na.is_empty();
    }
    match (registrable_domain(&na), registrable_domain(&nb)) {
        (Some(x), Some(y)) => x == y,
        _ => false,
    }
}

/// IMF-fixdate ("Wed, 21 Oct 2015 07:28:00 GMT") -> unix secs.
/// Galat date = None (cookie session banegi, crash kabhi nahi).
/// Fix5: saal seema (0..=9999, IMF-fixdate 4-digit) + har kadam
/// checked arithmetic — ajnabee server ka huge-year Expires
/// (9999999999999999) pehle multiply-overflow panic karta tha
/// (debug) / wrap karta tha (release). Ab None = session cookie,
/// fail-closed aur panic-free dono. Din-mahina asal calendar se
/// jaancha jata hai (31 Feb jaisi date session banegi, aage nahi
/// ghisegi); samay seema 23:59:60 (leap second) tak.
fn parse_http_date(s: &str) -> Option<i64> {
    let mut parts = s.split_whitespace();
    let _weekday = parts.next()?;
    let day: i64 = parts.next()?.parse().ok()?;
    let month: i64 = match parts.next()? {
        "Jan" => 1, "Feb" => 2, "Mar" => 3, "Apr" => 4, "May" => 5,
        "Jun" => 6, "Jul" => 7, "Aug" => 8, "Sep" => 9, "Oct" => 10,
        "Nov" => 11, "Dec" => 12,
        _ => return None,
    };
    let year: i64 = parts.next()?.parse().ok()?;
    if !(0..=9999).contains(&year) {
        return None;
    }
    let leap = (year % 4 == 0 && year % 100 != 0) || year % 400 == 0;
    let days_in_month = match month {
        2 if leap => 29,
        2 => 28,
        4 | 6 | 9 | 11 => 30,
        _ => 31,
    };
    if !(1..=days_in_month).contains(&day) {
        return None;
    }
    let mut hms = parts.next()?.split(':');
    let hour: i64 = hms.next()?.parse().ok()?;
    let minute: i64 = hms.next()?.parse().ok()?;
    let second: i64 = hms.next()?.parse().ok()?;
    if hms.next().is_some()
        || !(0..=23).contains(&hour)
        || !(0..=59).contains(&minute)
        || !(0..=60).contains(&second)
    {
        return None;
    }
    // Howard Hinnant days-from-civil, har kadam checked: seema ke
    // andar bhi overflow aaye to None, panic/wrap kabhi nahi.
    let y = if month <= 2 { year.checked_sub(1)? } else { year };
    let era = if y >= 0 { y } else { y.checked_sub(399)? } / 400;
    let yoe = y.checked_sub(era.checked_mul(400)?)?;
    let mp = (month + 9) % 12;
    let doy = (153_i64.checked_mul(mp)?.checked_add(2)?) / 5 + day - 1;
    let doe = yoe
        .checked_mul(365)?
        .checked_add(yoe / 4)?
        .checked_sub(yoe / 100)?
        .checked_add(doy)?;
    let days = era
        .checked_mul(146097)?
        .checked_add(doe)?
        .checked_sub(719468)?;
    days.checked_mul(86400)?
        .checked_add(hour.checked_mul(3600)?)?
        .checked_add(minute.checked_mul(60)?)?
        .checked_add(second)
}

// ------------------------------------------------------------------ parse

/// Delete nirdesh ki poori pehchan (C4/C5/C6): jar host-only + path +
/// normalized origin jaanch karke hi marega.
struct DeleteDirective {
    name: String,
    domain: String,
    host_only: bool,
    path: String,
    origin_host: String,
}

enum ParsedSetCookie {
    Set(Cookie),
    Delete(DeleteDirective),
}

/// Ek Set-Cookie header parse + poison guard. Ok(None) = delete nirdesh.
/// Default-path "/" mana gaya hai; asal request path ke liye jar ka
/// `receive` use karo (fetch raasta wahi karta hai).
pub fn parse_set_cookie(
    header: &str,
    origin_host: &str,
    origin_https: bool,
    now: u64,
) -> Result<Option<Cookie>, CookieError> {
    parse_set_cookie_with_options(header, origin_host, origin_https, now, false)
}

/// `allow_loopback_secure_test_only` = TEST-ONLY chhoot. Production me
/// kabhi true nahi.
pub fn parse_set_cookie_with_options(
    header: &str,
    origin_host: &str,
    origin_https: bool,
    now: u64,
    allow_loopback_secure_test_only: bool,
) -> Result<Option<Cookie>, CookieError> {
    match parse_set_cookie_full(
        header, origin_host, "/", origin_https, now, allow_loopback_secure_test_only,
    )? {
        ParsedSetCookie::Set(cookie) => Ok(Some(cookie)),
        ParsedSetCookie::Delete(_) => Ok(None),
    }
}

fn parse_set_cookie_full(
    header: &str,
    origin_host: &str,
    req_path: &str,
    origin_https: bool,
    now: u64,
    allow_loopback_secure_test_only: bool,
) -> Result<ParsedSetCookie, CookieError> {
    if header.len() > MAX_COOKIE_BYTES {
        return Err(CookieError::TooLarge);
    }
    if header.bytes().any(|b| b == b'\r' || b == b'\n' || (b < 0x20 && b != b'\t')) {
        return Err(CookieError::Malformed);
    }
    let origin = origin_host.trim().trim_matches(['[', ']']).trim_end_matches('.').to_ascii_lowercase();
    if origin.is_empty() {
        return Err(CookieError::Malformed);
    }
    let mut segments = header.split(';');
    let first = segments.next().ok_or(CookieError::Malformed)?.trim();
    let (name, value) = first.split_once('=').ok_or(CookieError::Malformed)?;
    let name = name.trim().to_string();
    let value = value.trim().trim_matches('"').to_string();
    if !valid_name(&name) {
        return Err(CookieError::BadName);
    }
    // Session wala sakht value niyam: space/control/semicolon band
    // (profile tab-separator bhi isi se surakshit hai).
    if value.bytes().any(|b| b <= 0x20 || b == 0x7f || b == b';') {
        return Err(CookieError::Malformed);
    }
    let mut attrs: BTreeMap<String, String> = BTreeMap::new();
    for seg in segments {
        let seg = seg.trim();
        if seg.is_empty() {
            continue;
        }
        match seg.split_once('=') {
            Some((k, v)) => {
                attrs.insert(k.trim().to_ascii_lowercase(), v.trim().to_string());
            }
            None => {
                attrs.insert(seg.to_ascii_lowercase(), String::new());
            }
        }
    }
    let secure = attrs.contains_key("secure");
    let http_only = attrs.contains_key("httponly");
    let same_site = match attrs.get("samesite").map(|v| v.to_ascii_lowercase()).as_deref() {
        Some("strict") => SameSite::Strict,
        Some("none") => SameSite::None,
        _ => SameSite::Lax, // RFC 6265bis default
    };
    if same_site == SameSite::None && !secure {
        return Err(CookieError::SameSiteNoneInsecure);
    }
    // Domain niyam (dono jar ka union).
    let domain_attr = attrs.get("domain").map(|raw| {
        raw.trim_start_matches('.').trim_end_matches('.').to_ascii_lowercase()
    });
    let (domain, host_only) = match &domain_attr {
        None => (origin.clone(), true),
        Some(d) => {
            if d.is_empty() || d.contains(['/', ':', ' ']) {
                return Err(CookieError::Malformed);
            }
            if is_ip(&origin) || is_ip(d) {
                return Err(CookieError::IpDomainAttr);
            }
            if PUBLIC_SUFFIXES.contains(&d.as_str()) || !d.contains('.') {
                return Err(CookieError::PublicSuffix);
            }
            if !domain_match(&origin, d) {
                return Err(CookieError::DomainMismatch);
            }
            (d.clone(), false)
        }
    };
    // Path niyam: '/' se shuru na ho to request path ka directory hissa.
    // Fix5: tab/control/space wala Path attribute ignore (default-path)
    // — pehle aisi cookie store hokar sealed profile ko brick kar
    // deti thi (tab separator toot-ta tha, load refuse). Attribute
    // ignore karna RFC ka raasta hai; cookie reject karna overblock.
    let path = match attrs.get("path") {
        Some(p)
            if p.starts_with('/')
                && !p.bytes().any(|b| b <= 0x20 || b == 0x7f || b == b';') =>
        {
            p.clone()
        }
        _ => {
            let dir = req_path.rsplit_once('/').map(|(d, _)| d).unwrap_or("");
            if dir.is_empty() { "/".to_string() } else { dir.to_string() }
        }
    };
    // Prefix + Secure-origin niyam, case-insensitive, secure-context se
    // juda. Delete nirdesh par bhi yahi: http se Secure naam mitana bhi
    // plant/overwrite parivar ka hamla hai.
    let secure_ctx = secure_context(&origin, origin_https, allow_loopback_secure_test_only);
    let lname = name.to_ascii_lowercase();
    if lname.starts_with("__secure-") && !(secure && secure_ctx) {
        return Err(CookieError::PrefixViolation);
    }
    if lname.starts_with("__host-")
        && !(secure && secure_ctx && domain_attr.is_none() && path == "/")
    {
        return Err(CookieError::PrefixViolation);
    }
    if secure && !secure_ctx {
        return Err(CookieError::SecureFromInsecureOrigin);
    }
    // Expiry: sahi Max-Age jeet-ta hai Expires par. Dono delete bana
    // sakte hain. Fix5: Max-Age parse fail (galat akshar ya i64
    // overflow) ho to attribute ignore karke Expires par giro
    // (RFC 6265bis) — pehle galat Max-Age Expires ko kha jata tha:
    // `Max-Age=abc; Expires=<past>` delete ki jagah session cookie
    // store karke purani sid overwrite kar deta tha. Expires bhi na
    // ho / galat ho to session cookie (browser vyavhaar; malformed
    // attribute par delete karna benign logout + delete-tossing
    // raasta hota). now u64 kinare par bhi wrap nahi: tulna u64 me.
    let mut expires_at: u64 = 0;
    let mut delete = false;
    let max_age = attrs.get("max-age").and_then(|ma| ma.parse::<i64>().ok());
    if let Some(secs) = max_age {
        if secs <= 0 {
            delete = true;
        } else {
            expires_at = now.saturating_add(secs as u64);
        }
    } else if let Some(exp) = attrs.get("expires") {
        if let Some(t) = parse_http_date(exp) {
            if t <= 0 || (t as u64) <= now {
                delete = true;
            } else {
                expires_at = t as u64;
            }
        }
    }
    if delete {
        return Ok(ParsedSetCookie::Delete(DeleteDirective {
            name,
            domain,
            host_only,
            path,
            origin_host: origin,
        }));
    }
    Ok(ParsedSetCookie::Set(Cookie {
        name,
        value,
        domain,
        host_only,
        path,
        secure,
        http_only,
        same_site,
        expires_at,
        origin_host: origin,
        origin_https,
        created_seq: 0, // jar receive par assign karta hai
    }))
}

// -------------------------------------------------------------------- jar

/// Ek CookieJar. Fix5: saare field private — pehle `jar.cookies.push`
/// se `__Host-`/Secure/SameSite=None plant cookie seedha guard bypass
/// karke `header_for` se bhej di jati thi aur `save_profile` use seal
/// karke profile brick kar deta tha. Ab jar me cookie ghusane ke sirf
/// do guarded raaste hain: `receive` (Set-Cookie guard) aur
/// `load_profile` (import guard dobara). Ginati `len()`, pehchan
/// `agent_id()` se; value wala slice bahar nahi diya jata (HttpOnly
/// bhavishya ke JS bridge par bhi leak na ho).
#[derive(Default, Clone)]
pub struct CookieJar {
    agent_id: String,
    cookies: Vec<Cookie>,
    seq: u64,
    /// TEST-ONLY chhoot: http loopback/localhost se Secure set+send.
    /// Default `false` (sakht); production me kabhi on nahi karna.
    allow_loopback_secure_test_only: bool,
}

impl std::fmt::Debug for CookieJar {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "CookieJar {{ count: {} }}", self.cookies.len())
    }
}

/// `receive` ka natija — bool takraav khatam, matlab saaf hai.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReceiveOutcome {
    Stored,
    Deleted,
    Noop, // delete nirdesh kisi cookie par laga hi nahi
}

impl CookieJar {
    pub fn new(agent_id: &str) -> Self {
        Self {
            agent_id: agent_id.to_string(),
            cookies: Vec::new(),
            seq: 0,
            allow_loopback_secure_test_only: false,
        }
    }

    pub fn agent_id(&self) -> &str {
        &self.agent_id
    }

    pub fn len(&self) -> usize {
        self.cookies.len()
    }

    pub fn is_empty(&self) -> bool {
        self.cookies.is_empty()
    }

    /// TEST-ONLY: http loopback/localhost ko Secure cookie ke liye
    /// bharosemand mano. Naam me label hai taaki galti se na chale.
    pub fn set_allow_loopback_secure_cookies_test_only(&mut self, allow: bool) {
        self.allow_loopback_secure_test_only = allow;
    }

    pub fn allow_loopback_secure_cookies_test_only(&self) -> bool {
        self.allow_loopback_secure_test_only
    }

    /// Ek `Set-Cookie` header jar me lagao. `req_path` asal request ka
    /// path hai (default-path niyam ke liye). Natija ReceiveOutcome hai:
    /// session jar delete par false aur wiring jar true deta tha —
    /// bool ka matlab takrata tha, isliye enum (Stored/Deleted/Noop).
    /// Err = poison refuse (jar untouched).
    pub fn receive(
        &mut self,
        header: &str,
        origin_host: &str,
        req_path: &str,
        origin_https: bool,
        now: u64,
    ) -> Result<ReceiveOutcome, CookieError> {
        let parsed = parse_set_cookie_full(
            header,
            origin_host,
            req_path,
            origin_https,
            now,
            self.allow_loopback_secure_test_only,
        )?;
        let secure_ctx = secure_context(
            origin_host,
            origin_https,
            self.allow_loopback_secure_test_only,
        );
        match parsed {
            ParsedSetCookie::Delete(del) => {
                // Secure cookie http delete se nahi maregi — session
                // wala sakht raasta: saaf error (wiring chup retain
                // karta tha; error zyada imaandaar hai, suraksha wahi).
                let would_delete = |c: &Cookie| {
                    c.name == del.name
                        && c.path == del.path
                        && c.domain == del.domain
                        && (c.host_only == del.host_only || del.origin_host == c.domain)
                };
                if self.cookies.iter().any(|c| would_delete(c) && c.secure) && !secure_ctx {
                    return Err(CookieError::SecureOverwrite);
                }
                let before = self.cookies.len();
                self.cookies.retain(|c| !would_delete(c));
                Ok(if self.cookies.len() != before {
                    ReceiveOutcome::Deleted
                } else {
                    ReceiveOutcome::Noop
                })
            }
            ParsedSetCookie::Set(mut cookie) => {
                // Har purani same-pehchan cookie jaanchi jayegi, sirf
                // pehli nahi (import se host-only+domain dono aa sakte hain).
                for old in self.cookies.iter().filter(|c| {
                    c.name == cookie.name && c.domain == cookie.domain && c.path == cookie.path
                }) {
                    // Cookie tossing (C3): host-only cookie ko subdomain
                    // Domain=parent set se chauda/overwrite band. Khud
                    // wahi host Domain=khud set kare to benign — allowed.
                    if old.host_only
                        && !cookie.host_only
                        && cookie.origin_host != cookie.domain
                    {
                        return Err(CookieError::HostOnlyTossing);
                    }
                    if old.secure && !(cookie.secure && secure_ctx) {
                        return Err(CookieError::SecureOverwrite);
                    }
                }
                let existing = self.cookies.iter().any(|c| {
                    c.name == cookie.name && c.domain == cookie.domain && c.path == cookie.path
                });
                if !existing {
                    // Cap par refuse, chup evict nahi.
                    let per_domain =
                        self.cookies.iter().filter(|c| c.domain == cookie.domain).count();
                    if per_domain >= MAX_PER_DOMAIN || self.cookies.len() >= MAX_TOTAL {
                        return Err(CookieError::CapExceeded);
                    }
                }
                self.cookies.retain(|c| {
                    !(c.name == cookie.name && c.domain == cookie.domain && c.path == cookie.path)
                });
                self.seq = self.seq.saturating_add(1);
                cookie.created_seq = self.seq;
                self.cookies.push(cookie);
                Ok(ReceiveOutcome::Stored)
            }
        }
    }

    /// Request ke liye `Cookie` header value. `cross_site` par SameSite
    /// niyam, `top_level_get` Lax chhoot ke liye. Expired yahin saaf.
    /// Khali ho to None. Kram: lamba path pehle, phir purana pehle.
    pub fn header_for(
        &mut self,
        host: &str,
        path: &str,
        https: bool,
        cross_site: bool,
        top_level_get: bool,
        now: u64,
    ) -> Option<String> {
        let host = host.trim().trim_matches(['[', ']']).trim_end_matches('.').to_ascii_lowercase();
        let secure_ctx =
            secure_context(&host, https, self.allow_loopback_secure_test_only);
        self.cookies.retain(|c| c.expires_at == 0 || c.expires_at > now);
        let mut send: Vec<&Cookie> = self
            .cookies
            .iter()
            .filter(|c| {
                // Defense-in-depth (fix5): field private hone ke baad
                // bhi bhejne se pehle import guard dobara — koi bhi
                // bhavishya ka raasta poison ghusa de to header me
                // nahi jayegi. Receive/load wali benign cookie ye
                // jaanch pass karti hai (test saboot).
                if validate_imported_cookie(c, self.allow_loopback_secure_test_only).is_err() {
                    return false;
                }
                let domain_ok = if c.host_only {
                    host == c.domain
                } else {
                    domain_match(&host, &c.domain)
                };
                if !domain_ok || !path_match(path, &c.path) {
                    return false;
                }
                if c.secure && !secure_ctx {
                    return false;
                }
                if cross_site {
                    match c.same_site {
                        SameSite::Strict => return false,
                        SameSite::Lax => return top_level_get,
                        SameSite::None => {}
                    }
                }
                true
            })
            .collect();
        send.sort_by(|a, b| {
            b.path.len().cmp(&a.path.len()).then(a.created_seq.cmp(&b.created_seq))
        });
        if send.is_empty() {
            None
        } else {
            Some(
                send.iter()
                    .map(|c| format!("{}={}", c.name, c.value))
                    .collect::<Vec<_>>()
                    .join("; "),
            )
        }
    }
}

// ------------------------------------------------------------ sealed profile

const MAGIC: &[u8] = b"HNVKTEAM5\x01";

fn jar_to_plaintext(jar: &CookieJar) -> Vec<u8> {
    // Tab-separated, value me tab/newline parse par hi band hai.
    let mut s = String::new();
    for c in &jar.cookies {
        // 11 field: aakhri origin_https hai (import guard ke liye).
        // Purani 10-field profile load par fail-closed refuse hogi.
        s.push_str(&format!(
            "{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\n",
            c.name, c.value, c.domain, c.host_only as u8, c.path,
            c.secure as u8, c.http_only as u8, c.same_site.as_str(), c.expires_at,
            c.origin_host, c.origin_https as u8
        ));
    }
    s.into_bytes()
}

/// Import par poora guard dobara (team5-verifier P5 fix): sealed
/// profile key-holder ke haath ki bani ho sakti hai, isliye har cookie
/// wahi niyam dobara pass kare jo set ke samay lagte hain — prefix
/// (case-insensitive), Secure origin, SameSite=None bina Secure,
/// host-only/domain/path/shape. Ek bhi fail = poori profile refuse
/// (aadha load kabhi nahi).
fn validate_imported_cookie(
    c: &Cookie,
    allow_loopback_secure_test_only: bool,
) -> WResult<()> {
    let refuse = |why: &str| -> WResult<()> {
        err(format!("profile_cookie_poison_refuse:{why}"))
    };
    if !valid_name(&c.name) {
        return refuse("name");
    }
    if c.name.len() + c.value.len() + c.domain.len() + c.path.len() > MAX_COOKIE_BYTES {
        return refuse("too_large");
    }
    // Receive wala hi sakht value niyam (fix5): space bhi band —
    // pehle import `sid=a b` load hokar header me chala jata tha,
    // jabki receive space reject karta tha (guard dheela tha).
    if c.value.bytes().any(|b| b <= 0x20 || b == 0x7f || b == b';') {
        return refuse("value");
    }
    // Domain/origin set ke samay normalize hote hain; import me
    // non-normalized (uppercase, leading/trailing dot, khaali) matlab
    // haath-bana snapshot — suffix/relation jaanch bypass rokne ko refuse.
    for h in [&c.domain, &c.origin_host] {
        if h.is_empty()
            || *h != h.to_ascii_lowercase()
            || h.starts_with('.')
            || h.ends_with('.')
            || h.contains(['/', ':', ' ', '\t'])
        {
            return refuse("host_shape");
        }
    }
    if PUBLIC_SUFFIXES.contains(&c.domain.as_str()) {
        return refuse("public_suffix");
    }
    let domain_ok = c.domain == c.origin_host
        || c.origin_host.ends_with(&format!(".{}", c.domain));
    if !domain_ok {
        return refuse("domain_not_origin_or_parent");
    }
    if c.host_only {
        // Host-only cookie ka domain origin khud hona chahiye; parent
        // domain ke saath host_only=1 haath-bana tossing hai.
        if c.domain != c.origin_host {
            return refuse("host_only_domain_mismatch");
        }
    } else {
        // Domain cookie: asal Domain attribute wala aakar — dot wala,
        // IP nahi, origin IP nahi (set wala niyam).
        if !c.domain.contains('.') || is_ip(&c.domain) || is_ip(&c.origin_host) {
            return refuse("domain_cookie_shape");
        }
    }
    if !c.path.starts_with('/')
        || c.path.bytes().any(|b| b <= 0x20 || b == 0x7f || b == b';')
    {
        return refuse("path_shape");
    }
    if c.same_site == SameSite::None && !c.secure {
        return refuse("samesite_none_needs_secure");
    }
    // Secure cookie http origin se set hui ho to plant hai — import
    // par bhi refuse (loopback sirf test-opt-in par chhoot).
    let secure_ctx = secure_context(
        &c.origin_host,
        c.origin_https,
        allow_loopback_secure_test_only,
    );
    if c.secure && !secure_ctx {
        return refuse("secure_from_http");
    }
    // Prefix, case-insensitive — set wala hi niyam.
    let lname = c.name.to_ascii_lowercase();
    if lname.starts_with("__secure-") && !(c.secure && secure_ctx) {
        return refuse("prefix_secure_needs_secure");
    }
    if lname.starts_with("__host-")
        && !(c.secure
            && secure_ctx
            && c.host_only
            && c.domain == c.origin_host
            && c.path == "/")
    {
        return refuse("prefix_host_needs_secure_path_root_no_domain");
    }
    Ok(())
}

fn jar_from_plaintext(
    agent_id: &str,
    data: &[u8],
    now: u64,
    allow_loopback_secure_test_only: bool,
) -> WResult<CookieJar> {
    let text = std::str::from_utf8(data).map_err(|_| WiringError("profile_not_utf8".into()))?;
    let mut jar = CookieJar::new(agent_id);
    jar.allow_loopback_secure_test_only = allow_loopback_secure_test_only;
    for line in text.lines() {
        if line.is_empty() {
            continue;
        }
        let f: Vec<&str> = line.split('\t').collect();
        if f.len() != 11 {
            return err("profile_line_shape");
        }
        // Bool field sirf "0"/"1" — aur kuch haath-bana snapshot hai.
        let bit = |s: &str| -> WResult<bool> {
            match s {
                "0" => Ok(false),
                "1" => Ok(true),
                _ => err("profile_bool_shape"),
            }
        };
        let cookie = Cookie {
            name: f[0].into(),
            value: f[1].into(),
            domain: f[2].into(),
            host_only: bit(f[3])?,
            path: f[4].into(),
            secure: bit(f[5])?,
            http_only: bit(f[6])?,
            same_site: SameSite::parse(f[7]).ok_or_else(|| {
                WiringError("profile_cookie_poison_refuse:samesite_value".into())
            })?,
            expires_at: f[8].parse().map_err(|_| WiringError("profile_expiry".into()))?,
            origin_host: f[9].into(),
            origin_https: bit(f[10])?,
            created_seq: 0, // load kram se neeche assign hota hai
        };
        validate_imported_cookie(&cookie, allow_loopback_secure_test_only)?;
        if jar.cookies.len() >= MAX_COOKIES {
            return err("profile_cookie_total_cap");
        }
        // Ek pehchan (name+domain+path) do baar = haath-bana snapshot;
        // session jar ka per-domain cap import par bhi lagega.
        if jar.cookies.iter().any(|c| {
            c.name == cookie.name && c.domain == cookie.domain && c.path == cookie.path
        }) {
            return err("profile_cookie_poison_refuse:duplicate_identity");
        }
        if jar.cookies.iter().filter(|c| c.domain == cookie.domain).count()
            >= MAX_PER_DOMAIN
        {
            return err("profile_cookie_poison_refuse:per_domain_cap");
        }
        if cookie.expires_at == 0 || cookie.expires_at > now {
            jar.seq = jar.seq.saturating_add(1);
            let mut cookie = cookie;
            cookie.created_seq = jar.seq;
            jar.cookies.push(cookie);
        }
    }
    Ok(jar)
}

fn random_bytes<const N: usize>() -> WResult<[u8; N]> {
    let mut buf = [0u8; N];
    let mut f = fs::File::open("/dev/urandom")
        .map_err(|e| WiringError(format!("urandom:{e}")))?;
    f.read_exact(&mut buf).map_err(|e| WiringError(format!("urandom:{e}")))?;
    Ok(buf)
}

fn random_nonce() -> WResult<[u8; 12]> {
    random_bytes::<12>()
}

/// O_NOFOLLOW ka man platform ke hisaab se; libc dependency bina.
#[cfg(unix)]
fn o_nofollow_flag() -> i32 {
    #[cfg(any(target_os = "linux", target_os = "android"))]
    {
        0o400000 // 131072
    }
    #[cfg(any(target_os = "macos", target_os = "ios", target_os = "freebsd"))]
    {
        0x0100
    }
    #[cfg(not(any(
        target_os = "linux",
        target_os = "android",
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd"
    )))]
    {
        0 // O_EXCL (create_new) phir bhi symlink par fail karega
    }
}

/// Profile sealed save: unpredictable tmp naam + O_EXCL/O_NOFOLLOW se
/// nayi 0600 file + fsync + atomic rename (P3: pehle se rakha
/// `profile.tmp` symlink victim ko truncate nahi karega, final profile
/// symlink nahi banega). Key caller deta hai, yahan store kabhi nahi.
/// AAD = agent_id (dusre agent ka snapshot transplant refuse).
pub fn save_profile(path: &Path, agent_id: &str, key32: &[u8], jar: &CookieJar) -> WResult<()> {
    if key32.len() != 32 {
        return err("key_must_be_32_bytes");
    }
    if jar.agent_id != agent_id {
        return err("agent_id_mismatch");
    }
    // Fix5: seal se pehle har cookie import guard se jaancho — jo
    // profile load par refuse hogi, wo save par hi ruk jaye (brick
    // profile bane hi nahi). Jar ke apne test-opt-in flag se jaanch,
    // taaki loopback-secure test profile save ho sake (load par
    // default sakht refuse barkarar hai).
    for c in &jar.cookies {
        validate_imported_cookie(c, jar.allow_loopback_secure_test_only)?;
    }
    let cipher = ChaCha20Poly1305::new(&Key::try_from(key32).map_err(|_| WiringError("key_size".into()))?);
    let nonce_bytes = random_nonce()?;
    let sealed = cipher
        .encrypt(
            &Nonce::try_from(&nonce_bytes[..]).map_err(|_| WiringError("nonce_size".into()))?,
            Payload { msg: &jar_to_plaintext(jar), aad: agent_id.as_bytes() },
        )
        .map_err(|_| WiringError("aead_seal_fail".into()))?;
    let mut blob = Vec::new();
    blob.extend_from_slice(MAGIC);
    blob.extend_from_slice(&nonce_bytes);
    blob.extend_from_slice(&sealed);
    let parent: PathBuf = match path.parent() {
        Some(p) if !p.as_os_str().is_empty() => p.to_path_buf(),
        _ => PathBuf::from("."),
    };
    fs::create_dir_all(&parent).map_err(|e| WiringError(format!("mkdir:{e}")))?;
    let file_name = path
        .file_name()
        .ok_or_else(|| WiringError("profile_path_no_file_name".into()))?
        .to_string_lossy()
        .into_owned();
    // Unpredictable tmp naam usi directory me (atomic rename ke liye
    // same filesystem) + create_new = O_CREAT|O_EXCL: pehle se maujood
    // file/symlink par open fail, truncate kabhi nahi (P3). Takraav par
    // naya random naam lekar dobara koshish.
    let mut tmp: Option<PathBuf> = None;
    let mut tmp_file: Option<fs::File> = None;
    let mut last_err = String::new();
    for _ in 0..16 {
        let suffix: String = random_bytes::<16>()?
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        let candidate = parent.join(format!(".{file_name}.tmp-{suffix}"));
        let mut opts = fs::OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600).custom_flags(o_nofollow_flag());
        }
        match opts.open(&candidate) {
            Ok(f) => {
                tmp = Some(candidate);
                tmp_file = Some(f);
                break;
            }
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                last_err = e.to_string();
                continue;
            }
            Err(e) => return err(format!("tmp_open:{e}")),
        }
    }
    let tmp = tmp.ok_or_else(|| WiringError(format!("tmp_open_exhausted:{last_err}")))?;
    let write_result = (|| -> WResult<()> {
        let mut f = tmp_file.take().expect("tmp file khuli hai");
        // Mode handle par hi pakka karo (umask jo bhi ho); rename ke
        // baad path par chmod nahi — wo symlink follow kar sakta tha.
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            f.set_permissions(fs::Permissions::from_mode(0o600))
                .map_err(|e| WiringError(format!("tmp_chmod:{e}")))?;
        }
        f.write_all(&blob).map_err(|e| WiringError(format!("tmp_write:{e}")))?;
        f.sync_all().map_err(|e| WiringError(format!("tmp_fsync:{e}")))?;
        Ok(())
    })();
    if let Err(e) = write_result {
        let _ = fs::remove_file(&tmp);
        return Err(e);
    }
    // Rename destination symlink ko follow nahi karta, use badal deta
    // hai: final profile hamesha hamari regular 0600 file hogi.
    if let Err(e) = fs::rename(&tmp, path) {
        let _ = fs::remove_file(&tmp);
        return err(format!("rename:{e}"));
    }
    // Directory fsync: rename crash ke baad bhi tika rahe (best-effort).
    #[cfg(unix)]
    if let Ok(dir) = fs::File::open(&parent) {
        let _ = dir.sync_all();
    }
    Ok(())
}

/// Default sakht load: import guard me loopback chhoot nahi.
pub fn load_profile(path: &Path, agent_id: &str, key32: &[u8], now: u64) -> WResult<CookieJar> {
    load_profile_with_options(path, agent_id, key32, now, false)
}

/// `allow_loopback_secure_test_only` = TEST-ONLY: http loopback se set
/// hui Secure cookie profile se load allow. Production me kabhi true nahi.
pub fn load_profile_with_options(
    path: &Path,
    agent_id: &str,
    key32: &[u8],
    now: u64,
    allow_loopback_secure_test_only: bool,
) -> WResult<CookieJar> {
    if key32.len() != 32 {
        return err("key_must_be_32_bytes");
    }
    let blob = fs::read(path).map_err(|e| WiringError(format!("profile_read:{e}")))?;
    if blob.len() < MAGIC.len() + 12 + 16 || !blob.starts_with(MAGIC) {
        return err("profile_shape_refuse");
    }
    let nonce = &blob[MAGIC.len()..MAGIC.len() + 12];
    let sealed = &blob[MAGIC.len() + 12..];
    let cipher = ChaCha20Poly1305::new(&Key::try_from(key32).map_err(|_| WiringError("key_size".into()))?);
    let plain = cipher
        .decrypt(&Nonce::try_from(nonce).map_err(|_| WiringError("nonce_size".into()))?, Payload { msg: sealed, aad: agent_id.as_bytes() })
        .map_err(|_| WiringError("aead_open_refuse_wrong_key_or_tamper_or_agent".into()))?;
    jar_from_plaintext(agent_id, &plain, now, allow_loopback_secure_test_only)
}
