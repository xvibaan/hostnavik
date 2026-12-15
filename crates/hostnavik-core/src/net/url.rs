//! URL parsing, original implementation (koi external url crate nahi).
//!
//! SSRF ke hisaab se khaas baatein:
//! - Sirf http/https. file:, gopher:, ftp:, data: sab BlockedScheme.
//! - Userinfo (`http://expected.com@evil/`) reject — browser me ye confusion
//!   aur credential leak dono ka raasta hai.
//! - `inet_aton` wale purane IP roop bhi samjhe jaate hain aur canonical IP
//!   me badal kar policy check hota hai: `2130706433`, `0x7f000001`,
//!   `0177.0.0.1`, `127.1` — ye sab 127.0.0.1 hi hain, DNS par nahi bheje jayenge.
//! - Numeric-jaisa lekin galat host (`999.1.1.1`) reject, DNS fallback nahi.
//! - Percent-encoded host, non-ASCII host (IDNA abhi nahi; xn-- punycode
//!   ASCII roop me chalega), control char / space reject.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use crate::net::error::{ErrorKind, NetError, NetResult};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Scheme {
    Http,
    Https,
}

impl Scheme {
    pub(crate) fn as_str(&self) -> &'static str {
        match self {
            Scheme::Http => "http",
            Scheme::Https => "https",
        }
    }
    pub(crate) fn default_port(&self) -> u16 {
        match self {
            Scheme::Http => 80,
            Scheme::Https => 443,
        }
    }
}

#[derive(Clone, PartialEq, Eq)]
pub(crate) enum Host {
    Name(String),
    Ip(IpAddr),
}

impl Host {
    /// Host header / SNI ke liye roop (IPv6 bracket ke saath sirf header me).
    pub(crate) fn display(&self) -> String {
        match self {
            Host::Name(n) => n.clone(),
            Host::Ip(IpAddr::V4(v4)) => v4.to_string(),
            Host::Ip(IpAddr::V6(v6)) => format!("[{v6}]"),
        }
    }
    /// SNI / cert verification ke naam (bracket bina).
    pub(crate) fn server_name(&self) -> String {
        match self {
            Host::Name(n) => n.clone(),
            Host::Ip(ip) => ip.to_string(),
        }
    }
}

#[derive(Clone, PartialEq, Eq)]
pub(crate) struct Url {
    pub(crate) scheme: Scheme,
    pub(crate) host: Host,
    pub(crate) port: u16,
    pub(crate) explicit_port: bool,
    pub(crate) path: String, // hamesha '/' se shuru
    pub(crate) query: Option<String>,
}

impl Url {
    pub(crate) fn parse(input: &str) -> NetResult<Url> {
        let s = input.trim();
        if s.is_empty() || s.chars().any(|c| c.is_control() || c == ' ') {
            return Err(invalid("URL khaali hai ya control/space char hai"));
        }
        let (scheme_raw, rest) = match s.split_once("://") {
            Some(pair) => pair,
            None => {
                // data:, javascript:, file:/path jaise roop bhi BlockedScheme
                // hi kahenge, sirf InvalidUrl nahi.
                if let Some((maybe_scheme, _)) = s.split_once(':') {
                    let valid_scheme_chars = !maybe_scheme.is_empty()
                        && maybe_scheme.chars().next().is_some_and(|c| c.is_ascii_alphabetic())
                        && maybe_scheme
                            .chars()
                            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '-' | '.'));
                    if valid_scheme_chars
                        && !matches!(maybe_scheme.to_ascii_lowercase().as_str(), "http" | "https")
                    {
                        return Err(NetError::new(
                            ErrorKind::BlockedScheme,
                            "scheme allowed nahi, sirf http/https (value chhapi nahi)".to_string(),
                        ));
                    }
                }
                return Err(invalid("scheme:// nahi mila"));
            }
        };
        let scheme = match scheme_raw.to_ascii_lowercase().as_str() {
            "http" => Scheme::Http,
            "https" => Scheme::Https,
            _ => {
                return Err(NetError::new(
                    ErrorKind::BlockedScheme,
                    "scheme allowed nahi, sirf http/https (value chhapi nahi)".to_string(),
                ))
            }
        };
        // Fragment kabhi server ko nahi jata.
        let rest = rest.split('#').next().unwrap_or("");
        let (authority, path_query) = match rest.find(['/', '?']) {
            Some(i) => (&rest[..i], &rest[i..]),
            None => (rest, ""),
        };
        if authority.is_empty() {
            return Err(invalid("host khaali hai"));
        }
        if authority.contains('@') {
            return Err(invalid("userinfo (user@host) allowed nahi"));
        }
        let (host, port, explicit_port) = parse_authority(authority, scheme)?;
        let (path, query) = if path_query.is_empty() {
            ("/".to_string(), None)
        } else if let Some(q) = path_query.strip_prefix('?') {
            ("/".to_string(), Some(q.to_string()))
        } else {
            match path_query.split_once('?') {
                Some((p, q)) => (normalize_path(p), Some(q.to_string())),
                None => (normalize_path(path_query), None),
            }
        };
        Ok(Url { scheme, host, port, explicit_port, path, query })
    }

    pub(crate) fn origin(&self) -> (Scheme, String, u16) {
        (self.scheme, self.host.server_name().to_ascii_lowercase(), self.port)
    }

    pub(crate) fn request_target(&self) -> String {
        match &self.query {
            Some(q) => format!("{}?{}", self.path, q),
            None => self.path.clone(),
        }
    }

    pub(crate) fn to_string_canonical(&self) -> String {
        let port_part = if self.explicit_port && self.port != self.scheme.default_port() {
            format!(":{}", self.port)
        } else {
            String::new()
        };
        format!(
            "{}://{}{}{}",
            self.scheme.as_str(),
            self.host.display(),
            port_part,
            self.request_target()
        )
    }

    /// Redirect `Location` ko current URL ke hisaab se resolve karo.
    /// Absolute, scheme-relative //host, absolute-path, relative-path,
    /// query-only — sab roop. Result phir se full policy check se guzrega.
    pub(crate) fn resolve_redirect(&self, location: &str) -> NetResult<Url> {
        // Fix6 Team2 HN-P13 EDGE (fix7 merge): WHATWG jaisa tab/CR/LF
        // hatao, kinare ka space/C0 trim — "java\tscript:" chhup na sake.
        let cleaned: String = location
            .chars()
            .filter(|c| !matches!(c, '\t' | '\r' | '\n'))
            .collect();
        let loc = cleaned.trim_matches(|c: char| c <= ' ');
        if loc.is_empty() {
            return Err(invalid("redirect Location khaali hai"));
        }
        // Scheme policy: pehle segment me ':' hai aur woh scheme ke
        // niyam par hai to ye scheme hai, relative path nahi. Sirf
        // http/https chalega; javascript:/data:/vbscript:/about:/file:/
        // blob:/anjaan sab BlockedScheme, same-origin path bankar fetch
        // nahi honge. '/' '?' '#' se pehle ':' na ho to hi relative
        // path hai (a/b:c, /x:y, ?a=b:c benign barkarar).
        {
            let first_seg_end = loc.find(['/', '?', '#']).unwrap_or(loc.len());
            if let Some(colon) = loc[..first_seg_end].find(':') {
                let maybe = &loc[..colon];
                let valid_scheme = !maybe.is_empty()
                    && maybe.chars().next().is_some_and(|c| c.is_ascii_alphabetic())
                    && maybe
                        .chars()
                        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '-' | '.'));
                if valid_scheme {
                    return match maybe.to_ascii_lowercase().as_str() {
                        // http/https absolute roop Url::parse jaanchega
                        // (http:foo jaisa adhoora roop wahi reject karega).
                        "http" | "https" => Url::parse(loc),
                        _ => Err(NetError::new(
                            ErrorKind::BlockedScheme,
                            "redirect scheme allowed nahi, sirf http/https (value chhapi nahi)"
                                .to_string(),
                        )),
                    };
                }
            }
        }
        if loc.contains("://") {
            return Url::parse(loc);
        }
        if let Some(rest) = loc.strip_prefix("//") {
            return Url::parse(&format!("{}://{}", self.scheme.as_str(), rest));
        }
        let loc = loc.split('#').next().unwrap_or("");
        let mut next = self.clone();
        if let Some(q) = loc.strip_prefix('?') {
            next.query = Some(q.to_string());
            return Ok(next);
        }
        let (p, q) = match loc.split_once('?') {
            Some((p, q)) => (p, Some(q.to_string())),
            None => (loc, None),
        };
        if p.starts_with('/') {
            next.path = normalize_path(p);
        } else if p.is_empty() {
            // sirf fragment tha; wahi page
        } else {
            let base_dir = match self.path.rfind('/') {
                Some(i) => &self.path[..=i],
                None => "/",
            };
            next.path = normalize_path(&format!("{base_dir}{p}"));
        }
        next.query = q;
        Ok(next)
    }
}

fn invalid(msg: &str) -> NetError {
    NetError::new(ErrorKind::InvalidUrl, msg.to_string())
}

fn parse_authority(authority: &str, scheme: Scheme) -> NetResult<(Host, u16, bool)> {
    let (host_raw, port_raw) = if let Some(rest) = authority.strip_prefix('[') {
        // IPv6 literal [::1] ya [::1]:8080
        let end = rest.find(']').ok_or_else(|| invalid("IPv6 bracket band nahi"))?;
        let inside = &rest[..end];
        let after = &rest[end + 1..];
        let port = if after.is_empty() {
            None
        } else if let Some(p) = after.strip_prefix(':') {
            Some(p)
        } else {
            return Err(invalid("IPv6 bracket ke baad galat char"));
        };
        let ip: Ipv6Addr = inside.parse().map_err(|_| invalid("galat IPv6 literal"))?;
        let (port, explicit) = parse_port(port, scheme)?;
        return Ok((Host::Ip(IpAddr::V6(ip)), port, explicit));
    } else {
        match authority.rsplit_once(':') {
            Some((h, p)) => {
                if h.contains(':') {
                    return Err(invalid("bina bracket ke IPv6 / galat authority"));
                }
                (h, Some(p))
            }
            None => (authority, None),
        }
    };
    let (port, explicit) = parse_port(port_raw, scheme)?;
    let host = parse_host(host_raw)?;
    Ok((host, port, explicit))
}

fn parse_port(raw: Option<&str>, scheme: Scheme) -> NetResult<(u16, bool)> {
    match raw {
        None => Ok((scheme.default_port(), false)),
        Some("") => Err(invalid("port khaali hai")),
        Some(p) => {
            if !p.chars().all(|c| c.is_ascii_digit()) {
                return Err(invalid("port numeric nahi hai"));
            }
            let n: u32 = p.parse().map_err(|_| invalid("port parse fail"))?;
            if n == 0 || n > 65535 {
                return Err(invalid("port range se bahar hai"));
            }
            Ok((n as u16, true))
        }
    }
}

fn parse_host(raw: &str) -> NetResult<Host> {
    if raw.is_empty() {
        return Err(invalid("host khaali hai"));
    }
    if !raw.is_ascii() {
        return Err(invalid("non-ASCII host: IDNA abhi supported nahi, xn-- roop use karo"));
    }
    if raw.contains('%') {
        return Err(invalid("percent-encoded host allowed nahi"));
    }
    let host = raw.trim_end_matches('.').to_ascii_lowercase();
    if host.is_empty() || host.starts_with('.') || host.contains("..") {
        return Err(invalid("host ka roop galat hai"));
    }
    // inet_aton roop pehchano: sirf digit/hex/dot wale host.
    if looks_numeric_host(&host) {
        let ip = parse_aton_ipv4(&host).ok_or_else(|| invalid("numeric host lekin galat IPv4 roop"))?;
        return Ok(Host::Ip(IpAddr::V4(ip)));
    }
    // Reg-name validation: label [a-z0-9-], hyphen kinare par nahi.
    for label in host.split('.') {
        if label.is_empty() || label.len() > 63 {
            return Err(invalid("host label galat hai"));
        }
        if label.starts_with('-') || label.ends_with('-') {
            return Err(invalid("host label hyphen se shuru/khatam nahi ho sakta"));
        }
        if !label.chars().all(|c| c.is_ascii_alphanumeric() || c == '-') {
            return Err(invalid("host me galat char hai"));
        }
    }
    if host.len() > 253 {
        return Err(invalid("host bahut lamba hai"));
    }
    Ok(Host::Name(host))
}

fn looks_numeric_host(host: &str) -> bool {
    // 127.0.0.1, 2130706433, 0x7f000001, 0177.0.0.1, 127.1 sab numeric hain.
    // "123abc.com" numeric nahi (letter+dot+label) — aakhri label alpha hai.
    let last = host.rsplit('.').next().unwrap_or(host);
    let last_numeric = parse_aton_part(last).is_some();
    if !last_numeric {
        return false;
    }
    host.split('.').all(|part| {
        !part.is_empty()
            && part
                .chars()
                .all(|c| c.is_ascii_hexdigit() || c == 'x' || c == 'X')
    })
}

fn parse_aton_part(part: &str) -> Option<u64> {
    if part.is_empty() {
        return None;
    }
    if let Some(hex) = part.strip_prefix("0x").or_else(|| part.strip_prefix("0X")) {
        if hex.is_empty() || !hex.chars().all(|c| c.is_ascii_hexdigit()) {
            return None;
        }
        u64::from_str_radix(hex, 16).ok()
    } else if part.len() > 1 && part.starts_with('0') {
        if !part.chars().all(|c| ('0'..='7').contains(&c)) {
            return None;
        }
        u64::from_str_radix(part, 8).ok()
    } else {
        if !part.chars().all(|c| c.is_ascii_digit()) {
            return None;
        }
        part.parse::<u64>().ok()
    }
}

/// inet_aton semantics: 1-4 hisse; aakhri hissa bache hue bytes bharta hai.
fn parse_aton_ipv4(host: &str) -> Option<Ipv4Addr> {
    let parts: Vec<&str> = host.split('.').collect();
    if parts.is_empty() || parts.len() > 4 {
        return None;
    }
    let mut vals: Vec<u64> = Vec::new();
    for p in &parts {
        vals.push(parse_aton_part(p)?);
    }
    let n = vals.len();
    for (i, v) in vals.iter().enumerate() {
        let limit = if i + 1 == n {
            1u64 << (8 * (5 - n)) // aakhri hissa: 1 part=32bit, 4 part=8bit
        } else {
            256
        };
        if *v >= limit {
            return None;
        }
    }
    let mut addr: u32 = 0;
    for (i, v) in vals.iter().enumerate() {
        if i + 1 == n {
            addr |= *v as u32;
        } else {
            addr |= (*v as u32) << (24 - 8 * i);
        }
    }
    Some(Ipv4Addr::from(addr))
}

/// Dot-segment normalization: /a/b/../c -> /a/c, /a/./b -> /a/b.
fn normalize_path(path: &str) -> String {
    if path.is_empty() {
        return "/".to_string();
    }
    let trailing_slash = path.ends_with('/') || path.ends_with("/.") || path.ends_with("/..");
    let mut out: Vec<&str> = Vec::new();
    for seg in path.split('/') {
        match seg {
            "" | "." => {}
            ".." => {
                out.pop();
            }
            s => out.push(s),
        }
    }
    let mut result = format!("/{}", out.join("/"));
    if trailing_slash && !result.ends_with('/') {
        result.push('/');
    }
    result
}

#[cfg(test)]
mod fix7_tests {
    use super::*;
    #[test]
    fn origin_me_scheme_aur_port_shamil_hai() {
        // Fix6 Team1 credential test se yahan aaya (net pub(crate) hai,
        // isliye origin jaanch crate ke andar hi rehti hai).
        let https = Url::parse("https://127.0.0.1/login").unwrap();
        let http = Url::parse("http://127.0.0.1/login").unwrap();
        let http_port = Url::parse("http://127.0.0.1:8080/login").unwrap();
        let http2 = Url::parse("http://127.0.0.1/other").unwrap();
        assert_ne!(https.origin(), http.origin());
        assert_ne!(http.origin(), http_port.origin());
        assert_eq!(http.origin(), http2.origin());
    }
    #[test]
    fn redirect_anjaan_scheme_reject_benign_barkarar() {
        // Fix6 Team2 HN-P13 EDGE redirect scheme jaanch.
        let b = Url::parse("http://127.0.0.1:8123/v/page").unwrap();
        for loc in ["javascript:alert(1)", "data:text/html,x", "vbscript:x",
                    "about:blank", "file:///etc/passwd", "blob:http://x/y",
                    "ftp://x/y", "mailto:a@b", "java\tscript:alert(1)",
                    "http:foo", "https:/path", "anjaan-scheme:x"] {
            assert!(b.resolve_redirect(loc).is_err(), "loc {loc:?} reject hona chahiye");
        }
        assert_eq!(b.resolve_redirect("/naya").unwrap().path, "/naya");
        assert_eq!(b.resolve_redirect("rel").unwrap().path, "/v/rel");
        assert_eq!(b.resolve_redirect("../up").unwrap().path, "/up");
        assert_eq!(b.resolve_redirect("?q=2").unwrap().query.as_deref(), Some("q=2"));
        assert_eq!(b.resolve_redirect("a/b:c").unwrap().path, "/v/a/b:c");
        assert_eq!(b.resolve_redirect("/x:y").unwrap().path, "/x:y");
        assert_eq!(b.resolve_redirect("?a=b:c").unwrap().query.as_deref(), Some("a=b:c"));
        assert_eq!(b.resolve_redirect("//example.com/x").unwrap().host,
                   Host::Name("example.com".to_string()));
        assert_eq!(b.resolve_redirect("https://example.com/x").unwrap().scheme, Scheme::Https);
    }
}

/// Debug bhi log raasta hai (fix8 na-echo niyam): hostname label,
/// path, query kabhi nahi — sirf origin pehchan.
impl std::fmt::Debug for Host {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Host::Name(name) => write!(f, "Host({})", crate::redact::safe_host_name(name)),
            Host::Ip(ip) => write!(f, "Host({ip})"),
        }
    }
}

impl std::fmt::Debug for Url {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Url {{ origin: {} }}", crate::redact::safe_url(self))
    }
}
