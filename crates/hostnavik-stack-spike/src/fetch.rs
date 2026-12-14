//! HTTP fetch mode (original code, MIT; see CREDITS.md / NOTICES.md).
//!
//! Std-library only: no new dependency, so NOTICES.md needs no change.
//! HTTP only — HTTPS would need a TLS stack (a heavy new dependency),
//! so `https://` is refused with a clear error, never silently
//! downgraded to plain HTTP.
//!
//! SSRF policy (fail closed):
//! - Only the `http` scheme; `file:`, `gopher:`, `https:` etc. refused.
//! - Userinfo (`http://user@host/`) refused.
//! - The host is resolved first and *every* resolved address must pass
//!   policy before any connection; the socket then connects to the
//!   validated address itself (IP pinning), so a DNS answer cannot be
//!   swapped between the check and the connect (rebinding).
//! - Default: only globally routable unicast addresses are allowed.
//!   Loopback, private, link-local (incl. cloud metadata
//!   169.254.169.254), CGNAT, documentation, benchmarking, multicast,
//!   reserved and unspecified addresses are blocked.
//! - `allow_local` (CLI `--allow-local`) additionally allows *loopback
//!   only* — private LAN and metadata addresses stay blocked even then.
//! - Every redirect hop re-runs the full scheme + address check.
//! - Caps: redirects (default 5), body bytes (default 4 MiB), header
//!   bytes/count, connect timeout and total deadline.

use std::fmt;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, TcpStream, ToSocketAddrs};
use std::time::{Duration, Instant};

/// Fetch limits and policy. `Default` is the safe configuration.
#[derive(Debug, Clone)]
pub struct FetchOptions {
    /// Allow loopback targets (localhost probes). Private/metadata
    /// addresses are blocked regardless of this flag.
    pub allow_local: bool,
    pub max_redirects: usize,
    pub max_body_bytes: usize,
    pub connect_timeout: Duration,
    pub total_timeout: Duration,
}

impl Default for FetchOptions {
    fn default() -> Self {
        FetchOptions {
            allow_local: false,
            max_redirects: 5,
            max_body_bytes: 4 * 1024 * 1024,
            connect_timeout: Duration::from_secs(5),
            total_timeout: Duration::from_secs(15),
        }
    }
}

/// One successfully fetched page (final hop after redirects).
#[derive(Debug, Clone)]
pub struct FetchedPage {
    pub final_url: String,
    pub status: u16,
    pub content_type: Option<String>,
    pub body: String,
    pub body_bytes: usize,
    pub redirects: usize,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FetchError {
    InvalidUrl(String),
    UnsupportedScheme(String),
    /// Address policy refused this target (SSRF guard).
    BlockedAddress(String),
    Dns(String),
    Connect(String),
    Timeout,
    TooManyRedirects(usize),
    BodyTooLarge(usize),
    HttpStatus(u16),
    Protocol(String),
}

impl fmt::Display for FetchError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            FetchError::InvalidUrl(m) => write!(f, "invalid URL: {m}"),
            FetchError::UnsupportedScheme(m) => write!(f, "unsupported scheme: {m}"),
            FetchError::BlockedAddress(m) => write!(f, "blocked address (SSRF guard): {m}"),
            FetchError::Dns(m) => write!(f, "DNS resolution failed: {m}"),
            FetchError::Connect(m) => write!(f, "connect failed: {m}"),
            FetchError::Timeout => write!(f, "fetch timed out"),
            FetchError::TooManyRedirects(n) => write!(f, "too many redirects (cap {n})"),
            FetchError::BodyTooLarge(n) => write!(f, "response body exceeds cap ({n} bytes)"),
            FetchError::HttpStatus(s) => write!(f, "HTTP status {s}"),
            FetchError::Protocol(m) => write!(f, "HTTP protocol error: {m}"),
        }
    }
}

impl std::error::Error for FetchError {}

type FetchResult<T> = Result<T, FetchError>;

// ------------------------------------------------------------- URL parse

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HttpUrl {
    /// Host as written for the `Host:` header (brackets kept for IPv6,
    /// port appended when non-default).
    pub host_header: String,
    /// Host for resolution (brackets stripped).
    pub host: String,
    pub port: u16,
    /// Path plus optional `?query`; always starts with `/`.
    pub path_query: String,
}

impl HttpUrl {
    pub fn to_string_url(&self) -> String {
        format!("http://{}{}", self.host_header, self.path_query)
    }
}

/// Parse an `http://` URL. Any other scheme is refused, including
/// `https:` (no TLS stack in this crate — stated, not faked).
pub fn parse_http_url(raw: &str) -> FetchResult<HttpUrl> {
    if raw.is_empty() || raw.chars().any(|c| c.is_control() || c == ' ') {
        return Err(FetchError::InvalidUrl("empty or contains space/control".into()));
    }
    let (scheme, rest) = raw
        .split_once("://")
        .ok_or_else(|| FetchError::InvalidUrl("expected scheme://host/path".into()))?;
    if !scheme.eq_ignore_ascii_case("http") {
        let hint = if scheme.eq_ignore_ascii_case("https") {
            " (HTTP only: no TLS stack in this crate, no silent downgrade)"
        } else {
            " (only http is fetched)"
        };
        return Err(FetchError::UnsupportedScheme(format!("{scheme}:{hint}")));
    }
    // Fragment is client-side only; never sent.
    let rest = rest.split('#').next().unwrap_or("");
    let (authority, path_query) = match rest.find(|c| c == '/' || c == '?') {
        Some(i) => {
            let (a, p) = rest.split_at(i);
            if p.starts_with('?') {
                (a, format!("/{p}"))
            } else {
                (a, p.to_string())
            }
        }
        None => (rest, "/".to_string()),
    };
    if authority.is_empty() {
        return Err(FetchError::InvalidUrl("missing host".into()));
    }
    if authority.contains('@') {
        return Err(FetchError::InvalidUrl("userinfo in URL is refused".into()));
    }
    let (host, port, bracketed) = if let Some(stripped) = authority.strip_prefix('[') {
        let (inside, after) = stripped
            .split_once(']')
            .ok_or_else(|| FetchError::InvalidUrl("unterminated IPv6 literal".into()))?;
        let port = match after {
            "" => 80,
            _ => after
                .strip_prefix(':')
                .ok_or_else(|| FetchError::InvalidUrl("junk after IPv6 literal".into()))
                .and_then(parse_port)?,
        };
        // Must really be an IPv6 literal, not a bracketed hostname.
        inside
            .parse::<Ipv6Addr>()
            .map_err(|_| FetchError::InvalidUrl(format!("bad IPv6 literal [{inside}]")))?;
        (inside.to_string(), port, true)
    } else {
        match authority.rsplit_once(':') {
            Some((h, p)) if !p.is_empty() && p.chars().all(|c| c.is_ascii_digit()) => {
                (h.to_string(), parse_port(p)?, false)
            }
            Some(_) => return Err(FetchError::InvalidUrl(format!("bad authority {authority}"))),
            None => (authority.to_string(), 80, false),
        }
    };
    if host.is_empty() {
        return Err(FetchError::InvalidUrl("missing host".into()));
    }
    if !bracketed
        && !host
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '.' | '_'))
    {
        return Err(FetchError::InvalidUrl(format!("bad host characters in {host}")));
    }
    let host_header = if port == 80 {
        if bracketed { format!("[{host}]") } else { host.clone() }
    } else if bracketed {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    };
    Ok(HttpUrl { host_header, host, port, path_query })
}

fn parse_port(p: &str) -> FetchResult<u16> {
    let n: u32 = p
        .parse()
        .map_err(|_| FetchError::InvalidUrl(format!("bad port {p}")))?;
    if n == 0 || n > 65535 {
        return Err(FetchError::InvalidUrl(format!("port out of range {p}")));
    }
    Ok(n as u16)
}

/// Resolve a redirect `Location` against the current URL (RFC 3986
/// shapes: absolute, scheme-relative, absolute-path, query-only,
/// relative path with dot-segment removal).
fn resolve_redirect(base: &HttpUrl, location: &str) -> FetchResult<HttpUrl> {
    let loc = location.trim();
    if loc.is_empty() {
        return Err(FetchError::Protocol("empty Location header".into()));
    }
    if loc.contains("://") {
        // Absolute: full parse re-checks the scheme.
        return parse_http_url(loc);
    }
    if let Some(rest) = loc.strip_prefix("//") {
        return parse_http_url(&format!("http://{rest}"));
    }
    let mut next = base.clone();
    if let Some(q) = loc.strip_prefix('?') {
        let path = base.path_query.split('?').next().unwrap_or("/");
        next.path_query = format!("{path}?{q}");
    } else if loc.starts_with('/') {
        next.path_query = remove_dot_segments(loc);
    } else if loc.starts_with('#') {
        // Same-document redirect: counts against the redirect cap.
    } else {
        let base_path = base.path_query.split('?').next().unwrap_or("/");
        let dir = match base_path.rfind('/') {
            Some(i) => &base_path[..=i],
            None => "/",
        };
        next.path_query = remove_dot_segments(&format!("{dir}{loc}"));
    }
    // Re-validate the composed URL end to end.
    parse_http_url(&next.to_string_url())
}

fn remove_dot_segments(path: &str) -> String {
    let (path, query) = match path.split_once('?') {
        Some((p, q)) => (p, Some(q)),
        None => (path, None),
    };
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
    let mut joined = format!("/{}", out.join("/"));
    if (path.ends_with('/') || path.ends_with("/.") || path.ends_with("/.."))
        && !joined.ends_with('/')
    {
        joined.push('/');
    }
    match query {
        Some(q) => format!("{joined}?{q}"),
        None => joined,
    }
}

// -------------------------------------------------------- address policy

/// True for a globally routable unicast address. Everything else —
/// loopback, private, link-local/metadata, CGNAT, documentation,
/// benchmarking, multicast, reserved, unspecified, and IPv6 forms
/// that embed an IPv4 address (mapped/NAT64/6to4/Teredo) — is not
/// global and therefore blocked by default.
pub fn is_global_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_global_v4(v4),
        IpAddr::V6(v6) => is_global_v6(v6),
    }
}

fn is_global_v4(ip: Ipv4Addr) -> bool {
    let [a, b, c, _] = ip.octets();
    !(a == 0                                  // 0.0.0.0/8 "this network"
        || a == 10                             // private
        || a == 127                            // loopback
        || (a == 100 && (64..=127).contains(&b)) // CGNAT 100.64/10
        || (a == 169 && b == 254)              // link-local + metadata
        || (a == 172 && (16..=31).contains(&b)) // private
        || (a == 192 && b == 0 && c == 0)      // 192.0.0.0/24 protocol assignments
        || (a == 192 && b == 0 && c == 2)      // TEST-NET-1
        || (a == 192 && b == 88 && c == 99)    // deprecated 6to4 relay
        || (a == 192 && b == 168)              // private
        || (a == 198 && (b == 18 || b == 19))  // benchmarking 198.18/15
        || (a == 198 && b == 51 && c == 100)   // TEST-NET-2
        || (a == 203 && b == 0 && c == 113)    // TEST-NET-3
        || a >= 224) // multicast 224/4 + reserved 240/4 + broadcast
}

fn is_global_v6(ip: Ipv6Addr) -> bool {
    let s = ip.segments();
    if ip.is_unspecified() || ip.is_loopback() || ip.is_multicast() {
        return false;
    }
    // IPv4-mapped ::ffff:a.b.c.d — judge the embedded address.
    if s[..5] == [0, 0, 0, 0, 0] && s[5] == 0xffff {
        let v4 = Ipv4Addr::new((s[6] >> 8) as u8, s[6] as u8, (s[7] >> 8) as u8, s[7] as u8);
        return is_global_v4(v4);
    }
    // Deprecated IPv4-compatible ::a.b.c.d (loopback/unspecified above).
    if s[..6] == [0, 0, 0, 0, 0, 0] {
        return false;
    }
    !(s[0] & 0xfe00 == 0xfc00              // unique-local fc00::/7
        || s[0] & 0xffc0 == 0xfe80         // link-local fe80::/10
        || (s[0] == 0x0100 && s[1] == 0 && s[2] == 0 && s[3] == 0) // discard 100::/64
        || (s[0] == 0x2001 && s[1] == 0x0db8) // documentation
        || (s[0] == 0x2001 && s[1] == 0x0000) // Teredo (embeds IPv4)
        || s[0] == 0x2002                  // 6to4 (embeds IPv4)
        || (s[0] == 0x0064 && s[1] == 0xff9b) // NAT64 well-known + local-use
        || (s[0] == 0x5f00)) // SRv6 SIDs, not a public web target
}

/// Policy for one resolved address. `allow_local` opens loopback
/// only; private/metadata/etc. stay blocked either way.
pub fn address_allowed(ip: IpAddr, allow_local: bool) -> bool {
    if ip.is_loopback() {
        return allow_local;
    }
    // A mapped loopback ::ffff:127.0.0.1 counts as loopback too.
    if let IpAddr::V6(v6) = ip {
        let s = v6.segments();
        if s[..5] == [0, 0, 0, 0, 0] && s[5] == 0xffff && (s[6] >> 8) == 127 {
            return allow_local;
        }
    }
    is_global_ip(ip)
}

/// Resolve `url.host` and validate every answer before connecting.
/// Returns the validated socket addresses to connect to (pinned).
fn resolve_validated(url: &HttpUrl, allow_local: bool) -> FetchResult<Vec<SocketAddr>> {
    let addrs: Vec<SocketAddr> = if let Ok(ip) = url.host.parse::<IpAddr>() {
        vec![SocketAddr::new(ip, url.port)]
    } else {
        // Note: std DNS has no timeout knob; the total deadline is
        // enforced from the connect step onward.
        (url.host.as_str(), url.port)
            .to_socket_addrs()
            .map_err(|e| FetchError::Dns(format!("{}: {e}", url.host)))?
            .collect()
    };
    if addrs.is_empty() {
        return Err(FetchError::Dns(format!("{}: no addresses", url.host)));
    }
    for addr in &addrs {
        if !address_allowed(addr.ip(), allow_local) {
            return Err(FetchError::BlockedAddress(format!(
                "{} resolves to {} (allow_local={allow_local}); \
                 loopback needs --allow-local, private/metadata are always blocked",
                url.host,
                addr.ip()
            )));
        }
    }
    Ok(addrs)
}

// ------------------------------------------------------------- HTTP wire

const MAX_HEADER_BYTES: usize = 64 * 1024;
const MAX_HEADERS: usize = 100;
const MAX_LINE_BYTES: usize = 8 * 1024;

struct RawResponse {
    status: u16,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
}

impl RawResponse {
    fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }
}

fn remaining(deadline: Instant) -> FetchResult<Duration> {
    deadline
        .checked_duration_since(Instant::now())
        .filter(|d| !d.is_zero())
        .ok_or(FetchError::Timeout)
}

/// Read one CRLF/LF-terminated line with a hard byte cap.
fn read_line(reader: &mut impl BufRead, deadline: Instant) -> FetchResult<String> {
    let _ = remaining(deadline)?;
    let mut buf = Vec::new();
    let n = reader
        .by_ref()
        .take((MAX_LINE_BYTES + 1) as u64)
        .read_until(b'\n', &mut buf)
        .map_err(|e| io_err(e, deadline))?;
    if n == 0 {
        return Err(FetchError::Protocol("connection closed mid-response".into()));
    }
    if buf.len() > MAX_LINE_BYTES {
        return Err(FetchError::Protocol("overlong line in response".into()));
    }
    let line = String::from_utf8_lossy(&buf);
    Ok(line.trim_end_matches(['\r', '\n']).to_string())
}

fn io_err(e: std::io::Error, deadline: Instant) -> FetchError {
    if Instant::now() >= deadline
        || matches!(
            e.kind(),
            std::io::ErrorKind::TimedOut | std::io::ErrorKind::WouldBlock
        )
    {
        FetchError::Timeout
    } else {
        FetchError::Protocol(format!("read/write: {e}"))
    }
}

fn read_exact_capped(
    reader: &mut impl Read,
    n: usize,
    cap: usize,
    deadline: Instant,
) -> FetchResult<Vec<u8>> {
    if n > cap {
        return Err(FetchError::BodyTooLarge(cap));
    }
    let _ = remaining(deadline)?;
    let mut buf = vec![0u8; n];
    reader.read_exact(&mut buf).map_err(|e| io_err(e, deadline))?;
    Ok(buf)
}

/// One HTTP exchange against one validated address.
fn exchange(
    url: &HttpUrl,
    addr: SocketAddr,
    opts: &FetchOptions,
    deadline: Instant,
) -> FetchResult<RawResponse> {
    let connect_wait = opts.connect_timeout.min(remaining(deadline)?);
    let mut stream = TcpStream::connect_timeout(&addr, connect_wait)
        .map_err(|e| FetchError::Connect(format!("{addr}: {e}")))?;
    stream.set_nodelay(true).ok();
    let request = format!(
        "GET {} HTTP/1.1\r\nHost: {}\r\nUser-Agent: HostNavik/0.1 (original Rust engine)\r\n\
         Accept: text/html,application/xhtml+xml\r\nAccept-Encoding: identity\r\n\
         Connection: close\r\n\r\n",
        url.path_query, url.host_header
    );
    stream
        .set_write_timeout(Some(remaining(deadline)?))
        .map_err(|e| io_err(e, deadline))?;
    stream
        .write_all(request.as_bytes())
        .map_err(|e| io_err(e, deadline))?;

    let read_half = stream.try_clone().map_err(|e| io_err(e, deadline))?;
    let mut reader = BufReader::new(read_half);
    // The per-read timeout is the time left to the total deadline, so
    // a trickling server cannot stretch the fetch past the cap.
    let arm_read_timeout = |reader: &BufReader<TcpStream>| -> FetchResult<()> {
        reader
            .get_ref()
            .set_read_timeout(Some(remaining(deadline)?))
            .map_err(|e| io_err(e, deadline))
    };

    // Skip informational 1xx responses (except 101 upgrade: refused).
    let (status, headers) = loop {
        arm_read_timeout(&reader)?;
        let status_line = read_line(&mut reader, deadline)?;
        let status = parse_status_line(&status_line)?;
        let mut headers = Vec::new();
        let mut header_bytes = status_line.len();
        loop {
            arm_read_timeout(&reader)?;
            let line = read_line(&mut reader, deadline)?;
            header_bytes += line.len() + 2;
            if header_bytes > MAX_HEADER_BYTES {
                return Err(FetchError::Protocol("response headers too large".into()));
            }
            if line.is_empty() {
                break;
            }
            if headers.len() >= MAX_HEADERS {
                return Err(FetchError::Protocol("too many response headers".into()));
            }
            let (k, v) = line
                .split_once(':')
                .ok_or_else(|| FetchError::Protocol(format!("bad header line: {line}")))?;
            headers.push((k.trim().to_string(), v.trim().to_string()));
        }
        if (100..200).contains(&status) {
            if status == 101 {
                return Err(FetchError::Protocol("101 upgrade refused".into()));
            }
            continue;
        }
        break (status, headers);
    };

    let resp = RawResponse { status, headers, body: Vec::new() };
    if let Some(enc) = resp.header("content-encoding") {
        if !enc.eq_ignore_ascii_case("identity") {
            return Err(FetchError::Protocol(format!(
                "unsupported Content-Encoding {enc} (identity only, no decoder dependency)"
            )));
        }
    }

    let cap = opts.max_body_bytes;
    let body = if status == 204 || status == 304 {
        Vec::new()
    } else if resp
        .header("transfer-encoding")
        .map(|v| v.to_ascii_lowercase().contains("chunked"))
        .unwrap_or(false)
    {
        read_chunked(&mut reader, cap, deadline, &arm_read_timeout)?
    } else if let Some(cl) = content_length(&resp)? {
        if cl > cap {
            return Err(FetchError::BodyTooLarge(cap));
        }
        arm_read_timeout(&reader)?;
        read_exact_capped(&mut reader, cl, cap, deadline)?
    } else {
        // No framing: body runs to connection close, still capped.
        let mut buf = Vec::new();
        loop {
            arm_read_timeout(&reader)?;
            let mut chunk = [0u8; 8192];
            let n = reader.read(&mut chunk).map_err(|e| io_err(e, deadline))?;
            if n == 0 {
                break;
            }
            if buf.len() + n > cap {
                return Err(FetchError::BodyTooLarge(cap));
            }
            buf.extend_from_slice(&chunk[..n]);
        }
        buf
    };
    Ok(RawResponse { body, ..resp })
}

fn parse_status_line(line: &str) -> FetchResult<u16> {
    // "HTTP/1.1 200 OK"
    let mut parts = line.splitn(3, ' ');
    let version = parts.next().unwrap_or("");
    if !version.starts_with("HTTP/1.") {
        return Err(FetchError::Protocol(format!("bad status line: {line}")));
    }
    parts
        .next()
        .and_then(|s| s.parse::<u16>().ok())
        .filter(|s| (100..=599).contains(s))
        .ok_or_else(|| FetchError::Protocol(format!("bad status code in: {line}")))
}

fn content_length(resp: &RawResponse) -> FetchResult<Option<usize>> {
    let mut found: Option<usize> = None;
    for (k, v) in &resp.headers {
        if k.eq_ignore_ascii_case("content-length") {
            let n: usize = v
                .trim()
                .parse()
                .map_err(|_| FetchError::Protocol(format!("bad Content-Length {v}")))?;
            if let Some(prev) = found {
                if prev != n {
                    return Err(FetchError::Protocol(
                        "conflicting Content-Length headers".into(),
                    ));
                }
            }
            found = Some(n);
        }
    }
    Ok(found)
}

fn read_chunked(
    reader: &mut BufReader<TcpStream>,
    cap: usize,
    deadline: Instant,
    arm_read_timeout: &dyn Fn(&BufReader<TcpStream>) -> FetchResult<()>,
) -> FetchResult<Vec<u8>> {
    let mut body = Vec::new();
    loop {
        arm_read_timeout(reader)?;
        let size_line = read_line(reader, deadline)?;
        let size_hex = size_line.split(';').next().unwrap_or("").trim();
        let size = usize::from_str_radix(size_hex, 16)
            .map_err(|_| FetchError::Protocol(format!("bad chunk size {size_line}")))?;
        if size == 0 {
            // Trailers until the empty line, still capped by read_line.
            loop {
                arm_read_timeout(reader)?;
                if read_line(reader, deadline)?.is_empty() {
                    break;
                }
            }
            return Ok(body);
        }
        if body.len() + size > cap {
            return Err(FetchError::BodyTooLarge(cap));
        }
        arm_read_timeout(reader)?;
        let chunk = read_exact_capped(reader, size, cap, deadline)?;
        body.extend_from_slice(&chunk);
        // Trailing CRLF after each chunk.
        arm_read_timeout(reader)?;
        let crlf = read_line(reader, deadline)?;
        if !crlf.is_empty() {
            return Err(FetchError::Protocol("missing CRLF after chunk".into()));
        }
    }
}

// ----------------------------------------------------------------- fetch

/// Fetch one page over HTTP, following redirects (each hop fully
/// re-validated) and enforcing every cap in `opts`.
pub fn fetch_url(raw_url: &str, opts: &FetchOptions) -> FetchResult<FetchedPage> {
    let deadline = Instant::now() + opts.total_timeout;
    let mut url = parse_http_url(raw_url)?;
    let mut redirects = 0usize;
    loop {
        let addrs = resolve_validated(&url, opts.allow_local)?;
        // Try each validated address; policy errors above are final,
        // only connect-level failures fall through to the next address.
        let mut last_err: Option<FetchError> = None;
        let mut response: Option<RawResponse> = None;
        for addr in &addrs {
            match exchange(&url, *addr, opts, deadline) {
                Ok(r) => {
                    response = Some(r);
                    break;
                }
                Err(e @ FetchError::Connect(_)) => last_err = Some(e),
                Err(e) => return Err(e),
            }
        }
        let resp = match response {
            Some(r) => r,
            None => return Err(last_err.unwrap_or(FetchError::Connect("no address".into()))),
        };

        if matches!(resp.status, 301 | 302 | 303 | 307 | 308) {
            let location = resp
                .header("location")
                .ok_or_else(|| FetchError::Protocol("redirect without Location".into()))?
                .to_string();
            redirects += 1;
            if redirects > opts.max_redirects {
                return Err(FetchError::TooManyRedirects(opts.max_redirects));
            }
            url = resolve_redirect(&url, &location)?;
            continue;
        }
        if !(200..300).contains(&resp.status) {
            return Err(FetchError::HttpStatus(resp.status));
        }

        let content_type = resp.header("content-type").map(str::to_string);
        if let Some(ct) = &content_type {
            let mime = ct.split(';').next().unwrap_or("").trim().to_ascii_lowercase();
            if !matches!(
                mime.as_str(),
                "text/html" | "application/xhtml+xml" | "text/plain"
            ) {
                return Err(FetchError::Protocol(format!(
                    "unsupported Content-Type {mime} (HTML pages only)"
                )));
            }
        }
        let body_bytes = resp.body.len();
        let body = decode_body(&resp.body, content_type.as_deref());
        return Ok(FetchedPage {
            final_url: url.to_string_url(),
            status: resp.status,
            content_type,
            body,
            body_bytes,
            redirects,
        });
    }
}

/// Decode to text: UTF-8 (lossy) by default; ISO-8859-1 /
/// windows-1252 approximated byte-to-codepoint. Full charset
/// transcoding is not claimed.
fn decode_body(bytes: &[u8], content_type: Option<&str>) -> String {
    let charset = content_type.and_then(|ct| {
        ct.split(';').skip(1).find_map(|part| {
            let (k, v) = part.trim().split_once('=')?;
            if k.trim().eq_ignore_ascii_case("charset") {
                Some(v.trim().trim_matches('"').to_ascii_lowercase())
            } else {
                None
            }
        })
    });
    match charset.as_deref() {
        Some("iso-8859-1") | Some("latin1") | Some("windows-1252") => {
            bytes.iter().map(|&b| b as char).collect()
        }
        _ => String::from_utf8_lossy(bytes).into_owned(),
    }
}

// ------------------------------------------------------------------ tests

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    #[test]
    fn url_parse_shapes() {
        let u = parse_http_url("http://127.0.0.1:8123/page.html?x=1#frag").unwrap();
        assert_eq!(u.host, "127.0.0.1");
        assert_eq!(u.port, 8123);
        assert_eq!(u.path_query, "/page.html?x=1");
        assert_eq!(u.host_header, "127.0.0.1:8123");
        let u = parse_http_url("http://example.com").unwrap();
        assert_eq!((u.port, u.path_query.as_str(), u.host_header.as_str()), (80, "/", "example.com"));
        let u = parse_http_url("http://[::1]:9000/a").unwrap();
        assert_eq!((u.host.as_str(), u.host_header.as_str()), ("::1", "[::1]:9000"));
    }

    #[test]
    fn schemes_and_userinfo_refused() {
        for raw in [
            "https://example.com/",
            "file:///etc/passwd",
            "gopher://example.com/",
            "ftp://example.com/",
            "http://user@example.com/",
            "http://user:pass@example.com/",
            "example.com/no-scheme",
            "http:///no-host",
            "http://example.com:0/",
            "http://example.com:99999/",
        ] {
            assert!(parse_http_url(raw).is_err(), "should refuse {raw}");
        }
        // HTTPS refusal says why (HTTP only, no downgrade).
        let e = parse_http_url("https://example.com/").unwrap_err().to_string();
        assert!(e.contains("HTTP only"), "{e}");
    }

    #[test]
    fn address_policy_table() {
        // Blocked by default, and still blocked with allow_local:
        for s in [
            "10.0.0.1", "172.16.0.1", "172.31.255.255", "192.168.1.1",
            "169.254.169.254", "169.254.0.1", "100.64.0.1", "0.0.0.0",
            "192.0.2.1", "198.51.100.1", "203.0.113.1", "198.18.0.1",
            "224.0.0.1", "240.0.0.1", "255.255.255.255",
            "::", "fe80::1", "fc00::1", "fd00::1", "ff02::1",
            "2001:db8::1", "64:ff9b::a9fe:a9fe", "2002:7f00:1::1",
            "::ffff:10.0.0.1", "::ffff:169.254.169.254",
        ] {
            assert!(!address_allowed(ip(s), false), "{s} must block by default");
            assert!(!address_allowed(ip(s), true), "{s} must block even with allow_local");
        }
        // Loopback: only with the explicit flag.
        for s in ["127.0.0.1", "127.5.0.9", "::1", "::ffff:127.0.0.1"] {
            assert!(!address_allowed(ip(s), false), "{s} loopback needs flag");
            assert!(address_allowed(ip(s), true), "{s} loopback allowed with flag");
        }
        // Global unicast passes either way.
        for s in ["93.184.216.34", "8.8.8.8", "172.15.0.1", "172.32.0.1",
                  "2606:4700:4700::1111", "::ffff:8.8.8.8"] {
            assert!(address_allowed(ip(s), false), "{s} global must pass");
            assert!(address_allowed(ip(s), true), "{s} global must pass");
        }
    }

    #[test]
    fn redirect_resolution() {
        let base = parse_http_url("http://127.0.0.1:8123/a/b/page.html?x=1").unwrap();
        assert_eq!(resolve_redirect(&base, "/top").unwrap().path_query, "/top");
        assert_eq!(resolve_redirect(&base, "next.html").unwrap().path_query, "/a/b/next.html");
        assert_eq!(resolve_redirect(&base, "../up.html").unwrap().path_query, "/a/up.html");
        assert_eq!(resolve_redirect(&base, "?y=2").unwrap().path_query, "/a/b/page.html?y=2");
        let other = resolve_redirect(&base, "//127.0.0.1:9000/z").unwrap();
        assert_eq!((other.port, other.path_query.as_str()), (9000, "/z"));
        // Scheme change on redirect is refused, not followed.
        assert!(resolve_redirect(&base, "https://example.com/").is_err());
        assert!(resolve_redirect(&base, "file:///etc/passwd").is_err());
    }

    #[test]
    fn status_line_and_dot_segments() {
        assert_eq!(parse_status_line("HTTP/1.1 200 OK").unwrap(), 200);
        assert_eq!(parse_status_line("HTTP/1.0 404 Not Found").unwrap(), 404);
        assert!(parse_status_line("garbage").is_err());
        assert_eq!(remove_dot_segments("/a/./b/../c/"), "/a/c/");
        assert_eq!(remove_dot_segments("/../x"), "/x");
    }
}
