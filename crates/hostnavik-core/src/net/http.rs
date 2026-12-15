//! HTTP/1.1 wire layer: request likhna, response padhna, size caps.
//!
//! Suraksha baatein:
//! - Header section cap (default 64 KiB), header count cap, line cap.
//! - Body cap streaming me lagta hai: Content-Length pehle se bada ho to
//!   body padhe bina reject; chunked me har chunk jodte waqt cap check.
//! - Content-Length + Transfer-Encoding dono aaye, ya duplicate
//!   Content-Length alag-alag aaye, to reject (request-smuggling parat).
//! - Ek fetch raasta (`crate::fetch`) explicit
//!   `build_request_ex`/`read_response_ex` se `br, gzip, deflate,
//!   identity` maangta hai: wire body cap yahin, decoded cap ek decoder
//!   (`crate::encoding`) me — dono cap ke bina encoded body aage nahi
//!   jaati. zstd/compress hamesha reject. Duplicate Content-Encoding
//!   ke SAARE header yahin jaanche jaate hain (first-only nahi, F1).
//! - HN-P38 (fix6 merge, fix5 team3 se): saare cap jod `checked_add`
//!   se (`exceeds_cap`); overflow/usize-se-bada chunk-size ya
//!   Content-Length = BodyTooLarge, galat format = BadResponse.
//!   Header/line cap terminator wale fill me bhi, trailer jod checked.
//! - Har read se pehle total deadline check + socket read-timeout ko
//!   bache hue samay se bandha jata hai (slow-drip attack total deadline
//!   se aage nahi ja sakta).

use std::io::{Read, Write};
use std::net::TcpStream;
use std::time::{Duration, Instant};

use crate::net::error::{ErrorKind, NetError, NetResult};

pub(crate) trait ReadWrite: Read + Write {}
impl<T: Read + Write> ReadWrite for T {}

#[derive(Debug, Clone)]
pub struct Limits {
    pub max_header_bytes: usize,
    pub max_headers: usize,
    pub max_body_bytes: usize,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            max_header_bytes: 64 * 1024,
            max_headers: 100,
            max_body_bytes: 8 * 1024 * 1024,
        }
    }
}

pub(crate) struct Conn {
    stream: Box<dyn ReadWrite>,
    /// Socket ka clone sirf timeout badalne ke liye (TLS ke andar bhi kaam kare).
    timeout_handle: Option<TcpStream>,
    buf: Vec<u8>,
    pos: usize,
    deadline: Instant,
    read_timeout_cap: Duration,
}

impl Conn {
    pub(crate) fn new(
        stream: Box<dyn ReadWrite>,
        timeout_handle: Option<TcpStream>,
        deadline: Instant,
        read_timeout_cap: Duration,
    ) -> Self {
        Self { stream, timeout_handle, buf: Vec::new(), pos: 0, deadline, read_timeout_cap }
    }

    fn arm_timeout(&self) -> NetResult<()> {
        let now = Instant::now();
        if now >= self.deadline {
            return Err(NetError::new(ErrorKind::Timeout, "total deadline khatam"));
        }
        if let Some(h) = &self.timeout_handle {
            let remaining = self.deadline - now;
            let t = remaining.min(self.read_timeout_cap).max(Duration::from_millis(1));
            let _ = h.set_read_timeout(Some(t));
            let _ = h.set_write_timeout(Some(t));
        }
        Ok(())
    }

    pub(crate) fn write_all(&mut self, data: &[u8]) -> NetResult<()> {
        self.arm_timeout()?;
        self.stream.write_all(data)?;
        self.stream.flush()?;
        Ok(())
    }

    /// Buffer me aur data lao. Ok(0) = EOF.
    fn fill(&mut self) -> NetResult<usize> {
        if self.pos > 0 {
            self.buf.drain(..self.pos);
            self.pos = 0;
        }
        self.arm_timeout()?;
        let mut chunk = [0u8; 16 * 1024];
        match self.stream.read(&mut chunk) {
            Ok(0) => Ok(0),
            Ok(n) => {
                self.buf.extend_from_slice(&chunk[..n]);
                Ok(n)
            }
            Err(e) => Err(NetError::from(e)),
        }
    }

    fn buffered(&self) -> &[u8] {
        &self.buf[self.pos..]
    }

    /// Header section (\r\n\r\n tak) padho, cap ke saath.
    fn read_header_block(&mut self, cap: usize) -> NetResult<Vec<u8>> {
        loop {
            if let Some(end) = find_subslice(self.buffered(), b"\r\n\r\n") {
                // HN-P38: terminator usi fill me aaye jis me cap paar
                // hua ho, to bhi cap lagega.
                if end > cap {
                    return Err(NetError::new(
                        ErrorKind::HeadersTooLarge,
                        format!("header section {cap} bytes cap se bada hai"),
                    ));
                }
                let block = self.buffered()[..end].to_vec();
                self.pos += end + 4;
                return Ok(block);
            }
            if self.buffered().len() > cap {
                return Err(NetError::new(
                    ErrorKind::HeadersTooLarge,
                    format!("header section {cap} bytes cap se bada hai"),
                ));
            }
            if self.fill()? == 0 {
                return Err(NetError::new(ErrorKind::BadResponse, "header pura hue bina connection band"));
            }
        }
    }

    /// Ek CRLF line (chunk size / trailer ke liye), cap ke saath.
    fn read_line(&mut self, cap: usize) -> NetResult<Vec<u8>> {
        loop {
            if let Some(end) = find_subslice(self.buffered(), b"\r\n") {
                if end > cap {
                    return Err(NetError::new(ErrorKind::BadResponse, "line cap se lambi hai"));
                }
                let line = self.buffered()[..end].to_vec();
                self.pos += end + 2;
                return Ok(line);
            }
            if self.buffered().len() > cap {
                return Err(NetError::new(ErrorKind::BadResponse, "line cap se lambi hai"));
            }
            if self.fill()? == 0 {
                return Err(NetError::new(ErrorKind::BadResponse, "line pura hue bina EOF"));
            }
        }
    }

    /// Theek `n` bytes padho; caller pehle hi cap check kar chuka hota hai.
    fn read_exact_n(&mut self, n: usize) -> NetResult<Vec<u8>> {
        let mut out = Vec::with_capacity(n.min(1024 * 1024));
        while out.len() < n {
            let avail = self.buffered().len();
            if avail > 0 {
                let take = avail.min(n - out.len());
                out.extend_from_slice(&self.buffered()[..take]);
                self.pos += take;
            } else if self.fill()? == 0 {
                return Err(NetError::new(
                    ErrorKind::BadResponse,
                    format!("body adhoora: {} / {n} bytes par EOF", out.len()),
                ));
            }
        }
        Ok(out)
    }

    fn read_to_eof_capped(&mut self, cap: usize) -> NetResult<Vec<u8>> {
        let mut out = Vec::new();
        loop {
            let avail = self.buffered().len();
            if avail > 0 {
                if exceeds_cap(out.len(), avail, cap) {
                    return Err(body_too_large(cap));
                }
                out.extend_from_slice(self.buffered());
                self.pos += avail;
            }
            if self.fill()? == 0 {
                return Ok(out);
            }
        }
    }

    fn read_chunked_capped(&mut self, cap: usize) -> NetResult<Vec<u8>> {
        let mut out = Vec::new();
        loop {
            let line = self.read_line(8 * 1024)?;
            let text = std::str::from_utf8(&line)
                .map_err(|_| NetError::new(ErrorKind::BadResponse, "chunk size UTF-8 nahi"))?;
            let size_str = text.split(';').next().unwrap_or("").trim();
            let size = match usize::from_str_radix(size_str, 16) {
                Ok(n) => n,
                // Sahi hex par usize se bada number = cap se pakka bada.
                Err(_) if is_hex_number(size_str) => return Err(body_too_large(cap)),
                Err(_) => {
                    return Err(NetError::new(
                        ErrorKind::BadResponse,
                        "galat chunk size (value chhapi nahi)".to_string(),
                    ))
                }
            };
            if size == 0 {
                // Trailer headers: khaali line tak, cap ke saath, ignore karo.
                let mut trailer_bytes = 0usize;
                loop {
                    let t = self.read_line(8 * 1024)?;
                    trailer_bytes = match trailer_bytes
                        .checked_add(t.len())
                        .and_then(|v| v.checked_add(2))
                    {
                        Some(v) if v <= 64 * 1024 => v,
                        _ => {
                            return Err(NetError::new(
                                ErrorKind::HeadersTooLarge,
                                "trailer cap se bada",
                            ))
                        }
                    };
                    if t.is_empty() {
                        break;
                    }
                }
                return Ok(out);
            }
            // HN-P38 + fix5 kinara: checked jod, overflow = cap error.
            if exceeds_cap(out.len(), size, cap) {
                return Err(body_too_large(cap));
            }
            let data = self.read_exact_n(size)?;
            out.extend_from_slice(&data);
            let crlf = self.read_exact_n(2)?;
            if crlf != b"\r\n" {
                return Err(NetError::new(ErrorKind::BadResponse, "chunk ke baad CRLF nahi mila"));
            }
        }
    }
}

/// `current + add` cap se bada hai ya nahi — overflow bhi bada hi hai
/// (HN-P38, fix5 team3 se hu-ba-hu).
fn exceeds_cap(current: usize, add: usize, cap: usize) -> bool {
    match current.checked_add(add) {
        Some(total) => total > cap,
        None => true,
    }
}

fn is_hex_number(s: &str) -> bool {
    let digits = s.strip_prefix('+').unwrap_or(s);
    !digits.is_empty() && digits.chars().all(|c| c.is_ascii_hexdigit())
}

fn is_decimal_number(s: &str) -> bool {
    let digits = s.strip_prefix('+').unwrap_or(s);
    !digits.is_empty() && digits.chars().all(|c| c.is_ascii_digit())
}

fn body_too_large(cap: usize) -> NetError {
    NetError::new(ErrorKind::BodyTooLarge, format!("body {cap} bytes cap se bada hai"))
}

fn find_subslice(hay: &[u8], needle: &[u8]) -> Option<usize> {
    hay.windows(needle.len()).position(|w| w == needle)
}

#[derive(Clone)]
pub(crate) struct RawResponse {
    pub(crate) status: u16,
    pub(crate) headers: Vec<(String, String)>, // naam lowercase
    pub(crate) body: Vec<u8>,
}

/// Debug bhi log raasta hai (fix8 na-echo niyam): header value aur
/// body kabhi nahi, sirf status/hash-pehchan/ginti (fix9).
impl std::fmt::Debug for RawResponse {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Fix9: server header-naam verbatim nahi, hash-pehchan.
        let names: Vec<String> = self
            .headers
            .iter()
            .map(|(n, _)| crate::redact::safe_header_name(n))
            .collect();
        f.debug_struct("RawResponse")
            .field("status", &self.status)
            .field("header_names", &names)
            .field("body_bytes", &self.body.len())
            .finish()
    }
}

impl RawResponse {
    pub(crate) fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(n, _)| n == &name.to_ascii_lowercase())
            .map(|(_, v)| v.as_str())
    }
}

// Fix5: purana identity-only `read_response` wrapper hata diya —
// ek fetch raasta sirf `read_response_ex` bulata hai, shim bacha nahi.
/// `allow_encoded=true` sirf tab jab caller ke paas cap-wala ek decoder
/// ho (`crate::fetch`). Tab identity/gzip/x-gzip/deflate/br wire par
/// aayega; zstd/compress/khaali token yahin reject (fail-closed).
pub(crate) fn read_response_ex(
    conn: &mut Conn,
    method: &str,
    limits: &Limits,
    allow_encoded: bool,
) -> NetResult<RawResponse> {
    // 1xx interim (100 Continue, 103 Early Hints) skip karke asli response lo.
    loop {
        let block = conn.read_header_block(limits.max_header_bytes)?;
        let text = String::from_utf8_lossy(&block);
        let mut lines = text.split("\r\n");
        let status_line = lines.next().unwrap_or("");
        let status = parse_status_line(status_line)?;
        let mut headers: Vec<(String, String)> = Vec::new();
        for line in lines {
            if line.is_empty() {
                continue;
            }
            if line.starts_with(' ') || line.starts_with('\t') {
                return Err(NetError::new(ErrorKind::BadResponse, "folded header allowed nahi"));
            }
            let (name, value) = line
                .split_once(':')
                .ok_or_else(|| NetError::new(ErrorKind::BadResponse, "galat header line (value chhapi nahi)".to_string()))?;
            let name = name.trim().to_ascii_lowercase();
            if name.is_empty() || !name.chars().all(|c| c.is_ascii_alphanumeric() || c == '-') {
                return Err(NetError::new(ErrorKind::BadResponse, "galat header naam (value chhapi nahi)".to_string()));
            }
            headers.push((name, value.trim().to_string()));
            if headers.len() > limits.max_headers {
                return Err(NetError::new(ErrorKind::HeadersTooLarge, "header count cap se zyada"));
            }
        }
        if (100..200).contains(&status) && status != 101 {
            continue;
        }
        let body = read_body(conn, method, status, &headers, limits, allow_encoded)?;
        return Ok(RawResponse { status, headers, body });
    }
}

fn parse_status_line(line: &str) -> NetResult<u16> {
    // HTTP/1.1 200 OK
    let mut parts = line.splitn(3, ' ');
    let version = parts.next().unwrap_or("");
    if version != "HTTP/1.1" && version != "HTTP/1.0" {
        return Err(NetError::new(ErrorKind::BadResponse, "galat status line (value chhapi nahi)".to_string()));
    }
    let code: u16 = parts
        .next()
        .and_then(|s| s.parse().ok())
        .ok_or_else(|| NetError::new(ErrorKind::BadResponse, "galat status code (value chhapi nahi)".to_string()))?;
    Ok(code)
}

fn read_body(
    conn: &mut Conn,
    method: &str,
    status: u16,
    headers: &[(String, String)],
    limits: &Limits,
    allow_encoded: bool,
) -> NetResult<Vec<u8>> {
    if method.eq_ignore_ascii_case("HEAD") || status == 204 || status == 304 || (100..200).contains(&status) {
        return Ok(Vec::new());
    }
    // Duplicate Content-Encoding ke SAARE header jaancho (F1): pehla
    // dekh kar dusra chhodna raw compressed body ko identity bana deta
    // tha. Khaali token / hadd se zyada header bhi fail-closed.
    let ce_values: Vec<&str> = headers
        .iter()
        .filter(|(n, _)| n == "content-encoding")
        .map(|(_, v)| v.as_str())
        .collect();
    if !ce_values.is_empty() {
        let combined = crate::encoding::combine_content_encoding_headers(&ce_values)
            .map_err(|e| {
                NetError::new(
                    ErrorKind::UnsupportedEncoding,
                    format!("content-encoding galat hai: {}", e.code()),
                )
            })?
            .unwrap_or_default();
        for part in combined.split(',') {
            let part = part.trim();
            let ok = part == "identity"
                || (allow_encoded
                    && matches!(part, "gzip" | "x-gzip" | "deflate" | "br"));
            if !ok {
                return Err(NetError::new(
                    ErrorKind::UnsupportedEncoding,
                    "content-encoding supported nahi (fail-closed, value chhapi nahi)".to_string(),
                ));
            }
        }
    }
    let cls: Vec<&str> = headers
        .iter()
        .filter(|(n, _)| n == "content-length")
        .map(|(_, v)| v.as_str())
        .collect();
    let te = get_header(headers, "transfer-encoding");
    if !cls.is_empty() && te.is_some() {
        return Err(NetError::new(
            ErrorKind::BadResponse,
            "Content-Length aur Transfer-Encoding dono aaye — smuggling risk, reject",
        ));
    }
    if let Some(te) = te {
        let codings: Vec<String> = te.split(',').map(|s| s.trim().to_ascii_lowercase()).collect();
        if codings.last().map(|s| s.as_str()) != Some("chunked") || codings.len() != 1 {
            return Err(NetError::new(
                ErrorKind::UnsupportedEncoding,
                "transfer-encoding supported nahi, sirf chunked (value chhapi nahi)".to_string(),
            ));
        }
        return conn.read_chunked_capped(limits.max_body_bytes);
    }
    if !cls.is_empty() {
        // Duplicate CL sirf tab chalega jab saare ek jaise hon.
        let first = cls[0].trim();
        if cls.iter().any(|v| v.trim() != first) {
            return Err(NetError::new(ErrorKind::BadResponse, "duplicate Content-Length alag-alag hai"));
        }
        let len: usize = match first.parse() {
            Ok(n) => n,
            // Sahi number par usize se bada = cap se pakka bada.
            Err(_) if is_decimal_number(first) => {
                return Err(body_too_large(limits.max_body_bytes))
            }
            Err(_) => {
                return Err(NetError::new(
                    ErrorKind::BadResponse,
                    "galat Content-Length (value chhapi nahi)".to_string(),
                ))
            }
        };
        if len > limits.max_body_bytes {
            return Err(body_too_large(limits.max_body_bytes));
        }
        return conn.read_exact_n(len);
    }
    // Na CL na chunked: connection band hone tak (hum Connection: close bhejte hain).
    conn.read_to_eof_capped(limits.max_body_bytes)
}

fn get_header<'a>(headers: &'a [(String, String)], name: &str) -> Option<&'a str> {
    headers.iter().find(|(n, _)| n == name).map(|(_, v)| v.as_str())
}

// Fix5: purana identity-only `build_request` wrapper hata diya —
// ek fetch raasta sirf `build_request_ex` bulata hai, shim bacha nahi.
// Request bytes wahi bante hain: custom headers validate hote hain
// (CRLF injection band, Host/Content-Length override nahi ho sakti).
/// Accept-Encoding sirf allowlist se: "identity" ya ek decoder wala
/// "br, gzip, deflate, identity". Beech wala aadha set (sirf gzip)
/// ab nahi — ek raasta, ek pehchan. Custom header override band hai.
#[allow(dead_code)]
pub(crate) fn build_request_ex(
    method: &str,
    target: &str,
    host_header: &str,
    custom_headers: &[(String, String)],
    body: Option<&[u8]>,
    accept_encoding: &str,
) -> NetResult<Vec<u8>> {
    build_request_with_ua(method, target, host_header, custom_headers, body, accept_encoding, None)
}

pub(crate) fn build_request_with_ua(
    method: &str,
    target: &str,
    host_header: &str,
    custom_headers: &[(String, String)],
    body: Option<&[u8]>,
    accept_encoding: &str,
    user_agent: Option<&str>,
) -> NetResult<Vec<u8>> {
    if accept_encoding != "identity" && accept_encoding != crate::encoding::ACCEPT_ENCODING {
        return Err(NetError::new(
            ErrorKind::InvalidUrl,
            "accept-encoding allowlist me nahi (value chhapi nahi)".to_string(),
        ));
    }
    let ua = user_agent.unwrap_or("HostNavik/0.1 (Rust; no-Chromium)");
    if ua.chars().any(|c| c == '\r' || c == '\n' || c.is_control()) {
        return Err(NetError::new(ErrorKind::InvalidUrl, "invalid user-agent".to_string()));
    }
    let mut out = Vec::new();
    out.extend_from_slice(format!("{method} {target} HTTP/1.1\r\n").as_bytes());
    out.extend_from_slice(format!("Host: {host_header}\r\n").as_bytes());
    out.extend_from_slice(format!("User-Agent: {ua}\r\n").as_bytes());
    out.extend_from_slice(b"Accept: text/html,application/xhtml+xml,*/*;q=0.8\r\n");
    out.extend_from_slice(format!("Accept-Encoding: {accept_encoding}\r\n").as_bytes());
    out.extend_from_slice(b"Connection: close\r\n");
    for (name, value) in custom_headers {
        validate_custom_header(name, value)?;
        out.extend_from_slice(format!("{name}: {value}\r\n").as_bytes());
    }
    if let Some(b) = body {
        out.extend_from_slice(format!("Content-Length: {}\r\n", b.len()).as_bytes());
    }
    out.extend_from_slice(b"\r\n");
    if let Some(b) = body {
        out.extend_from_slice(b);
    }
    Ok(out)
}

fn validate_custom_header(name: &str, value: &str) -> NetResult<()> {
    let lower = name.to_ascii_lowercase();
    let forbidden = [
        "host", "content-length", "transfer-encoding", "connection",
        "accept-encoding", "user-agent",
    ];
    if forbidden.contains(&lower.as_str()) {
        return Err(NetError::new(ErrorKind::InvalidUrl, "header override allowed nahi (naam chhapa nahi)".to_string()));
    }
    if name.is_empty()
        || !name.chars().all(|c| c.is_ascii_alphanumeric() || c == '-')
        || value.chars().any(|c| c == '\r' || c == '\n' || c.is_control())
    {
        return Err(NetError::new(ErrorKind::InvalidUrl, "galat custom header (naam chhapa nahi)".to_string()));
    }
    Ok(())
}

// HN-P38 unit test (fix5 team3 se; sirf wrapper naam badla,
// assertion hu-ba-hu).
#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    fn conn_from(bytes: Vec<u8>) -> Conn {
        Conn::new(
            Box::new(Cursor::new(bytes)),
            None,
            Instant::now() + Duration::from_secs(10),
            Duration::from_secs(5),
        )
    }

    fn limits(cap: usize) -> Limits {
        Limits { max_body_bytes: cap, ..Limits::default() }
    }

    #[test]
    fn raw_response_debug_header_naam_hash() {
        // Fix9: server header-naam Debug me verbatim nahi.
        let resp = RawResponse {
            status: 200,
            headers: vec![
                ("x-dummymarker9".to_string(), "benign".to_string()),
                ("content-type".to_string(), "text/html".to_string()),
            ],
            body: b"ok".to_vec(),
        };
        let shown = format!("{resp:?}");
        assert!(!shown.contains("dummymarker9"), "{shown}");
        assert_eq!(shown.matches("header-").count(), 2, "{shown}");
        // Data-plane naam barkarar.
        assert_eq!(resp.header("content-type"), Some("text/html"));
    }

    fn kind_of(bytes: Vec<u8>, cap: usize) -> Result<RawResponse, ErrorKind> {
        let mut conn = conn_from(bytes);
        read_response_ex(&mut conn, "GET", &limits(cap), false).map_err(|e| e.kind)
    }

    #[test]
    fn exceeds_cap_overflow_bhi_bada_hai() {
        let cap = 8 * 1024 * 1024;
        // HN-P38 verifier case: 100 + (2^64-50) wrap hokar 50 banta tha.
        assert!(exceeds_cap(100, usize::MAX - 49, cap));
        assert!(exceeds_cap(1, usize::MAX, cap));
        assert!(exceeds_cap(usize::MAX, 1, cap));
        // Aam seema: exact cap chalega, cap+1 nahi (overblock nahi).
        assert!(!exceeds_cap(0, cap, cap));
        assert!(!exceeds_cap(cap, 0, cap));
        assert!(exceeds_cap(cap, 1, cap));
        assert!(!exceeds_cap(0, 0, cap));
    }

    #[test]
    fn chunk_overflow_size_body_too_large() {
        // Verifier probe jaisa: pehla chunk 100 byte, dusra size
        // ffffffffffffffce (2^64-50), phir data. Data buffer hue bina
        // BodyTooLarge aana chahiye (pehle BadResponse + 32MiB buffer).
        let mut wire = Vec::new();
        wire.extend_from_slice(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n");
        wire.extend_from_slice(b"64\r\n");
        wire.extend_from_slice(&[b'A'; 100]);
        wire.extend_from_slice(b"\r\nffffffffffffffce\r\n");
        wire.extend_from_slice(&[b'B'; 4096]);
        assert_eq!(kind_of(wire, 8 * 1024 * 1024).unwrap_err(), ErrorKind::BodyTooLarge);
    }

    #[test]
    fn chunk_size_usize_se_bada_bhi_body_too_large() {
        // 17 hex digit: parse hi overflow. Galat format nahi, cap paar hai.
        let wire = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n\
                     fffffffffffffffff\r\n"
            .to_vec();
        assert_eq!(kind_of(wire, 1024).unwrap_err(), ErrorKind::BodyTooLarge);
        // Sach me galat hex ab bhi BadResponse hai.
        let wire = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\nzz\r\n".to_vec();
        assert_eq!(kind_of(wire, 1024).unwrap_err(), ErrorKind::BadResponse);
    }

    #[test]
    fn content_length_usize_se_bada_bhi_body_too_large() {
        let wire = b"HTTP/1.1 200 OK\r\nContent-Length: 99999999999999999999999999\r\n\r\n"
            .to_vec();
        assert_eq!(kind_of(wire, 1024).unwrap_err(), ErrorKind::BodyTooLarge);
        let wire = b"HTTP/1.1 200 OK\r\nContent-Length: abc\r\n\r\n".to_vec();
        assert_eq!(kind_of(wire, 1024).unwrap_err(), ErrorKind::BadResponse);
    }

    #[test]
    fn chunked_exact_cap_ok_cap_plus1_reject() {
        let ok = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n\
                   5\r\nhello\r\n5\r\n worl\r\n0\r\n\r\n"
            .to_vec();
        let resp = kind_of(ok, 10).expect("exact cap chunked chalega");
        assert_eq!(resp.body.len(), 10);
        let over = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n\
                     5\r\nhello\r\n6\r\n world\r\n0\r\n\r\n"
            .to_vec();
        assert_eq!(kind_of(over, 10).unwrap_err(), ErrorKind::BodyTooLarge);
    }

    #[test]
    fn eof_exact_cap_ok_cap_plus1_reject() {
        let ok = b"HTTP/1.1 200 OK\r\nConnection: close\r\n\r\n0123456789".to_vec();
        assert_eq!(kind_of(ok, 10).expect("exact cap EOF chalega").body.len(), 10);
        let over = b"HTTP/1.1 200 OK\r\nConnection: close\r\n\r\n0123456789A".to_vec();
        assert_eq!(kind_of(over, 10).unwrap_err(), ErrorKind::BodyTooLarge);
    }

    #[test]
    fn header_block_cap_terminator_wale_fill_me_bhi() {
        // Header cap 64: block usse bada, par terminator maujud hai.
        let mut wire = Vec::new();
        wire.extend_from_slice(b"HTTP/1.1 200 OK\r\nX-Pad: ");
        wire.extend_from_slice(&[b'p'; 200]);
        wire.extend_from_slice(b"\r\nContent-Length: 0\r\n\r\n");
        let mut conn = conn_from(wire);
        let lim = Limits { max_header_bytes: 64, ..Limits::default() };
        let err = read_response_ex(&mut conn, "GET", &lim, false).unwrap_err();
        assert_eq!(err.kind, ErrorKind::HeadersTooLarge);
    }
}
