//! HostNavik ek fetch raasta (fix4 Team4, 2026-12-13 IST).
//!
//! Fix3 me chaar raaste the: `net::Client` (identity, jar nahi),
//! `direct::DirectClient` (gzip/deflate + session jar, br reject),
//! `combined-fetch` bin (raw socket, br + wiring jar, loopback only),
//! `env-fetch` bin (env + net client). Ye module ek hi raasta hai:
//!
//!   env plan (lib me, agar from_env) -> policy (port/hostname/IP)
//!   -> DNS saare jawab validate -> IP pin -> TCP (HTTPS par rustls,
//!   cert verify hamesha) -> request (`Accept-Encoding: br, gzip,
//!   deflate, identity` + ek CookieJar se Cookie) -> jawab (wire cap)
//!   -> duplicate Content-Encoding surakshit jod -> ek decoder
//!   (decoded cap) -> har hop ke Set-Cookie usi jar me -> redirect ho
//!   to agla hop poori jaanch ke saath.
//!
//! Suraksha seema:
//! - SSRF policy kamzor nahi: private/loopback/metadata/reserved
//!   default block; DNS ka ek bhi jawab private ho to poora block;
//!   connect validated IP par hi (pinning). Loopback sirf env testing
//!   mode ke plan se ya caller ki saaf test config se khulta hai.
//! - Caller ka `Cookie` header hata diya jata hai — jar hi ekmatra
//!   sach hai. Cross-origin redirect hop par (scheme/host/port me se
//!   kuch bhi badle, https->http downgrade samet) caller header
//!   default-strip hote hain: sirf benign allowlist
//!   (`BENIGN_REDIRECT_HEADERS`: Accept/Accept-Charset/
//!   Accept-Language/User-Agent/Content-Type/Content-Language)
//!   bachta hai. `Authorization`, `Cookie`, `Proxy-Authorization`,
//!   `X-Api-Key` aur api-key/token/secret/auth/session/signature/
//!   password/credential/private/key naam wale custom header to
//!   pakka kat-te hain, aur allowlist ke bahar ka har ajnabi custom
//!   header bhi — naam se secret pehchanna bharosa nahi hai, aur
//!   header ek baar dusre origin gaya to wapas nahi aata (fix8
//!   Team5; fix7 verifier OBSERVE: 301 cross par X-Api-Key gaya tha).
//!   Same-origin hop par header barkarar rehte hain. Ek baar kata
//!   header baad ke hop par (B->A wapas bhi) dobara nahi aata.
//!   Jar-cookie isse alag hai: har hop par jar apne host/path niyam
//!   se hi Cookie deta hai, dusre host ki cookie wahan nahi jaati.
//! - `Request::credential_body` nishan wala body (password form, fix6
//!   Team1 HN-P24; fix7 merge) sirf shuru wale origin ko jayega: har
//!   redirect hop par origin jaanch, 307/308 cross-origin BLOCK
//!   (strip nahi). 301/302/303 par body gir jata hai; same-origin
//!   chalta hai; https->http downgrade bhi cross-origin hai.
//!   Credential request ke redirect error me URL query redact hai.
//!   SEAM (fix7): echo-patch ke liye display_url + ye error roop hi
//!   fetch taraf ki jagah hai; form taraf src/form.rs + form bin hai.
//! - Cookie value kabhi log/report/metadata me nahi — sirf naam/ginti.
//!   Jar memory me hai; sealed profile save/load caller
//!   `export_jar`/`with_jar` se usi type par karta hai.
//! - zstd/compress fail-closed reject; bomb decoded cap par rukta hai;
//!   brotli/gzip trailing data reject; khaali CE token reject.
//!
//! JS parat `crate::js` isi ek raaste ke upar hai (fix6 merge).

use std::collections::HashSet;
use std::io::{Read, Write};
use std::net::{IpAddr, TcpStream, ToSocketAddrs};
use std::sync::Mutex;
use std::time::{Duration, Instant};

use crate::cookie::{now_secs, same_site, CookieJar, ReceiveOutcome};
use crate::encoding::{
    combine_content_encoding_headers, decode_content_encoding, EncodingError, ACCEPT_ENCODING,
};
use crate::env::FetchConfig;
/// Config/error pehchan ek fetch raaste se hi milti hai (fix5):
/// raw net parat `pub(crate)` hai, par `ClientConfig` ke field
/// type aur fetch ke error type caller ko naam se milne chahiye —
/// isliye sirf ye type re-export hain, koi raw function nahi.
pub use crate::net::error::{ErrorKind, NetError, NetResult};
pub use crate::net::http::Limits;
pub use crate::net::policy::Policy;
use crate::net::http::{build_request_with_ua, read_response_ex, Conn, RawResponse};
use crate::net::policy::{check_hostname, check_ip, check_port, check_resolved};
use crate::net::tls::TlsConnector;
use crate::net::url::{Host, Scheme, Url};
use crate::redact::safe_url;

#[derive(Clone)]
pub struct ClientConfig {
    pub policy: Policy,
    pub limits: Limits,
    pub max_redirects: usize,
    pub connect_timeout: Duration,
    pub read_timeout: Duration,
    pub total_timeout: Duration,
    pub max_request_body_bytes: usize,
    /// Extra CA roots (DER). Default khaali. Test/enterprise ke liye.
    pub extra_root_certs_der: Vec<Vec<u8>>,
    pub user_agent: Option<String>,
    pub proxy_url: Option<String>,
}

impl Default for ClientConfig {
    fn default() -> Self {
        Self {
            policy: Policy::default(),
            limits: Limits::default(),
            max_redirects: 5,
            connect_timeout: Duration::from_secs(5),
            read_timeout: Duration::from_secs(5),
            total_timeout: Duration::from_secs(15),
            max_request_body_bytes: 1024 * 1024,
            extra_root_certs_der: Vec::new(),
            user_agent: None,
            proxy_url: None,
        }
    }
}

#[derive(Clone, Default)]
pub struct Request {
    pub method: String, // GET / HEAD / POST
    pub headers: Vec<(String, String)>,
    pub body: Option<Vec<u8>>,
    /// Body me credential hai (password form). True ho to body sirf
    /// shuru wale URL ke origin ko (re)send hoga; cross-origin
    /// 307/308 redirect BLOCK hoga. Default false.
    pub credential_body: bool,
}

impl Request {
    pub fn get() -> Self {
        Self { method: "GET".into(), headers: Vec::new(), body: None, credential_body: false }
    }
    pub fn post(body: Vec<u8>, content_type: &str) -> Self {
        Self {
            method: "POST".into(),
            headers: vec![("Content-Type".into(), content_type.into())],
            body: Some(body),
            credential_body: false,
        }
    }
    /// Body ko credential ghoshit karo (fix6 HN-P24).
    pub fn with_credential_body(mut self) -> Self {
        self.credential_body = true;
        self
    }
}

pub struct FetchResponse {
    pub status: u16,
    pub headers: Vec<(String, String)>,
    /// Decode ke baad ka body (br/gzip/deflate khula hua).
    pub body: Vec<u8>,
    /// Wire par aaye body bytes (final hop).
    pub wire_bytes: usize,
    /// Duplicate header jod ke baad ki Content-Encoding pehchan.
    pub content_encoding: String,
    /// Data-plane: poora URL (relative action resolve ke liye).
    /// Chhaapna ho to `crate::redact::safe_url_str` se guzaaro.
    pub final_url: String,
    /// Har hop ka sirf origin (fix8 na-echo niyam).
    pub redirect_chain: Vec<String>,
    /// Is fetch chain me jar me rakhe gaye cookie (ginti; value kabhi nahi).
    pub cookies_stored: usize,
    /// Poison/malformed Set-Cookie jo jar ne refuse kiye (ginti).
    pub cookies_refused: usize,
    /// Aakhri request ke saath bheje gaye cookie ke naam (value nahi).
    pub cookie_names_sent: Vec<String>,
}

impl FetchResponse {
    pub fn header(&self, name: &str) -> Option<&str> {
        let n = name.to_ascii_lowercase();
        self.headers.iter().find(|(k, _)| *k == n).map(|(_, v)| v.as_str())
    }
    pub fn text_lossy(&self) -> String {
        String::from_utf8_lossy(&self.body).into_owned()
    }
}

/// Ek FetchClient = ek session (ek CookieJar client ke saath jeeta
/// hai, isliye alag-alag fetch me bhi cookie barkarar rehta hai).
pub struct FetchClient {
    config: ClientConfig,
    tls: TlsConnector,
    jar: Mutex<CookieJar>,
    env: Option<FetchConfig>,
}

// Fix8: purana display_url (path chhaapta tha) hata diya — URL ka
// chhapne-wala roop sirf crate::redact::safe_url hai (sirf origin),
// credential ho ya benign. Dusra redact raasta nahi bacha.

/// Cross-origin redirect hop par bachne wale benign header
/// (fix8 Team5 likha faisla). Ye allowlist hi ekmatra chhoot hai:
/// iske bahar ka har caller header katega, chahe naam benign lage
/// (X-Request-Id, X-Custom-Trace bhi) — kyunki secret wala header
/// hamesha pehchane jaane wale naam se nahi aata (X-Session,
/// X-Signature, X-Private-...), aur leak ek baar hua to wapas
/// nahi aata. Dusre origin ke liye custom header chahiye to caller
/// nayi fetch call me saaf taur par lagaye.
/// - Accept/Accept-Charset/Accept-Language/User-Agent: pehchan/
///   pasand, secret nahi (User-Agent asal me build_request_ex
///   har hop par khud lagata hai; caller override band hai).
/// - Content-Type/Content-Language: 307/308 par body dobara jata
///   hai, uski pehchan ke bina body bekaar ho jayega. 301/302/303
///   par body girne ke saath Content-Type pehle se girta hai.
const BENIGN_REDIRECT_HEADERS: &[&str] = &[
    "accept",
    "accept-charset",
    "accept-language",
    "user-agent",
    "content-type",
    "content-language",
];

/// Naam se sensitive pehchan (dusri parat, allowlist ke upar):
/// exact naam + naam ke andar ke tukde. Allowlist pehle hi in sab
/// ko kaat deta hai; ye parat isliye hai ki kal allowlist me koi
/// naam jude to sensitive naam galti se na bach jaye, aur faisla
/// code me saaf padha jaye. Naam lowercase karke jaancha jata hai,
/// isliye case-badal (AUTHORIZATION, X-API-KEY) nahi bachta.
fn is_sensitive_header(lower_name: &str) -> bool {
    const EXACT: &[&str] = &[
        "authorization",
        "proxy-authorization",
        "cookie",
        "cookie2",
        "x-api-key",
        "api-key",
        "apikey",
    ];
    if EXACT.contains(&lower_name) {
        return true;
    }
    // Naam ke tukde: api-key/token/secret to tay hain hi, saath me
    // wahi class ke aam roop (auth/session/signature/password/
    // credential/private/key). Zyada pakadna yahan surakshit hai —
    // cross-origin par allowlist ke bahar sab waise bhi kat-ta hai.
    const PARTS: &[&str] = &[
        "api-key",
        "apikey",
        "token",
        "secret",
        "auth",
        "session",
        "signature",
        "password",
        "passwd",
        "credential",
        "private",
        "key",
    ];
    PARTS.iter().any(|part| lower_name.contains(part))
}

/// Ye header cross-origin hop ke baad bachega ya nahi: sirf benign
/// allowlist, aur sensitive naam kabhi nahi.
fn header_survives_cross_origin(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    BENIGN_REDIRECT_HEADERS.contains(&lower.as_str()) && !is_sensitive_header(&lower)
}

/// Is redirect hop par header strip lagega ya nahi. Origin =
/// scheme+host+port; inme se kuch bhi badla to strip. https->http
/// downgrade alag se bhi likha hai (origin me scheme hai hi, par
/// kal origin ki paribhasha badle to bhi downgrade par strip
/// barkarar rahe). http->https upgrade bhi origin-badal hai, isliye
/// wahan bhi strip — jaan-bujh sakht faisla, caller nayi call me
/// header dobara lagaye. Same-origin par strip nahi.
fn redirect_strips_headers(from: &Url, to: &Url) -> bool {
    from.origin() != to.origin()
        || (from.scheme == Scheme::Https && to.scheme == Scheme::Http)
}

fn cookie_names(header: &str) -> Vec<String> {
    header
        .split(';')
        .filter_map(|pair| pair.trim().split_once('=').map(|(n, _)| n.trim().to_string()))
        .filter(|n| !n.is_empty())
        .collect()
}

impl FetchClient {
    /// Bina env ke: config jaisa caller ne diya (test config yahin aati hai).
    pub fn new(config: ClientConfig) -> NetResult<Self> {
        Self::with_jar(config, CookieJar::new("hostnavik-fetch"))
    }

    /// Pehle se bhara jar (sealed profile se load kiya hua) ke saath.
    pub fn with_jar(config: ClientConfig, jar: CookieJar) -> NetResult<Self> {
        let tls = TlsConnector::new(&config.extra_root_certs_der)?;
        Ok(Self { config, tls, jar: Mutex::new(jar), env: None })
    }

    /// Env lib se padh kar: timeout + testing-localhost har fetch par
    /// lagega. Galat env = Err(String), client banta hi nahi.
    pub fn from_env(config: ClientConfig) -> Result<Self, String> {
        let env = FetchConfig::from_env()?;
        Self::with_env_config(config, env)
    }

    /// Env config injection (test): wahi niyam, process env chhue bina.
    pub fn with_env_config(config: ClientConfig, env: FetchConfig) -> Result<Self, String> {
        let mut client =
            Self::new(config).map_err(|e| e.to_string())?;
        client.env = Some(env);
        Ok(client)
    }

    /// Bhare jar + env config ek saath (combined-fetch bin ka raasta).
    pub fn with_jar_and_env(
        config: ClientConfig,
        jar: CookieJar,
        env: FetchConfig,
    ) -> Result<Self, String> {
        let mut client = Self::with_jar(config, jar).map_err(|e| e.to_string())?;
        client.env = Some(env);
        Ok(client)
    }

    pub fn env_config(&self) -> Option<FetchConfig> {
        self.env
    }

    pub fn cookie_count(&self) -> usize {
        self.jar.lock().map(|j| j.len()).unwrap_or(0)
    }

    /// Jar ki copy sealed profile save ke liye (wahi ek type).
    pub fn export_jar(&self) -> CookieJar {
        self.jar.lock().map(|j| j.clone()).unwrap_or_else(|_| CookieJar::new("hostnavik-fetch"))
    }

    /// TEST-ONLY chhoot: http loopback dummy se Secure cookie set+send.
    /// Default band; production me kabhi on nahi karna.
    pub fn set_allow_loopback_secure_cookies_test_only(&self, allow: bool) {
        if let Ok(mut jar) = self.jar.lock() {
            jar.set_allow_loopback_secure_cookies_test_only(allow);
        }
    }

    pub fn fetch(&self, url_str: &str, req: Request) -> NetResult<FetchResponse> {
        // Env ho to plan lib me banta hai: timeout + loopback chhoot
        // sirf testing loopback target par. Galat URL/env-plan = error,
        // request jata hi nahi.
        let (config, fetch_url) = match &self.env {
            Some(env) => {
                let (config, plan) = env
                    .apply(&self.config, url_str)
                    .map_err(|e| NetError::new(ErrorKind::InvalidUrl, e))?;
                (config, plan.fetch_url)
            }
            None => (self.config.clone(), url_str.to_string()),
        };
        self.fetch_with_config(&config, &fetch_url, req)
    }

    fn fetch_with_config(
        &self,
        config: &ClientConfig,
        url_str: &str,
        mut req: Request,
    ) -> NetResult<FetchResponse> {
        // Jar hi cookie ka ekmatra source hai; caller-cookie aage
        // badhaya to cross-origin leak aur jar se takraav dono hote.
        req.headers.retain(|(name, _)| !name.eq_ignore_ascii_case("cookie"));

        // Checked (fix5): caller ka hadd se bada total_timeout
        // Instant jod par panic na kare — fail-closed error.
        let deadline = Instant::now().checked_add(config.total_timeout).ok_or_else(|| {
            NetError::new(ErrorKind::InvalidUrl, "total_timeout hadd se bada hai")
        })?;
        let mut url = Url::parse(url_str)?;
        // Credential body ka langar: shuru wala origin (chain A->A->B
        // me B wala hop bhi rukega).
        let initial_origin = url.origin();
        let first_host = url.host.display().to_ascii_lowercase();
        let max_redirects = config.max_redirects.min(10);
        let mut chain: Vec<String> = Vec::new();
        let mut visited: HashSet<String> = HashSet::new();
        let mut cookies_stored = 0usize;
        let mut cookies_refused = 0usize;

        loop {
            let canonical = url.to_string_canonical();
            if !visited.insert(canonical.clone()) {
                return Err(NetError::new(
                    ErrorKind::RedirectLoop,
                    format!("redirect loop: {} dobara aaya", safe_url(&url)),
                ));
            }
            if Instant::now() >= deadline {
                return Err(NetError::new(
                    ErrorKind::Timeout,
                    "total deadline khatam (redirect se pehle)",
                ));
            }

            let host = url.host.display();
            let cross_site = !same_site(&first_host, &host);
            let cookie_header = self.jar.lock().ok().and_then(|mut jar| {
                jar.header_for(
                    &host,
                    &url.path,
                    url.scheme == Scheme::Https,
                    cross_site,
                    req.method.eq_ignore_ascii_case("GET"),
                    now_secs(),
                )
            });
            let cookie_names_sent =
                cookie_header.as_deref().map(cookie_names).unwrap_or_default();

            let raw = self.fetch_once(config, &url, &req, cookie_header.as_deref(), deadline)?;

            // Har hop ke Set-Cookie usi ek jar me — redirect wala bhi.
            if let Ok(mut jar) = self.jar.lock() {
                for (name, value) in &raw.headers {
                    if name == "set-cookie" {
                        match jar.receive(
                            value,
                            &host,
                            &url.path,
                            url.scheme == Scheme::Https,
                            now_secs(),
                        ) {
                            Ok(ReceiveOutcome::Stored) => cookies_stored += 1,
                            Ok(_) => {}
                            Err(_) => cookies_refused += 1,
                        }
                    }
                }
            }

            let is_redirect = matches!(raw.status, 301 | 302 | 303 | 307 | 308);
            if !is_redirect {
                // Duplicate Content-Encoding: saare header kram se jod
                // (F1), last-wins kabhi nahi; phir ek decoder, cap ke saath.
                let ce_values: Vec<&str> = raw
                    .headers
                    .iter()
                    .filter(|(n, _)| n == "content-encoding")
                    .map(|(_, v)| v.as_str())
                    .collect();
                let combined = combine_content_encoding_headers(&ce_values)
                    .map_err(|e| encoding_net_error(e, config.limits.max_body_bytes))?;
                let encoding = combined.clone().unwrap_or_else(|| "identity".to_string());
                let wire_bytes = raw.body.len();
                // Fix5: body-khaali jawab (HEAD method, 204, 304, 1xx)
                // par decode chhodo — asal server HEAD/304 par GET
                // wala Content-Encoding bhejta hai par body nahi;
                // pehle khaali wire decoder me jaakar gzip corrupt /
                // br empty-wire error deta tha aur raasta toot-ta tha.
                // CE pehchan report me barkarar hai, khaali token /
                // hadd se zyada header upar combine me hi reject hai,
                // aur ajnabee coding (zstd) yahan bhi fail-closed
                // reject hai — sirf khaali wire kholna chhoda hai.
                // Body wala jawab (200 CL=0 + gzip samet) pehle jaisa
                // sakht hai: khaali gzip/br wahan corrupt hi rahega.
                let no_body = req.method.eq_ignore_ascii_case("HEAD")
                    || matches!(raw.status, 204 | 304)
                    || (100..200).contains(&raw.status);
                let body = if no_body {
                    if let Some(enc) = &combined {
                        for part in enc.split(',') {
                            let part = part.trim();
                            if !matches!(part, "identity" | "gzip" | "x-gzip" | "deflate" | "br") {
                                return Err(NetError::new(
                                    ErrorKind::UnsupportedEncoding,
                                    "content-encoding supported nahi (fail-closed, value chhapi nahi)".to_string(),
                                ));
                            }
                        }
                    }
                    Vec::new()
                } else {
                    decode_content_encoding(
                        combined.as_deref(),
                        &raw.body,
                        config.limits.max_body_bytes,
                    )
                    .map_err(|e| encoding_net_error(e, config.limits.max_body_bytes))?
                };
                return Ok(FetchResponse {
                    status: raw.status,
                    headers: raw.headers,
                    body,
                    wire_bytes,
                    content_encoding: encoding,
                    final_url: canonical,
                    redirect_chain: chain,
                    cookies_stored,
                    cookies_refused,
                    cookie_names_sent,
                });
            }

            let location = raw
                .header("location")
                .ok_or_else(|| {
                    NetError::new(
                        ErrorKind::BadResponse,
                        "redirect status hai par Location header nahi",
                    )
                })?
                .to_string();
            if chain.len() >= max_redirects {
                // Fix8 na-echo niyam: raw Location error me kabhi nahi
                // (path/query me token ho sakta hai), credential ho ya
                // benign — sirf origin.
                let detail = format!("aakhri origin: {}", safe_url(&url));
                return Err(NetError::new(
                    ErrorKind::TooManyRedirects,
                    format!("{max_redirects} redirect se zyada ({detail})"),
                ));
            }
            let next = url.resolve_redirect(&location)?;
            if url.scheme == Scheme::Https
                && next.scheme == Scheme::Http
                && !config.policy.allow_https_downgrade
            {
                return Err(NetError::new(
                    ErrorKind::DowngradeBlocked,
                    format!(
                        "https -> http downgrade block: {} -> {}",
                        safe_url(&url),
                        safe_url(&next)
                    ),
                ));
            }
            // Fix6 HN-P24: credential body dusre origin ko dobara nahi.
            let body_will_resend = req.body.is_some()
                && raw.status != 303
                && !(matches!(raw.status, 301 | 302)
                    && req.method.eq_ignore_ascii_case("POST"));
            if req.credential_body && body_will_resend && next.origin() != initial_origin {
                return Err(NetError::new(
                    ErrorKind::CredentialRedirectBlocked,
                    format!(
                        "credential body cross-origin redirect par dobara nahi bheja gaya: {} -> {} (status {})",
                        safe_url(&url),
                        safe_url(&next),
                        raw.status
                    ),
                ));
            }
            match raw.status {
                303 => {
                    req.method = "GET".into();
                    req.body = None;
                    req.headers
                        .retain(|(name, _)| !name.eq_ignore_ascii_case("content-type"));
                }
                301 | 302 if req.method.eq_ignore_ascii_case("POST") => {
                    req.method = "GET".into();
                    req.body = None;
                    req.headers
                        .retain(|(name, _)| !name.eq_ignore_ascii_case("content-type"));
                }
                _ => {}
            }
            // Fix8 Team5: cross-origin hop (downgrade samet) par
            // caller header default-strip — sirf benign allowlist
            // bachta hai (upar BENIGN_REDIRECT_HEADERS ka faisla).
            // Pehle sirf Authorization/Proxy-Authorization kat-te
            // the, X-Api-Key jaise header dusre origin ja sakte the
            // (fix7 verifier OBSERVE). retain req par hi lagta hai,
            // isliye kata header baad ke hop par wapas nahi aata.
            if redirect_strips_headers(&url, &next) {
                req.headers
                    .retain(|(name, _)| header_survives_cross_origin(name));
            }
            chain.push(safe_url(&url)); // chain metadata hai: sirf origin (fix8)
            url = next;
        }
    }

    fn fetch_once(
        &self,
        config: &ClientConfig,
        url: &Url,
        req: &Request,
        cookie_header: Option<&str>,
        deadline: Instant,
    ) -> NetResult<RawResponse> {
        let policy = &config.policy;
        check_port(url.port, policy)?;
        if let Some(body) = &req.body {
            if body.len() > config.max_request_body_bytes {
                return Err(NetError::new(
                    ErrorKind::BodyTooLarge,
                    format!(
                        "request body {} bytes cap {} se bada",
                        body.len(),
                        config.max_request_body_bytes
                    ),
                ));
            }
        }
        // SSRF check on target host first (always enforced before direct or proxied connect)
        let mut direct_addrs: Vec<IpAddr> = Vec::new();
        match &url.host {
            Host::Ip(ip) => {
                check_ip(*ip, policy)?;
                direct_addrs.push(*ip);
            }
            Host::Name(name) => {
                check_hostname(name)?;
                if config.proxy_url.is_none() {
                    let resolved: Vec<IpAddr> = (name.as_str(), url.port)
                        .to_socket_addrs()
                        .map_err(|e| NetError::new(ErrorKind::Dns, format!("DNS fail (kind: {:?}, host chhapa nahi)", e.kind())))?
                        .map(|sa| sa.ip())
                        .collect();
                    for ip in resolved {
                        if !direct_addrs.contains(&ip) {
                            direct_addrs.push(ip);
                        }
                    }
                    check_resolved(&direct_addrs, policy)?;
                }
            }
        }

        let mut via_http_proxy = false;
        let mut http_proxy_auth_b64: Option<String> = None;
        let socket: TcpStream = if let Some(ref proxy_str) = config.proxy_url {
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                return Err(NetError::new(ErrorKind::Timeout, "proxy connect deadline expired"));
            }
            let timeout = config.connect_timeout.min(remaining);
            let is_socks5 = proxy_str.starts_with("socks5://") || proxy_str.starts_with("socks5h://");
            let authority = proxy_str
                .trim_start_matches("http://")
                .trim_start_matches("https://")
                .trim_start_matches("socks5://")
                .trim_start_matches("socks5h://")
                .split('/')
                .next()
                .unwrap_or("");
            let (proxy_creds, host_port): (Option<(&str, &str)>, &str) =
                if let Some((userinfo, hp)) = authority.rsplit_once('@') {
                    let (u, p) = userinfo.split_once(':').unwrap_or((userinfo, ""));
                    (Some((u, p)), hp)
                } else {
                    (None, authority)
                };
            let p_addr = host_port
                .to_socket_addrs()
                .map_err(|e| NetError::new(ErrorKind::Connect, format!("proxy resolve fail: {e}")))?
                .next()
                .ok_or_else(|| NetError::new(ErrorKind::Connect, "proxy address empty"))?;
            let mut s = TcpStream::connect_timeout(&p_addr, timeout)
                .map_err(|e| NetError::new(ErrorKind::Connect, format!("proxy connect fail: {e}")))?;
            let _ = s.set_read_timeout(Some(timeout));
            let _ = s.set_write_timeout(Some(timeout));
            if is_socks5 {
                // RFC 1928 SOCKS5 handshake + optional RFC 1929 Username/Password auth
                if proxy_creds.is_some() {
                    s.write_all(&[0x05, 0x02, 0x00, 0x02])
                        .map_err(|e| NetError::new(ErrorKind::Connect, format!("socks5 greet fail: {e}")))?;
                } else {
                    s.write_all(&[0x05, 0x01, 0x00])
                        .map_err(|e| NetError::new(ErrorKind::Connect, format!("socks5 greet fail: {e}")))?;
                }
                let mut g_resp = [0u8; 2];
                s.read_exact(&mut g_resp)
                    .map_err(|e| NetError::new(ErrorKind::Connect, format!("socks5 greet read fail: {e}")))?;
                if g_resp[0] != 0x05 {
                    return Err(NetError::new(ErrorKind::Connect, "socks5 invalid version"));
                }
                if g_resp[1] == 0x02 {
                    let (u, p) = proxy_creds
                        .ok_or_else(|| NetError::new(ErrorKind::Connect, "socks5 requires credentials"))?;
                    let (ub, pb) = (u.as_bytes(), p.as_bytes());
                    if ub.len() > 255 || pb.len() > 255 {
                        return Err(NetError::new(ErrorKind::Connect, "socks5 credentials too long"));
                    }
                    let mut auth_pkt = Vec::with_capacity(3 + ub.len() + pb.len());
                    auth_pkt.push(0x01);
                    auth_pkt.push(ub.len() as u8);
                    auth_pkt.extend_from_slice(ub);
                    auth_pkt.push(pb.len() as u8);
                    auth_pkt.extend_from_slice(pb);
                    s.write_all(&auth_pkt)
                        .map_err(|e| NetError::new(ErrorKind::Connect, format!("socks5 auth write fail: {e}")))?;
                    let mut a_resp = [0u8; 2];
                    s.read_exact(&mut a_resp)
                        .map_err(|e| NetError::new(ErrorKind::Connect, format!("socks5 auth read fail: {e}")))?;
                    if a_resp[1] != 0x00 {
                        return Err(NetError::new(ErrorKind::Connect, "socks5 auth rejected"));
                    }
                } else if g_resp[1] != 0x00 {
                    return Err(NetError::new(ErrorKind::Connect, "socks5 auth method rejected"));
                }
                let mut req_pkt = vec![0x05, 0x01, 0x00];
                match &url.host {
                    Host::Ip(IpAddr::V4(v4)) => {
                        req_pkt.push(0x01);
                        req_pkt.extend_from_slice(&v4.octets());
                    }
                    Host::Ip(IpAddr::V6(v6)) => {
                        req_pkt.push(0x04);
                        req_pkt.extend_from_slice(&v6.octets());
                    }
                    Host::Name(name) => {
                        let nb = name.as_bytes();
                        if nb.len() > 255 {
                            return Err(NetError::new(ErrorKind::Connect, "socks5 host too long"));
                        }
                        req_pkt.push(0x03);
                        req_pkt.push(nb.len() as u8);
                        req_pkt.extend_from_slice(nb);
                    }
                }
                req_pkt.extend_from_slice(&url.port.to_be_bytes());
                s.write_all(&req_pkt)
                    .map_err(|e| NetError::new(ErrorKind::Connect, format!("socks5 connect write fail: {e}")))?;
                let mut hdr = [0u8; 4];
                s.read_exact(&mut hdr)
                    .map_err(|e| NetError::new(ErrorKind::Connect, format!("socks5 connect read fail: {e}")))?;
                if hdr[0] != 0x05 || hdr[1] != 0x00 {
                    return Err(NetError::new(ErrorKind::Connect, format!("socks5 connect status {}", hdr[1])));
                }
                let skip = match hdr[3] {
                    0x01 => 4 + 2,
                    0x04 => 16 + 2,
                    0x03 => {
                        let mut l = [0u8; 1];
                        s.read_exact(&mut l).map_err(|e| NetError::new(ErrorKind::Connect, format!("socks5 atyp read: {e}")))?;
                        (l[0] as usize) + 2
                    }
                    _ => return Err(NetError::new(ErrorKind::Connect, "socks5 unknown atyp")),
                };
                let mut discard = vec![0u8; skip];
                s.read_exact(&mut discard)
                    .map_err(|e| NetError::new(ErrorKind::Connect, format!("socks5 tail read: {e}")))?;
            } else if matches!(url.scheme, Scheme::Https) {
                // HTTP CONNECT tunnel for HTTPS (with optional Proxy-Authorization: Basic)
                let target = format!("{}:{}", url.host.display(), url.port);
                let auth_hdr = if let Some((u, p)) = proxy_creds {
                    format!("Proxy-Authorization: Basic {}\r\n", basic_b64(&format!("{u}:{p}")))
                } else {
                    String::new()
                };
                let conn_req = format!(
                    "CONNECT {target} HTTP/1.1\r\nHost: {target}\r\nProxy-Connection: Keep-Alive\r\n{auth_hdr}\r\n"
                );
                s.write_all(conn_req.as_bytes())
                    .map_err(|e| NetError::new(ErrorKind::Connect, format!("http proxy CONNECT write fail: {e}")))?;
                let mut buf = [0u8; 1024];
                let n = s.read(&mut buf)
                    .map_err(|e| NetError::new(ErrorKind::Connect, format!("http proxy CONNECT read fail: {e}")))?;
                let status_line = String::from_utf8_lossy(&buf[..n]);
                if !status_line.contains(" 200") {
                    return Err(NetError::new(ErrorKind::Connect, "http proxy CONNECT rejected"));
                }
            } else {
                via_http_proxy = true;
                if let Some((u, p)) = proxy_creds {
                    http_proxy_auth_b64 = Some(basic_b64(&format!("{u}:{p}")));
                }
            }
            s
        } else {
            let mut last_err: Option<NetError> = None;
            let mut sock_opt: Option<TcpStream> = None;
            for ip in &direct_addrs {
                let remaining = deadline.saturating_duration_since(Instant::now());
                if remaining.is_zero() {
                    return Err(NetError::new(ErrorKind::Timeout, "connect se pehle deadline khatam"));
                }
                let timeout = config.connect_timeout.min(remaining);
                match TcpStream::connect_timeout(&std::net::SocketAddr::new(*ip, url.port), timeout) {
                    Ok(s) => {
                        sock_opt = Some(s);
                        break;
                    }
                    Err(e) => {
                        let kind = if e.kind() == std::io::ErrorKind::TimedOut {
                            ErrorKind::Timeout
                        } else {
                            ErrorKind::Connect
                        };
                        last_err = Some(NetError::new(
                            kind,
                            format!("connect {ip}:{} fail: {e}", url.port),
                        ));
                    }
                }
            }
            sock_opt.ok_or_else(|| {
                last_err
                    .unwrap_or_else(|| NetError::new(ErrorKind::Connect, "koi address connect nahi hua"))
            })?
        };
        let _ = socket.set_nodelay(true);
        let remaining = deadline.saturating_duration_since(Instant::now());
        let sock_timeout = config.read_timeout.min(remaining).max(Duration::from_millis(1));
        let _ = socket.set_read_timeout(Some(sock_timeout));
        let _ = socket.set_write_timeout(Some(sock_timeout));
        let timeout_handle = socket.try_clone().ok();

        let host_header = if url.explicit_port && url.port != url.scheme.default_port() {
            format!("{}:{}", url.host.display(), url.port)
        } else {
            url.host.display()
        };
        let mut headers = req.headers.clone();
        if let Some(cookie) = cookie_header {
            headers.push(("Cookie".to_string(), cookie.to_string()));
        }
        if let Some(ref b64) = http_proxy_auth_b64 {
            headers.push(("Proxy-Authorization".to_string(), format!("Basic {b64}")));
        }
        // Ek decoder cap ke saath maujood hai, isliye br+gzip+deflate
        // maangna surakshit hai (wire cap + decoded cap dono lage hain).
        let req_target = if via_http_proxy {
            format!("http://{host_header}{}", url.request_target())
        } else {
            url.request_target()
        };
        let request_bytes = build_request_with_ua(
            &req.method,
            &req_target,
            &host_header,
            &headers,
            req.body.as_deref(),
            ACCEPT_ENCODING,
            config.user_agent.as_deref(),
        )?;
        let mut conn = match url.scheme {
            Scheme::Http => {
                Conn::new(Box::new(socket), timeout_handle, deadline, config.read_timeout)
            }
            Scheme::Https => {
                let tls_stream = self.tls.wrap(socket, &url.host.server_name())?;
                Conn::new(Box::new(tls_stream), timeout_handle, deadline, config.read_timeout)
            }
        };
        conn.write_all(&request_bytes)?;
        read_response_ex(&mut conn, &req.method, &config.limits, true)
    }
}

fn encoding_net_error(e: EncodingError, cap: usize) -> NetError {
    match e {
        EncodingError::TooLarge => NetError::new(
            ErrorKind::BodyTooLarge,
            format!("decode cap {cap} byte cross (bomb?)"),
        ),
        EncodingError::Unsupported(_) => NetError::new(
            ErrorKind::UnsupportedEncoding,
            "content-encoding supported nahi (fail-closed, value chhapi nahi)".to_string(),
        ),
        other => NetError::new(
            ErrorKind::BadResponse,
            format!("content-encoding data kharab hai: {}", other.code()),
        ),
    }
}

/// Debug bhi log raasta hai (fix8 na-echo niyam): header value, body,
/// extra-root bytes kabhi nahi — sirf hash-pehchan/ginti/origin.
impl std::fmt::Debug for ClientConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ClientConfig")
            .field("max_redirects", &self.max_redirects)
            .field("extra_root_certs", &self.extra_root_certs_der.len())
            .finish_non_exhaustive()
    }
}

impl std::fmt::Debug for Request {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Fix9: header-naam verbatim nahi, hash-pehchan; method sirf
        // allowlist shabd (caller diya shabd bhi bahar ki string hai).
        let names: Vec<String> = self
            .headers
            .iter()
            .map(|(n, _)| crate::redact::safe_header_name(n))
            .collect();
        let method = match self.method.to_ascii_uppercase().as_str() {
            "GET" => "GET",
            "HEAD" => "HEAD",
            "POST" => "POST",
            "PUT" => "PUT",
            "PATCH" => "PATCH",
            "DELETE" => "DELETE",
            "OPTIONS" => "OPTIONS",
            _ => "<redacted>",
        };
        f.debug_struct("Request")
            .field("method", &method)
            .field("header_names", &names)
            .field("body_bytes", &self.body.as_ref().map(|b| b.len()))
            .field("credential_body", &self.credential_body)
            .finish()
    }
}

impl std::fmt::Debug for FetchResponse {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Fix9: server header-naam verbatim nahi, hash-pehchan.
        let names: Vec<String> = self
            .headers
            .iter()
            .map(|(n, _)| crate::redact::safe_header_name(n))
            .collect();
        f.debug_struct("FetchResponse")
            .field("status", &self.status)
            .field("header_names", &names)
            .field("body_bytes", &self.body.len())
            .field("final_origin", &crate::redact::safe_url_str(&self.final_url))
            .field("redirect_chain", &self.redirect_chain)
            .field("cookies_stored", &self.cookies_stored)
            .field("cookies_refused", &self.cookies_refused)
            .finish()
    }
}

#[cfg(test)]
mod header_strip_tests {
    use super::*;

    #[test]
    fn sensitive_naam_cross_origin_nahi_bachte() {
        // Tay strip-list (fix8 Team5 faisla) + wahi class ke roop,
        // case-badal samet. Dummy naam hi hain, asal secret nahi.
        for name in [
            "Authorization",
            "AUTHORIZATION",
            "Cookie",
            "cookie2",
            "Proxy-Authorization",
            "X-Api-Key",
            "X-API-KEY",
            "x-Api-Key",
            "Api-Key",
            "ApiKey",
            "X-ApiKey",
            "X-Auth-Token",
            "Access-Token",
            "Refresh-Token",
            "X-Secret",
            "My-Secret-Header",
            "X-Session-Id",
            "X-Signature",
            "X-Password",
            "X-Credential",
            "X-Private-Key",
            "X-Key",
            "X-Custom-Auth",
        ] {
            assert!(
                !header_survives_cross_origin(name),
                "{name} cross-origin bach gaya"
            );
            assert!(
                is_sensitive_header(&name.to_ascii_lowercase()),
                "{name} sensitive pehchana nahi gaya"
            );
        }
    }

    #[test]
    fn benign_allowlist_bachta_hai_ajnabi_katta_hai() {
        // Benign allowlist overblock nahi hota.
        for name in [
            "Accept",
            "accept-charset",
            "Accept-Language",
            "User-Agent",
            "Content-Type",
            "Content-Language",
        ] {
            assert!(header_survives_cross_origin(name), "{name} kat gaya");
        }
        // Default-strip: allowlist ke bahar ka benign-lagne wala
        // custom bhi katega (jaan-bujh trade-off, upar faisla).
        for name in ["X-Request-Id", "X-Custom-Trace", "Referer", "Range", "Cache-Control"] {
            assert!(
                !header_survives_cross_origin(name),
                "{name} ajnabi hote hue bach gaya"
            );
        }
    }

    #[test]
    fn strip_faisla_origin_aur_downgrade_par() {
        let a = Url::parse("http://127.0.0.1:8123/login").unwrap();
        let same = Url::parse("http://127.0.0.1:8123/dashboard").unwrap();
        let cross_host = Url::parse("http://127.0.0.2:8123/collect").unwrap();
        let cross_port = Url::parse("http://127.0.0.1:9999/collect").unwrap();
        let https_same = Url::parse("https://127.0.0.1:8123/login").unwrap();
        let http_same = Url::parse("http://127.0.0.1:8123/login").unwrap();
        assert!(!redirect_strips_headers(&a, &same), "same-origin strip lag gaya");
        assert!(redirect_strips_headers(&a, &cross_host), "cross-host strip nahi");
        assert!(redirect_strips_headers(&a, &cross_port), "cross-port strip nahi");
        // Downgrade https->http, host/port wahi ho tab bhi strip.
        assert!(
            redirect_strips_headers(&https_same, &http_same),
            "downgrade par strip nahi"
        );
        // Upgrade http->https bhi origin-badal hai: strip (sakht faisla).
        assert!(
            redirect_strips_headers(&http_same, &https_same),
            "upgrade par strip nahi"
        );
    }
}

fn basic_b64(input: &str) -> String {
    const TBL: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let bytes = input.as_bytes();
    let mut out = String::with_capacity((bytes.len() + 2) / 3 * 4);
    for chunk in bytes.chunks(3) {
        let b0 = chunk[0] as u32;
        let b1 = if chunk.len() > 1 { chunk[1] as u32 } else { 0 };
        let b2 = if chunk.len() > 2 { chunk[2] as u32 } else { 0 };
        let n = (b0 << 16) | (b1 << 8) | b2;
        out.push(TBL[((n >> 18) & 63) as usize] as char);
        out.push(TBL[((n >> 12) & 63) as usize] as char);
        out.push(if chunk.len() > 1 { TBL[((n >> 6) & 63) as usize] as char } else { '=' });
        out.push(if chunk.len() > 2 { TBL[(n & 63) as usize] as char } else { '=' });
    }
    out
}
