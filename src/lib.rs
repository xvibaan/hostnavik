//! HostNavik combined crate (fix6 merge staging, 2026-12-13 IST).
//! Ek fetch raasta (`fetch`), ek CookieJar type (`cookie`), ek
//! content-encoding decoder (`encoding`), env lib me (`env`), neeche
//! net parat (`net`). Purane session/wiring/direct/net-client raaste
//! hata diye gaye hain — unke niyam inhi module me jude hain.
//! Staging hi: S1 nahi, Chromium hataya nahi, production nahi, zero spend.
//! Fix6 merge: HN-P13 dump + JS parat page/js isi crate me hain;
//! kinare fix team1 base par hain. External script/document.cookie
//! bridge nahi hai.
//! Fix7 merge (2026-12-13 IST, Team2 builder): fix6 ke teeno fix ek
//! crate me — HN-P24 form/credential-redirect (`form` seam module +
//! fetch credential guard), HN-P13 EDGE (dump base/nbsp, redirect
//! scheme, gzip multi-member decoder), JS join-timeout/process-group
//! drain (`js` + supervisor). Team-wise alag copy ab is crate ke
//! peeche hain; aage ka fix yahin lagega. P24 echo-patch Team1 alag
//! se kar raha hai: uski jagah `form` + form bin + fetch
//! display_url seam hai, baaki module usse alag hain.
//! Fix8 (2026-12-13 IST, Team1 builder): HN-P24 redact patch isi
//! merged crate me ghusa — `redact` module ekmatra na-echo sach hai
//! (URL sirf origin, hostname label hash, error/Debug me bahar ki
//! string kabhi nahi), chaaro bin (env/dump/page/form) safe roop
//! chhaapte hain. Niyam: har naya fix seedha isi merged crate me
//! bane, alag tree band — warna patch band hote hue bhi row band
//! nahi hoti (fix7 sabak).
pub mod cookie;
pub mod dump;
pub mod encoding;
pub mod env;
pub mod fetch;
pub mod form;
pub mod js;
pub mod page;
pub mod redact;
/// Raw net parat crate ke andar hi hai (fix5) — bahar se raw
/// build_request/read_response/Conn/TlsConnector ka raasta band,
/// ek fetch raasta `fetch::FetchClient` hi hai.
///
/// ```compile_fail
/// use hostnavik_combined::net::http::build_request;
/// ```
/// ```compile_fail
/// use hostnavik_combined::net::tls::TlsConnector;
/// ```
/// CookieJar ke field bhi private hain — guard bypass push band:
///
/// ```compile_fail
/// let mut jar = hostnavik_combined::cookie::CookieJar::new("agent-a");
/// jar.cookies.push(hostnavik_combined::cookie::Cookie {
///     name: "__Host-x".into(), value: "plant".into(),
///     domain: "app.example.test".into(), host_only: true,
///     path: "/".into(), secure: false, http_only: false,
///     same_site: hostnavik_combined::cookie::SameSite::None,
///     expires_at: 0, origin_host: "app.example.test".into(),
///     origin_https: false, created_seq: 0,
/// });
/// ```
pub(crate) mod net;
