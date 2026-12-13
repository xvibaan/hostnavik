//! Fix8 Team5 saboot: cross-origin redirect hop par sensitive
//! header strip (fix7 verifier OBSERVE — 301 cross par X-Api-Key
//! collect server ko gaya tha). Faisla default-strip hai: sirf
//! benign allowlist (Accept/Accept-Charset/Accept-Language/
//! User-Agent/Content-Type/Content-Language) bachta hai;
//! Authorization/Cookie/Proxy-Authorization/X-Api-Key aur
//! api-key/token/secret naam wale custom pakka kat-te hain, ajnabi
//! custom bhi. Same-origin par barkarar. Dummy/local hi —
//! 127.0.0.1 / 127.0.0.2 dummy server, header value sab dummy.

use std::io::{Read, Write};
use std::net::TcpListener;
use std::sync::{Arc, Mutex};
use std::thread;

use hostnavik_combined::fetch::{ClientConfig, FetchClient, Request};

#[derive(Clone, Debug)]
struct Seen {
    method: String,
    path: String,
    head: String, // poora header hissa, jaisa wire par aaya
    body: String,
}

impl Seen {
    fn has_header(&self, name: &str) -> bool {
        let prefix = format!("{}:", name.to_ascii_lowercase());
        self.head
            .lines()
            .skip(1)
            .any(|l| l.to_ascii_lowercase().starts_with(&prefix))
    }
    fn head_contains(&self, needle: &str) -> bool {
        self.head.to_ascii_lowercase().contains(&needle.to_ascii_lowercase())
    }
}

/// Ek dummy server: har request record, jawab path se tay.
/// `routes`: path -> (status, Location, extra header line ya "").
fn serve(
    bind: &str,
    routes: Vec<(&'static str, u16, String, &'static str)>,
) -> (u16, Arc<Mutex<Vec<Seen>>>) {
    let listener = TcpListener::bind(bind).unwrap();
    let port = listener.local_addr().unwrap().port();
    let seen = Arc::new(Mutex::new(Vec::new()));
    let seen2 = seen.clone();
    thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut sock) = stream else { break };
            let seen3 = seen2.clone();
            let routes = routes.clone();
            thread::spawn(move || {
                let mut buf = Vec::new();
                let mut chunk = [0u8; 4096];
                loop {
                    let r = sock.read(&mut chunk).unwrap_or(0);
                    if r == 0 {
                        break;
                    }
                    buf.extend_from_slice(&chunk[..r]);
                    let text = String::from_utf8_lossy(&buf);
                    if let Some(hend) = text.find("\r\n\r\n") {
                        let clen: usize = text[..hend]
                            .lines()
                            .find_map(|l| {
                                l.to_ascii_lowercase()
                                    .strip_prefix("content-length:")
                                    .and_then(|v| v.trim().parse().ok())
                            })
                            .unwrap_or(0);
                        if buf.len() >= hend + 4 + clen {
                            break;
                        }
                    }
                }
                let text = String::from_utf8_lossy(&buf).into_owned();
                let mut parts = text.splitn(2, "\r\n\r\n");
                let head = parts.next().unwrap_or("").to_string();
                let body = parts.next().unwrap_or("").to_string();
                let mut first = head.lines().next().unwrap_or("").split_whitespace();
                let method = first.next().unwrap_or("").to_string();
                let path = first.next().unwrap_or("").to_string();
                seen3.lock().unwrap().push(Seen {
                    method: method.clone(),
                    path: path.clone(),
                    head,
                    body,
                });
                let bare = path.split('?').next().unwrap_or("").to_string();
                let resp = match routes.iter().find(|(p, _, _, _)| *p == bare) {
                    Some((_, status, loc, extra)) => format!(
                        "HTTP/1.1 {status} R\r\nLocation: {loc}\r\n{extra}Content-Length: 0\r\nConnection: close\r\n\r\n"
                    ),
                    None => {
                        let echo = format!("ok method={method} path={path}");
                        format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{echo}",
                            echo.len()
                        )
                    }
                };
                let _ = sock.write_all(resp.as_bytes());
            });
        }
    });
    (port, seen)
}

fn client(ports: &[u16]) -> FetchClient {
    let mut cfg = ClientConfig::default();
    cfg.policy.allow_loopback = true;
    cfg.policy.allowed_ports = ports.to_vec();
    FetchClient::new(cfg).unwrap()
}

/// Sensitive + ajnabi + benign header wala benign POST (credential
/// nishan nahi — body wala guard alag hai, yahan header naap hai).
/// Saari value dummy hain.
fn header_wala_post() -> Request {
    let mut req = Request::post(b"q=host+navik".to_vec(), "text/plain");
    for (name, value) in [
        ("Authorization", "Bearer dummy-auth-value"),
        ("Proxy-Authorization", "Basic dummy-proxy-value"),
        ("X-Api-Key", "dummy-api-key-value"),
        ("X-Auth-Token", "dummy-token-value"),
        ("X-Secret", "dummy-secret-value"),
        ("ApiKey", "dummy-apikey2-value"),
        ("X-Session-Id", "dummy-session-value"),
        ("X-Custom-Trace", "dummy-trace-value"),
        ("Cookie", "caller=dummy-caller-cookie"),
        ("Accept", "application/x-dummy-accept"),
        ("Accept-Language", "hi-IN-dummy"),
    ] {
        req.headers.push((name.into(), value.into()));
    }
    req
}

const SENSITIVE_NAMES: &[&str] = &[
    "authorization",
    "proxy-authorization",
    "x-api-key",
    "x-auth-token",
    "x-secret",
    "apikey",
    "x-session-id",
    "x-custom-trace",
    "cookie",
];
const SENSITIVE_VALUES: &[&str] = &[
    "dummy-auth-value",
    "dummy-proxy-value",
    "dummy-api-key-value",
    "dummy-token-value",
    "dummy-secret-value",
    "dummy-apikey2-value",
    "dummy-session-value",
    "dummy-trace-value",
    "dummy-caller-cookie",
];

fn assert_sensitive_absent(seen: &Seen, kahan: &str) {
    for name in SENSITIVE_NAMES {
        assert!(!seen.has_header(name), "{kahan}: {name} header gaya\n{}", seen.head);
    }
    for value in SENSITIVE_VALUES {
        assert!(!seen.head_contains(value), "{kahan}: {value} value gaya\n{}", seen.head);
    }
}

fn assert_benign_present(seen: &Seen, kahan: &str) {
    // Caller Accept + Accept-Language allowlist se bache, aur
    // andar wala User-Agent har hop par lagta hai (overblock nahi).
    assert!(seen.head_contains("application/x-dummy-accept"), "{kahan}: Accept kata\n{}", seen.head);
    assert!(seen.head_contains("hi-IN-dummy"), "{kahan}: Accept-Language kata\n{}", seen.head);
    assert!(seen.has_header("user-agent"), "{kahan}: User-Agent nahi\n{}", seen.head);
}

#[test]
fn cross_origin_sab_status_par_sensitive_strip_benign_barkarar() {
    let (port_b, seen_b) = serve("127.0.0.2:0", vec![]);
    let routes: Vec<(&'static str, u16, String, &'static str)> = [301u16, 302, 303, 307, 308]
        .iter()
        .map(|status| {
            let path: &'static str = match status {
                301 => "/r301",
                302 => "/r302",
                303 => "/r303",
                307 => "/r307",
                _ => "/r308",
            };
            (path, *status, format!("http://127.0.0.2:{port_b}/collect"), "")
        })
        .collect();
    let (port_a, seen_a) = serve("127.0.0.1:0", routes);
    let c = client(&[port_a, port_b]);

    for (i, status) in [301u16, 302, 303, 307, 308].iter().enumerate() {
        let resp = c
            .fetch(&format!("http://127.0.0.1:{port_a}/r{status}"), header_wala_post())
            .unwrap();
        assert_eq!(resp.status, 200, "status {status}");
        // Pehle hop (A) par sensitive gaya tha — strip redirect par
        // hua, ye saboot hai ki test khaali nahi pass ho raha.
        // Caller Cookie A par bhi nahi (jar hi ekmatra sach hai).
        let a = seen_a.lock().unwrap()[i].clone();
        assert!(a.has_header("x-api-key"), "A par X-Api-Key bheja hi nahi gaya ({status})");
        assert!(a.has_header("authorization"), "A par Authorization bheja hi nahi gaya ({status})");
        assert!(!a.has_header("cookie"), "caller Cookie A par gaya ({status})");
        // Dusra origin (B collect): sensitive/ajnabi sab kata.
        let b = seen_b.lock().unwrap()[i].clone();
        assert_sensitive_absent(&b, &format!("B collect status {status}"));
        assert_benign_present(&b, &format!("B collect status {status}"));
        match status {
            301 | 302 | 303 => {
                // POST->GET, body + Content-Type gira (purana niyam).
                assert_eq!(b.method, "GET", "status {status}");
                assert!(b.body.is_empty(), "status {status} body gaya: {}", b.body);
                assert!(!b.has_header("content-type"), "status {status} Content-Type bacha");
            }
            _ => {
                // 307/308: body dobara, Content-Type allowlist se bacha.
                assert_eq!(b.method, "POST", "status {status}");
                assert!(b.body.contains("q=host"), "status {status} body kata");
                assert!(b.has_header("content-type"), "status {status} Content-Type kata");
            }
        }
    }
    assert_eq!(seen_b.lock().unwrap().len(), 5);
}

#[test]
fn same_origin_par_header_barkarar() {
    let (port, seen) = serve(
        "127.0.0.1:0",
        vec![
            ("/same302", 302, "/collect".to_string(), ""),
            ("/same307", 307, "/collect".to_string(), ""),
        ],
    );
    let c = client(&[port]);
    for path in ["/same302", "/same307"] {
        let resp = c
            .fetch(&format!("http://127.0.0.1:{port}{path}"), header_wala_post())
            .unwrap();
        assert_eq!(resp.status, 200, "{path}");
    }
    let seen = seen.lock().unwrap();
    assert_eq!(seen.len(), 4);
    // Dono collect (index 1 aur 3) same-origin hain: sensitive barkarar.
    for idx in [1usize, 3] {
        let collect = &seen[idx];
        assert_eq!(collect.path, "/collect");
        assert!(collect.has_header("authorization"), "same-origin Authorization kata\n{}", collect.head);
        assert!(collect.has_header("x-api-key"), "same-origin X-Api-Key kata\n{}", collect.head);
        assert!(collect.head_contains("dummy-api-key-value"));
        assert_benign_present(collect, "same-origin collect");
    }
    assert_eq!(seen[3].method, "POST");
    assert!(seen[3].body.contains("q=host"));
}

#[test]
fn chain_me_strip_aur_wapas_aane_par_bhi_nahi() {
    // A ->307 same A ->307 cross B: dusre hop par strip.
    // A ->307 cross B ->307 wapas A: kata header wapas nahi aata.
    let (port_b, seen_b) = serve("127.0.0.2:0", vec![]);
    let (port_a, seen_a) = serve(
        "127.0.0.1:0",
        vec![
            ("/hop1", 307, "/hop2".to_string(), ""),
            ("/hop2", 307, format!("http://127.0.0.2:{port_b}/collect"), ""),
        ],
    );
    // B ko wapas A bhejne wala route alag server chahiye kyunki
    // port_a pehle chahiye tha; dusra joda iske liye.
    let c = client(&[port_a, port_b]);
    let resp = c
        .fetch(&format!("http://127.0.0.1:{port_a}/hop1"), header_wala_post())
        .unwrap();
    assert_eq!(resp.status, 200);
    let a = seen_a.lock().unwrap().clone();
    assert_eq!(a.len(), 2);
    assert!(a[1].has_header("x-api-key"), "same-origin beech wala hop kata");
    let b = seen_b.lock().unwrap().clone();
    assert_eq!(b.len(), 1);
    assert_sensitive_absent(&b[0], "chain B collect");
    assert_benign_present(&b[0], "chain B collect");

    // Wapas wala joda: A2 -> B2 -> A2/collect.
    let (port_a2, seen_a2) = serve("127.0.0.1:0", vec![]);
    let (port_b2, seen_b2) = serve(
        "127.0.0.2:0",
        vec![("/back", 307, format!("http://127.0.0.1:{port_a2}/collect"), "")],
    );
    let (port_a3, _seen_a3) = serve(
        "127.0.0.1:0",
        vec![("/go", 307, format!("http://127.0.0.2:{port_b2}/back"), "")],
    );
    let c2 = client(&[port_a2, port_b2, port_a3]);
    let resp = c2
        .fetch(&format!("http://127.0.0.1:{port_a3}/go"), header_wala_post())
        .unwrap();
    assert_eq!(resp.status, 200);
    let b2 = seen_b2.lock().unwrap().clone();
    assert_eq!(b2.len(), 1);
    assert_sensitive_absent(&b2[0], "wapas-chain B");
    let a2 = seen_a2.lock().unwrap().clone();
    assert_eq!(a2.len(), 1);
    assert_sensitive_absent(&a2[0], "wapas aaya A collect (header dobara nahi aana chahiye)");
    assert_benign_present(&a2[0], "wapas aaya A collect");
}

#[test]
fn cross_port_same_host_par_bhi_strip() {
    // Origin me port hai: host wahi, port badla to bhi strip.
    let (port_b, seen_b) = serve("127.0.0.1:0", vec![]);
    let (port_a, _seen_a) = serve(
        "127.0.0.1:0",
        vec![("/r307", 307, format!("http://127.0.0.1:{port_b}/collect"), "")],
    );
    let c = client(&[port_a, port_b]);
    let resp = c
        .fetch(&format!("http://127.0.0.1:{port_a}/r307"), header_wala_post())
        .unwrap();
    assert_eq!(resp.status, 200);
    let b = seen_b.lock().unwrap().clone();
    assert_eq!(b.len(), 1);
    assert_sensitive_absent(&b[0], "cross-port collect");
    assert_benign_present(&b[0], "cross-port collect");
}

#[test]
fn case_badal_aur_duplicate_header_bhi_katte_hain() {
    let (port_b, seen_b) = serve("127.0.0.2:0", vec![]);
    let (port_a, _seen_a) = serve(
        "127.0.0.1:0",
        vec![("/r302", 302, format!("http://127.0.0.2:{port_b}/collect"), "")],
    );
    let c = client(&[port_a, port_b]);
    let mut req = Request::get();
    for (name, value) in [
        ("AUTHORIZATION", "Bearer dummy-case-auth"),
        ("X-API-KEY", "dummy-case-key-1"),
        ("X-API-KEY", "dummy-case-key-2"),
        ("x-aPi-KeY", "dummy-case-key-3"),
        ("Accept", "application/x-dummy-accept"),
    ] {
        req.headers.push((name.into(), value.into()));
    }
    let resp = c.fetch(&format!("http://127.0.0.1:{port_a}/r302"), req).unwrap();
    assert_eq!(resp.status, 200);
    let b = seen_b.lock().unwrap().clone();
    assert_eq!(b.len(), 1);
    for needle in ["dummy-case-auth", "dummy-case-key-1", "dummy-case-key-2", "dummy-case-key-3"] {
        assert!(!b[0].head_contains(needle), "{needle} B ko gaya\n{}", b[0].head);
    }
    assert!(!b[0].has_header("authorization"));
    assert!(!b[0].has_header("x-api-key"));
    assert!(b[0].head_contains("application/x-dummy-accept"), "Accept kata");
}

#[test]
fn jar_cookie_same_origin_jaati_hai_cross_nahi() {
    // Jar-cookie caller header nahi hai: har hop par jar apne
    // host niyam se deta hai. Same-origin redirect par Set-Cookie
    // wala cookie collect ko jayega, cross-origin par nahi.
    let (port_b, seen_b) = serve("127.0.0.2:0", vec![]);
    let (port_a, seen_a) = serve(
        "127.0.0.1:0",
        vec![
            (
                "/set-same",
                302,
                "/collect".to_string(),
                "Set-Cookie: jar=dummy-jar-value; Path=/\r\n",
            ),
            (
                "/set-cross",
                302,
                format!("http://127.0.0.2:{port_b}/collect"),
                "Set-Cookie: jar=dummy-jar-value; Path=/\r\n",
            ),
        ],
    );
    // Same-origin: cookie collect ko gaya.
    let c1 = client(&[port_a, port_b]);
    let resp = c1
        .fetch(&format!("http://127.0.0.1:{port_a}/set-same"), Request::get())
        .unwrap();
    assert_eq!(resp.status, 200);
    let a = seen_a.lock().unwrap().clone();
    assert_eq!(a.len(), 2);
    assert!(
        a[1].head_contains("jar=dummy-jar-value"),
        "same-origin jar cookie kata\n{}",
        a[1].head
    );
    // Cross-origin (naya client/jar): B ko cookie nahi gaya.
    let c2 = client(&[port_a, port_b]);
    let resp = c2
        .fetch(&format!("http://127.0.0.1:{port_a}/set-cross"), Request::get())
        .unwrap();
    assert_eq!(resp.status, 200);
    let b = seen_b.lock().unwrap().clone();
    assert_eq!(b.len(), 1);
    assert!(!b[0].has_header("cookie"), "cross-origin jar cookie gaya\n{}", b[0].head);
    assert!(!b[0].head_contains("dummy-jar-value"));
}
