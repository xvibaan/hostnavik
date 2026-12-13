//! Fix6 HN-P24 kinara 1 saboot: credential body 307/308 redirect par
//! dusre origin ko dobara nahi jata (har hop origin jaanch), benign
//! raaste overblock nahi hote. Dummy/local hi — 127.0.0.1 aur
//! 127.0.0.2 loopback dummy, asal site/credential kahin nahi.

use std::io::{Read, Write};
use std::net::TcpListener;
use std::sync::{Arc, Mutex};
use std::thread;

use hostnavik_combined::fetch::{ClientConfig, ErrorKind, FetchClient, Request};

const SECRET: &str = "dummy-secret-xyz";

#[derive(Clone, Debug)]
struct Seen {
    method: String,
    path: String,
    body: String,
}

/// Ek dummy server: har request record, jawab path se tay.
/// `redirects`: path -> (status, Location). Baaki path 200 echo.
fn serve(
    bind: &str,
    redirects: Vec<(&'static str, u16, String)>,
) -> (u16, Arc<Mutex<Vec<Seen>>>) {
    let listener = TcpListener::bind(bind).unwrap();
    let port = listener.local_addr().unwrap().port();
    let seen = Arc::new(Mutex::new(Vec::new()));
    let seen2 = seen.clone();
    thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut sock) = stream else { break };
            let seen3 = seen2.clone();
            let redirects = redirects.clone();
            thread::spawn(move || {
                let mut buf = Vec::new();
                let mut chunk = [0u8; 4096];
                // Header pura + Content-Length body pura padho.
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
                let head = parts.next().unwrap_or("");
                let body = parts.next().unwrap_or("").to_string();
                let mut first = head.lines().next().unwrap_or("").split_whitespace();
                let method = first.next().unwrap_or("").to_string();
                let path = first.next().unwrap_or("").to_string();
                seen3.lock().unwrap().push(Seen {
                    method: method.clone(),
                    path: path.clone(),
                    body: body.clone(),
                });
                let bare = path.split('?').next().unwrap_or("").to_string();
                let resp = match redirects.iter().find(|(p, _, _)| *p == bare) {
                    Some((_, status, loc)) => format!(
                        "HTTP/1.1 {status} R\r\nLocation: {loc}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                    ),
                    None => {
                        let echo = format!("ok method={method} path={path} body={body}");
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

fn cred_post() -> Request {
    Request::post(
        format!("username=host&password={SECRET}").into_bytes(),
        "application/x-www-form-urlencoded",
    )
    .with_credential_body()
}

#[test]
fn credential_307_same_port_cross_host_block() {
    // Pehle B ke liye port chuno: A bandho, phir B wahi port dusre
    // loopback IP par, phir A ka redirect usi ki taraf — iske liye A
    // ko pehle se pata chahiye, isliye do-charan: port aazad lo.
    let probe = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = probe.local_addr().unwrap().port();
    drop(probe);
    let (_pb, seen_b) = serve(&format!("127.0.0.2:{port}"), vec![]);
    let (_pa, _seen_a) = serve(
        &format!("127.0.0.1:{port}"),
        vec![("/login307", 307, format!("http://127.0.0.2:{port}/collect?token={SECRET}"))],
    );
    let c = client(&[port]);
    let err = c
        .fetch(&format!("http://127.0.0.1:{port}/login307?token={SECRET}"), cred_post())
        .unwrap_err();
    assert_eq!(err.kind, ErrorKind::CredentialRedirectBlocked);
    assert!(!err.message.contains(SECRET), "error me secret/query leak: {}", err.message);
    assert!(seen_b.lock().unwrap().is_empty(), "same-port cross-host collect hit hua");
}

#[test]
fn credential_308_cross_port_block_aur_scheme_relative_block() {
    let (port_b, seen_b) = serve("127.0.0.1:0", vec![]);
    let (port_a, _seen_a) = serve(
        "127.0.0.1:0",
        vec![
            ("/login308", 308, format!("http://127.0.0.1:{port_b}/collect")),
            ("/login-rel", 307, format!("//127.0.0.2:{port_b}/collect")),
        ],
    );
    let c = client(&[port_a, port_b]);
    for path in ["/login308", "/login-rel"] {
        let err = c
            .fetch(&format!("http://127.0.0.1:{port_a}{path}"), cred_post())
            .unwrap_err();
        assert_eq!(err.kind, ErrorKind::CredentialRedirectBlocked, "{path}");
    }
    assert!(seen_b.lock().unwrap().is_empty());
}

#[test]
fn credential_307_same_origin_relative_chalta_hai() {
    let (port, seen) = serve("127.0.0.1:0", vec![("/login307", 307, "/echo".to_string())]);
    let c = client(&[port]);
    let resp = c
        .fetch(&format!("http://127.0.0.1:{port}/login307"), cred_post())
        .unwrap();
    assert_eq!(resp.status, 200);
    let seen = seen.lock().unwrap();
    assert_eq!(seen.len(), 2);
    assert_eq!(seen[1].path, "/echo");
    assert_eq!(seen[1].method, "POST");
    assert!(seen[1].body.contains(SECRET), "same-origin body dobara gaya");
}

#[test]
fn credential_303_cross_origin_body_bina_chalta_hai() {
    // Benign login: 303 par body girta hai, dashboard dusre origin
    // par bhi khul sakta hai, credential nahi jata.
    let (port_b, seen_b) = serve("127.0.0.2:0", vec![]);
    let (port_a, _seen_a) = serve(
        "127.0.0.1:0",
        vec![("/login303", 303, format!("http://127.0.0.2:{port_b}/dashboard"))],
    );
    let c = client(&[port_a, port_b]);
    let resp = c
        .fetch(&format!("http://127.0.0.1:{port_a}/login303"), cred_post())
        .unwrap();
    assert_eq!(resp.status, 200);
    let seen = seen_b.lock().unwrap();
    assert_eq!(seen.len(), 1);
    assert_eq!(seen[0].method, "GET");
    assert!(!seen[0].body.contains(SECRET), "303 par credential gaya");
}

#[test]
fn credential_chain_dusra_hop_cross_block() {
    // A ->307 same-origin A ->307 cross B: dusre hop par BLOCK.
    let (port_b, seen_b) = serve("127.0.0.2:0", vec![]);
    let (port_a, seen_a) = serve(
        "127.0.0.1:0",
        vec![
            ("/hop1", 307, "/hop2".to_string()),
            ("/hop2", 307, format!("http://127.0.0.2:{port_b}/collect")),
        ],
    );
    let c = client(&[port_a, port_b]);
    let err = c
        .fetch(&format!("http://127.0.0.1:{port_a}/hop1"), cred_post())
        .unwrap_err();
    assert_eq!(err.kind, ErrorKind::CredentialRedirectBlocked);
    assert_eq!(seen_a.lock().unwrap().len(), 2, "same-origin hop chala");
    assert!(seen_b.lock().unwrap().is_empty());
}

#[test]
fn benign_307_cross_origin_overblock_nahi() {
    // Bina credential nishan wala body browser jaisa bartav rakhta hai.
    let (port_b, seen_b) = serve("127.0.0.2:0", vec![]);
    let (port_a, _seen_a) = serve(
        "127.0.0.1:0",
        vec![("/search307", 307, format!("http://127.0.0.2:{port_b}/echo"))],
    );
    let c = client(&[port_a, port_b]);
    let resp = c
        .fetch(
            &format!("http://127.0.0.1:{port_a}/search307"),
            Request::post(b"q=host+navik".to_vec(), "application/x-www-form-urlencoded"),
        )
        .unwrap();
    assert_eq!(resp.status, 200);
    assert!(seen_b.lock().unwrap()[0].body.contains("q=host"));
}

// origin scheme/port jaanch crate ke andar net::url unit test me hai
// (fix7: net pub(crate) guard barkarar, assertion wahi).
