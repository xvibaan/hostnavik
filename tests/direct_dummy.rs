//! Direct path ka asal saboot: local dummy server (std TcpListener).
//! allow_loopback + dummy port sirf test config me hai; default policy
//! loopback/private block hi rakhti hai (aakhri test yahi pakadta hai).

use std::io::{Read, Write};
use std::net::TcpListener;
use std::sync::{Arc, Mutex};
use std::thread;

use flate2::write::GzEncoder;
use flate2::Compression;
use hostnavik_combined::fetch::FetchClient;
use hostnavik_combined::fetch::{ClientConfig, Request};

fn gzip(data: &[u8]) -> Vec<u8> {
    let mut enc = GzEncoder::new(Vec::new(), Compression::default());
    enc.write_all(data).unwrap();
    enc.finish().unwrap()
}

/// Server: har request ka (path, cookie-header, accept-encoding) record
/// karta hai aur path ke hisaab se jawab deta hai. `n` request ke baad band.
fn serve(n: usize) -> (u16, Arc<Mutex<Vec<(String, String, String)>>>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let seen = Arc::new(Mutex::new(Vec::new()));
    let seen2 = seen.clone();
    thread::spawn(move || {
        for _ in 0..n {
            let (mut sock, _) = listener.accept().unwrap();
            let mut buf = Vec::new();
            let mut chunk = [0u8; 4096];
            loop {
                let r = sock.read(&mut chunk).unwrap();
                if r == 0 {
                    break;
                }
                buf.extend_from_slice(&chunk[..r]);
                if buf.windows(4).any(|w| w == b"\r\n\r\n") {
                    break;
                }
            }
            let text = String::from_utf8_lossy(&buf).into_owned();
            let path = text
                .lines()
                .next()
                .and_then(|l| l.split_whitespace().nth(1))
                .unwrap_or("")
                .to_string();
            let header = |name: &str| {
                text.lines()
                    .find(|l| l.to_ascii_lowercase().starts_with(&format!("{name}:")))
                    .map(|l| l.split_once(':').unwrap().1.trim().to_string())
                    .unwrap_or_default()
            };
            let cookie = header("cookie");
            let accept_enc = header("accept-encoding");
            seen2.lock().unwrap().push((path.clone(), cookie.clone(), accept_enc));

            let response: Vec<u8> = match path.as_str() {
                // Session shuru: cookie set karke redirect (login-flow jaisa).
                "/set" => b"HTTP/1.1 302 Found\r\nLocation: /echo\r\n\
                             Set-Cookie: hostnavik_direct=staging; Path=/; HttpOnly\r\n\
                             Content-Length: 0\r\nConnection: close\r\n\r\n"
                    .to_vec(),
                // Gzip body me server ko dikha cookie wapas echo karo.
                "/echo" => {
                    let plain = format!("cookie_seen=[{cookie}] ").repeat(40);
                    let gz = gzip(plain.as_bytes());
                    let mut r = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\
                         Content-Encoding: gzip\r\nContent-Length: {}\r\n\
                         Connection: close\r\n\r\n",
                        gz.len()
                    )
                    .into_bytes();
                    r.extend_from_slice(&gz);
                    r
                }
                // Poison: dusre domain ka cookie + __Host- bina Secure.
                "/poison" => b"HTTP/1.1 200 OK\r\n\
                                Set-Cookie: evil=1; Domain=other.example; Path=/\r\n\
                                Set-Cookie: __Host-bad=1; Path=/\r\n\
                                Content-Length: 2\r\nConnection: close\r\n\r\nok"
                    .to_vec(),
                // Kharab brotli wire — decoder fail-closed reject karega.
                // (Sahi br decode ka saboot unified_fetch test me hai.)
                "/br" => b"HTTP/1.1 200 OK\r\nContent-Encoding: br\r\n\
                            Content-Length: 3\r\nConnection: close\r\n\r\nxyz"
                    .to_vec(),
                _ => b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\
                         Connection: close\r\n\r\n"
                    .to_vec(),
            };
            sock.write_all(&response).unwrap();
        }
    });
    (port, seen)
}

fn test_client(port: u16) -> FetchClient {
    let mut cfg = ClientConfig::default();
    cfg.policy.allow_loopback = true;
    cfg.policy.allowed_ports.push(port);
    FetchClient::new(cfg).unwrap()
}

#[test]
fn cookie_redirect_hop_par_wapas_aur_gzip_decode() {
    let (port, seen) = serve(3);
    let client = test_client(port);

    // 1) /set -> 302 /echo: Set-Cookie jar me, redirect hop par Cookie
    //    wapas gaya, gzip body decode hua.
    let resp = client
        .fetch(&format!("http://127.0.0.1:{port}/set"), Request::get())
        .unwrap();
    assert_eq!(resp.status, 200);
    assert_eq!(resp.redirect_chain.len(), 1);
    assert_eq!(resp.cookies_stored, 1);
    assert_eq!(resp.cookies_refused, 0);
    assert_eq!(resp.cookie_names_sent, vec!["hostnavik_direct".to_string()]);
    assert_eq!(resp.content_encoding, "gzip");
    assert!(resp.wire_bytes < resp.body.len(), "gzip wire chhota hona chahiye");
    assert!(
        resp.text_lossy().contains("cookie_seen=[hostnavik_direct=staging]"),
        "decode body me server ko dikha cookie hona chahiye: {}",
        resp.text_lossy()
    );

    // Server-side saboot: pehli request par cookie nahi tha, dusri par tha,
    // dono par ek raaste wala Accept-Encoding gaya (br samet).
    let seen = seen.lock().unwrap().clone();
    assert_eq!(seen.len(), 2);
    assert_eq!(seen[0].0, "/set");
    assert_eq!(seen[0].1, "");
    assert_eq!(seen[1].0, "/echo");
    assert_eq!(seen[1].1, "hostnavik_direct=staging");
    assert!(seen.iter().all(|(_, _, ae)| ae == "br, gzip, deflate, identity"));

    // 2) Wahi client, naya fetch: jar barkarar (session jeeta hai).
    let resp2 = client
        .fetch(&format!("http://127.0.0.1:{port}/echo"), Request::get())
        .unwrap();
    assert_eq!(resp2.cookie_names_sent, vec!["hostnavik_direct".to_string()]);
    assert_eq!(client.cookie_count(), 1);
}

#[test]
fn poison_cookie_refuse_aur_caller_cookie_strip() {
    let (port, seen) = serve(1);
    let client = test_client(port);
    let mut req = Request::get();
    req.headers.push(("Cookie".into(), "caller=leak".into()));
    let resp = client.fetch(&format!("http://127.0.0.1:{port}/poison"), req).unwrap();
    assert_eq!(resp.status, 200);
    assert_eq!(resp.cookies_stored, 0);
    assert_eq!(resp.cookies_refused, 2);
    assert_eq!(client.cookie_count(), 0);
    // Caller ka Cookie header server tak gaya hi nahi.
    assert_eq!(seen.lock().unwrap()[0].1, "");
}

#[test]
fn kharab_brotli_fail_closed() {
    let (port, _seen) = serve(1);
    let client = test_client(port);
    let err = client.fetch(&format!("http://127.0.0.1:{port}/br"), Request::get());
    assert!(err.is_err(), "kharab br wire reject hona chahiye");
}

#[test]
fn default_policy_private_block_barkarar() {
    // Bina allow_loopback ke direct client bhi private/metadata rokta hai —
    // wiring ke naam par policy kamzor nahi hui.
    let client = FetchClient::new(ClientConfig::default()).unwrap();
    for url in [
        "http://127.0.0.1/",
        "http://10.0.0.1/",
        "http://192.168.1.1/",
        "http://169.254.169.254/",
        "https://metadata.google.internal/",
    ] {
        assert!(client.fetch(url, Request::get()).is_err(), "{url} block hona chahiye");
    }
}
