//! Fix2 Team3 saboot (direct client, asal dummy server): http origin
//! se Secure cookie set refuse (team1-verifier kami-1), default sakht
//! loopback par bhi; test opt-in par loopback dummy flow chalta hai.
//! https set+send ka saboot session jar test me hai (dummy TLS cert
//! yahan nahi banaya — daava utna hi jitna saboot).

use std::io::{Read, Write};
use std::net::TcpListener;
use std::sync::{Arc, Mutex};
use std::thread;

use hostnavik_combined::fetch::FetchClient;
use hostnavik_combined::fetch::{ClientConfig, Request};

/// Server: /set-secure Secure cookie deta hai, /set-plain plain,
/// /echo ko dikha Cookie header record hota hai. `n` request ke baad band.
fn serve(n: usize) -> (u16, Arc<Mutex<Vec<(String, String)>>>) {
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
            let cookie = text
                .lines()
                .find(|l| l.to_ascii_lowercase().starts_with("cookie:"))
                .map(|l| l.split_once(':').unwrap().1.trim().to_string())
                .unwrap_or_default();
            seen2.lock().unwrap().push((path.clone(), cookie));
            let response: &[u8] = match path.as_str() {
                "/set-secure" => b"HTTP/1.1 200 OK\r\n\
                    Set-Cookie: sid=dummy; Path=/; Secure; HttpOnly\r\n\
                    Content-Length: 2\r\nConnection: close\r\n\r\nok",
                "/set-plain" => b"HTTP/1.1 200 OK\r\n\
                    Set-Cookie: plain=1; Path=/\r\n\
                    Content-Length: 2\r\nConnection: close\r\n\r\nok",
                _ => b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
            };
            sock.write_all(response).unwrap();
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
fn http_dummy_se_secure_set_refuse_default() {
    let (port, seen) = serve(3);
    let client = test_client(port);
    // http://127.0.0.1 se Secure set: refuse, jar khaali.
    let resp = client
        .fetch(&format!("http://127.0.0.1:{port}/set-secure"), Request::get())
        .unwrap();
    assert_eq!(resp.cookies_stored, 0);
    assert_eq!(resp.cookies_refused, 1);
    assert_eq!(client.cookie_count(), 0);
    // Agli request par wo cookie jaati bhi nahi (plant band).
    let resp = client
        .fetch(&format!("http://127.0.0.1:{port}/echo"), Request::get())
        .unwrap();
    assert!(resp.cookie_names_sent.is_empty());
    // Benign plain cookie http dummy se ab bhi chalta hai (overblock 0).
    let resp = client
        .fetch(&format!("http://127.0.0.1:{port}/set-plain"), Request::get())
        .unwrap();
    assert_eq!(resp.cookies_stored, 1);
    assert_eq!(resp.cookies_refused, 0);
    let seen = seen.lock().unwrap().clone();
    assert!(seen.iter().all(|(_, c)| !c.contains("sid=")), "{seen:?}");
}

#[test]
fn loopback_test_optin_par_secure_flow_chalta_hai() {
    let (port, seen) = serve(2);
    let client = test_client(port);
    client.set_allow_loopback_secure_cookies_test_only(true);
    let resp = client
        .fetch(&format!("http://127.0.0.1:{port}/set-secure"), Request::get())
        .unwrap();
    assert_eq!(resp.cookies_stored, 1);
    assert_eq!(resp.cookies_refused, 0);
    let resp = client
        .fetch(&format!("http://127.0.0.1:{port}/echo"), Request::get())
        .unwrap();
    assert_eq!(resp.cookie_names_sent, vec!["sid".to_string()]);
    // Server ko asal me cookie dikhi (value sirf dummy hai).
    assert_eq!(seen.lock().unwrap()[1].1, "sid=dummy");
}
