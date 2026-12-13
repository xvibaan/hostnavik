//! Fix4 Team4 naye saboot: ek fetch raasta asal dummy server par —
//! br decode, duplicate Content-Encoding, stacked coding, env lib se,
//! sealed profile usi jar par jo fetch use karta hai. Dummy/local hi,
//! koi asal site/cookie nahi, zero spend.

use std::io::{Read, Write};
use std::net::TcpListener;
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;

use hostnavik_combined::cookie::{load_profile, now_secs, save_profile, SameSite};
use hostnavik_combined::encoding::{decode_content_encoding, EncodingError};
use hostnavik_combined::env::FetchConfig;
use hostnavik_combined::fetch::{ClientConfig, FetchClient, Request};

fn unhex(s: &str) -> Vec<u8> {
    (0..s.len() / 2)
        .map(|i| u8::from_str_radix(&s[i * 2..i * 2 + 2], 16).unwrap())
        .collect()
}
// "HostNavik brotli wiring saboot\n" x20 = 620 byte
const BR_HEX: &str = "1b6b0200c4ced695742d4a42a7ddd86cd87f6a22516369715ed1de337f4cc4f415f1991bd6f7fe8010";

fn gzip(data: &[u8]) -> Vec<u8> {
    let mut e = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
    e.write_all(data).unwrap();
    e.finish().unwrap()
}

/// Server: path ke hisaab se jawab, (path, cookie, accept-encoding) record.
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
            seen2.lock().unwrap().push((path.clone(), header("cookie"), header("accept-encoding")));
            let br = unhex(BR_HEX);
            let response: Vec<u8> = match path.as_str() {
                "/br" => {
                    let mut r = format!(
                        "HTTP/1.1 200 OK\r\nContent-Encoding: br\r\nSet-Cookie: unified={}; Path=/\r\nContent-Length: {}\r\nConnection: close\r\n\r\n", 1,
                        br.len()
                    )
                    .into_bytes();
                    r.extend_from_slice(&br);
                    r
                }
                "/dup-ce" => {
                    // Do CE header: br phir identity (F1 jod). Last-wins
                    // hota to raw compressed body identity ban jata.
                    let mut r = format!(
                        "HTTP/1.1 200 OK\r\nContent-Encoding: br\r\nContent-Encoding: identity\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        br.len()
                    )
                    .into_bytes();
                    r.extend_from_slice(&br);
                    r
                }
                "/dup-ce-zstd" => {
                    // Dusra header ajnabee hai: pehla dekh kar chhodna
                    // bypass hota, asal raasta pura reject karega.
                    let mut r = format!(
                        "HTTP/1.1 200 OK\r\nContent-Encoding: identity\r\nContent-Encoding: zstd\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        br.len()
                    )
                    .into_bytes();
                    r.extend_from_slice(&br);
                    r
                }
                "/stacked" => {
                    // CE "br, gzip": pehle br laga, phir gzip. Wire =
                    // gzip(brotli(body)); decode ulta kram.
                    let wire = gzip(&br);
                    let mut r = format!(
                        "HTTP/1.1 200 OK\r\nContent-Encoding: br, gzip\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        wire.len()
                    )
                    .into_bytes();
                    r.extend_from_slice(&wire);
                    r
                }
                "/chunked-br" => {
                    // Chunked wire + br coding: purana overblock kone.
                    let mut r = format!(
                        "HTTP/1.1 200 OK\r\nContent-Encoding: br\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n{:x}\r\n",
                        br.len()
                    )
                    .into_bytes();
                    r.extend_from_slice(&br);
                    r.extend_from_slice(b"\r\n0\r\n\r\n");
                    r
                }
                "/echo" => {
                    let body = format!("cookie_seen=[{}]", header("cookie"));
                    format!(
                        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    )
                    .into_bytes()
                }
                "/slow" => {
                    thread::sleep(Duration::from_millis(900));
                    b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok".to_vec()
                }
                "/folded" => {
                    // Obs-fold CE bypass koshish (F7a): folded header
                    // asal parser reject karta hai.
                    let mut r = format!(
                        "HTTP/1.1 200 OK\r\nContent-Encoding: identity\r\n\tbr\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        br.len()
                    )
                    .into_bytes();
                    r.extend_from_slice(&br);
                    r
                }
                _ => b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_vec(),
            };
            let _ = sock.write_all(&response);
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
fn br_live_ek_raaste_par_cookie_samet() {
    let (port, seen) = serve(2);
    let client = test_client(port);
    let resp = client.fetch(&format!("http://127.0.0.1:{port}/br"), Request::get()).unwrap();
    assert_eq!(resp.status, 200);
    assert_eq!(resp.content_encoding, "br");
    assert_eq!(resp.body, b"HostNavik brotli wiring saboot\n".repeat(20));
    assert_eq!(resp.cookies_stored, 1);
    // Agla fetch usi jar se cookie bhejta hai.
    let resp2 = client.fetch(&format!("http://127.0.0.1:{port}/echo"), Request::get()).unwrap();
    assert!(resp2.text_lossy().contains("cookie_seen=[unified=1]"), "{}", resp2.text_lossy());
    let seen = seen.lock().unwrap().clone();
    assert!(seen.iter().all(|(_, _, ae)| ae == "br, gzip, deflate, identity"));
}

#[test]
fn dup_ce_jod_live_aur_ajnabee_reject() {
    let (port, _seen) = serve(2);
    let client = test_client(port);
    let resp = client.fetch(&format!("http://127.0.0.1:{port}/dup-ce"), Request::get()).unwrap();
    assert_eq!(resp.content_encoding, "br, identity");
    assert_eq!(resp.body.len(), 620);
    let err = client.fetch(&format!("http://127.0.0.1:{port}/dup-ce-zstd"), Request::get());
    assert!(err.is_err(), "dusra CE header ajnabee ho to pura reject");
}

#[test]
fn stacked_br_gzip_ulta_kram_live() {
    let (port, _seen) = serve(1);
    let client = test_client(port);
    let resp = client.fetch(&format!("http://127.0.0.1:{port}/stacked"), Request::get()).unwrap();
    assert_eq!(resp.body, b"HostNavik brotli wiring saboot\n".repeat(20));
}

#[test]
fn obs_fold_ce_bypass_reject_live() {
    let (port, _seen) = serve(1);
    let client = test_client(port);
    assert!(client.fetch(&format!("http://127.0.0.1:{port}/folded"), Request::get()).is_err());
}

#[test]
fn env_lib_se_testing_timeout_aur_block() {
    let (port, _seen) = serve(2);
    // Testing band: loopback policy se rukega, server hit hi nahi hoga
    // (serve 2 request gin raha hai, dono neeche wale hain).
    let band = FetchClient::with_env_config(
        ClientConfig::default(),
        FetchConfig::from_values(Some("2000"), Some("0")).unwrap(),
    )
    .unwrap();
    assert!(band.fetch(&format!("http://127.0.0.1:{port}/echo"), Request::get()).is_err());
    // Testing on: localhost naam lib plan se 127.0.0.1 map hokar chalta hai.
    let on = FetchClient::with_env_config(
        ClientConfig::default(),
        FetchConfig::from_values(Some("2000"), Some("1")).unwrap(),
    )
    .unwrap();
    let resp = on.fetch(&format!("http://localhost:{port}/echo"), Request::get()).unwrap();
    assert_eq!(resp.status, 200);
    // Env timeout asal fetch par: 200ms me slow (900ms) rukega.
    let slow = FetchClient::with_env_config(
        ClientConfig::default(),
        FetchConfig::from_values(Some("200"), Some("1")).unwrap(),
    )
    .unwrap();
    assert!(slow.fetch(&format!("http://127.0.0.1:{port}/slow"), Request::get()).is_err());
    // Galat env client banta hi nahi.
    assert!(FetchConfig::from_values(None, Some("yes")).is_err());
    assert!(FetchConfig::from_values(Some("abc"), None).is_err());
}

#[test]
fn sealed_profile_fetch_wale_jar_par_restart() {
    let (port, _seen) = serve(2);
    let dir = std::env::temp_dir().join(format!("hnvk-fix4-unified-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("profile.sealed");
    let key = [7u8; 32];
    // Pehla "process": fetch se cookie jar me, jar sealed save.
    let mut cfg = ClientConfig::default();
    cfg.policy.allow_loopback = true;
    cfg.policy.allowed_ports.push(port);
    let jar = hostnavik_combined::cookie::CookieJar::new("agent-unified");
    let client = FetchClient::with_jar(cfg.clone(), jar).unwrap();
    client.fetch(&format!("http://127.0.0.1:{port}/br"), Request::get()).unwrap();
    save_profile(&path, "agent-unified", &key, &client.export_jar()).unwrap();
    // Dusra "process": profile load karke naya client, cookie wapas gaya.
    let loaded = load_profile(&path, "agent-unified", &key, now_secs()).unwrap();
    assert_eq!(loaded.len(), 1);
    let client2 = FetchClient::with_jar(cfg, loaded).unwrap();
    let resp = client2.fetch(&format!("http://127.0.0.1:{port}/echo"), Request::get()).unwrap();
    assert!(resp.text_lossy().contains("cookie_seen=[unified=1]"), "{}", resp.text_lossy());
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn gzip_trailing_reject_multi_member_ok() {
    let ek = gzip(b"pehla ");
    let doosra = gzip(b"doosra");
    let mut multi = ek.clone();
    multi.extend_from_slice(&doosra);
    assert_eq!(
        decode_content_encoding(Some("gzip"), &multi, 8192).unwrap(),
        b"pehla doosra".to_vec()
    );
    let mut garbage = ek;
    garbage.extend_from_slice(b"garbage-trailing");
    assert_eq!(
        decode_content_encoding(Some("gzip"), &garbage, 8192),
        Err(EncodingError::TrailingData)
    );
    // Deflate trailing bhi reject.
    let mut e = flate2::write::ZlibEncoder::new(Vec::new(), flate2::Compression::default());
    e.write_all(b"zlib body").unwrap();
    let mut zlib = e.finish().unwrap();
    zlib.extend_from_slice(b"extra");
    assert_eq!(
        decode_content_encoding(Some("deflate"), &zlib, 8192),
        Err(EncodingError::TrailingData)
    );
}

#[test]
fn samesite_parse_ajnabee_refuse() {
    assert_eq!(SameSite::parse("Lax"), Some(SameSite::Lax));
    assert_eq!(SameSite::parse("Nonee"), None);
    assert_eq!(SameSite::parse("none"), None);
}

#[test]
fn chunked_br_live() {
    let (port, _seen) = serve(1);
    let client = test_client(port);
    let resp = client.fetch(&format!("http://127.0.0.1:{port}/chunked-br"), Request::get()).unwrap();
    assert_eq!(resp.body.len(), 620);
}
