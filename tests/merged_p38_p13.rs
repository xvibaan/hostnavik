//! Fix5 Team3 merge saboot: HN-P38 checked cap + HN-P13 dump modes
//! asal combined crate ke ek hi fetch raaste par, asal local dummy se.
//! Dummy/local hi, koi asal site/cookie nahi, zero spend.

use std::io::{Read, Write};
use std::net::TcpListener;
use std::thread;

use hostnavik_combined::dump::{dump, DumpMode};
use hostnavik_combined::fetch::{ClientConfig, FetchClient, Request};
use hostnavik_combined::fetch::ErrorKind; // fix6: net pub(crate), re-export yahi hai

const PAGE: &str = "<!doctype html><html><head><title>Merge Dummy</title></head>\
<body><h1>Merge Heading</h1><p>namaste merge</p><a href=\"/dusra\">Dusra</a>\
<script>document.title='JS';</script></body></html>";

fn serve(n: usize) -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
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
            let response: Vec<u8> = match path.as_str() {
                "/page" => format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\
                     Set-Cookie: merged=1; Path=/\r\nContent-Length: {}\r\n\
                     Connection: close\r\n\r\n{PAGE}",
                    PAGE.len()
                )
                .into_bytes(),
                // HN-P38 verifier case combined raaste par: pehla chunk
                // 100 byte, dusra size 2^64-50. Wrap hota to body bina
                // cap buffer hoti; ab BodyTooLarge, data se pehle.
                "/overflow" => {
                    let mut r = Vec::new();
                    r.extend_from_slice(
                        b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n64\r\n",
                    );
                    r.extend_from_slice(&[b'A'; 100]);
                    r.extend_from_slice(b"\r\nffffffffffffffce\r\n");
                    r.extend_from_slice(&[b'B'; 4096]);
                    r
                }
                "/cl-huge" => b"HTTP/1.1 200 OK\r\nContent-Length: 99999999999999999999999999\r\nConnection: close\r\n\r\n"
                    .to_vec(),
                _ => b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                    .to_vec(),
            };
            let _ = sock.write_all(&response);
        }
    });
    port
}

fn test_client(port: u16) -> FetchClient {
    let mut cfg = ClientConfig::default();
    cfg.policy.allow_loopback = true;
    cfg.policy.allowed_ports.push(port);
    FetchClient::new(cfg).unwrap()
}

#[test]
fn p13_dump_modes_combined_fetch_par() {
    let port = serve(1);
    let client = test_client(port);
    let resp = client
        .fetch(&format!("http://127.0.0.1:{port}/page"), Request::get())
        .unwrap();
    assert_eq!(resp.status, 200);
    assert_eq!(resp.cookies_stored, 1, "ek jar dump raaste par bhi");
    let html = resp.text_lossy();
    assert_eq!(dump(DumpMode::Html, &html, &resp.final_url), PAGE);
    assert_eq!(dump(DumpMode::Title, &html, &resp.final_url), "Merge Dummy");
    let text = dump(DumpMode::Text, &html, &resp.final_url);
    assert!(text.contains("namaste merge") && !text.contains("JS"), "{text}");
    assert_eq!(
        dump(DumpMode::Links, &html, &resp.final_url),
        format!("http://127.0.0.1:{port}/dusra")
    );
    let md = dump(DumpMode::Markdown, &html, &resp.final_url);
    assert!(md.contains("# Merge Heading"), "{md}");
    assert!(md.contains(&format!("[Dusra](http://127.0.0.1:{port}/dusra)")), "{md}");
}

#[test]
fn p38_overflow_combined_fetch_par_body_too_large() {
    let port = serve(2);
    let client = test_client(port);
    let err = client
        .fetch(&format!("http://127.0.0.1:{port}/overflow"), Request::get())
        .unwrap_err();
    assert_eq!(err.kind, ErrorKind::BodyTooLarge);
    let err = client
        .fetch(&format!("http://127.0.0.1:{port}/cl-huge"), Request::get())
        .unwrap_err();
    assert_eq!(err.kind, ErrorKind::BodyTooLarge);
}
