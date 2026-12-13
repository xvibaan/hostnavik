//! Fix7 merge saboot: fix6 Team2 HN-P13 EDGE case ab ek combined
//! crate par — gzip multi-member ek decoder se, toota `<base>`
//! fallback, base fragment, nbsp, aur redirect anjaan-scheme live
//! fetch par (doosri request jati hi nahi). Dummy/local hi.

use std::io::{Read, Write};
use std::net::TcpListener;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::thread;

use hostnavik_combined::dump::{dump, effective_base, extract_links, extract_title, DumpMode};
use hostnavik_combined::encoding::{decode_content_encoding, EncodingError};
use hostnavik_combined::fetch::{ClientConfig, ErrorKind, FetchClient, Policy, Request};

fn gzip(data: &[u8]) -> Vec<u8> {
    use flate2::write::GzEncoder;
    use flate2::Compression;
    let mut e = GzEncoder::new(Vec::new(), Compression::default());
    e.write_all(data).unwrap();
    e.finish().unwrap()
}

#[test]
fn gzip_multi_member_poora_toota_member_error() {
    let mut wire = gzip(b"pehla-");
    wire.extend_from_slice(&gzip(b"doosra-"));
    wire.extend_from_slice(&gzip(b"teesra"));
    assert_eq!(
        decode_content_encoding(Some("gzip"), &wire, 8192).unwrap(),
        b"pehla-doosra-teesra"
    );
    // Toota doosra member: aadha data nahi, saaf error.
    let mut toota = gzip(b"pehla-");
    let mut dusra = gzip(b"doosra");
    dusra.truncate(dusra.len() / 2);
    toota.extend_from_slice(&dusra);
    assert!(decode_content_encoding(Some("gzip"), &toota, 8192).is_err());
    // Trailing kachra bhi error (chup ignore nahi).
    let mut kachra = gzip(b"asal");
    kachra.extend_from_slice(b"kachra-kachra-kachra");
    assert!(matches!(
        decode_content_encoding(Some("gzip"), &kachra, 8192),
        Err(EncodingError::TrailingData) | Err(EncodingError::Corrupt)
    ));
}

#[test]
fn gzip_bomb_cap_kul_member_par() {
    // Har member akela cap ke andar, kul cap se bahar = TooLarge.
    let mut wire = gzip(&vec![b'a'; 6000]);
    wire.extend_from_slice(&gzip(&vec![b'b'; 6000]));
    assert_eq!(
        decode_content_encoding(Some("gzip"), &wire, 8192),
        Err(EncodingError::TooLarge)
    );
    // Cap ke andar multi-member benign chalta hai.
    assert_eq!(
        decode_content_encoding(Some("gzip"), &wire, 16384).unwrap().len(),
        12000
    );
}

#[test]
fn toota_base_fallback_benign_base_chalta_hai() {
    let fin = "http://127.0.0.1:9999/a/page";
    for bad in [
        "http://[::1",
        "https://exa mple.com/sub/",
        "http://:80/sub/",
        "//[::1/sub/",
        "javascript:alert(1)",
    ] {
        let html = format!("<base href=\"{bad}\"><a href=\"rel\">r</a>");
        assert_eq!(effective_base(&html, fin), fin, "base {bad}");
        assert_eq!(extract_links(&html, fin), vec!["http://127.0.0.1:9999/a/rel"]);
    }
    let html = "<base href=\"/sub/\"><a href=\"x\">x</a>";
    assert_eq!(extract_links(html, fin), vec!["http://127.0.0.1:9999/sub/x"]);
}

#[test]
fn base_fragment_chipka_nahi_nbsp_barkarar() {
    let fin = "http://127.0.0.1:9999/qb/?x=1#frag";
    let html = "<base href=\"/qb/?x=1#frag\"><a href=\"\">khali</a>";
    assert_eq!(
        extract_links(html, "http://127.0.0.1:9999/"),
        vec!["http://127.0.0.1:9999/qb/?x=1"]
    );
    let _ = fin;
    assert_eq!(extract_title("<title>A&nbsp;B</title>"), "A\u{a0}B");
    let text = dump(DumpMode::Text, "<p>A&nbsp;B  C</p>", "http://127.0.0.1/");
    assert!(text.contains("A\u{a0}B C"), "{text:?}");
}

#[test]
fn redirect_anjaan_scheme_live_doosri_request_nahi() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let hits = Arc::new(AtomicUsize::new(0));
    let hits2 = hits.clone();
    thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut sock) = stream else { break };
            hits2.fetch_add(1, Ordering::SeqCst);
            let mut buf = [0u8; 4096];
            let _ = sock.read(&mut buf);
            let _ = sock.write_all(
                b"HTTP/1.1 302 R\r\nLocation: javascript:alert(1)\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
            );
        }
    });
    let mut policy = Policy::default();
    policy.allow_loopback = true;
    if !policy.allowed_ports.contains(&port) {
        policy.allowed_ports.push(port);
    }
    let client = FetchClient::new(ClientConfig { policy, ..ClientConfig::default() }).unwrap();
    let err = client
        .fetch(&format!("http://127.0.0.1:{port}/start"), Request::get())
        .unwrap_err();
    assert_eq!(err.kind, ErrorKind::BlockedScheme);
    assert_eq!(hits.load(Ordering::SeqCst), 1, "doosri request gayi hi nahi");
}
