//! Fix5 Team1 kinare saboot: HEAD/204/304 khaali-body Content-Encoding,
//! Expires huge-year panic-free checked, galat Max-Age par Expires
//! fallback (delete wala case store nahi), jar guard bypass band.
//! Dummy/local hi, koi asal site/cookie nahi, zero spend.
//! Raw-shim/jar-field private ka saboot lib.rs compile_fail doctest me hai.

use std::io::{Read, Write};
use std::net::TcpListener;
use std::path::PathBuf;
use std::thread;

use hostnavik_combined::cookie::{
    load_profile, parse_set_cookie, save_profile, CookieJar, ReceiveOutcome,
};
use hostnavik_combined::fetch::{ClientConfig, ErrorKind, FetchClient, Limits, Policy, Request};

const NOW: u64 = 1_700_000_000; // 2023-11-14
const PAST: &str = "Thu, 01 Jan 1970 00:00:00 GMT";
const FUTURE: &str = "Tue, 01 Jan 2030 00:00:00 GMT"; // 1893456000

// ------------------------------------------------------------ live dummy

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
            // Asal server jaisa: HEAD/304 par GET wala CE + CL, body nahi.
            let response: &[u8] = match path.as_str() {
                "/head-gzip" => b"HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\nContent-Length: 123\r\nConnection: close\r\n\r\n",
                "/head-br-dup" => b"HTTP/1.1 200 OK\r\nContent-Encoding: br\r\nContent-Encoding: identity\r\nContent-Length: 45\r\nConnection: close\r\n\r\n",
                "/204-br" => b"HTTP/1.1 204 No Content\r\nContent-Encoding: br\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                "/304-gzip" => b"HTTP/1.1 304 Not Modified\r\nContent-Encoding: gzip\r\nContent-Length: 999\r\nConnection: close\r\n\r\n",
                "/204-zstd" => b"HTTP/1.1 204 No Content\r\nContent-Encoding: zstd\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                "/head-empty-token" => b"HTTP/1.1 200 OK\r\nContent-Encoding: gzip,,identity\r\nContent-Length: 10\r\nConnection: close\r\n\r\n",
                "/200-gzip-empty" => b"HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                "/200-br-empty" => b"HTTP/1.1 200 OK\r\nContent-Encoding: br\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                "/chunk-huge" => b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\nffffffffffffffff\r\n",
                _ => b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
            };
            let _ = sock.write_all(response);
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
fn head_204_304_khaali_body_ce_error_nahi() {
    let port = serve(5);
    let client = test_client(port);
    // HEAD + gzip: pehle content_encoding_corrupt aata tha.
    let head = Request { method: "HEAD".into(), headers: Vec::new(), body: None, credential_body: false };
    let r = client.fetch(&format!("http://127.0.0.1:{port}/head-gzip"), head).unwrap();
    assert_eq!(r.status, 200);
    assert!(r.body.is_empty());
    assert_eq!(r.content_encoding, "gzip"); // pehchan report me barkarar
    // Chhota "head" method bhi khaali-body hi mana jayega.
    let head = Request { method: "head".into(), headers: Vec::new(), body: None, credential_body: false };
    let r = client.fetch(&format!("http://127.0.0.1:{port}/head-br-dup"), head).unwrap();
    assert_eq!(r.status, 200);
    assert!(r.body.is_empty());
    assert_eq!(r.content_encoding, "br, identity");
    // 204 + br: pehle brotli_empty_wire aata tha.
    let r = client.fetch(&format!("http://127.0.0.1:{port}/204-br"), Request::get()).unwrap();
    assert_eq!(r.status, 204);
    assert!(r.body.is_empty());
    assert_eq!(r.content_encoding, "br");
    // 304 + gzip: pehle corrupt aata tha.
    let r = client.fetch(&format!("http://127.0.0.1:{port}/304-gzip"), Request::get()).unwrap();
    assert_eq!(r.status, 304);
    assert!(r.body.is_empty());
    assert_eq!(r.content_encoding, "gzip");
    // Benign overblock nahi: bina CE wala 404 bhi pehle jaisa.
    let r = client.fetch(&format!("http://127.0.0.1:{port}/nahi"), Request::get()).unwrap();
    assert_eq!(r.status, 404);
}

#[test]
fn khaali_body_par_bhi_ajnabee_ce_fail_closed() {
    let port = serve(5);
    let client = test_client(port);
    // 204 + zstd: body nahi hai, phir bhi ajnabee coding reject.
    let e = client.fetch(&format!("http://127.0.0.1:{port}/204-zstd"), Request::get()).unwrap_err();
    assert_eq!(e.kind, ErrorKind::UnsupportedEncoding);
    // HEAD + khaali CE token: malformed list reject.
    let head = Request { method: "HEAD".into(), headers: Vec::new(), body: None, credential_body: false };
    let e = client.fetch(&format!("http://127.0.0.1:{port}/head-empty-token"), head).unwrap_err();
    assert_eq!(e.kind, ErrorKind::BadResponse); // malformed CE list
    // Body wala jawab sakht barkarar: 200 + gzip/br + CL=0 corrupt hai,
    // khaali-body chhoot wahan nahi lagti.
    let e = client.fetch(&format!("http://127.0.0.1:{port}/200-gzip-empty"), Request::get()).unwrap_err();
    assert_eq!(e.kind, ErrorKind::BadResponse);
    let e = client.fetch(&format!("http://127.0.0.1:{port}/200-br-empty"), Request::get()).unwrap_err();
    assert_eq!(e.kind, ErrorKind::BadResponse);
    // Chunk-size usize kinare par: overflow panic nahi, cap error.
    let e = client.fetch(&format!("http://127.0.0.1:{port}/chunk-huge"), Request::get()).unwrap_err();
    assert_eq!(e.kind, ErrorKind::BodyTooLarge);
}

#[test]
fn hadd_se_bada_timeout_panic_nahi_error() {
    let mut cfg = ClientConfig::default();
    cfg.total_timeout = std::time::Duration::MAX;
    let client = FetchClient::new(cfg).unwrap();
    let e = client.fetch("http://127.0.0.1:9/", Request::get()).unwrap_err();
    assert_eq!(e.kind, ErrorKind::InvalidUrl);
}

#[test]
fn fetch_reexport_type_caller_ko_milte_hain() {
    // Raw parat band hone ke baad bhi config/error type naam se milte
    // hain — downstream API toota nahi, sirf raw raasta band hua.
    let _policy = Policy::default();
    let _limits = Limits::default();
    let _kind = ErrorKind::Timeout;
}

// ------------------------------------------------------------ Expires

#[test]
fn expires_huge_year_panic_nahi_session_banta_hai() {
    // Asal verifier probe: ye pehle multiply-overflow panic karta tha.
    for header in [
        "sid=1; Path=/; Expires=Wed, 21 Oct 9999999999999999 07:28:00 GMT",
        "sid=1; Path=/; Expires=Wed, 21 Oct 10000 07:28:00 GMT",
        "sid=1; Path=/; Expires=Wed, 21 Oct -5 07:28:00 GMT",
        "sid=1; Path=/; Expires=Fri, 31 Feb 2030 00:00:00 GMT",
        "sid=1; Path=/; Expires=Wed, 29 Feb 2023 00:00:00 GMT",
        "sid=1; Path=/; Expires=Tue, 01 Jan 2030 99:99:99 GMT",
        "sid=1; Path=/; Expires=Tue, 00 Jan 2030 00:00:00 GMT",
        "sid=1; Path=/; Expires=Tue, 01 Foo 2030 00:00:00 GMT",
        "sid=1; Path=/; Expires=garbage",
    ] {
        let c = parse_set_cookie(header, "www.example.com", true, NOW)
            .unwrap()
            .expect("galat Expires par cookie session banni chahiye, reject/delete nahi");
        assert_eq!(c.expires_at, 0, "header={header}");
    }
    // Sahi kinare overblock nahi: 9999 saal, leap-day 2024, 2030.
    let c = parse_set_cookie(
        "sid=1; Path=/; Expires=Fri, 31 Dec 9999 23:59:59 GMT",
        "www.example.com", true, NOW,
    ).unwrap().unwrap();
    assert!(c.expires_at > NOW);
    let c = parse_set_cookie(
        "sid=1; Path=/; Expires=Thu, 29 Feb 2024 00:00:00 GMT",
        "www.example.com", true, NOW,
    ).unwrap().unwrap();
    assert_eq!(c.expires_at, 1_709_164_800);
    let c = parse_set_cookie(
        &format!("sid=1; Path=/; Expires={FUTURE}"),
        "www.example.com", true, NOW,
    ).unwrap().unwrap();
    assert_eq!(c.expires_at, 1_893_456_000);
    // Past Expires delete hi rahega; now u64 kinare par wrap nahi.
    assert!(parse_set_cookie(
        &format!("sid=; Path=/; Expires={PAST}"),
        "www.example.com", true, NOW,
    ).unwrap().is_none());
    assert!(parse_set_cookie(
        &format!("sid=1; Path=/; Expires={FUTURE}"),
        "www.example.com", true, u64::MAX,
    ).unwrap().is_none());
}

// ------------------------------------------------------------ Max-Age

#[test]
fn galat_max_age_par_expires_fallback_delete_store_nahi() {
    // Asal bug: Max-Age=abc + Expires past -> session store hokar
    // purani sid overwrite hoti thi. Ab delete fallback chalega.
    let mut jar = CookieJar::new("agent-a");
    jar.receive("sid=old; Path=/", "www.example.com", "/", true, NOW).unwrap();
    let out = jar
        .receive(
            &format!("sid=new; Path=/; Max-Age=abc; Expires={PAST}"),
            "www.example.com", "/", true, NOW,
        )
        .unwrap();
    assert_eq!(out, ReceiveOutcome::Deleted);
    assert_eq!(jar.len(), 0);
    assert!(jar.header_for("www.example.com", "/", true, false, true, NOW).is_none());

    // Galat Max-Age + Expires future: Expires wali expiry se store.
    let c = parse_set_cookie(
        &format!("sid=1; Path=/; Max-Age=abc; Expires={FUTURE}"),
        "www.example.com", true, NOW,
    ).unwrap().unwrap();
    assert_eq!(c.expires_at, 1_893_456_000);

    // Max-Age i64 overflow bhi parse-fail hai: wahi Expires fallback.
    let huge = "9".repeat(30);
    let mut jar = CookieJar::new("agent-a");
    jar.receive("sid=old; Path=/", "www.example.com", "/", true, NOW).unwrap();
    let out = jar
        .receive(
            &format!("sid=new; Path=/; Max-Age={huge}; Expires={PAST}"),
            "www.example.com", "/", true, NOW,
        )
        .unwrap();
    assert_eq!(out, ReceiveOutcome::Deleted);
    assert_eq!(jar.len(), 0);
    let c = parse_set_cookie(
        &format!("sid=1; Path=/; Max-Age={huge}; Expires={FUTURE}"),
        "www.example.com", true, NOW,
    ).unwrap().unwrap();
    assert_eq!(c.expires_at, 1_893_456_000);

    // Galat Max-Age akela (Expires nahi): attribute ignore, session
    // cookie — RFC 6265bis/browser vyavhaar, malformed par delete
    // karna benign logout hota. Ye jaan-bujh kar likha faisla hai.
    let c = parse_set_cookie("sid=1; Path=/; Max-Age=abc", "www.example.com", true, NOW)
        .unwrap().unwrap();
    assert_eq!(c.expires_at, 0);
}

#[test]
fn sahi_max_age_expires_par_jeet_ta_barkarar() {
    // Max-Age=0 + Expires future = delete (Max-Age jeeta).
    assert!(parse_set_cookie(
        &format!("sid=; Path=/; Max-Age=0; Expires={FUTURE}"),
        "www.example.com", true, NOW,
    ).unwrap().is_none());
    // Max-Age=-5 + Expires future = delete.
    assert!(parse_set_cookie(
        &format!("sid=; Path=/; Max-Age=-5; Expires={FUTURE}"),
        "www.example.com", true, NOW,
    ).unwrap().is_none());
    // Max-Age=60 + Expires past = store, expiry now+60.
    let c = parse_set_cookie(
        &format!("sid=1; Path=/; Max-Age=60; Expires={PAST}"),
        "www.example.com", true, NOW,
    ).unwrap().unwrap();
    assert_eq!(c.expires_at, NOW + 60);
    // now u64 kinare par saturating, panic/wrap nahi.
    let c = parse_set_cookie("sid=1; Path=/; Max-Age=60", "www.example.com", true, u64::MAX)
        .unwrap().unwrap();
    assert_eq!(c.expires_at, u64::MAX);
}

// ------------------------------------------------------------ jar guard

fn tmp_profile(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("hnvk-fix5-team1-{}-{tag}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    dir.join("profile.bin")
}

#[test]
fn jar_accessor_aur_path_tab_brick_band() {
    let mut jar = CookieJar::new("agent-a");
    assert_eq!(jar.agent_id(), "agent-a");
    // Path me tab: pehle store hokar sealed profile brick karta tha.
    // Ab attribute ignore, default-path "/", roundtrip saaf.
    let out = jar
        .receive("a=1; Path=/x\ty", "www.example.com", "/", true, NOW)
        .unwrap();
    assert_eq!(out, ReceiveOutcome::Stored);
    assert_eq!(jar.len(), 1);
    let h = jar.header_for("www.example.com", "/", true, false, true, NOW).unwrap();
    assert!(h.contains("a=1"), "{h}");
    let path = tmp_profile("path-tab");
    save_profile(&path, "agent-a", &[7u8; 32], &jar).unwrap();
    let loaded = load_profile(&path, "agent-a", &[7u8; 32], NOW).unwrap();
    assert_eq!(loaded.len(), 1);
    assert_eq!(loaded.agent_id(), "agent-a");
    let _ = std::fs::remove_dir_all(path.parent().unwrap());
}

#[test]
fn import_space_value_refuse_receive_jaisa_sakht() {
    // Haath-bana sealed snapshot: value me space. Receive space
    // reject karta hai; pehle import use load karke header me bhej
    // deta tha. Ab import guard bhi refuse karega.
    use chacha20poly1305::aead::{Aead, KeyInit, Payload};
    use chacha20poly1305::{ChaCha20Poly1305, Key, Nonce};
    let key = [7u8; 32];
    let plain = "sid\ta b\twww.example.com\t1\t/\t0\t0\tLax\t0\twww.example.com\t1\n";
    let cipher = ChaCha20Poly1305::new(&Key::try_from(&key[..]).unwrap());
    let nonce = [5u8; 12];
    let sealed = cipher
        .encrypt(&Nonce::try_from(&nonce[..]).unwrap(), Payload { msg: plain.as_bytes(), aad: b"agent-a" })
        .unwrap();
    let mut blob = b"HNVKTEAM5\x01".to_vec();
    blob.extend_from_slice(&nonce);
    blob.extend_from_slice(&sealed);
    let path = tmp_profile("space-value");
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    std::fs::write(&path, &blob).unwrap();
    let e = load_profile(&path, "agent-a", &key, NOW).unwrap_err();
    assert!(e.0.starts_with("profile_cookie_poison_refuse"), "{e}");
    let _ = std::fs::remove_dir_all(path.parent().unwrap());
}
