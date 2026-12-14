//! Fetch-mode integration tests against a local std TcpListener
//! fixture server (no external network, no new dependency).
//! Original code, MIT.

use std::io::{Read, Write};
use std::net::TcpListener;
use std::thread;

use hostnavik_stack_spike::fetch::{fetch_url, FetchError, FetchOptions};

const PAGE: &str = "<!DOCTYPE html><html><head><title>Served Probe</title></head>\
<body><h1 id=\"h\">old</h1><script>document.getElementById('h').textContent='served-js-ok';</script></body></html>";

/// Serve `responses` one per accepted connection, in order.
/// Returns the base URL (http://127.0.0.1:PORT).
fn serve(responses: Vec<String>) -> String {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    thread::spawn(move || {
        for resp in responses {
            let Ok((mut sock, _)) = listener.accept() else { return };
            // Drain the request headers before replying.
            let mut buf = [0u8; 4096];
            let _ = sock.read(&mut buf);
            let _ = sock.write_all(resp.as_bytes());
            let _ = sock.flush();
        }
    });
    format!("http://127.0.0.1:{port}")
}

fn ok(body: &str) -> String {
    format!(
        "HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
        body.len(),
        body
    )
}

fn local_opts() -> FetchOptions {
    FetchOptions { allow_local: true, ..Default::default() }
}

#[test]
fn fetches_served_page_with_allow_local() {
    let base = serve(vec![ok(PAGE), ok(PAGE)]);
    for run in 1..=2 {
        let page = fetch_url(&format!("{base}/page.html"), &local_opts())
            .unwrap_or_else(|e| panic!("run {run}: {e}"));
        assert_eq!(page.status, 200);
        assert_eq!(page.redirects, 0);
        assert!(page.body.contains("Served Probe"), "run {run} body: {}", page.body);
        // The fetched HTML feeds the real DOM pipeline.
        let doc = hostnavik_stack_spike::parse_html(&page.body);
        assert_eq!(doc.title(), "Served Probe");
    }
}

#[test]
fn loopback_blocked_without_flag() {
    // No server needed: policy must refuse before any connection.
    for url in [
        "http://127.0.0.1:8123/page.html",
        "http://[::1]:8123/page.html",
        "http://localhost:8123/page.html",
        // Integer form of 127.0.0.1: resolver maps it to loopback,
        // and the resolved-address check must still block it.
        "http://2130706433:8123/page.html",
    ] {
        let err = fetch_url(url, &FetchOptions::default()).unwrap_err();
        assert!(
            matches!(err, FetchError::BlockedAddress(_)),
            "{url} should be BlockedAddress, got {err}"
        );
    }
}

#[test]
fn private_and_metadata_blocked_even_with_allow_local() {
    for url in [
        "http://10.0.0.1/admin",
        "http://172.16.5.4/admin",
        "http://192.168.1.1/admin",
        "http://169.254.169.254/latest/meta-data/",
        "http://[fe80::1]/",
        "http://[::ffff:192.168.1.1]/",
    ] {
        for opts in [FetchOptions::default(), local_opts()] {
            let err = fetch_url(url, &opts).unwrap_err();
            assert!(
                matches!(err, FetchError::BlockedAddress(_)),
                "{url} allow_local={} should block, got {err}",
                opts.allow_local
            );
        }
    }
}

#[test]
fn non_http_schemes_refused() {
    for url in ["https://example.com/", "file:///etc/passwd", "gopher://127.0.0.1/"] {
        let err = fetch_url(url, &local_opts()).unwrap_err();
        assert!(
            matches!(err, FetchError::UnsupportedScheme(_)),
            "{url} got {err}"
        );
    }
}

#[test]
fn redirect_followed_and_rechecked() {
    // Relative redirect to the real page: followed.
    let base = serve(vec![
        "HTTP/1.1 302 Found\r\nLocation: /page.html\r\nContent-Length: 0\r\n\r\n".into(),
        ok(PAGE),
    ]);
    let page = fetch_url(&format!("{base}/start"), &local_opts()).unwrap();
    assert_eq!(page.redirects, 1);
    assert!(page.final_url.ends_with("/page.html"), "{}", page.final_url);
    assert!(page.body.contains("Served Probe"));

    // Redirect from an allowed loopback page to a private address:
    // the hop is re-checked and blocked even with --allow-local.
    let base = serve(vec![
        "HTTP/1.1 302 Found\r\nLocation: http://192.168.1.1/admin\r\nContent-Length: 0\r\n\r\n"
            .into(),
    ]);
    let err = fetch_url(&format!("{base}/start"), &local_opts()).unwrap_err();
    assert!(matches!(err, FetchError::BlockedAddress(_)), "got {err}");

    // Redirect to https: refused (HTTP only), not downgraded.
    let base = serve(vec![
        "HTTP/1.1 301 Moved\r\nLocation: https://example.com/\r\nContent-Length: 0\r\n\r\n".into(),
    ]);
    let err = fetch_url(&format!("{base}/start"), &local_opts()).unwrap_err();
    assert!(matches!(err, FetchError::UnsupportedScheme(_)), "got {err}");
}

#[test]
fn redirect_cap_enforced() {
    let loop_resp =
        "HTTP/1.1 302 Found\r\nLocation: /loop\r\nContent-Length: 0\r\n\r\n".to_string();
    let base = serve(vec![loop_resp; 10]);
    let opts = FetchOptions { max_redirects: 5, ..local_opts() };
    let err = fetch_url(&format!("{base}/loop"), &opts).unwrap_err();
    assert!(matches!(err, FetchError::TooManyRedirects(5)), "got {err}");
}

#[test]
fn chunked_body_decoded() {
    let resp = format!(
        "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nTransfer-Encoding: chunked\r\n\r\n\
         {:x}\r\n{}\r\n{:x}\r\n{}\r\n0\r\n\r\n",
        10,
        &PAGE[..10],
        PAGE.len() - 10,
        &PAGE[10..]
    );
    let base = serve(vec![resp]);
    let page = fetch_url(&format!("{base}/page.html"), &local_opts()).unwrap();
    assert_eq!(page.body, PAGE);
}

#[test]
fn oversize_and_error_status_refused() {
    let big = "x".repeat(4096);
    let base = serve(vec![ok(&big)]);
    let opts = FetchOptions { max_body_bytes: 1024, ..local_opts() };
    let err = fetch_url(&format!("{base}/big"), &opts).unwrap_err();
    assert!(matches!(err, FetchError::BodyTooLarge(1024)), "got {err}");

    let base = serve(vec![
        "HTTP/1.1 404 Not Found\r\nContent-Type: text/html\r\nContent-Length: 4\r\n\r\nnope".into(),
    ]);
    let err = fetch_url(&format!("{base}/missing"), &local_opts()).unwrap_err();
    assert!(matches!(err, FetchError::HttpStatus(404)), "got {err}");
}
