//! HostNavik v0.8.0 tie-breaker upgrades (surpassing Obscura on all 5 former ties):
//! 1. Authenticated HTTP proxy (`Proxy-Authorization: Basic`) + Per-target proxy inside 1 server
//! 2. RFC 1929 SOCKS5 username/password authentication (fail-closed on bad password)
//! 3. ChaCha20-Poly1305 AEAD encrypted-at-rest `--user-data-dir` profile (`storage.enc`, zero plaintext)
//! 4. Proactive idle TTL worker reaping (`--worker-idle-ttl`) + live `HostNavik.getMetrics`
//! 5. Full consistent stealth fingerprint (navigator, permissions, screen, outerWidth, WebGL info)

use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::Arc;
use std::thread;

use hostnavik_cdp::CdpServer;
use hostnavik_core::fetch::{ClientConfig, FetchClient, Request as FetchReq};
use hostnavik_core::Policy;
use hostnavik_worker::SupervisorConfig;
use serde_json::json;

fn local_config() -> SupervisorConfig {
    SupervisorConfig {
        net_policy: Policy {
            allow_loopback: true,
            allowed_ports: (1..=65535).collect(),
            ..Policy::default()
        },
        require_landlock: false,
        ..SupervisorConfig::default()
    }
}

fn spawn_test_http(html: &'static str) -> String {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    thread::spawn(move || {
        for stream in listener.incoming().flatten() {
            let mut s = stream;
            let mut buf = [0u8; 4096];
            let _ = s.read(&mut buf);
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                html.len(),
                html
            );
            let _ = s.write_all(resp.as_bytes());
        }
    });
    format!("http://{}/", addr)
}

#[test]
fn v080_authenticated_http_proxy_and_per_target_proxy() {
    // Expected Basic auth for "user:secret" => "dXNlcjpzZWNyZXQ="
    let proxy_listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let proxy_addr = proxy_listener.local_addr().unwrap();
    thread::spawn(move || {
        for stream in proxy_listener.incoming().flatten() {
            let mut s = stream;
            let mut buf = [0u8; 4096];
            let n = s.read(&mut buf).unwrap_or(0);
            let req_text = String::from_utf8_lossy(&buf[..n]);
            let authed = req_text
                .to_ascii_lowercase()
                .contains("proxy-authorization: basic dxnlcjpzzwnyzxq=");
            let (status, body) = if authed {
                (
                    "200 OK",
                    "<!doctype html><html><head><title>AuthProxyOK</title></head><body><h1>Authed</h1></body></html>",
                )
            } else {
                ("407 Proxy Authentication Required", "407 denied")
            };
            let resp = format!(
                "HTTP/1.1 {status}\r\nContent-Type: text/html\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            let _ = s.write_all(resp.as_bytes());
        }
    });

    // Main server has NO proxy; per-target child gets an authenticated proxy!
    let srv = CdpServer::new(local_config());
    let created = srv.dispatch_command(&json!({
        "id": 1,
        "method": "Target.createTarget",
        "params": {
            "url": "http://127.0.0.1:9999/test",
            "proxyServer": format!("http://user:secret@{}", proxy_addr)
        }
    }));
    let tid = created["result"]["targetId"].as_str().unwrap().to_string();
    let child = srv.extra_targets.lock().unwrap().get(&tid).unwrap().clone();
    assert_eq!(child.state.lock().unwrap().title, "AuthProxyOK");

    let metrics = srv.dispatch_command(&json!({ "id": 2, "method": "HostNavik.getMetrics" }));
    assert_eq!(metrics["result"]["version"], "0.8.0");
    assert_eq!(metrics["result"]["per_target_proxies"], 1);
}

#[test]
fn v080_socks5_rfc1929_username_password_auth() {
    let backend_url = spawn_test_http("SOCKS5_AUTH_OK");
    let backend_port: u16 = backend_url
        .trim_start_matches("http://127.0.0.1:")
        .trim_end_matches('/')
        .parse()
        .unwrap();

    let socks_listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let socks_addr = socks_listener.local_addr().unwrap();
    thread::spawn(move || {
        for stream in socks_listener.incoming().flatten() {
            thread::spawn(move || {
                let mut s = stream;
                let mut hdr = [0u8; 2];
                if s.read_exact(&mut hdr).is_err() || hdr[0] != 0x05 {
                    return;
                }
                let mut methods = vec![0u8; hdr[1] as usize];
                if s.read_exact(&mut methods).is_err() {
                    return;
                }
                if !methods.contains(&0x02) {
                    let _ = s.write_all(&[0x05, 0xFF]);
                    return;
                }
                // Select RFC 1929 username/password auth (0x02)
                let _ = s.write_all(&[0x05, 0x02]);
                let mut ah = [0u8; 2];
                if s.read_exact(&mut ah).is_err() || ah[0] != 0x01 {
                    return;
                }
                let mut ubuf = vec![0u8; ah[1] as usize];
                if s.read_exact(&mut ubuf).is_err() {
                    return;
                }
                let mut pl = [0u8; 1];
                if s.read_exact(&mut pl).is_err() {
                    return;
                }
                let mut pbuf = vec![0u8; pl[0] as usize];
                if s.read_exact(&mut pbuf).is_err() {
                    return;
                }
                if ubuf != b"alice" || pbuf != b"wonder" {
                    let _ = s.write_all(&[0x01, 0x01]);
                    return;
                }
                let _ = s.write_all(&[0x01, 0x00]);

                // Read CONNECT request (IPv4)
                let mut req = [0u8; 4];
                if s.read_exact(&mut req).is_err() {
                    return;
                }
                let mut ip = [0u8; 4];
                let mut port_b = [0u8; 2];
                if req[3] == 0x01 {
                    let _ = s.read_exact(&mut ip);
                    let _ = s.read_exact(&mut port_b);
                }
                let _ = s.write_all(&[0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0, 0]);

                if let Ok(mut up) = TcpStream::connect(("127.0.0.1", backend_port)) {
                    let mut s_clone = s.try_clone().unwrap();
                    let mut up_clone = up.try_clone().unwrap();
                    let t = thread::spawn(move || {
                        let _ = std::io::copy(&mut s_clone, &mut up_clone);
                    });
                    let _ = std::io::copy(&mut up, &mut s);
                    let _ = t.join();
                }
            });
        }
    });

    let policy = Policy {
        allow_loopback: true,
        allowed_ports: (1..=65535).collect(),
        ..Policy::default()
    };

    // Valid credentials succeed
    let ok_client = FetchClient::new(ClientConfig {
        policy: policy.clone(),
        proxy_url: Some(format!("socks5://alice:wonder@{}", socks_addr)),
        ..Default::default()
    })
    .unwrap();
    let resp = ok_client
        .fetch(&backend_url, FetchReq::get())
        .expect("socks5 auth fetch");
    assert_eq!(String::from_utf8_lossy(&resp.body), "SOCKS5_AUTH_OK");

    // Wrong credentials fail closed
    let bad_client = FetchClient::new(ClientConfig {
        policy,
        proxy_url: Some(format!("socks5://alice:wrong@{}", socks_addr)),
        ..Default::default()
    })
    .unwrap();
    assert!(bad_client.fetch(&backend_url, FetchReq::get()).is_err());
}

#[test]
fn v080_aead_encrypted_profile_and_tamper_resistance() {
    let url = spawn_test_http("<!doctype html><html><head><title>Enc</title></head><body></body></html>");
    let profile_dir = std::env::temp_dir().join(format!("hostnavik_v080_enc_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&profile_dir);

    // Save with ChaCha20-Poly1305 AEAD key
    {
        let mut cfg = local_config();
        cfg.user_data_dir = Some(profile_dir.clone());
        cfg.profile_key = Some("hostnavik-master-key-v080".into());
        let srv = CdpServer::new(cfg);
        srv.navigate_url(&url).unwrap();
        let r = srv.dispatch_command(&json!({
            "id": 1,
            "method": "Runtime.evaluate",
            "params": {
                "expression": "localStorage.setItem('vault','hn-secret-tok'); localStorage.getItem('vault')",
                "returnByValue": true
            }
        }));
        assert_eq!(r["result"]["result"]["value"], "hn-secret-tok");
    }

    let enc_path = profile_dir.join("storage.enc");
    assert!(enc_path.is_file(), "storage.enc must exist");
    assert!(!profile_dir.join("storage.json").exists(), "plaintext storage.json must not exist");
    let raw_bytes = std::fs::read(&enc_path).unwrap();
    assert!(
        !String::from_utf8_lossy(&raw_bytes).contains("hn-secret-tok"),
        "ciphertext must never contain plaintext secret"
    );

    // Restart with SAME key -> decrypts cleanly
    {
        let mut cfg = local_config();
        cfg.user_data_dir = Some(profile_dir.clone());
        cfg.profile_key = Some("hostnavik-master-key-v080".into());
        let srv = CdpServer::new(cfg);
        srv.navigate_url(&url).unwrap();
        let r = srv.dispatch_command(&json!({
            "id": 2,
            "method": "Runtime.evaluate",
            "params": { "expression": "localStorage.getItem('vault')", "returnByValue": true }
        }));
        assert_eq!(r["result"]["result"]["value"], "hn-secret-tok");
    }

    // Restart with WRONG key -> fail-closed (no secret leaked)
    {
        let mut cfg = local_config();
        cfg.user_data_dir = Some(profile_dir.clone());
        cfg.profile_key = Some("wrong-key".into());
        let srv = CdpServer::new(cfg);
        srv.navigate_url(&url).unwrap();
        let r = srv.dispatch_command(&json!({
            "id": 3,
            "method": "Runtime.evaluate",
            "params": { "expression": "String(localStorage.getItem('vault'))", "returnByValue": true }
        }));
        assert_eq!(r["result"]["result"]["value"], "null");
    }

    let _ = std::fs::remove_dir_all(&profile_dir);
}

#[test]
fn v080_proactive_idle_ttl_reaping_and_live_metrics() {
    let url = spawn_test_http("<!doctype html><html><head><title>Idle</title></head><body></body></html>");
    let mut cfg = local_config();
    cfg.worker_idle_ttl_secs = Some(0);
    let srv = Arc::new(CdpServer::new(cfg));
    srv.navigate_url(&url).unwrap();

    assert!(srv.worker_pid().is_some());
    assert!(srv.worker_rss_kb().unwrap_or(0) > 0, "live worker RSS must be > 0 KiB");

    let reap = srv.dispatch_command(&json!({ "id": 1, "method": "HostNavik.reapIdleWorkers" }));
    assert_eq!(reap["result"]["reaped"], 1);
    assert!(srv.worker_pid().is_none(), "idle worker must be reaped");
    assert!(srv.recycled_worker_count() >= 1);
}

#[test]
fn v080_full_consistent_stealth_fingerprint() {
    let url = spawn_test_http("<!doctype html><html><head><title>Stealth8</title></head><body></body></html>");
    let mut cfg = local_config();
    cfg.stealth = true;
    let srv = CdpServer::new(cfg);
    srv.navigate_url(&url).unwrap();

    let js = r#"(() => {
        const checks = [
            navigator.webdriver === false,
            navigator.vendor === 'Google Inc.',
            navigator.hardwareConcurrency === 8,
            navigator.deviceMemory === 8,
            navigator.maxTouchPoints === 0,
            navigator.languages.join(',') === 'en-US,en',
            screen.width === 1280 && screen.colorDepth === 24,
            outerWidth === 1280 && outerHeight === 720,
            typeof navigator.permissions.query === 'function',
            globalThis.__hn_webgl_info.vendor.includes('NVIDIA')
        ];
        return checks.every(Boolean) ? 'STEALTH_V080_OK' : JSON.stringify(checks);
    })()"#;

    let r = srv.dispatch_command(&json!({
        "id": 1,
        "method": "Runtime.evaluate",
        "params": { "expression": js, "returnByValue": true }
    }));
    assert_eq!(r["result"]["result"]["value"], "STEALTH_V080_OK", "raw: {r}");
}
