//! HN-P42 dummy server (saboot ke liye, original code).
//! Usage: dummy_server <log-file>
//! 127.0.0.1 ephemeral port par sunta hai, pehli line me port batata hai.
//! /fast = turant jawab, /slow = 3 second ruk kar jawab (timeout jaanch).
//! Har request log file me ek line: "hit path=<path>".
//! Block hue request yahan aate hi nahi — log ginati hi saboot hai.

use std::io::{Read, Write};
use std::net::TcpListener;
use std::sync::{Arc, Mutex};
use std::time::Duration;

fn main() {
    hostnavik_combined::redact::install_panic_hook();
    let log_path = match hostnavik_combined::redact::cli_args() {
        Ok(args) => args
            .into_iter()
            .next()
            .unwrap_or_else(|| "dummy_hits.log".to_string()),
        Err(()) => {
            eprintln!("argument UTF-8 nahi hai (value chhapi nahi)");
            std::process::exit(2);
        }
    };
    let listener = TcpListener::bind("127.0.0.1:0").expect("dummy bind fail");
    let port = listener.local_addr().expect("addr fail").port();
    println!("dummy_listening addr=127.0.0.1 port={port}");
    std::io::stdout().flush().ok();
    let log = Arc::new(Mutex::new(
        std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(&log_path)
            .expect("log file khulna fail"),
    ));
    for stream in listener.incoming() {
        let Ok(mut stream) = stream else { continue };
        let log = Arc::clone(&log);
        std::thread::spawn(move || {
            let _ = stream.set_read_timeout(Some(Duration::from_secs(10)));
            let mut buf = [0u8; 4096];
            let n = stream.read(&mut buf).unwrap_or(0);
            let req = String::from_utf8_lossy(&buf[..n]).into_owned();
            let path = req
                .lines()
                .next()
                .and_then(|l| l.split_whitespace().nth(1))
                .unwrap_or("/")
                .to_string();
            if let Ok(mut f) = log.lock() {
                let _ = writeln!(f, "hit path={path}");
                let _ = f.flush();
            }
            let body = if path.starts_with("/slow") {
                std::thread::sleep(Duration::from_secs(3));
                "HOSTNAVIK_DUMMY_OK slow"
            } else {
                "HOSTNAVIK_DUMMY_OK fast"
            };
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                body.len(),
                body
            );
            let _ = stream.write_all(resp.as_bytes());
            let _ = stream.flush();
        });
    }
}
