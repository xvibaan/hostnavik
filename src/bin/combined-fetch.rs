//! combined-fetch — staging dummy fetch (fix4 ek raasta).
//! Pehle ye raw-socket alag raasta tha (br + wiring jar, loopback
//! only, apna header parser). Ab wahi ek `FetchClient` hai: sealed
//! profile se ek CookieJar load, env lib se (testing mode me hi
//! loopback khulta hai), fetch, jar wapas sealed save. Redirect bhi
//! ab asal raaste jaise follow hota hai. Cookie value print nahi.

use std::path::PathBuf;

use hostnavik_combined::cookie::{load_profile, now_secs, save_profile, CookieJar};
use hostnavik_combined::env::FetchConfig;
use hostnavik_combined::fetch::{ClientConfig, FetchClient, Request};
use hostnavik_combined::redact::{all_args, install_panic_hook};

fn hex_key(s: &str) -> Result<Vec<u8>, String> {
    if s.len() != 64 {
        return Err("TEAM5_DUMMY_KEY_HEX 64 hex chars chahiye".into());
    }
    (0..32)
        .map(|i| u8::from_str_radix(&s[i * 2..i * 2 + 2], 16).map_err(|_| "key hex galat".to_string()))
        .collect()
}

fn main() {
    install_panic_hook();
    if let Err(e) = run() {
        eprintln!("combined-fetch fail: {e}");
        std::process::exit(1);
    }
}

fn run() -> Result<(), String> {
    let args: Vec<String> =
        all_args().map_err(|()| "argument UTF-8 nahi hai (value chhapi nahi)".to_string())?;
    // combined-fetch <127.0.0.1:port> <path> <profile-file> <agent-id>
    if args.len() != 5 {
        return Err("usage: combined-fetch <127.0.0.1:port> <path> <profile> <agent>".into());
    }
    let addr = &args[1];
    if !addr.starts_with("127.0.0.1:") {
        return Err("staging guard: sirf 127.0.0.1 dummy server allowed".into());
    }
    let path = &args[2];
    if !path.starts_with('/') {
        return Err("path '/' se shuru hona chahiye".into());
    }
    let profile = PathBuf::from(&args[3]);
    let agent = &args[4];
    let key = hex_key(&std::env::var("TEAM5_DUMMY_KEY_HEX").map_err(|_| "key env nahi")?)?;
    let now = now_secs();
    let jar = if profile.exists() {
        load_profile(&profile, agent, &key, now).map_err(|e| e.0)?
    } else {
        CookieJar::new(agent)
    };
    // Env lib se: bina HOSTNAVIK_TESTING_LOCALHOST=1 loopback policy
    // se rukega — purana raw raasta bina env khul jata tha, ab nahi.
    let env = FetchConfig::from_env()?;
    let client = FetchClient::with_jar_and_env(ClientConfig::default(), jar, env)?;
    let url = format!("http://{addr}{path}");
    let resp = client.fetch(&url, Request::get()).map_err(|e| e.to_string())?;
    save_profile(&profile, agent, &key, &client.export_jar()).map_err(|e| e.0)?;
    let marker = resp.text_lossy();
    let first_line = marker.lines().next().unwrap_or("");
    println!(
        "status={} encoding={} wire_bytes={} body_bytes={} body_first_line={first_line:?} sent_cookie_names={:?} set_cookie_accepted={} set_cookie_rejected={} jar_cookies={}",
        resp.status,
        resp.content_encoding,
        resp.wire_bytes,
        resp.body.len(),
        resp.cookie_names_sent,
        resp.cookies_stored,
        resp.cookies_refused,
        client.cookie_count()
    );
    Ok(())
}
