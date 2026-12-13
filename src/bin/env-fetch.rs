//! hostnavik-env-fetch CLI (HN-P42, fix4 ek raasta).
//! Usage: hostnavik-env-fetch <url> [--show-body]
//! Env lib me padha jata hai (`FetchClient::from_env`):
//!   HOSTNAVIK_TIMEOUT_MS (50..=120000, default 15000)
//!   HOSTNAVIK_TESTING_LOCALHOST=1 (sirf tab localhost khulta hai)
//! Exit: 0 = fetch ok, 1 = fetch fail, 2 = usage/config galti.
//! Wahi ek fetch raasta: ek CookieJar, br/gzip/deflate decode cap ke
//! saath. Body default output me nahi; --show-body dummy ke liye hai.

use std::io::Write;
use std::process::ExitCode;
use std::time::Instant;

use hostnavik_combined::env::{plan_fetch, TESTING_ENV, TIMEOUT_ENV};
use hostnavik_combined::fetch::{ClientConfig, FetchClient, Request};
use hostnavik_combined::redact::{cli_args, install_panic_hook, safe_url_str};

fn sanitize(s: &str) -> String {
    s.chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect::<String>()
        .trim()
        .chars()
        .take(200)
        .collect()
}

fn main() -> ExitCode {
    install_panic_hook();
    // args_os (fix9): non-UTF8 argv par panic/echo nahi, generic usage.
    let Ok(args) = cli_args() else {
        eprintln!("argument UTF-8 nahi hai (value chhapi nahi)");
        return ExitCode::from(2);
    };
    let mut url: Option<String> = None;
    let mut show_body = false;
    for a in &args {
        match a.as_str() {
            "--show-body" => show_body = true,
            other if !other.starts_with("--") && url.is_none() => url = Some(other.to_string()),
            _other => {
                // Di gayi value echo nahi (fix6 argv echo band).
                eprintln!("samajh nahi aaya: ajnabi argument (value chhapi nahi)");
                return ExitCode::from(2);
            }
        }
    }
    let Some(url) = url else {
        eprintln!("Usage: hostnavik-env-fetch <url> [--show-body]");
        eprintln!("Env: {TIMEOUT_ENV}=<ms> {TESTING_ENV}=1");
        return ExitCode::from(2);
    };
    // Env pehle, fetch baad me: galat env = config error, request jata hi nahi.
    let client = match FetchClient::from_env(ClientConfig::default()) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("config galti: {e}");
            return ExitCode::from(2);
        }
    };
    let env = client.env_config().expect("from_env se env hoga");
    let plan = match plan_fetch(&url, env.testing_localhost) {
        Ok(p) => p,
        Err(e) => {
            eprintln!("URL galti: {e}");
            return ExitCode::from(2);
        }
    };
    let started = Instant::now();
    let (line, code) = match client.fetch(&url, Request::get()) {
        Ok(resp) => {
            let mut line = format!(
                "result ok=true url={} fetch_url={} testing_localhost={} localhost_mapped={} timeout_ms={} status={} bytes={} encoding={} cookies_stored={} final_url={} elapsed_ms={}",
                safe_url_str(&url), safe_url_str(&plan.fetch_url),
                env.testing_localhost, plan.localhost_mapped,
                env.timeout.as_millis(), resp.status, resp.body.len(),
                resp.content_encoding, resp.cookies_stored,
                safe_url_str(&resp.final_url),
                started.elapsed().as_millis(),
            );
            if show_body {
                line.push_str(&format!(" body={}", sanitize(&resp.text_lossy())));
            }
            (line, ExitCode::SUCCESS)
        }
        Err(e) => (
            format!(
                "result ok=false url={} fetch_url={} testing_localhost={} localhost_mapped={} timeout_ms={} elapsed_ms={} error={}",
                safe_url_str(&url), safe_url_str(&plan.fetch_url),
                env.testing_localhost, plan.localhost_mapped,
                env.timeout.as_millis(), started.elapsed().as_millis(),
                sanitize(&e.to_string()),
            ),
            ExitCode::from(1),
        ),
    };
    match std::io::stdout().write_all(format!("{line}\n").as_bytes()) {
        Ok(()) => code,
        Err(e) if e.kind() == std::io::ErrorKind::BrokenPipe => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("output likhna fail: {e}");
            ExitCode::from(1)
        }
    }
}
