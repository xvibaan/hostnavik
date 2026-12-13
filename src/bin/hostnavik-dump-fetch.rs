//! hostnavik-dump-fetch CLI (HN-P13, fix5 combined merge).
//! Usage: hostnavik-dump-fetch <url> [--dump html|text|links|title|markdown]
//! Default mode html. Galat mode = exit 2, fetch hota hi nahi.
//! Env: HOSTNAVIK_TIMEOUT_MS (50..=120000, default 15000)
//!      HOSTNAVIK_TESTING_LOCALHOST=1 (sirf tab localhost khulta hai; HN-P42 niyam)
//! Dump content stdout par; result metadata line stderr par, taaki
//! dump saaf pipe ho sake. Exit: 0 ok, 1 fetch fail, 2 usage/config.
//!
//! Ek hi fetch raasta: `FetchClient::from_env` (ek CookieJar,
//! br/gzip/deflate ek decoder decoded cap ke saath, HN-P38 checked
//! wire cap 8 MiB). Purana alag net/env crate wala raasta nahi hai.
//! Dhyaan: purani alag CLI identity-only thi (gzip reject); combined
//! raaste par gzip/br decode hokar dump banta hai — ye jaan-bujh kar
//! ek-raasta vyavhaar hai, cap dono parat par barkarar hai.

use std::io::Write;
use std::process::ExitCode;
use std::time::Instant;

use hostnavik_combined::dump::{dump, DumpMode};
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
    let Ok(args) = cli_args() else {
        eprintln!("argument UTF-8 nahi hai (value chhapi nahi)");
        return ExitCode::from(2);
    };
    let mut url: Option<String> = None;
    let mut mode = DumpMode::Html;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--dump" => {
                let Some(raw) = args.get(i + 1) else {
                    eprintln!("--dump ke baad mode chahiye: html|text|links|title|markdown");
                    return ExitCode::from(2);
                };
                match DumpMode::parse(raw) {
                    Some(m) => mode = m,
                    None => {
                        eprintln!("galat dump mode (value chhapi nahi): html|text|links|title|markdown");
                        return ExitCode::from(2);
                    }
                }
                i += 2;
            }
            other if !other.starts_with("--") && url.is_none() => {
                url = Some(other.to_string());
                i += 1;
            }
            _other => {
                eprintln!("samajh nahi aaya: ajnabi argument (value chhapi nahi)");
                return ExitCode::from(2);
            }
        }
    }
    let Some(url) = url else {
        eprintln!("Usage: hostnavik-dump-fetch <url> [--dump html|text|links|title|markdown]");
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
    // URL/plan galti bhi fetch se pehle exit 2 (purana CLI contract);
    // asal fetch wahi plan lib ke andar dobara bana kar karta hai.
    if let Err(e) = plan_fetch(&url, env.testing_localhost) {
        eprintln!("URL galti: {e}");
        return ExitCode::from(2);
    }

    let started = Instant::now();
    match client.fetch(&url, Request::get()) {
        Ok(resp) => {
            let body_text = resp.text_lossy();
            let out = dump(mode, &body_text, &resp.final_url);
            eprintln!(
                "result ok=true mode={} url={} testing_localhost={} timeout_ms={} status={} bytes={} encoding={} cookies_stored={} final_url={} elapsed_ms={}",
                mode.name(),
                safe_url_str(&url),
                env.testing_localhost,
                env.timeout.as_millis(),
                resp.status,
                resp.body.len(),
                resp.content_encoding,
                resp.cookies_stored,
                safe_url_str(&resp.final_url),
                started.elapsed().as_millis(),
            );
            let mut stdout = std::io::stdout().lock();
            let write_res = if mode == DumpMode::Html {
                // Html mode: raw (decode ke baad ka) body bytes jyon ke tyon.
                stdout.write_all(&resp.body)
            } else {
                stdout.write_all(out.as_bytes()).and_then(|()| {
                    if out.is_empty() || out.ends_with('\n') {
                        Ok(())
                    } else {
                        stdout.write_all(b"\n")
                    }
                })
            };
            match write_res {
                Ok(()) => ExitCode::SUCCESS,
                Err(e) if e.kind() == std::io::ErrorKind::BrokenPipe => ExitCode::SUCCESS,
                Err(e) => {
                    eprintln!("output likhna fail: {e}");
                    ExitCode::from(1)
                }
            }
        }
        Err(e) => {
            eprintln!(
                "result ok=false mode={} url={} testing_localhost={} timeout_ms={} elapsed_ms={} error_kind={:?} error={}",
                mode.name(),
                safe_url_str(&url),
                env.testing_localhost,
                env.timeout.as_millis(),
                started.elapsed().as_millis(),
                e.kind,
                sanitize(&e.message),
            );
            ExitCode::from(1)
        }
    }
}
