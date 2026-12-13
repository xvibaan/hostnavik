//! hostnavik-page CLI (fix5 Team4): fetch -> JS -> DOM snapshot ek
//! pipeline ka saboot raasta. Usage: hostnavik-page <url>
//!   [--js-timeout-ms N] [--snapshot-timeout-ms N]
//! Env fetch ke liye wahi: HOSTNAVIK_TIMEOUT_MS,
//! HOSTNAVIK_TESTING_LOCALHOST=1 (sirf tab loopback dummy khulta hai).
//! Output ek JSON line: fetch meta + js stage + DOM snapshot (raw).
//! Cookie value kabhi output me nahi. Exit: 0 pipeline chali (JS
//! stage status andar saaf hai), 1 fetch fail, 2 usage/config galti.

use std::process::ExitCode;
use std::time::Duration;

use hostnavik_combined::fetch::{ClientConfig, FetchClient, Request};
use hostnavik_combined::js::{fetch_and_run_js, JsConfig, JsStage};
use hostnavik_combined::page::json_escape;
use hostnavik_combined::redact::{cli_args, install_panic_hook, safe_url_str};

fn main() -> ExitCode {
    install_panic_hook();
    let Ok(args) = cli_args() else {
        eprintln!("argument UTF-8 nahi hai (value chhapi nahi)");
        return ExitCode::from(2);
    };
    let mut url: Option<String> = None;
    let mut js = JsConfig::default();
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--js-timeout-ms" | "--snapshot-timeout-ms" => {
                let Some(v) = args.get(i + 1).and_then(|s| s.parse::<u64>().ok()) else {
                    eprintln!("{} ke baad number chahiye", args[i]);
                    return ExitCode::from(2);
                };
                if args[i] == "--js-timeout-ms" {
                    js.timeout = Duration::from_millis(v);
                } else {
                    js.snapshot_timeout = Duration::from_millis(v);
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
        eprintln!("Usage: hostnavik-page <url> [--js-timeout-ms N] [--snapshot-timeout-ms N]");
        return ExitCode::from(2);
    };
    let client = match FetchClient::from_env(ClientConfig::default()) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("config galti: {e}");
            return ExitCode::from(2);
        }
    };
    match fetch_and_run_js(&client, &url, Request::get(), &js) {
        Ok(out) => {
            let mut line = format!(
                "{{\"status\":{},\"finalUrl\":{},\"bodyBytes\":{},\"wireBytes\":{},\"cookiesStored\":{},\"cookiesRefused\":{}",
                out.status,
                json_escape(&safe_url_str(&out.final_url)), // finalUrl sirf origin (fix8)
                out.body_bytes,
                out.wire_bytes,
                out.cookies_stored,
                out.cookies_refused,
            );
            match &out.js {
                JsStage::Ran { outcome, stats, title } => {
                    line.push_str(&format!(
                        ",\"js\":{{\"stage\":\"ran\",\"status\":{},\"error\":{},\"leftoverKilled\":{},\"title\":{},\"scriptsInline\":{},\"scriptsExternalSkipped\":{},\"scriptsOversizeSkipped\":{},\"seedNodes\":{},\"seedTruncated\":{},\"snapshotError\":{},\"snapshotAttempts\":{},\"elapsedMs\":{},\"peakRssMb\":{},\"netns\":{},\"logs\":[{}],\"scriptErrors\":{},\"callbackErrors\":{},\"dom\":{}}}",
                        json_escape(&outcome.status),
                        outcome.error.as_deref().map(json_escape).unwrap_or_else(|| "null".into()),
                        outcome.leftover_killed,
                        json_escape(title),
                        stats.scripts_inline,
                        stats.scripts_external_skipped,
                        stats.scripts_oversize_skipped,
                        stats.seed_nodes,
                        stats.seed_truncated,
                        outcome.snapshot_error.as_deref().map(json_escape).unwrap_or_else(|| "null".into()),
                        outcome.snapshot_attempts.map(|n| n.to_string()).unwrap_or_else(|| "null".into()),
                        outcome.elapsed_ms.map(|n| n.to_string()).unwrap_or_else(|| "null".into()),
                        outcome.peak_rss_mb.map(|n| n.to_string()).unwrap_or_else(|| "null".into()),
                        outcome.netns.map(|b| b.to_string()).unwrap_or_else(|| "null".into()),
                        outcome.logs.iter().map(|l| json_escape(l)).collect::<Vec<_>>().join(","),
                        outcome.script_errors_json.clone().unwrap_or_else(|| "[]".into()),
                        outcome.callback_errors_json.clone().unwrap_or_else(|| "[]".into()),
                        outcome.dom_json.clone().unwrap_or_else(|| "null".into()),
                    ));
                }
                JsStage::Skipped { reason } => {
                    line.push_str(&format!(
                        ",\"js\":{{\"stage\":\"skipped\",\"reason\":{}}}",
                        json_escape(reason)
                    ));
                }
                JsStage::Failed { error, .. } => {
                    line.push_str(&format!(
                        ",\"js\":{{\"stage\":\"failed\",\"error\":{}}}",
                        json_escape(error)
                    ));
                }
            }
            line.push('}');
            println!("{line}");
            ExitCode::SUCCESS
        }
        Err(e) => {
            println!(
                "{{\"ok\":false,\"error\":{}}}",
                json_escape(&e.to_string())
            );
            ExitCode::from(1)
        }
    }
}
