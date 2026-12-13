//! hostnavik-form-submit — HN-P24 CLI.
//!
//! Usage:
//!   hostnavik-form-submit <page-url> [--form-index N | --form-id ID]
//!                         [--submit NAME] [--no-fields | --list-forms]
//!   Field value stdin se, har line `name=value` (value me '=' chalega).
//!   Value argv se kabhi nahi (ps/history leak), log me kabhi nahi.
//!
//! Exit: 0 = submit ka jawab mila (status metadata me; 401 bhi jawab
//! hai), 1 = fetch/policy fail, 2 = usage/form/guard galti (submit
//! hua hi nahi). Jawab ka body stdout par, metadata stderr par.
//! Password form sirf loopback dummy + testing mode me chalega;
//! asal login owner/STOP raaste se hi (freeze shart).
//! Fix6: password submission `credential_body` nishan ke saath jata
//! hai — 307/308 redirect dusre origin par body dobara nahi bhejta
//! (fetch parat har hop par origin jaanchti hai, BLOCK). Ajnabi argv
//! / form-id / submit naam error me echo nahi hota (argv me galti se
//! secret aa jaye to log me na jaye).

use std::io::{Read, Write};
use std::process::ExitCode;
use std::time::Instant;

use hostnavik_combined::env::FetchConfig;
use hostnavik_combined::fetch::{ClientConfig, FetchClient, Request};
use hostnavik_combined::form::{build_submission, parse_page, redacted_url};
use hostnavik_combined::redact::{cli_args, install_panic_hook, safe_resolved_url_str};

const MAX_STDIN_BYTES: usize = 1024 * 1024;

fn usage() {
    eprintln!(
        "Usage: hostnavik-form-submit <page-url> [--form-index N | --form-id ID] [--submit NAME] [--no-fields | --list-forms]"
    );
    eprintln!("Field value stdin se: har line name=value. Env: HOSTNAVIK_TIMEOUT_MS, HOSTNAVIK_TESTING_LOCALHOST=1");
}

fn main() -> ExitCode {
    install_panic_hook();
    match run() {
        Ok(code) => code,
        Err((code, msg)) => {
            eprintln!("result ok=false error={msg}");
            ExitCode::from(code)
        }
    }
}

fn run() -> Result<ExitCode, (u8, String)> {
    let args: Vec<String> =
        cli_args().map_err(|()| (2, "argument UTF-8 nahi hai (value chhapi nahi)".to_string()))?;
    let mut page_url: Option<String> = None;
    let mut form_index: Option<usize> = None;
    let mut form_id: Option<String> = None;
    let mut submit_name: Option<String> = None;
    let mut no_fields = false;
    let mut list_forms = false;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--form-index" => {
                i += 1;
                let v = args.get(i).ok_or((2, "--form-index ke baad number chahiye".into()))?;
                if form_index.is_some() || form_id.is_some() {
                    return Err((2, "form chunav ek hi baar do".into()));
                }
                form_index = Some(
                    v.parse::<usize>()
                        .map_err(|_| (2, "--form-index number nahi hai".to_string()))?,
                );
            }
            "--form-id" => {
                i += 1;
                let v = args.get(i).ok_or((2, "--form-id ke baad id chahiye".into()))?;
                if form_index.is_some() || form_id.is_some() {
                    return Err((2, "form chunav ek hi baar do".into()));
                }
                form_id = Some(v.clone());
            }
            "--submit" => {
                i += 1;
                let v = args.get(i).ok_or((2, "--submit ke baad naam chahiye".into()))?;
                if submit_name.is_some() || v.is_empty() {
                    return Err((2, "--submit ek hi baar, khaali nahi".into()));
                }
                submit_name = Some(v.clone());
            }
            "--no-fields" => no_fields = true,
            "--list-forms" => list_forms = true,
            "--help" | "-h" => {
                usage();
                return Ok(ExitCode::from(2));
            }
            other if !other.starts_with("--") && page_url.is_none() => {
                page_url = Some(other.to_string());
            }
            _other => {
                usage();
                // Di gayi value echo nahi: --password=<secret> jaisa
                // arg log/error me secret chhap deta tha (fix6).
                return Err((2, "samajh nahi aaya: ajnabi argument (value chhapi nahi)".into()));
            }
        }
        i += 1;
    }
    let Some(page_url) = page_url else {
        usage();
        return Err((2, "page URL chahiye".into()));
    };
    if list_forms && (no_fields || submit_name.is_some()) {
        return Err((2, "--list-forms ke saath submit wale flag nahi".into()));
    }

    // Env pehle: galat env = config error, request jata hi nahi.
    let env = FetchConfig::from_env().map_err(|e| (2, e))?;
    let client = FetchClient::with_env_config(ClientConfig::default(), env)
        .map_err(|e| (2, e))?;

    // Field value stdin se (cap ke saath). Line ka content error me
    // kabhi nahi — usme password ho sakta hai, sirf line number.
    let mut overrides: Vec<(String, String)> = Vec::new();
    if !no_fields && !list_forms {
        let mut buf = Vec::new();
        std::io::stdin()
            .take((MAX_STDIN_BYTES + 1) as u64)
            .read_to_end(&mut buf)
            .map_err(|e| (2, format!("stdin padhna fail: {e}")))?;
        if buf.len() > MAX_STDIN_BYTES {
            return Err((2, "stdin field data cap se bada hai".into()));
        }
        let text = String::from_utf8(buf)
            .map_err(|_| (2, "stdin UTF-8 nahi hai".to_string()))?;
        for (lineno, line) in text.lines().enumerate() {
            if line.is_empty() {
                continue;
            }
            let Some((name, value)) = line.split_once('=') else {
                return Err((2, format!("stdin line {} me name=value roop nahi hai", lineno + 1)));
            };
            let name = name.trim();
            if name.is_empty() {
                return Err((2, format!("stdin line {} me field naam khaali hai", lineno + 1)));
            }
            overrides.push((name.to_string(), value.to_string()));
        }
    }

    let started = Instant::now();
    // Page fetch: wahi ek raasta, wahi cookie jar — login se pehle ka
    // Set-Cookie (CSRF/session) submit ke saath jayega.
    // User-Agent/Accept net parat khud lagati hai, override band hai.
    let page_req = Request::get();
    let page = client
        .fetch(&page_url, page_req)
        .map_err(|e| (1, format!("page fetch fail: {e}")))?;
    let content_type = page.header("content-type").unwrap_or("").to_ascii_lowercase();
    if !content_type.is_empty()
        && !content_type.contains("text/html")
        && !content_type.contains("application/xhtml+xml")
    {
        return Err((2, "page content-type HTML nahi hai, form nahi milega (value chhapi nahi)".to_string()));
    }
    let html = String::from_utf8_lossy(&page.body).into_owned();
    let parsed = parse_page(&html).map_err(|e| (2, e))?;
    let final_page_url = page.final_url.clone();

    if list_forms {
        for (idx, form) in parsed.forms.iter().enumerate() {
            let fields: Vec<String> = form
                .controls
                .iter()
                .filter_map(|c| c.name.clone())
                .collect();
            // Fix8 na-echo niyam: action sirf origin roop me —
            // userinfo/path/query kabhi nahi. Relative action page
            // origin se resolve; na bane to <action-redacted>.
            // id/fields identifier allowlist hai (explicit list-forms
            // output, form chunne/bharne ke liye zaroori; value nahi).
            let action_disp = match form.action.as_deref() {
                None => "-".to_string(),
                Some(a) => safe_resolved_url_str(&final_page_url, a),
            };
            // Method bhi page se aata hai: sirf allowlist shabd chhape.
            let method_disp = match form.method.as_deref().map(str::to_ascii_lowercase).as_deref() {
                Some("post") => "post",
                Some("dialog") => "dialog",
                _ => "get",
            };
            eprintln!(
                "form index={idx} id={} method={} action={} fields={:?}",
                form.id.as_deref().unwrap_or("-"),
                method_disp,
                action_disp,
                fields
            );
        }
        eprintln!(
            "result ok=true mode=list-forms forms={} page_status={} final_url={} elapsed_ms={}",
            parsed.forms.len(),
            page.status,
            redacted_url(&final_page_url),
            started.elapsed().as_millis()
        );
        return Ok(ExitCode::SUCCESS);
    }

    let chosen_index = match (&form_id, form_index) {
        (Some(id), _) => parsed
            .forms
            .iter()
            .position(|f| f.id.as_deref() == Some(id.as_str()))
            // Di gayi id echo nahi (fix6 argv echo band).
            .ok_or_else(|| (2, "di gayi form id page par nahi mili (value chhapi nahi)".to_string()))?,
        (None, Some(idx)) => idx,
        (None, None) => 0,
    };
    if parsed.forms.is_empty() {
        return Err((2, "page par koi form nahi mila".into()));
    }
    let submission = build_submission(
        &final_page_url,
        &parsed,
        chosen_index,
        &overrides,
        submit_name.as_deref(),
        env.testing_localhost,
    )
    .map_err(|e| (2, e))?;

    let req = match (&submission.method[..], &submission.body) {
        ("POST", Some(body)) => {
            let r = Request::post(
                body.clone(),
                submission
                    .content_type
                    .as_deref()
                    .unwrap_or("application/x-www-form-urlencoded"),
            );
            // Password wala body credential hai: fetch parat har
            // redirect hop par origin jaanchegi, 307/308 cross-origin
            // par body dobara nahi jayega (fix6 HN-P24 kinara 1).
            if submission.has_password {
                r.with_credential_body()
            } else {
                r
            }
        }
        _ => Request::get(),
    };

    let submit_url = submission.url.clone();
    let resp = client
        .fetch(&submit_url, req)
        .map_err(|e| (1, format!("form submit fetch fail: {e}")))?;
    let resp_final = redacted_url(&resp.final_url);

    // Body stdout par jyon ka tyon; metadata stderr par, value bina.
    let mut stdout = std::io::stdout().lock();
    stdout
        .write_all(&resp.body)
        .map_err(|e| (1, format!("stdout likhna fail: {e}")))?;
    let _ = stdout.flush();
    eprintln!(
        "result ok=true form_index={} method={} action={} fields={:?} has_password={} page_status={} status={} final_url={} redirects={} cookies_stored={} cookie_names_sent={:?} body_bytes={} elapsed_ms={}",
        submission.form_index,
        submission.method,
        redacted_url(&submission.url),
        submission.field_names,
        submission.has_password,
        page.status,
        resp.status,
        resp_final,
        resp.redirect_chain.len(),
        resp.cookies_stored,
        resp.cookie_names_sent,
        resp.body.len(),
        started.elapsed().as_millis()
    );
    Ok(ExitCode::SUCCESS)
}
