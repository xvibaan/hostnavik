//! Dedicated OS-sandboxed Rust JS worker stdio entrypoint.
//! Shared between the standalone `hostnavik-worker` binary and the
//! single-binary multi-call `hostnavik --internal-worker` mode.

use std::collections::HashMap;
use std::io::{self, BufRead, BufReader, Write};
use std::sync::{Arc, Mutex};

use crate::protocol::{BrokerToWorker, WorkerToBroker, MAX_IPC_FRAME_BYTES};
use crate::sandbox::{apply_worker_sandbox, SandboxOptions};
use crate::v8_engine::{execute_page_in_v8, execute_page_in_v8_session, BrokerFetchFn};

fn write_msg(out: &mut impl Write, msg: &WorkerToBroker) -> io::Result<()> {
    let line = serde_json::to_string(msg)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
    if line.len() > MAX_IPC_FRAME_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "IPC frame exceeds cap",
        ));
    }
    out.write_all(line.as_bytes())?;
    out.write_all(b"\n")?;
    out.flush()
}

fn read_line_capped(reader: &mut impl BufRead) -> io::Result<String> {
    let mut buf = Vec::new();
    let mut total = 0usize;
    loop {
        let available = reader.fill_buf()?;
        if available.is_empty() {
            break;
        }
        if let Some(pos) = available.iter().position(|&b| b == b'\n') {
            total += pos + 1;
            if total > MAX_IPC_FRAME_BYTES {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "IPC input exceeds cap",
                ));
            }
            buf.extend_from_slice(&available[..pos]);
            reader.consume(pos + 1);
            break;
        } else {
            total += available.len();
            if total > MAX_IPC_FRAME_BYTES {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "IPC input exceeds cap",
                ));
            }
            buf.extend_from_slice(available);
            let n = available.len();
            reader.consume(n);
        }
    }
    String::from_utf8(buf).map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))
}

/// Run the OS-sandboxed V8 worker loop over stdin/stdout IPC.
pub fn run_worker_stdio() {
    let stdin = io::stdin();
    let stdout = io::stdout();
    let reader = Arc::new(Mutex::new(BufReader::new(stdin.lock())));
    let writer = Arc::new(Mutex::new(stdout.lock()));

    let first_line = {
        let mut r = reader.lock().unwrap();
        match read_line_capped(&mut *r) {
            Ok(l) if !l.trim().is_empty() => l,
            Ok(_) => return,
            Err(e) => {
                let mut w = writer.lock().unwrap();
                let _ = write_msg(&mut *w, &WorkerToBroker::Fatal { error: e.to_string() });
                return;
            }
        }
    };

    let req = match serde_json::from_str::<BrokerToWorker>(&first_line) {
        Ok(BrokerToWorker::Start(r)) => r,
        _ => {
            let mut w = writer.lock().unwrap();
            let _ = write_msg(
                &mut *w,
                &WorkerToBroker::Fatal {
                    error: "invalid Start IPC frame".into(),
                },
            );
            return;
        }
    };

    // Apply OS confinement BEFORE any untrusted V8 execution
    let cpu_secs = req.cpu_limit_secs.max((req.timeout_ms / 1000).max(2) + 2);
    let opts = SandboxOptions {
        cpu_secs,
        data_limit_mb: req.data_limit_mb.max(256),
        nofile_limit: req.nofile_limit.max(32),
        nproc_limit: 64,
        strict: req.strict_sandbox,
        require_landlock: req.require_landlock,
    };
    let sandbox_report = match apply_worker_sandbox(opts) {
        Ok(rep) => rep,
        Err(e) => {
            let mut w = writer.lock().unwrap();
            let _ = write_msg(&mut *w, &WorkerToBroker::Fatal { error: e });
            return;
        }
    };

    // Brokered fetch bridge over stdin/stdout IPC
    let fetch_r = Arc::clone(&reader);
    let fetch_w = Arc::clone(&writer);
    let next_id = Arc::new(std::sync::atomic::AtomicU64::new(1));
    let broker_fetch: BrokerFetchFn = Box::new(
        move |url: &str, method: &str, headers: HashMap<String, String>, body: Option<String>| {
            let id = next_id.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            {
                let mut w = fetch_w
                    .lock()
                    .map_err(|_| "ipc writer lock poisoned".to_string())?;
                write_msg(
                    &mut *w,
                    &WorkerToBroker::FetchRequest {
                        id,
                        url: url.to_string(),
                        method: method.to_string(),
                        headers,
                        body,
                    },
                )
                .map_err(|e| format!("ipc write failed: {e}"))?;
            }
            let reply_line = {
                let mut r = fetch_r
                    .lock()
                    .map_err(|_| "ipc reader lock poisoned".to_string())?;
                read_line_capped(&mut *r).map_err(|e| format!("ipc read failed: {e}"))?
            };
            match serde_json::from_str::<BrokerToWorker>(&reply_line) {
                Ok(BrokerToWorker::FetchResponse {
                    id: rid,
                    ok,
                    status,
                    body,
                    headers,
                    error,
                }) if rid == id => {
                    if let Some(err) = error {
                        Err(err)
                    } else if !ok && status == 0 {
                        Err("broker fetch failed".into())
                    } else {
                        Ok((status, headers, body))
                    }
                }
                _ => Err("malformed broker FetchResponse".into()),
            }
        },
    );

    eprintln!(
        "[hostnavik-worker] landlock={} rlimits={} cpu={}s data={}B nofile={} fsize={}",
        sandbox_report.landlock_status,
        sandbox_report.rlimits,
        sandbox_report.rlimit_values.cpu_cur,
        sandbox_report.rlimit_values.data_cur_bytes,
        sandbox_report.rlimit_values.nofile_cur,
        sandbox_report.rlimit_values.fsize_cur
    );
    if req.persistent {
        let r_cmd = Arc::clone(&reader);
        let w_ready = Arc::clone(&writer);
        let w_eval = Arc::clone(&writer);
        execute_page_in_v8_session(
            req,
            sandbox_report,
            Some(broker_fetch),
            |outcome| {
                let mut w = w_ready.lock().unwrap();
                let _ = write_msg(&mut *w, &WorkerToBroker::Ready(outcome));
            },
            || {
                let line = {
                    let mut r = r_cmd.lock().ok()?;
                    read_line_capped(&mut *r).ok()?
                };
                if line.trim().is_empty() {
                    return None;
                }
                serde_json::from_str::<BrokerToWorker>(line.trim()).ok()
            },
            |msg| {
                let mut w = w_eval.lock().unwrap();
                let _ = write_msg(&mut *w, &msg);
            },
        );
    } else {
        let outcome = execute_page_in_v8(req, sandbox_report, Some(broker_fetch));
        let mut w = writer.lock().unwrap();
        let _ = write_msg(&mut *w, &WorkerToBroker::Done(outcome));
    }
}
