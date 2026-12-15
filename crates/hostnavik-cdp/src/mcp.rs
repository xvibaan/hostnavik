//! Model Context Protocol (MCP) JSON-RPC 2.0 server (both stdio and HTTP)
//! exposing HostNavik's sandboxed browser tools + full Obscura 12-tool MCP parity.

use std::io::{self, BufRead, Write};
use std::sync::Arc;

use serde_json::{json, Value};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

use crate::cdp::CdpServer;

pub fn handle_mcp_request(server: &CdpServer, req: &Value) -> Value {
    let id = req.get("id").cloned().unwrap_or(json!(0));
    let method = req.get("method").and_then(|v| v.as_str()).unwrap_or("");
    let params = req.get("params").cloned().unwrap_or_else(|| json!({}));

    match method {
        "initialize" => json!({
            "jsonrpc": "2.0",
            "id": id,
            "result": {
                "protocolVersion": "2024-11-05",
                "serverInfo": { "name": "hostnavik-mcp", "version": "1.0.0" },
                "capabilities": { "tools": {} }
            }
        }),
        "tools/list" => json!({
            "jsonrpc": "2.0",
            "id": id,
            "result": {
                "tools": [
                    { "name": "browser_navigate", "description": "Navigate to a URL through DNS-pinned SSRF guard and OS-sandboxed V8 worker" },
                    { "name": "browser_snapshot", "description": "Return structured DOM title, text, markdown, and iframe count" },
                    { "name": "browser_click", "description": "Click an element matching a CSS selector" },
                    { "name": "browser_fill", "description": "Set value of an input/textarea matching a CSS selector" },
                    { "name": "browser_type", "description": "Type text into a selector via focus + input dispatch" },
                    { "name": "browser_evaluate", "description": "Evaluate JavaScript inside the OS-sandboxed V8 worker" },
                    { "name": "browser_wait_for", "description": "Check/wait for a CSS selector to exist in the DOM" },
                    { "name": "browser_screenshot", "description": "Render current page to PNG (base64)" },
                    { "name": "browser_pdf", "description": "Export current page to PDF (base64)" },
                    { "name": "browser_tabs", "description": "List, create, or close isolated browser tabs/targets" },
                    { "name": "browser_cookies", "description": "Get or set cookies on the active browser session" },
                    { "name": "browser_close", "description": "Close the current or specified target" },
                    { "name": "navigate", "description": "Alias for browser_navigate" },
                    { "name": "snapshot", "description": "Alias for browser_snapshot" },
                    { "name": "markdown", "description": "Convert current rendered DOM to clean LLM-ready Markdown" },
                    { "name": "screenshot", "description": "Alias for browser_screenshot" },
                    { "name": "pdf", "description": "Alias for browser_pdf" },
                    { "name": "eval", "description": "Alias for browser_evaluate" },
                    { "name": "policy_status", "description": "Report active SSRF, lane policy, proxy, and OS sandbox posture" },
                    { "name": "browser_har", "description": "Start, stop, or dump HAR 1.2 network recording", "inputSchema": { "type": "object", "properties": { "action": { "type": "string", "enum": ["start", "stop", "dump"] } } } }
                ]
            }
        }),
        "tools/call" => {
            let name = params.get("name").and_then(|v| v.as_str()).unwrap_or("");
            let args = params.get("arguments").cloned().unwrap_or_else(|| json!({}));
            let res = match name {
                "navigate" | "browser_navigate" => {
                    let url = args.get("url").and_then(|v| v.as_str()).unwrap_or("");
                    match server.navigate_url(url) {
                        Ok(_) => {
                            let st = server.state.lock().unwrap();
                            Ok(json!({ "url": st.url, "title": st.title, "body_text": st.body_text }))
                        }
                        Err(e) => Err(e),
                    }
                }
                "snapshot" | "browser_snapshot" => {
                    let st = server.state.lock().unwrap();
                    Ok(json!({
                        "url": st.url,
                        "title": st.title,
                        "body_text": st.body_text,
                        "markdown": st.markdown,
                        "iframes": st.iframes.len()
                    }))
                }
                "markdown" => {
                    let md = server.state.lock().unwrap().markdown.clone();
                    Ok(json!({ "markdown": md }))
                }
                "browser_click" => {
                    let sel = args.get("selector").and_then(|v| v.as_str()).unwrap_or("");
                    let sel_j = serde_json::to_string(sel).unwrap_or_else(|_| "\"\"".into());
                    let expr = format!(
                        "(() => {{ const el = document.querySelector({sel_j}); if (!el) return 'not_found'; el.click(); return 'clicked'; }})()"
                    );
                    let r = server.dispatch_command(&json!({
                        "id": 1,
                        "method": "Runtime.evaluate",
                        "params": { "expression": expr, "returnByValue": true }
                    }));
                    Ok(r.get("result").cloned().unwrap_or(json!({})))
                }
                "browser_fill" | "browser_type" => {
                    let sel = args.get("selector").and_then(|v| v.as_str()).unwrap_or("");
                    let val = args
                        .get("value")
                        .or_else(|| args.get("text"))
                        .and_then(|v| v.as_str())
                        .unwrap_or("");
                    let sel_j = serde_json::to_string(sel).unwrap_or_else(|_| "\"\"".into());
                    let val_j = serde_json::to_string(val).unwrap_or_else(|_| "\"\"".into());
                    let expr = format!(
                        "(() => {{ const el = document.querySelector({sel_j}); if (!el) return 'not_found'; el.focus(); el.value = {val_j}; el.dispatchEvent(new Event('input', {{ bubbles: true }})); el.dispatchEvent(new Event('change', {{ bubbles: true }})); return el.value; }})()"
                    );
                    let r = server.dispatch_command(&json!({
                        "id": 1,
                        "method": "Runtime.evaluate",
                        "params": { "expression": expr, "returnByValue": true }
                    }));
                    Ok(r.get("result").cloned().unwrap_or(json!({})))
                }
                "browser_wait_for" => {
                    let sel = args.get("selector").and_then(|v| v.as_str()).unwrap_or("");
                    let sel_j = serde_json::to_string(sel).unwrap_or_else(|_| "\"\"".into());
                    let expr = format!("Boolean(document.querySelector({sel_j}))");
                    let r = server.dispatch_command(&json!({
                        "id": 1,
                        "method": "Runtime.evaluate",
                        "params": { "expression": expr, "returnByValue": true }
                    }));
                    Ok(r.get("result").cloned().unwrap_or(json!({})))
                }
                "screenshot" | "browser_screenshot" => {
                    let r = server.dispatch_command(&json!({ "id": 1, "method": "Page.captureScreenshot" }));
                    Ok(r.get("result").cloned().unwrap_or(json!({})))
                }
                "pdf" | "browser_pdf" => {
                    let r = server.dispatch_command(&json!({ "id": 1, "method": "Page.printToPDF" }));
                    Ok(r.get("result").cloned().unwrap_or(json!({})))
                }
                "eval" | "browser_evaluate" => {
                    let expr = args
                        .get("expression")
                        .or_else(|| args.get("script"))
                        .and_then(|v| v.as_str())
                        .unwrap_or("null");
                    let r = server.dispatch_command(&json!({
                        "id": 1,
                        "method": "Runtime.evaluate",
                        "params": { "expression": expr, "returnByValue": true }
                    }));
                    Ok(r.get("result").cloned().unwrap_or(json!({})))
                }
                "browser_tabs" => {
                    let action = args.get("action").and_then(|v| v.as_str()).unwrap_or("list");
                    match action {
                        "create" => {
                            let url = args.get("url").and_then(|v| v.as_str()).unwrap_or("about:blank");
                            let r = server.dispatch_command(&json!({
                                "id": 1,
                                "method": "Target.createTarget",
                                "params": { "url": url }
                            }));
                            Ok(r.get("result").cloned().unwrap_or(json!({})))
                        }
                        "close" => {
                            let tid = args.get("targetId").and_then(|v| v.as_str()).unwrap_or("");
                            let r = server.dispatch_command(&json!({
                                "id": 1,
                                "method": "Target.closeTarget",
                                "params": { "targetId": tid }
                            }));
                            Ok(r.get("result").cloned().unwrap_or(json!({})))
                        }
                        _ => {
                            let r = server.dispatch_command(&json!({ "id": 1, "method": "Target.getTargets" }));
                            Ok(r.get("result").cloned().unwrap_or(json!({})))
                        }
                    }
                }
                "browser_cookies" => {
                    if let (Some(n), Some(v)) = (
                        args.get("name").and_then(|x| x.as_str()),
                        args.get("value").and_then(|x| x.as_str()),
                    ) {
                        let domain = args.get("domain").and_then(|x| x.as_str()).unwrap_or("localhost");
                        let r = server.dispatch_command(&json!({
                            "id": 1,
                            "method": "Network.setCookie",
                            "params": { "name": n, "value": v, "domain": domain }
                        }));
                        Ok(r.get("result").cloned().unwrap_or(json!({})))
                    } else {
                        let r = server.dispatch_command(&json!({ "id": 1, "method": "Network.getCookies" }));
                        Ok(r.get("result").cloned().unwrap_or(json!({})))
                    }
                }
                "browser_close" => {
                    let tid = args.get("targetId").and_then(|v| v.as_str()).unwrap_or("");
                    let r = server.dispatch_command(&json!({
                        "id": 1,
                        "method": "Target.closeTarget",
                        "params": { "targetId": tid }
                    }));
                    Ok(r.get("result").cloned().unwrap_or(json!({})))
                }
                "policy_status" => Ok(json!({
                    "version": "1.0.0",
                    "worker_pid": server.worker_pid(),
                    "worker_rss_kb": server.worker_rss_kb(),
                    "recycled_workers": server.recycled_worker_count(),
                    "encrypted_profile": server.config.profile_key.is_some(),
                    "worker_idle_ttl_secs": server.config.worker_idle_ttl_secs,
                    "user_data_dir": server.config.user_data_dir.as_ref().map(|p| p.display().to_string()),
                    "worker_max_rss_mb": server.config.worker_max_rss_mb,
                    "worker_max_evals": server.config.worker_max_evals,
                    "lane": format!("{:?}", server.config.lane_policy.lane),
                    "strict_sandbox": server.config.strict_sandbox,
                    "require_landlock": server.config.require_landlock,
                    "allow_loopback": server.config.net_policy.allow_loopback,
                    "allow_private_lan": server.config.net_policy.allow_private_lan,
                    "block_trackers": server.config.lane_policy.block_trackers,
                    "proxy_configured": server.config.proxy_url.is_some()
                })),
                "browser_har" => {
                    let action = args.get("action").and_then(|v| v.as_str()).unwrap_or("dump");
                    match action {
                        "start" => {
                            server.start_har();
                            Ok(json!({ "recording": true }))
                        }
                        "stop" => Ok(server.stop_har()),
                        _ => Ok(server.export_har()),
                    }
                }
                _ => Err(format!("unknown MCP tool: {name}")),
            };
            match res {
                Ok(val) => json!({
                    "jsonrpc": "2.0",
                    "id": id,
                    "result": { "content": [{ "type": "text", "text": val.to_string() }] }
                }),
                Err(e) => json!({
                    "jsonrpc": "2.0",
                    "id": id,
                    "error": { "code": -32000, "message": e }
                }),
            }
        }
        _ => json!({
            "jsonrpc": "2.0",
            "id": id,
            "error": { "code": -32601, "message": format!("method not found: {method}") }
        }),
    }
}

pub fn run_mcp_stdio(server: &CdpServer) -> io::Result<()> {
    let stdin = io::stdin();
    let stdout = io::stdout();
    let mut out = stdout.lock();
    for line in stdin.lock().lines() {
        let line = line?;
        if line.trim().is_empty() {
            continue;
        }
        let Ok(req) = serde_json::from_str::<Value>(&line) else {
            continue;
        };
        let resp = handle_mcp_request(server, &req);
        writeln!(out, "{}", resp)?;
        out.flush()?;
    }
    Ok(())
}

/// Serve MCP JSON-RPC 2.0 over HTTP (`POST /mcp` or `POST /`, plus `GET /health`).
pub async fn run_mcp_http(server: Arc<CdpServer>, listener: TcpListener) -> io::Result<()> {
    loop {
        let (mut stream, _) = listener.accept().await?;
        let srv = Arc::clone(&server);
        tokio::spawn(async move {
            let mut buf = vec![0u8; 65536];
            let Ok(n) = stream.read(&mut buf).await else { return };
            if n == 0 {
                return;
            }
            let raw = String::from_utf8_lossy(&buf[..n]);
            let (status, body_str) = if raw.starts_with("GET /health") {
                ("200 OK", json!({ "status": "ok", "server": "hostnavik-mcp", "version": "1.0.0" }).to_string())
            } else {
                let body_part = raw.split("\r\n\r\n").nth(1).unwrap_or("").trim();
                match serde_json::from_str::<Value>(body_part) {
                    Ok(req_val) => {
                        let srv_c = Arc::clone(&srv);
                        let resp = tokio::task::spawn_blocking(move || handle_mcp_request(&srv_c, &req_val))
                            .await
                            .unwrap_or_else(|_| json!({ "jsonrpc": "2.0", "error": { "code": -32603, "message": "internal error" } }));
                        ("200 OK", resp.to_string())
                    }
                    Err(e) => (
                        "400 Bad Request",
                        json!({ "jsonrpc": "2.0", "error": { "code": -32700, "message": format!("parse error: {e}") } }).to_string(),
                    ),
                }
            };
            let http_resp = format!(
                "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body_str}",
                body_str.len()
            );
            let _ = stream.write_all(http_resp.as_bytes()).await;
        });
    }
}
