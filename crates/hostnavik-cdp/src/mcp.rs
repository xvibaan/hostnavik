//! Model Context Protocol (MCP) JSON-RPC 2.0 stdio server for AI agents.

use std::io::{self, BufRead, Write};

use serde_json::{json, Value};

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
                "serverInfo": { "name": "hostnavik-mcp", "version": "0.4.0" },
                "capabilities": { "tools": {} }
            }
        }),
        "tools/list" => json!({
            "jsonrpc": "2.0",
            "id": id,
            "result": {
                "tools": [
                    { "name": "navigate", "description": "Navigate to a URL through DNS-pinned SSRF guard and sandboxed V8 worker" },
                    { "name": "snapshot", "description": "Return structured DOM title, text, and link summary" },
                    { "name": "markdown", "description": "Convert current rendered DOM to clean LLM-ready Markdown" },
                    { "name": "screenshot", "description": "Render current page to PNG (base64)" },
                    { "name": "pdf", "description": "Export current page to PDF (base64)" },
                    { "name": "eval", "description": "Evaluate JavaScript inside the OS-sandboxed V8 worker" },
                    { "name": "policy_status", "description": "Report active SSRF, lane policy, and OS sandbox posture" }
                ]
            }
        }),
        "tools/call" => {
            let name = params.get("name").and_then(|v| v.as_str()).unwrap_or("");
            let args = params.get("arguments").cloned().unwrap_or_else(|| json!({}));
            let res = match name {
                "navigate" => {
                    let url = args.get("url").and_then(|v| v.as_str()).unwrap_or("");
                    match server.navigate_url(url) {
                        Ok(_) => {
                            let st = server.state.lock().unwrap();
                            Ok(json!({ "url": st.url, "title": st.title, "body_text": st.body_text }))
                        }
                        Err(e) => Err(e),
                    }
                }
                "snapshot" => {
                    let st = server.state.lock().unwrap();
                    Ok(json!({
                        "url": st.url,
                        "title": st.title,
                        "body_text": st.body_text,
                        "iframes": st.iframes.len()
                    }))
                }
                "markdown" => {
                    let md = server.state.lock().unwrap().markdown.clone();
                    Ok(json!({ "markdown": md }))
                }
                "screenshot" => {
                    let r = server.dispatch_command(&json!({ "id": 1, "method": "Page.captureScreenshot" }));
                    Ok(r.get("result").cloned().unwrap_or(json!({})))
                }
                "pdf" => {
                    let r = server.dispatch_command(&json!({ "id": 1, "method": "Page.printToPDF" }));
                    Ok(r.get("result").cloned().unwrap_or(json!({})))
                }
                "eval" => {
                    let expr = args.get("expression").and_then(|v| v.as_str()).unwrap_or("null");
                    let r = server.dispatch_command(&json!({
                        "id": 1,
                        "method": "Runtime.evaluate",
                        "params": { "expression": expr }
                    }));
                    Ok(r.get("result").cloned().unwrap_or(json!({})))
                }
                "policy_status" => Ok(json!({
                    "lane": format!("{:?}", server.config.lane_policy.lane),
                    "strict_sandbox": server.config.strict_sandbox,
                    "allow_loopback": server.config.net_policy.allow_loopback,
                    "allow_private_lan": server.config.net_policy.allow_private_lan,
                    "block_trackers": server.config.lane_policy.block_trackers
                })),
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
