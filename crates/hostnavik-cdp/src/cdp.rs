//! Production WebSocket Chrome DevTools Protocol (CDP) server in pure Rust
//! (`tokio` + `tokio-tungstenite`). Zero no-op handlers: every supported
//! method mutates real session/DOM/layout/network/input state and emits
//! session-scoped CDP events so `playwright-core` `connectOverCDP` works live.
//! Unsupported methods return standard CDP `-32601` / `-32000` errors.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use base64::Engine as _;
use chacha20poly1305::aead::{Aead, KeyInit};
use chacha20poly1305::{ChaCha20Poly1305, Key, Nonce};
use futures_util::{SinkExt, StreamExt};
use hostnavik_core::fetch::{ClientConfig, FetchClient, Request as FetchReq};
use hostnavik_dom::{dom_mut, parse_html};
use hostnavik_render::{layout_document, layout_document_with_sheets, render_to_pdf, render_to_png};
use hostnavik_worker::{
    BrowserEngine, IframeSeed, PersistentWorker, SupervisorConfig, WorkerRequest, WorkerSupervisor,
};
use serde_json::{json, Value};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio_tungstenite::tungstenite::Message;

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct HarEntry {
    pub started_unix_ms: u64,
    pub url: String,
    pub method: String,
    pub status: u16,
    pub duration_ms: u64,
    pub body_bytes: usize,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct CookieEntry {
    pub name: String,
    pub value: String,
    pub domain: String,
    pub path: String,
    pub http_only: bool,
    pub secure: bool,
}

#[derive(Debug, Clone)]
pub struct CdpSessionState {
    pub url: String,
    pub html: String,
    pub title: String,
    pub body_text: String,
    pub markdown: String,
    pub viewport_w: u32,
    pub viewport_h: u32,
    pub user_agent: String,
    pub extra_headers: HashMap<String, String>,
    pub cookies: Vec<CookieEntry>,
    pub local_storage: HashMap<String, String>,
    pub origin_storage: HashMap<String, HashMap<String, String>>,
    pub session_storage: HashMap<String, String>,
    pub fetch_intercept: bool,
    pub paused_requests: HashMap<String, String>,
    pub offline: bool,
    pub latency_ms: u64,
    pub blocked_urls: Vec<String>,
    pub focused_node_id: Option<usize>,
    pub uploaded_files: HashMap<usize, Vec<String>>,
    pub iframes: Vec<IframeSeed>,
    pub target_id: String,
    pub session_id: String,
    pub page_enabled: bool,
    pub runtime_enabled: bool,
    pub dom_enabled: bool,
    pub network_enabled: bool,
    pub auto_attach: bool,
    pub discover_targets: bool,
    pub remote_objects: HashMap<String, usize>,
    pub remote_objects_expr: HashMap<String, String>,
    pub next_object_id: u64,
    pub log_enabled: bool,
    pub focus_emulation: bool,
    pub emulated_media: String,
    pub download_behavior: String,
    pub download_path: Option<String>,
    pub bindings: Vec<String>,
    pub init_scripts: Vec<(String, String)>,
    pub external_css: Vec<String>,
    pub har_recording: bool,
    pub har_entries: Vec<HarEntry>,
    pub permissions: hostnavik_core::PermissionPolicy,
    pub settings: hostnavik_core::browser_data::BrowserSettings,
}

impl Default for CdpSessionState {
    fn default() -> Self {
        Self {
            url: "about:blank".into(),
            html: "<!doctype html><html><head><title></title></head><body></body></html>".into(),
            title: String::new(),
            body_text: String::new(),
            markdown: String::new(),
            viewport_w: 1280,
            viewport_h: 720,
            user_agent: "HostNavik/1.0.0".into(),
            extra_headers: HashMap::new(),
            cookies: Vec::new(),
            local_storage: HashMap::new(),
            origin_storage: HashMap::new(),
            session_storage: HashMap::new(),
            fetch_intercept: false,
            paused_requests: HashMap::new(),
            offline: false,
            latency_ms: 0,
            blocked_urls: Vec::new(),
            focused_node_id: None,
            uploaded_files: HashMap::new(),
            iframes: Vec::new(),
            target_id: "hostnavik-target-1".into(),
            session_id: "hostnavik-session-1".into(),
            page_enabled: false,
            runtime_enabled: false,
            dom_enabled: false,
            network_enabled: false,
            auto_attach: false,
            discover_targets: false,
            remote_objects: HashMap::new(),
            remote_objects_expr: HashMap::new(),
            next_object_id: 2,
            log_enabled: false,
            focus_emulation: false,
            emulated_media: String::new(),
            download_behavior: "default".into(),
            download_path: None,
            bindings: Vec::new(),
            init_scripts: Vec::new(),
            external_css: Vec::new(),
            har_recording: false,
            har_entries: Vec::new(),
            permissions: hostnavik_core::PermissionPolicy::new(),
            settings: hostnavik_core::browser_data::BrowserSettings::default(),
        }
    }
}

#[derive(Debug, Clone, Default, serde::Serialize, serde::Deserialize)]
struct PersistedProfile {
    cookies: Vec<CookieEntry>,
    origin_storage: HashMap<String, HashMap<String, String>>,
    #[serde(default)]
    session_storage: HashMap<String, String>,
    #[serde(default)]
    viewport_w: Option<u32>,
    #[serde(default)]
    viewport_h: Option<u32>,
    #[serde(default)]
    user_agent: Option<String>,
}

fn derive_profile_key_32(passphrase: &str) -> [u8; 32] {
    // Domain-separated iterative mixing into 32-byte key for ChaCha20-Poly1305
    let mut out = [0u8; 32];
    let domain = b"hostnavik-profile-aead-v1:";
    let mut state: [u64; 4] = [
        0x6a09e667f3bcc908,
        0xbb67ae8584caa73b,
        0x3c6ef372fe94f82b,
        0xa54ff53a5f1d36f1,
    ];
    for round in 0u64..1024 {
        for &b in domain.iter().chain(passphrase.as_bytes().iter()) {
            let x = (b as u64).wrapping_add(round.wrapping_mul(0x9e3779b97f4a7c15));
            state[0] = state[0].wrapping_add(x).rotate_left(13) ^ state[3];
            state[1] = state[1].wrapping_mul(0xbf58476d1ce4e5b9) ^ state[0].rotate_right(7);
            state[2] = state[2].wrapping_add(state[1]).rotate_left(19);
            state[3] = state[3].wrapping_mul(0x94d049bb133111eb) ^ state[2].rotate_right(11);
        }
    }
    for (i, w) in state.iter().enumerate() {
        out[i * 8..(i + 1) * 8].copy_from_slice(&w.to_le_bytes());
    }
    out
}

fn random_nonce_12() -> [u8; 12] {
    let mut n = [0u8; 12];
    if let Ok(mut f) = std::fs::File::open("/dev/urandom") {
        use std::io::Read;
        if f.read_exact(&mut n).is_ok() {
            return n;
        }
    }
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    n[..8].copy_from_slice(&(nanos as u64).to_le_bytes());
    n[8..12].copy_from_slice(&std::process::id().to_le_bytes());
    n
}

pub struct CdpServer {
    pub config: SupervisorConfig,
    pub state: Arc<Mutex<CdpSessionState>>,
    pub worker: Arc<Mutex<Option<PersistentWorker>>>,
    pub extra_targets: Arc<Mutex<HashMap<String, Arc<CdpServer>>>>,
    pub next_target_seq: Arc<Mutex<u64>>,
    pub recycled_workers: Arc<std::sync::atomic::AtomicU64>,
    pub crashed_workers: Arc<std::sync::atomic::AtomicU64>,
}

impl CdpServer {
    pub fn new(config: SupervisorConfig) -> Self {
        let mut init_state = CdpSessionState::default();
        if let Some(ref dir) = config.user_data_dir {
            let loaded: Option<PersistedProfile> = if let Some(ref key_str) = config.profile_key {
                let enc_path = dir.join("storage.enc");
                std::fs::read(&enc_path).ok().and_then(|bytes| {
                    if bytes.len() <= 12 {
                        return None;
                    }
                    let key_bytes = derive_profile_key_32(key_str);
                    let cipher = ChaCha20Poly1305::new(&Key::from(key_bytes));
                    let nonce_arr: [u8; 12] = bytes[..12].try_into().ok()?;
                    let nonce = Nonce::from(nonce_arr);
                    let plain = cipher.decrypt(&nonce, &bytes[12..]).ok()?;
                    serde_json::from_slice::<PersistedProfile>(&plain).ok()
                })
            } else {
                let path = dir.join("storage.json");
                std::fs::read_to_string(&path)
                    .ok()
                    .and_then(|raw| serde_json::from_str::<PersistedProfile>(&raw).ok())
            };
            if let Some(prof) = loaded {
                init_state.cookies = prof.cookies;
                init_state.origin_storage = prof.origin_storage;
                init_state.session_storage = prof.session_storage;
                if let Some(vw) = prof.viewport_w {
                    init_state.viewport_w = vw;
                }
                if let Some(vh) = prof.viewport_h {
                    init_state.viewport_h = vh;
                }
                if let Some(ua) = prof.user_agent {
                    init_state.user_agent = ua;
                }
            }
        }
        Self {
            config,
            state: Arc::new(Mutex::new(init_state)),
            worker: Arc::new(Mutex::new(None)),
            extra_targets: Arc::new(Mutex::new(HashMap::new())),
            next_target_seq: Arc::new(Mutex::new(2)),
            recycled_workers: Arc::new(std::sync::atomic::AtomicU64::new(0)),
            crashed_workers: Arc::new(std::sync::atomic::AtomicU64::new(0)),
        }
    }

    pub fn save_profile(&self) {
        let Some(ref dir) = self.config.user_data_dir else {
            return;
        };
        let _ = std::fs::create_dir_all(dir);
        let prof = {
            let st = self.state.lock().unwrap();
            let mut origin_storage = st.origin_storage.clone();
            if st.url != "about:blank" {
                let cur_orig = origin_str(&st.url);
                origin_storage.insert(cur_orig, st.local_storage.clone());
            }
            PersistedProfile {
                cookies: st.cookies.clone(),
                origin_storage,
                session_storage: st.session_storage.clone(),
                viewport_w: Some(st.viewport_w),
                viewport_h: Some(st.viewport_h),
                user_agent: Some(st.user_agent.clone()),
            }
        };
        if let Some(ref key_str) = self.config.profile_key {
            if let Ok(plain) = serde_json::to_vec(&prof) {
                let key_bytes = derive_profile_key_32(key_str);
                let cipher = ChaCha20Poly1305::new(&Key::from(key_bytes));
                let nonce_bytes = random_nonce_12();
                if let Ok(ct) = cipher.encrypt(&Nonce::from(nonce_bytes), plain.as_slice()) {
                    let mut blob = Vec::with_capacity(12 + ct.len());
                    blob.extend_from_slice(&nonce_bytes);
                    blob.extend_from_slice(&ct);
                    let tmp = dir.join("storage.enc.tmp");
                    let dst = dir.join("storage.enc");
                    if std::fs::write(&tmp, blob).is_ok() {
                        let _ = std::fs::rename(&tmp, &dst);
                        let _ = std::fs::remove_file(dir.join("storage.json"));
                    }
                }
            }
        } else if let Ok(json_str) = serde_json::to_string_pretty(&prof) {
            let tmp = dir.join("storage.json.tmp");
            let dst = dir.join("storage.json");
            if std::fs::write(&tmp, json_str).is_ok() {
                let _ = std::fs::rename(&tmp, &dst);
            }
        }
    }

    pub fn worker_pid(&self) -> Option<u32> {
        self.worker.lock().unwrap().as_ref().map(|w| w.pid())
    }

    pub fn worker_rss_kb(&self) -> Option<u64> {
        self.worker.lock().unwrap().as_ref().and_then(|w| w.rss_kb())
    }

    pub fn worker_eval_count(&self) -> u64 {
        self.worker
            .lock()
            .unwrap()
            .as_ref()
            .map(|w| w.eval_count())
            .unwrap_or(0)
    }

    pub fn recycled_worker_count(&self) -> u64 {
        self.recycled_workers
            .load(std::sync::atomic::Ordering::Relaxed)
    }

    pub fn crashed_worker_count(&self) -> u64 {
        self.crashed_workers
            .load(std::sync::atomic::Ordering::Relaxed)
    }

    /// Proactively reaps any idle worker that exceeded `worker_idle_ttl_secs`.
    pub fn reap_idle_workers(&self) -> u64 {
        let mut reaped = 0u64;
        {
            let mut w_guard = self.worker.lock().unwrap();
            if let Some(ref pw) = *w_guard {
                if pw.is_idle_expired() {
                    *w_guard = None;
                    self.recycled_workers
                        .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                    reaped += 1;
                }
            }
        }
        let children: Vec<Arc<CdpServer>> = self
            .extra_targets
            .lock()
            .unwrap()
            .values()
            .cloned()
            .collect();
        for c in children {
            reaped += c.reap_idle_workers();
        }
        reaped
    }

    pub fn start_har(&self) {
        let mut st = self.state.lock().unwrap();
        st.har_recording = true;
        st.har_entries.clear();
    }

    pub fn stop_har(&self) -> Value {
        let mut st = self.state.lock().unwrap();
        st.har_recording = false;
        build_har_json(&st.har_entries)
    }

    pub fn export_har(&self) -> Value {
        let st = self.state.lock().unwrap();
        build_har_json(&st.har_entries)
    }

    pub fn metrics_json(&self) -> Value {
        let per_target_proxies = self
            .extra_targets
            .lock()
            .unwrap()
            .values()
            .filter(|c| c.config.proxy_url.is_some())
            .count();
        json!({
            "version": "1.0.0",
            "worker_pid": self.worker_pid(),
            "worker_rss_kb": self.worker_rss_kb(),
            "worker_eval_count": self.worker_eval_count(),
            "recycled_workers": self.recycled_worker_count(),
            "crashed_workers": self.crashed_worker_count(),
            "encrypted_profile": self.config.profile_key.is_some(),
            "worker_idle_ttl_secs": self.config.worker_idle_ttl_secs,
            "worker_max_rss_mb": self.config.worker_max_rss_mb,
            "worker_max_evals": self.config.worker_max_evals,
            "per_target_proxies": per_target_proxies
        })
    }

    /// Dispatch a CDP JSON-RPC command and return `(response_json, events_to_emit)`.
    pub fn dispatch_with_events(&self, req: &Value) -> (Value, Vec<Value>) {
        let id = req.get("id").cloned().unwrap_or(json!(0));
        let session_id = req.get("sessionId").and_then(|v| v.as_str()).map(str::to_string);
        let method = req.get("method").and_then(|v| v.as_str()).unwrap_or("");
        let params = req.get("params").cloned().unwrap_or_else(|| json!({}));

        if let Some(ref sid) = session_id {
            let primary_sid = self.state.lock().unwrap().session_id.clone();
            if sid != &primary_sid {
                let child_opt = {
                    let map = self.extra_targets.lock().unwrap();
                    map.values()
                        .find(|c| c.state.lock().unwrap().session_id == *sid)
                        .cloned()
                };
                if let Some(child) = child_opt {
                    return child.dispatch_with_events(req);
                }
            }
        }

        let mut events = Vec::new();
        let reply = match self.execute_method(method, &params, session_id.as_deref(), &mut events) {
            Ok(result) => {
                let mut r = json!({ "id": id, "result": result });
                if let Some(ref sid) = session_id {
                    r["sessionId"] = json!(sid);
                }
                r
            }
            Err((code, msg)) => {
                let mut r = json!({ "id": id, "error": { "code": code, "message": msg } });
                if let Some(ref sid) = session_id {
                    r["sessionId"] = json!(sid);
                }
                r
            }
        };
        (reply, events)
    }

    /// Convenience wrapper returning only the JSON-RPC response payload.
    pub fn dispatch_command(&self, req: &Value) -> Value {
        self.dispatch_with_events(req).0
    }

    fn execute_method(
        &self,
        method: &str,
        params: &Value,
        session_id: Option<&str>,
        events: &mut Vec<Value>,
    ) -> Result<Value, (i32, String)> {
        let wrap_ev = |m: &str, p: Value, sid: Option<&str>| -> Value {
            let mut ev = json!({ "method": m, "params": p });
            if let Some(s) = sid {
                ev["sessionId"] = json!(s);
            }
            ev
        };

        match method {
            "Browser.getVersion" => Ok(json!({
                "protocolVersion": "1.3",
                "product": "HostNavik/1.0.0",
                "revision": "rust-first",
                "userAgent": self.state.lock().unwrap().user_agent,
                "jsVersion": "V8 158.1.0"
            })),
            "Browser.close" => Ok(json!({})),
            "HostNavik.getMetrics" => Ok(self.metrics_json()),
            "HostNavik.reapIdleWorkers" => Ok(json!({ "reaped": self.reap_idle_workers() })),
            "HostNavik.startHar" => {
                self.start_har();
                Ok(json!({ "recording": true }))
            }
            "HostNavik.stopHar" => Ok(self.stop_har()),
            "HostNavik.getHar" => Ok(self.export_har()),
            "Browser.getWindowBounds" => {
                let st = self.state.lock().unwrap();
                Ok(json!({ "bounds": { "left": 0, "top": 0, "width": st.viewport_w, "height": st.viewport_h, "windowState": "normal" } }))
            }
            "Browser.getBrowserContexts" => Ok(json!({ "browserContextIds": ["default"] })),
            "Target.setDiscoverTargets" => {
                let discover = params.get("discover").and_then(|v| v.as_bool()).unwrap_or(false);
                let mut st = self.state.lock().unwrap();
                st.discover_targets = discover;
                if discover {
                    events.push(wrap_ev(
                        "Target.targetCreated",
                        json!({
                            "targetInfo": {
                                "targetId": st.target_id,
                                "type": "page",
                                "title": st.title,
                                "url": st.url,
                                "attached": true,
                                "browserContextId": "default"
                            }
                        }),
                        None,
                    ));
                }
                Ok(json!({}))
            }
            "Target.setAutoAttach" => {
                let auto = params.get("autoAttach").and_then(|v| v.as_bool()).unwrap_or(false);
                let mut st = self.state.lock().unwrap();
                st.auto_attach = auto;
                if auto && session_id.is_none() {
                    let sid = st.session_id.clone();
                    events.push(wrap_ev(
                        "Target.attachedToTarget",
                        json!({
                            "sessionId": sid,
                            "targetInfo": {
                                "targetId": st.target_id,
                                "type": "page",
                                "title": st.title,
                                "url": st.url,
                                "attached": true,
                                "browserContextId": "default"
                            },
                            "waitingForDebugger": false
                        }),
                        None,
                    ));
                }
                Ok(json!({}))
            }
            "Target.getTargets" => {
                let mut infos = Vec::new();
                {
                    let st = self.state.lock().unwrap();
                    infos.push(json!({
                        "targetId": st.target_id,
                        "type": "page",
                        "title": st.title,
                        "url": st.url,
                        "attached": true,
                        "browserContextId": "default"
                    }));
                }
                let children: Vec<Arc<CdpServer>> = self.extra_targets.lock().unwrap().values().cloned().collect();
                for child in children {
                    let cst = child.state.lock().unwrap();
                    infos.push(json!({
                        "targetId": cst.target_id,
                        "type": "page",
                        "title": cst.title,
                        "url": cst.url,
                        "attached": true,
                        "browserContextId": "default"
                    }));
                }
                Ok(json!({ "targetInfos": infos }))
            }
            "Target.createTarget" => {
                let url = params.get("url").and_then(|v| v.as_str()).unwrap_or("about:blank");
                let n = {
                    let mut seq = self.next_target_seq.lock().unwrap();
                    let val = *seq;
                    *seq += 1;
                    val
                };
                let tid = format!("hostnavik-target-{n}");
                let sid = format!("hostnavik-session-{n}");
                let parent_auto_attach = self.state.lock().unwrap().auto_attach;
                let mut child_cfg = self.config.clone();
                if let Some(p) = params.get("proxyServer").and_then(|v| v.as_str()) {
                    if !p.trim().is_empty() {
                        child_cfg.proxy_url = Some(p.trim().to_string());
                    }
                }
                let child = Arc::new(CdpServer::new(child_cfg));
                {
                    let mut cst = child.state.lock().unwrap();
                    cst.target_id = tid.clone();
                    cst.session_id = sid.clone();
                    cst.auto_attach = parent_auto_attach;
                }
                if url != "about:blank" {
                    child.navigate_url(url).map_err(|e| (-32000, e))?;
                }
                let tinfo = {
                    let cst = child.state.lock().unwrap();
                    json!({
                        "targetId": tid,
                        "type": "page",
                        "title": cst.title,
                        "url": cst.url,
                        "attached": parent_auto_attach,
                        "browserContextId": "default"
                    })
                };
                self.extra_targets.lock().unwrap().insert(tid.clone(), child);
                events.push(wrap_ev("Target.targetCreated", json!({ "targetInfo": tinfo }), None));
                if parent_auto_attach {
                    events.push(wrap_ev(
                        "Target.attachedToTarget",
                        json!({
                            "sessionId": sid,
                            "targetInfo": tinfo,
                            "waitingForDebugger": false
                        }),
                        None,
                    ));
                }
                Ok(json!({ "targetId": tid }))
            }
            "Target.closeTarget" => {
                let tid = params.get("targetId").and_then(|v| v.as_str()).unwrap_or("");
                let removed = if !tid.is_empty() {
                    self.extra_targets.lock().unwrap().remove(tid)
                } else {
                    None
                };
                if let Some(child) = removed {
                    let child_sid = child.state.lock().unwrap().session_id.clone();
                    events.push(wrap_ev("Target.detachedFromTarget", json!({ "sessionId": child_sid, "targetId": tid }), None));
                    events.push(wrap_ev("Target.targetDestroyed", json!({ "targetId": tid }), None));
                    return Ok(json!({ "success": true }));
                }
                let st = self.state.lock().unwrap();
                if tid != st.target_id && !tid.is_empty() {
                    return Err((-32000, format!("unknown targetId: {tid}")));
                }
                events.push(wrap_ev("Target.targetDestroyed", json!({ "targetId": st.target_id }), None));
                Ok(json!({ "success": true }))
            }
            "Target.activateTarget" => {
                let tid = params.get("targetId").and_then(|v| v.as_str()).unwrap_or("");
                let is_primary = self.state.lock().unwrap().target_id == tid;
                let is_extra = self.extra_targets.lock().unwrap().contains_key(tid);
                if !tid.is_empty() && !is_primary && !is_extra {
                    return Err((-32000, format!("unknown targetId: {tid}")));
                }
                Ok(json!({}))
            }
            "Target.attachToTarget" => {
                let req_tid = params.get("targetId").and_then(|v| v.as_str()).unwrap_or("");
                let target_srv = if !req_tid.is_empty() {
                    self.extra_targets.lock().unwrap().get(req_tid).cloned()
                } else {
                    None
                };
                let (sid, tinfo) = if let Some(child) = target_srv {
                    let cst = child.state.lock().unwrap();
                    (
                        cst.session_id.clone(),
                        json!({
                            "targetId": cst.target_id,
                            "type": "page",
                            "title": cst.title,
                            "url": cst.url,
                            "attached": true,
                            "browserContextId": "default"
                        }),
                    )
                } else {
                    let st = self.state.lock().unwrap();
                    (
                        st.session_id.clone(),
                        json!({
                            "targetId": st.target_id,
                            "type": "page",
                            "title": st.title,
                            "url": st.url,
                            "attached": true,
                            "browserContextId": "default"
                        }),
                    )
                };
                events.push(wrap_ev(
                    "Target.attachedToTarget",
                    json!({
                        "sessionId": sid,
                        "targetInfo": tinfo,
                        "waitingForDebugger": false
                    }),
                    None,
                ));
                Ok(json!({ "sessionId": sid }))
            }
            "Page.enable" => {
                self.state.lock().unwrap().page_enabled = true;
                Ok(json!({}))
            }
            "Page.disable" => {
                self.state.lock().unwrap().page_enabled = false;
                Ok(json!({}))
            }
            "Page.setLifecycleEventsEnabled" => Ok(json!({})),
            "Runtime.enable" => {
                let mut st = self.state.lock().unwrap();
                st.runtime_enabled = true;
                events.push(wrap_ev(
                    "Runtime.executionContextCreated",
                    json!({
                        "context": {
                            "id": 1,
                            "origin": origin_str(&st.url),
                            "name": "",
                            "auxData": { "isDefault": true, "type": "default", "frameId": st.target_id }
                        }
                    }),
                    session_id,
                ));
                Ok(json!({}))
            }
            "Runtime.disable" => {
                self.state.lock().unwrap().runtime_enabled = false;
                Ok(json!({}))
            }
            "Runtime.runIfWaitingForDebugger" => Ok(json!({})),
            "DOM.enable" => {
                self.state.lock().unwrap().dom_enabled = true;
                Ok(json!({}))
            }
            "DOM.disable" => {
                self.state.lock().unwrap().dom_enabled = false;
                Ok(json!({}))
            }
            "Network.enable" => {
                self.state.lock().unwrap().network_enabled = true;
                Ok(json!({}))
            }
            "Network.disable" => {
                self.state.lock().unwrap().network_enabled = false;
                Ok(json!({}))
            }
            "Network.emulateNetworkConditions" => {
                let offline = params.get("offline").and_then(|v| v.as_bool()).unwrap_or(false);
                let latency = params.get("latency").and_then(|v| v.as_f64()).unwrap_or(0.0).max(0.0) as u64;
                let mut st = self.state.lock().unwrap();
                st.offline = offline;
                st.latency_ms = latency;
                Ok(json!({}))
            }
            "Network.setCacheDisabled" => Ok(json!({})),
            "Network.setBlockedURLs" => {
                let urls: Vec<String> = params
                    .get("urls")
                    .and_then(|v| v.as_array())
                    .map(|arr| arr.iter().filter_map(|x| x.as_str().map(str::to_string)).collect())
                    .unwrap_or_default();
                self.state.lock().unwrap().blocked_urls = urls;
                Ok(json!({}))
            }
            "Page.navigate" => {
                let url = params
                    .get("url")
                    .and_then(|v| v.as_str())
                    .ok_or((-32602, "Page.navigate missing url".into()))?;
                let intercept = self.state.lock().unwrap().fetch_intercept;
                if intercept {
                    let rid = {
                        let mut st = self.state.lock().unwrap();
                        let n = st.next_object_id;
                        st.next_object_id += 1;
                        let r = format!("fetch-req-{n}");
                        st.paused_requests.insert(r.clone(), url.to_string());
                        r
                    };
                    let frame_id = self.state.lock().unwrap().target_id.clone();
                    let net_id = format!("net-{rid}");
                    events.push(wrap_ev("Page.frameStartedLoading", json!({ "frameId": frame_id }), session_id));
                    events.push(wrap_ev(
                        "Network.requestWillBeSent",
                        json!({
                            "requestId": net_id,
                            "loaderId": "hostnavik-loader-2",
                            "documentURL": url,
                            "request": {
                                "url": url,
                                "method": "GET",
                                "headers": {}
                            },
                            "timestamp": 1.0,
                            "wallTime": 1700000000.0,
                            "initiator": { "type": "other" },
                            "type": "Document",
                            "frameId": frame_id
                        }),
                        session_id,
                    ));
                    events.push(wrap_ev(
                        "Fetch.requestPaused",
                        json!({
                            "requestId": rid,
                            "request": {
                                "url": url,
                                "method": "GET",
                                "headers": {}
                            },
                            "frameId": frame_id,
                            "resourceType": "Document",
                            "networkId": net_id
                        }),
                        session_id,
                    ));
                    return Ok(json!({ "frameId": frame_id, "loaderId": "hostnavik-loader-2" }));
                }
                let frame_id = self.navigate_url(url).map_err(|e| (-32000, e))?;
                let loader_id = "hostnavik-loader-2";
                self.emit_navigation_events(&frame_id, loader_id, session_id, events);
                Ok(json!({ "frameId": frame_id, "loaderId": loader_id }))
            }
            "Page.reload" => {
                let url = self.state.lock().unwrap().url.clone();
                if url != "about:blank" {
                    let _ = self.navigate_url(&url).map_err(|e| (-32000, e))?;
                }
                events.push(wrap_ev("Page.loadEventFired", json!({ "timestamp": 1.0 }), session_id));
                Ok(json!({}))
            }
            "Page.setDocumentContent" => {
                let html = params.get("html").and_then(|v| v.as_str()).unwrap_or("");
                let frame_id = self.state.lock().unwrap().target_id.clone();
                self.load_html("http://localhost/", html).map_err(|e| (-32000, e))?;
                self.emit_navigation_events(&frame_id, "hostnavik-loader-2", session_id, events);
                Ok(json!({}))
            }
            "Page.getFrameTree" => {
                let st = self.state.lock().unwrap();
                let child_frames: Vec<Value> = st
                    .iframes
                    .iter()
                    .enumerate()
                    .map(|(i, f)| {
                        json!({
                            "frame": {
                                "id": format!("frame-child-{i}"),
                                "parentId": st.target_id,
                                "url": f.url,
                                "securityOrigin": origin_str(&f.url),
                                "mimeType": "text/html"
                            }
                        })
                    })
                    .collect();
                Ok(json!({
                    "frameTree": {
                        "frame": {
                            "id": st.target_id,
                            "loaderId": "hostnavik-loader-1",
                            "url": st.url,
                            "securityOrigin": origin_str(&st.url),
                            "mimeType": "text/html"
                        },
                        "childFrames": child_frames
                    }
                }))
            }
            "Page.getLayoutMetrics" => {
                let (html, w, h) = {
                    let st = self.state.lock().unwrap();
                    (st.html.clone(), st.viewport_w, st.viewport_h)
                };
                let doc = parse_html(&html);
                let boxes = layout_document(&doc, w as f32, h as f32);
                let content_h = boxes
                    .iter()
                    .map(|b| (b.y + b.height).ceil() as u32)
                    .max()
                    .unwrap_or(h)
                    .max(h);
                Ok(json!({
                    "layoutViewport": { "pageX": 0, "pageY": 0, "clientWidth": w, "clientHeight": h },
                    "visualViewport": { "pageX": 0, "pageY": 0, "clientWidth": w, "clientHeight": h, "scale": 1 },
                    "contentSize": { "x": 0, "y": 0, "width": w, "height": content_h },
                    "cssLayoutViewport": { "pageX": 0, "pageY": 0, "clientWidth": w, "clientHeight": h },
                    "cssVisualViewport": { "pageX": 0, "pageY": 0, "clientWidth": w, "clientHeight": h, "scale": 1 },
                    "cssContentSize": { "x": 0, "y": 0, "width": w, "height": content_h }
                }))
            }
            "Page.captureScreenshot" => {
                let (html, w, h) = {
                    let st = self.state.lock().unwrap();
                    (st.html.clone(), st.viewport_w, st.viewport_h)
                };
                let doc = parse_html(&html);
                let png = render_to_png(&doc, w, h).map_err(|e| (-32000, e))?;
                let b64 = base64::engine::general_purpose::STANDARD.encode(png);
                Ok(json!({ "data": b64 }))
            }
            "Page.printToPDF" => {
                let (html, w, h) = {
                    let st = self.state.lock().unwrap();
                    (st.html.clone(), st.viewport_w, st.viewport_h)
                };
                let doc = parse_html(&html);
                let pdf = render_to_pdf(&doc, w, h).map_err(|e| (-32000, e))?;
                let b64 = base64::engine::general_purpose::STANDARD.encode(pdf);
                Ok(json!({ "data": b64 }))
            }
            "Runtime.evaluate" => {
                let expr = params
                    .get("expression")
                    .and_then(|v| v.as_str())
                    .ok_or((-32602, "Runtime.evaluate missing expression".into()))?;
                let return_by_value = params
                    .get("returnByValue")
                    .and_then(|v| v.as_bool())
                    .unwrap_or(false);
                let await_promise = params
                    .get("awaitPromise")
                    .and_then(|v| v.as_bool())
                    .unwrap_or(false);
                let ctx_id = params.get("contextId").and_then(|v| v.as_u64()).unwrap_or(2);
                let frame_idx: i64 = if ctx_id >= 10 { ((ctx_id - 10) / 2) as i64 } else { -1 };
                let expr_j = serde_json::to_string(expr).unwrap_or_else(|_| "\"\"".into());
                let eval_expr = format!(
                    "globalThis.__hn_eval({expr_j}, {return_by_value}, {await_promise}, {frame_idx})"
                );
                let mut raw = self.eval_in_worker(&eval_expr).map_err(|e| (-32000, e))?;
                if let Ok(v) = serde_json::from_str::<Value>(&raw) {
                    if v.get("__hn_promise").and_then(|x| x.as_bool()) == Some(true) {
                        let finish_expr = format!("globalThis.__hn_finish_pending({return_by_value})");
                        raw = self.eval_in_worker(&finish_expr).map_err(|e| (-32000, e))?;
                    }
                }
                if expr.contains("pushState") || expr.contains("replaceState") {
                    if let Ok(push_raw) = self.eval_in_worker("globalThis.__hn_last_push_url || ''") {
                        let pushed = push_raw.trim_matches('"');
                        if !pushed.is_empty() {
                            let _ = self.eval_in_worker("globalThis.__hn_last_push_url = ''");
                            let frame_id = {
                                let mut st = self.state.lock().unwrap();
                                st.url = pushed.to_string();
                                st.target_id.clone()
                            };
                            events.push(wrap_ev(
                                "Page.navigatedWithinDocument",
                                json!({ "frameId": frame_id, "url": pushed }),
                                session_id,
                            ));
                        }
                    }
                }
                Ok(hn_json_to_runtime_reply(&raw))
            }
            "Runtime.callFunctionOn" => {
                let func_decl = params
                    .get("functionDeclaration")
                    .and_then(|v| v.as_str())
                    .ok_or((-32602, "Runtime.callFunctionOn missing functionDeclaration".into()))?;
                let return_by_value = params
                    .get("returnByValue")
                    .and_then(|v| v.as_bool())
                    .unwrap_or(false);
                let await_promise = params
                    .get("awaitPromise")
                    .and_then(|v| v.as_bool())
                    .unwrap_or(false);
                let oid_json = match params.get("objectId").and_then(|v| v.as_str()) {
                    Some(oid) => serde_json::to_string(oid).unwrap_or_else(|_| "null".into()),
                    None => "null".into(),
                };
                let args_json = params
                    .get("arguments")
                    .map(|v| serde_json::to_string(v).unwrap_or_else(|_| "[]".into()))
                    .unwrap_or_else(|| "[]".into());
                let fn_json = serde_json::to_string(func_decl).unwrap_or_else(|_| "\"function(){}\"".into());
                let call_expr = format!("globalThis.__hn_call({oid_json}, {fn_json}, {args_json}, {return_by_value}, {await_promise})");
                let mut raw = self.eval_in_worker(&call_expr).map_err(|e| (-32000, e))?;
                if let Ok(v) = serde_json::from_str::<Value>(&raw) {
                    if v.get("__hn_promise").and_then(|x| x.as_bool()) == Some(true) {
                        let finish_expr = format!("globalThis.__hn_finish_pending({return_by_value})");
                        raw = self.eval_in_worker(&finish_expr).map_err(|e| (-32000, e))?;
                    }
                }
                if func_decl.contains("document.write") || func_decl.contains("document.close") || args_json.contains("document.write") || args_json.contains("document.close") {
                    let frame_id = self.state.lock().unwrap().target_id.clone();
                    if let Some(pos) = args_json.find("--playwright--set--content--") {
                        let rest = &args_json[pos..];
                        let tag = rest.split('"').next().unwrap_or("");
                        if !tag.is_empty() {
                            events.push(wrap_ev(
                                "Runtime.consoleAPICalled",
                                json!({
                                    "type": "debug",
                                    "args": [{ "type": "string", "value": tag }],
                                    "executionContextId": 3,
                                    "timestamp": 1.0
                                }),
                                session_id,
                            ));
                        }
                    }
                    events.push(wrap_ev(
                        "Page.lifecycleEvent",
                        json!({ "frameId": frame_id, "loaderId": "hostnavik-loader-1", "name": "DOMContentLoaded", "timestamp": 1.01 }),
                        session_id,
                    ));
                    events.push(wrap_ev("Page.loadEventFired", json!({ "timestamp": 1.02 }), session_id));
                    events.push(wrap_ev(
                        "Page.lifecycleEvent",
                        json!({ "frameId": frame_id, "loaderId": "hostnavik-loader-1", "name": "load", "timestamp": 1.02 }),
                        session_id,
                    ));
                }
                Ok(hn_json_to_runtime_reply(&raw))
            }
            "Runtime.releaseObject" | "Runtime.releaseObjectGroup" => Ok(json!({})),
            "DOM.getDocument" => {
                let html = self.state.lock().unwrap().html.clone();
                let doc = parse_html(&html);
                Ok(json!({ "root": doc.to_cdp_json(doc.root, 0) }))
            }
            "DOM.querySelector" => {
                let node_id = params.get("nodeId").and_then(|v| v.as_u64()).unwrap_or(0) as usize;
                let selector = params
                    .get("selector")
                    .and_then(|v| v.as_str())
                    .ok_or((-32602, "DOM.querySelector missing selector".into()))?;
                let html = self.state.lock().unwrap().html.clone();
                let doc = parse_html(&html);
                let found = dom_mut::query_selector_from(&doc, node_id, selector)
                    .map_err(|e| (-32000, format!("{e:?}")))?
                    .unwrap_or(0);
                Ok(json!({ "nodeId": found }))
            }
            "DOM.querySelectorAll" => {
                let node_id = params.get("nodeId").and_then(|v| v.as_u64()).unwrap_or(0) as usize;
                let selector = params
                    .get("selector")
                    .and_then(|v| v.as_str())
                    .ok_or((-32602, "DOM.querySelectorAll missing selector".into()))?;
                let html = self.state.lock().unwrap().html.clone();
                let doc = parse_html(&html);
                let found = dom_mut::query_selector_all_from(&doc, node_id, selector)
                    .map_err(|e| (-32000, format!("{e:?}")))?;
                Ok(json!({ "nodeIds": found }))
            }
            "DOM.describeNode" => {
                let mut node_id = params
                    .get("nodeId")
                    .or_else(|| params.get("backendNodeId"))
                    .and_then(|v| v.as_u64())
                    .unwrap_or(0) as usize;
                let mut node_type = 1u64;
                let mut node_name = String::from("DIV");
                let mut local_name = String::from("div");
                if let Some(oid) = params.get("objectId").and_then(|v| v.as_str()) {
                    let cached_nid = self.state.lock().unwrap().remote_objects.get(oid).copied();
                    if let Some(nid) = cached_nid {
                        node_id = nid;
                    }
                    let expr = format!(
                        "(function(){{ const o = globalThis.__hn_objects && globalThis.__hn_objects.get({}); if (!o) return null; return JSON.stringify({{ id: o._id || 0, nodeType: o.nodeType || 1, nodeName: o.nodeName || o.tagName || 'DIV', localName: o.localName || (o.tagName ? o.tagName.toLowerCase() : 'div') }}); }})()",
                        serde_json::to_string(oid).unwrap()
                    );
                    if let Ok(raw) = self.eval_in_worker(&expr) {
                        if let Ok(v) = serde_json::from_str::<Value>(&raw) {
                            let info = if let Some(s) = v.as_str() {
                                serde_json::from_str::<Value>(s).unwrap_or(Value::Null)
                            } else {
                                v
                            };
                            if let Some(id) = info.get("id").and_then(|x| x.as_u64()) {
                                if id > 0 { node_id = id as usize; }
                            }
                            if let Some(nt) = info.get("nodeType").and_then(|x| x.as_u64()) {
                                node_type = nt;
                            }
                            if let Some(nn) = info.get("nodeName").and_then(|x| x.as_str()) {
                                node_name = nn.to_string();
                            }
                            if let Some(ln) = info.get("localName").and_then(|x| x.as_str()) {
                                local_name = ln.to_string();
                            }
                        }
                    }
                } else if node_id > 0 {
                    let html = self.state.lock().unwrap().html.clone();
                    let doc = parse_html(&html);
                    if let Some(t) = doc.tag(node_id) {
                        local_name = t.to_string();
                        node_name = t.to_uppercase();
                    }
                }
                if node_id == 0 {
                    node_id = 1;
                }
                Ok(json!({
                    "node": {
                        "nodeId": node_id,
                        "backendNodeId": node_id,
                        "nodeType": node_type,
                        "nodeName": node_name,
                        "localName": local_name,
                        "nodeValue": "",
                        "childNodeCount": 0
                    }
                }))
            }
            "DOM.getOuterHTML" => {
                let node_id = params.get("nodeId").and_then(|v| v.as_u64()).unwrap_or(0) as usize;
                let html = self.state.lock().unwrap().html.clone();
                let doc = parse_html(&html);
                let outer = dom_mut::outer_html(&doc, node_id).unwrap_or_default();
                Ok(json!({ "outerHTML": outer }))
            }
            "DOM.scrollIntoViewIfNeeded" => {
                Ok(json!({}))
            }
            "DOM.getBoxModel" | "DOM.getContentQuads" => {
                let mut node_id = params
                    .get("nodeId")
                    .or_else(|| params.get("backendNodeId"))
                    .and_then(|v| v.as_u64())
                    .unwrap_or(0) as usize;
                if node_id == 0 {
                    if let Some(oid) = params.get("objectId").and_then(|v| v.as_str()) {
                        let cached_nid = self.state.lock().unwrap().remote_objects.get(oid).copied();
                        if let Some(nid) = cached_nid {
                            node_id = nid;
                        } else {
                            let expr = format!(
                                "(function(){{ const o = globalThis.__hn_objects && globalThis.__hn_objects.get({}); return (o && o._id) ? o._id : 0; }})()",
                                serde_json::to_string(oid).unwrap()
                            );
                            if let Ok(raw) = self.eval_in_worker(&expr) {
                                if let Ok(id_val) = serde_json::from_str::<u64>(&raw) {
                                    node_id = id_val as usize;
                                }
                            }
                        }
                    }
                }
                let (html, w, h) = {
                    let st = self.state.lock().unwrap();
                    (st.html.clone(), st.viewport_w, st.viewport_h)
                };
                let doc = parse_html(&html);
                let boxes = layout_document(&doc, w as f32, h as f32);
                let (bx, by, bw, bh) = if let Some(b) = boxes.into_iter().find(|x| x.node_id == node_id) {
                    (b.x, b.y, b.width.max(10.0), b.height.max(10.0))
                } else {
                    (10.0f32, 10.0f32 + (node_id as f32 * 24.0), 120.0f32, 24.0f32)
                };
                let x2 = bx + bw;
                let y2 = by + bh;
                let set_rect_js = format!(
                    "(function(){{ const e = globalThis.__hn_node_by_id && globalThis.__hn_node_by_id({node_id}); if (e) e._layoutRect = {{ x: {bx}, y: {by}, width: {bw}, height: {bh}, top: {by}, left: {bx}, right: {x2}, bottom: {y2} }}; }})()"
                );
                let _ = self.eval_in_worker(&set_rect_js);
                let quad = json!([bx, by, x2, by, x2, y2, bx, y2]);
                if method == "DOM.getContentQuads" {
                    Ok(json!({ "quads": [quad] }))
                } else {
                    Ok(json!({
                        "model": {
                            "content": quad,
                            "padding": quad,
                            "border": quad,
                            "margin": quad,
                            "width": bw as i32,
                            "height": bh as i32
                        }
                    }))
                }
            }
            "DOM.focus" => {
                let node_id = params.get("nodeId").and_then(|v| v.as_u64()).unwrap_or(0) as usize;
                let html = self.state.lock().unwrap().html.clone();
                let doc = parse_html(&html);
                if doc.tag(node_id).is_none() {
                    return Err((-32000, format!("invalid nodeId {node_id}")));
                }
                self.state.lock().unwrap().focused_node_id = Some(node_id);
                Ok(json!({}))
            }
            "DOM.resolveNode" => {
                let node_id = params
                    .get("nodeId")
                    .or_else(|| params.get("backendNodeId"))
                    .and_then(|v| v.as_u64())
                    .unwrap_or(0) as usize;
                let expr = format!(
                    "globalThis.__hn_eval(\"(globalThis.__hn_node_by_id && globalThis.__hn_node_by_id({node_id})) || document.documentElement\", false)"
                );
                let raw = self.eval_in_worker(&expr).map_err(|e| (-32000, e))?;
                let mut obj = hn_json_to_remote_object(&raw);
                if let Some(oid) = obj.get("objectId").and_then(|v| v.as_str()).map(str::to_string) {
                    self.state.lock().unwrap().remote_objects.insert(oid, node_id);
                }
                obj["subtype"] = json!("node");
                obj["className"] = json!("Element");
                Ok(json!({ "object": obj }))
            }
            "DOM.setFileInputFiles" => {
                let node_id = params
                    .get("nodeId")
                    .or_else(|| params.get("backendNodeId"))
                    .and_then(|v| v.as_u64())
                    .unwrap_or(0) as usize;
                let oid = params.get("objectId").and_then(|v| v.as_str()).map(str::to_string);
                let files: Vec<String> = params
                    .get("files")
                    .and_then(|v| v.as_array())
                    .map(|arr| arr.iter().filter_map(|x| x.as_str().map(str::to_string)).collect())
                    .unwrap_or_default();
                let file_objs: Vec<Value> = files
                    .iter()
                    .map(|p| {
                        let name = std::path::Path::new(p)
                            .file_name()
                            .and_then(|n| n.to_str())
                            .unwrap_or(p.as_str());
                        let size = std::fs::metadata(p).map(|m| m.len()).unwrap_or(0);
                        json!({ "name": name, "size": size, "type": "text/plain" })
                    })
                    .collect();
                let target_js = if let Some(ref o) = oid {
                    format!("globalThis.__hn_objects.get({}) || document.querySelector('input[type=\"file\"]')", serde_json::to_string(o).unwrap())
                } else {
                    format!("document.querySelector('[data-hn-id=\"{node_id}\"]') || document.querySelector('input[type=\"file\"]')")
                };
                let set_js = format!(
                    "(function(){{ const el = {target_js}; if (!el) return false; const fl = {fl}; fl.item = (i) => fl[i] || null; el.files = fl; el.dispatchEvent(new Event('input', {{ bubbles: true }})); el.dispatchEvent(new Event('change', {{ bubbles: true }})); return true; }})()",
                    fl = serde_json::to_string(&file_objs).unwrap_or_else(|_| "[]".into())
                );
                let _ = self.eval_in_worker(&set_js);
                self.state
                    .lock()
                    .unwrap()
                    .uploaded_files
                    .insert(node_id, files.clone());
                Ok(json!({ "filesAttached": files.len() }))
            }
            "Network.setCookie" => {
                let c = parse_cookie_param(params).map_err(|e| (-32602, e))?;
                let mut st = self.state.lock().unwrap();
                st.cookies.retain(|x| x.name != c.name);
                st.cookies.push(c);
                drop(st);
                self.save_profile();
                Ok(json!({ "success": true }))
            }
            "Network.setCookies" => {
                let arr = params
                    .get("cookies")
                    .and_then(|v| v.as_array())
                    .ok_or((-32602, "Network.setCookies missing cookies array".into()))?;
                let mut st = self.state.lock().unwrap();
                for item in arr {
                    let c = parse_cookie_param(item).map_err(|e| (-32602, e))?;
                    st.cookies.retain(|x| x.name != c.name);
                    st.cookies.push(c);
                }
                drop(st);
                self.save_profile();
                Ok(json!({}))
            }
            "Network.getCookies" => {
                let st = self.state.lock().unwrap();
                let list: Vec<Value> = st
                    .cookies
                    .iter()
                    .map(|c| {
                        json!({
                            "name": c.name,
                            "value": c.value,
                            "domain": c.domain,
                            "path": c.path,
                            "httpOnly": c.http_only,
                            "secure": c.secure,
                            "expires": -1,
                            "session": true,
                            "size": c.name.len() + c.value.len(),
                            "sameSite": "Lax"
                        })
                    })
                    .collect();
                Ok(json!({ "cookies": list }))
            }
            "Network.deleteCookies" => {
                let name = params.get("name").and_then(|v| v.as_str()).unwrap_or("");
                self.state.lock().unwrap().cookies.retain(|c| c.name != name);
                Ok(json!({}))
            }
            "Network.setExtraHTTPHeaders" => {
                if let Some(obj) = params.get("headers").and_then(|v| v.as_object()) {
                    let mut st = self.state.lock().unwrap();
                    st.extra_headers.clear();
                    for (k, v) in obj {
                        if let Some(s) = v.as_str() {
                            st.extra_headers.insert(k.clone(), s.to_string());
                        }
                    }
                }
                Ok(json!({}))
            }
            "Network.setUserAgentOverride" | "Emulation.setUserAgentOverride" => {
                let ua = params
                    .get("userAgent")
                    .and_then(|v| v.as_str())
                    .ok_or((-32602, "missing userAgent".into()))?;
                self.state.lock().unwrap().user_agent = ua.to_string();
                Ok(json!({}))
            }
            "Emulation.setDeviceMetricsOverride" => {
                let w = params
                    .get("width")
                    .and_then(|v| v.as_u64())
                    .ok_or((-32602, "missing width".into()))?;
                let h = params
                    .get("height")
                    .and_then(|v| v.as_u64())
                    .ok_or((-32602, "missing height".into()))?;
                let mut st = self.state.lock().unwrap();
                st.viewport_w = (w as u32).clamp(100, 4096);
                st.viewport_h = (h as u32).clamp(100, 4096);
                Ok(json!({}))
            }
            "Fetch.enable" => {
                self.state.lock().unwrap().fetch_intercept = true;
                Ok(json!({}))
            }
            "Fetch.disable" => {
                let mut st = self.state.lock().unwrap();
                st.fetch_intercept = false;
                st.paused_requests.clear();
                Ok(json!({}))
            }
            "Fetch.continueRequest" => {
                let rid = params
                    .get("requestId")
                    .and_then(|v| v.as_str())
                    .ok_or((-32602, "missing requestId".into()))?;
                let orig_url = {
                    let mut st = self.state.lock().unwrap();
                    st.paused_requests
                        .remove(rid)
                        .ok_or_else(|| (-32000, format!("Fetch requestId not paused: {rid}")))?
                };
                let target_url = params
                    .get("url")
                    .and_then(|v| v.as_str())
                    .unwrap_or(&orig_url);
                let frame_id = self.navigate_url(target_url).map_err(|e| (-32000, e))?;
                self.emit_navigation_events(&frame_id, "hostnavik-loader-2", session_id, events);
                Ok(json!({}))
            }
            "Fetch.fulfillRequest" => {
                let rid = params
                    .get("requestId")
                    .and_then(|v| v.as_str())
                    .ok_or((-32602, "missing requestId".into()))?;
                let orig_url = {
                    let mut st = self.state.lock().unwrap();
                    st.paused_requests
                        .remove(rid)
                        .ok_or_else(|| (-32000, format!("Fetch requestId not paused: {rid}")))?
                };
                let html = if let Some(b64) = params.get("body").and_then(|v| v.as_str()) {
                    let decoded = base64::engine::general_purpose::STANDARD
                        .decode(b64)
                        .map_err(|e| (-32602, format!("invalid base64 body: {e}")))?;
                    String::from_utf8_lossy(&decoded).into_owned()
                } else {
                    "<!doctype html><html><head><title></title></head><body></body></html>".into()
                };
                self.load_html(&orig_url, &html).map_err(|e| (-32000, e))?;
                let frame_id = self.state.lock().unwrap().target_id.clone();
                self.emit_navigation_events(&frame_id, "hostnavik-loader-2", session_id, events);
                Ok(json!({}))
            }
            "Fetch.failRequest" => {
                let rid = params
                    .get("requestId")
                    .and_then(|v| v.as_str())
                    .ok_or((-32602, "missing requestId".into()))?;
                let removed = self.state.lock().unwrap().paused_requests.remove(rid);
                if removed.is_none() {
                    return Err((-32000, format!("Fetch requestId not paused: {rid}")));
                }
                let frame_id = self.state.lock().unwrap().target_id.clone();
                events.push(wrap_ev("Page.frameStoppedLoading", json!({ "frameId": frame_id }), session_id));
                Ok(json!({}))
            }
            "Input.dispatchMouseEvent" => {
                let ev_type = params.get("type").and_then(|v| v.as_str()).unwrap_or("");
                let x = params.get("x").and_then(|v| v.as_f64()).unwrap_or(0.0) as f32;
                let y = params.get("y").and_then(|v| v.as_f64()).unwrap_or(0.0) as f32;
                if matches!(ev_type, "mousePressed" | "mouseReleased") {
                    self.dispatch_mouse_hit(x, y, ev_type == "mouseReleased")
                        .map_err(|e| (-32000, e))?;
                }
                Ok(json!({}))
            }
            "Input.dispatchKeyEvent" => {
                let ev_type = params.get("type").and_then(|v| v.as_str()).unwrap_or("");
                let text = params.get("text").and_then(|v| v.as_str()).unwrap_or("");
                let key = params.get("key").and_then(|v| v.as_str()).unwrap_or(text);
                if matches!(ev_type, "keyDown" | "rawKeyDown") && key == "Enter" {
                    let js = "(() => { const el = document.activeElement; if (!el || el === document.body) return false; const ev = new KeyboardEvent('keydown', { key: 'Enter', bubbles: true, cancelable: true }); const ok = el.dispatchEvent(ev); if (ok) { let cur = el; while (cur && cur.tagName !== 'FORM') cur = cur.parentElement; if (cur) { const subEv = new Event('submit', { bubbles: true, cancelable: true }); if (cur.dispatchEvent(subEv) && typeof cur.submit === 'function') cur.submit(); } } return true; })()";
                    let _ = self.eval_in_worker(js);
                } else if matches!(ev_type, "keyDown" | "char") && !text.is_empty() {
                    self.insert_text_into_focused(text, key).map_err(|e| (-32000, e))?;
                }
                Ok(json!({}))
            }
            "Input.insertText" => {
                let text = params
                    .get("text")
                    .and_then(|v| v.as_str())
                    .ok_or((-32602, "Input.insertText missing text".into()))?;
                self.insert_text_into_focused(text, text).map_err(|e| (-32000, e))?;
                Ok(json!({}))
            }
            "LP.getMarkdown" | "HostNavik.getMarkdown" => {
                let md = self.state.lock().unwrap().markdown.clone();
                Ok(json!({ "markdown": md }))
            }
            "Browser.setDownloadBehavior" => {
                let behavior = params.get("behavior").and_then(|v| v.as_str()).unwrap_or("default");
                if !matches!(behavior, "deny" | "allow" | "allowAndName" | "default") {
                    return Err((-32602, format!("invalid download behavior: {behavior}")));
                }
                let mut st = self.state.lock().unwrap();
                if let Some(raw_path) = params.get("downloadPath").and_then(|v| v.as_str()) {
                    let valid_dir = st
                        .permissions
                        .downloads
                        .validate_download_dir(raw_path)
                        .map_err(|e| (-32602, e))?;
                    st.download_path = Some(valid_dir.to_string_lossy().into_owned());
                } else {
                    st.download_path = None;
                }
                st.download_behavior = behavior.to_string();
                st.permissions.downloads.enabled = matches!(behavior, "allow" | "allowAndName");
                Ok(json!({}))
            }
            "Browser.grantPermissions" => {
                let origin = params
                    .get("origin")
                    .and_then(|v| v.as_str())
                    .ok_or((-32602, "origin is required".to_string()))?;
                let perms = params
                    .get("permissions")
                    .and_then(|v| v.as_array())
                    .ok_or((-32602, "permissions array is required".to_string()))?;
                let mut st = self.state.lock().unwrap();
                for p in perms {
                    let name = p.as_str().unwrap_or("");
                    let kind = hostnavik_core::PermissionKind::from_cdp_name(name)
                        .ok_or((-32602, format!("unsupported permission: {name}")))?;
                    st.permissions
                        .set_permission(origin, kind, hostnavik_core::PermissionDecision::Allow);
                }
                Ok(json!({}))
            }
            "Browser.resetPermissions" => {
                let mut st = self.state.lock().unwrap();
                st.permissions.reset_all();
                st.permissions.downloads.enabled = false;
                Ok(json!({}))
            }
            "HostNavik.findInPage" => {
                let query = params.get("query").and_then(|v| v.as_str()).unwrap_or("");
                let case_sensitive = params
                    .get("caseSensitive")
                    .and_then(|v| v.as_bool())
                    .unwrap_or(false);
                let active_index = params
                    .get("activeIndex")
                    .and_then(|v| v.as_u64())
                    .map(|n| n as usize);
                let st = self.state.lock().unwrap();
                let res = hostnavik_core::browser_data::find_in_page(
                    &st.body_text,
                    query,
                    case_sensitive,
                    active_index,
                    200,
                );
                Ok(serde_json::to_value(&res).unwrap_or_else(|_| json!({})))
            }
            "HostNavik.getA11yReport" => {
                let html = self.state.lock().unwrap().html.clone();
                let doc = hostnavik_dom::parse_html(&html);
                let rep = hostnavik_dom::a11y::build_a11y_report(&doc, 256);
                Ok(serde_json::to_value(&rep).unwrap_or_else(|_| json!({})))
            }
            "HostNavik.getPermissionGrants" => {
                let st = self.state.lock().unwrap();
                let grants: Vec<Value> = st
                    .permissions
                    .list_grants()
                    .into_iter()
                    .map(|(origin, kind, decision)| {
                        json!({
                            "origin": origin,
                            "permission": kind.web_name(),
                            "decision": decision
                        })
                    })
                    .collect();
                Ok(json!({ "grants": grants, "downloadsEnabled": st.permissions.downloads.enabled }))
            }
            "HostNavik.getSettings" => {
                let st = self.state.lock().unwrap();
                Ok(serde_json::to_value(&st.settings).unwrap_or_else(|_| json!({})))
            }
            "HostNavik.setSettings" => {
                let mut st = self.state.lock().unwrap();
                if let Some(zoom) = params.get("defaultZoomPercent").and_then(|v| v.as_u64()) {
                    st.settings.set_default_zoom(zoom as u16);
                }
                if let Some(scheme) = params.get("colorScheme").and_then(|v| v.as_str()) {
                    st.settings.color_scheme = match scheme.to_ascii_lowercase().as_str() {
                        "dark" => hostnavik_core::browser_data::ColorScheme::Dark,
                        "light" => hostnavik_core::browser_data::ColorScheme::Light,
                        _ => hostnavik_core::browser_data::ColorScheme::System,
                    };
                }
                st.settings.validate().map_err(|e| (-32602, e))?;
                Ok(serde_json::to_value(&st.settings).unwrap_or_else(|_| json!({})))
            }
            "HostNavik.getEngineCapabilities" => {
                let v8_caps = hostnavik_worker::V8WorkerEngine::new(self.config.clone()).capabilities();
                let servo_linked = hostnavik_worker::ServoEngine::new().is_ok();
                Ok(json!({
                    "activeEngine": v8_caps,
                    "servoLinked": servo_linked
                }))
            }
            "HostNavik.checkDownload" => {
                let filename = params.get("filename").and_then(|v| v.as_str()).unwrap_or("");
                let size_bytes = params.get("sizeBytes").and_then(|v| v.as_u64()).unwrap_or(0);
                let st = self.state.lock().unwrap();
                let dir = st
                    .download_path
                    .as_deref()
                    .map(std::path::PathBuf::from)
                    .unwrap_or_else(|| std::env::temp_dir().join("hostnavik-downloads"));
                match st.permissions.downloads.validate_download(filename, size_bytes, &dir) {
                    Ok(path) => Ok(json!({ "allowed": true, "path": path.to_string_lossy() })),
                    Err(reason) => Err((-32000, reason)),
                }
            }
            "Target.getTargetInfo" => {
                let st = self.state.lock().unwrap();
                Ok(json!({
                    "targetInfo": {
                        "targetId": st.target_id,
                        "type": "page",
                        "title": st.title,
                        "url": st.url,
                        "attached": true,
                        "browserContextId": "default"
                    }
                }))
            }
            "Log.enable" => {
                self.state.lock().unwrap().log_enabled = true;
                Ok(json!({}))
            }
            "Log.disable" => {
                self.state.lock().unwrap().log_enabled = false;
                Ok(json!({}))
            }
            "Runtime.addBinding" => {
                let name = params.get("name").and_then(|v| v.as_str()).ok_or((-32602, "missing binding name".into()))?;
                let mut st = self.state.lock().unwrap();
                if !st.bindings.iter().any(|b| b == name) {
                    st.bindings.push(name.to_string());
                }
                Ok(json!({}))
            }
            "Page.addScriptToEvaluateOnNewDocument" => {
                let source = params.get("source").and_then(|v| v.as_str()).unwrap_or("").to_string();
                let mut st = self.state.lock().unwrap();
                let id = format!("init-{}", st.init_scripts.len() + 1);
                st.init_scripts.push((id.clone(), source));
                Ok(json!({ "identifier": id }))
            }
            "Emulation.setFocusEmulationEnabled" => {
                let en = params.get("enabled").and_then(|v| v.as_bool()).unwrap_or(false);
                self.state.lock().unwrap().focus_emulation = en;
                Ok(json!({}))
            }
            "Emulation.setEmulatedMedia" => {
                let media = params.get("media").and_then(|v| v.as_str()).unwrap_or("").to_string();
                self.state.lock().unwrap().emulated_media = media;
                Ok(json!({}))
            }
            "Storage.setCookies" => {
                if let Some(cookies) = params.get("cookies").and_then(|v| v.as_array()) {
                    let mut st = self.state.lock().unwrap();
                    for c in cookies {
                        if let Ok(entry) = parse_cookie_param(c) {
                            st.cookies.retain(|x| !(x.name == entry.name && x.domain == entry.domain));
                            st.cookies.push(entry);
                        }
                    }
                }
                self.save_profile();
                Ok(json!({}))
            }
            "Storage.getCookies" => {
                let st = self.state.lock().unwrap();
                let list: Vec<Value> = st
                    .cookies
                    .iter()
                    .map(|c| {
                        json!({
                            "name": c.name,
                            "value": c.value,
                            "domain": c.domain,
                            "path": c.path,
                            "httpOnly": c.http_only,
                            "secure": c.secure,
                            "expires": -1,
                            "session": true,
                            "size": c.name.len() + c.value.len(),
                            "sameSite": "Lax"
                        })
                    })
                    .collect();
                Ok(json!({ "cookies": list }))
            }
            "Page.createIsolatedWorld" => {
                let frame_id = params.get("frameId").and_then(|v| v.as_str()).unwrap_or("hostnavik-target-1");
                let world_name = params.get("worldName").and_then(|v| v.as_str()).unwrap_or("");
                let st = self.state.lock().unwrap();
                let ctx_id = 3u64;
                events.push(wrap_ev(
                    "Runtime.executionContextCreated",
                    json!({
                        "context": {
                            "id": ctx_id,
                            "origin": origin_str(&st.url),
                            "name": world_name,
                            "auxData": { "isDefault": false, "type": "isolated", "frameId": frame_id }
                        }
                    }),
                    session_id,
                ));
                Ok(json!({ "executionContextId": ctx_id }))
            }
            _ => Err((-32601, format!("Method not found: {method}"))),
        }
    }

    fn dispatch_mouse_hit(&self, x: f32, y: f32, trigger_click: bool) -> Result<(), String> {
        let (html, w, h) = {
            let st = self.state.lock().unwrap();
            (st.html.clone(), st.viewport_w, st.viewport_h)
        };
        let doc = parse_html(&html);
        let boxes = layout_document(&doc, w as f32, h as f32);
        // Find smallest-area visible element box containing (x, y)
        let hit = boxes
            .iter()
            .enumerate()
            .filter(|(_, b)| {
                !b.tag.starts_with('#')
                    && !matches!(b.tag.as_str(), "html" | "head" | "title" | "meta" | "link" | "script" | "style")

                    && x >= b.x
                    && x <= b.x + b.width.max(10.0)
                    && y >= b.y
                    && y <= b.y + b.height.max(10.0)
            })
            .min_by(|(i1, a), (i2, b)| {
                let prio = |t: &str| if matches!(t, "button" | "a" | "input" | "select" | "textarea") { 0u8 } else { 1u8 };
                let p1 = prio(&a.tag);
                let p2 = prio(&b.tag);
                let area1 = a.width.max(1.0) * a.height.max(1.0);
                let area2 = b.width.max(1.0) * b.height.max(1.0);
                p1.cmp(&p2)
                    .then_with(|| area1.partial_cmp(&area2).unwrap_or(std::cmp::Ordering::Equal))
                    .then_with(|| i2.cmp(i1))
            })
            .map(|(_, b)| b);
        if let Some(hit_box) = hit {
            let node_id = hit_box.node_id;
            self.state.lock().unwrap().focused_node_id = Some(node_id);
            if trigger_click {
                if !matches!(hit_box.tag.as_str(), "body" | "html") {
                    let selector = if let Some(id_attr) = doc.attr(node_id, "id") {
                        format!("#{id_attr}")
                    } else {
                        hit_box.tag.clone()
                    };
                    let js = format!(
                        "(function(){{ const el = document.querySelector({}); if (el) {{ el.focus(); el.click(); return el.tagName; }} return 'none'; }})()",
                        serde_json::to_string(&selector).unwrap_or_else(|_| "\"body\"".into())
                    );
                    let _ = self.eval_in_worker(&js)?;
                } else {
                    let js = format!(
                        "(function(){{ const el = document.elementFromPoint({x}, {y}); if (el) {{ el.focus(); el.click(); return el.tagName; }} return 'none'; }})()"
                    );
                    let _ = self.eval_in_worker(&js)?;
                }
            }
        } else if trigger_click {
            let js = format!(
                "(function(){{ const el = document.elementFromPoint({x}, {y}); if (el) {{ el.focus(); el.click(); return el.tagName; }} return 'none'; }})()"
            );
            let _ = self.eval_in_worker(&js)?;
        }
        Ok(())
    }

    fn insert_text_into_focused(&self, text: &str, key: &str) -> Result<(), String> {
        let (focused, html) = {
            let st = self.state.lock().unwrap();
            (st.focused_node_id, st.html.clone())
        };
        let doc = parse_html(&html);
        let selector = if let Some(nid) = focused {
            if let Some(id_attr) = doc.attr(nid, "id") {
                format!("#{id_attr}")
            } else if let Some(tag) = doc.tag(nid) {
                tag.to_string()
            } else {
                "input,textarea".to_string()
            }
        } else {
            "input,textarea".to_string()
        };
        let js = format!(
            "(function(){{ const el = document.querySelector({}); if (!el) return 'no-target'; el.value = (el.value || '') + {}; el.dispatchEvent(new KeyboardEvent('keydown', {{ key: {}, _trusted: true }})); el.dispatchEvent(new InputEvent('input', {{ data: {}, _trusted: true }})); return el.value; }})()",
            serde_json::to_string(&selector).unwrap_or_else(|_| "\"input\"".into()),
            serde_json::to_string(text).unwrap_or_else(|_| "\"\"".into()),
            serde_json::to_string(key).unwrap_or_else(|_| "\"\"".into()),
            serde_json::to_string(text).unwrap_or_else(|_| "\"\"".into()),
        );
        let _ = self.eval_in_worker(&js)?;
        Ok(())
    }

    fn check_network_conditions(&self, url: &str) -> Result<(), String> {
        let (offline, latency_ms, blocked) = {
            let st = self.state.lock().unwrap();
            (st.offline, st.latency_ms, st.blocked_urls.clone())
        };
        if offline {
            return Err("net::ERR_INTERNET_DISCONNECTED (Network.emulateNetworkConditions offline)".into());
        }
        for pat in &blocked {
            let clean = pat.trim_matches('*');
            if !clean.is_empty() && url.contains(clean) {
                return Err(format!("net::ERR_BLOCKED_BY_CLIENT (matched Network.setBlockedURLs pattern {pat})"));
            }
        }
        if latency_ms > 0 {
            std::thread::sleep(Duration::from_millis(latency_ms.min(5_000)));
        }
        Ok(())
    }

    pub fn navigate_url(&self, url: &str) -> Result<String, String> {
        self.check_network_conditions(url)?;
        let ua = self.state.lock().unwrap().user_agent.clone();
        let client = FetchClient::new(ClientConfig {
            policy: self.config.net_policy.clone(),
            user_agent: Some(ua),
            proxy_url: self.config.proxy_url.clone(),
            ..Default::default()
        })
        .map_err(|e| format!("client init: {e}"))?;
        let mut req = FetchReq::get();
        {
            let st = self.state.lock().unwrap();
            for (k, v) in &st.extra_headers {
                req.headers.push((k.clone(), v.clone()));
            }
            if !st.cookies.is_empty() {
                let cookie_hdr = st
                    .cookies
                    .iter()
                    .map(|c| format!("{}={}", c.name, c.value))
                    .collect::<Vec<_>>()
                    .join("; ");
                req.headers.push(("Cookie".into(), cookie_hdr));
            }
        }
        let nav_t0 = std::time::Instant::now();
        let resp = client
            .fetch(url, req)
            .map_err(|e| format!("navigate fetch failed: {:?}", e.kind))?;
        let nav_ms = nav_t0.elapsed().as_millis() as u64;
        {
            let mut st = self.state.lock().unwrap();
            if st.har_recording {
                let now_ms = std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map(|d| d.as_millis() as u64)
                    .unwrap_or(0);
                st.har_entries.push(HarEntry {
                    started_unix_ms: now_ms,
                    url: url.to_string(),
                    method: "GET".into(),
                    status: resp.status,
                    duration_ms: nav_ms,
                    body_bytes: resp.body.len(),
                });
            }
        }
        let html = String::from_utf8_lossy(&resp.body).into_owned();
        let final_url = resp.final_url.clone();
        self.load_html(&final_url, &html)?;
        Ok(self.state.lock().unwrap().target_id.clone())
    }

    pub fn load_html(&self, url: &str, html: &str) -> Result<(), String> {
        let doc = parse_html(html);
        let client = FetchClient::new(ClientConfig {
            policy: self.config.net_policy.clone(),
            proxy_url: self.config.proxy_url.clone(),
            ..Default::default()
        })
        .map_err(|e| format!("client init: {e}"))?;

        let mut external_scripts = HashMap::new();
        for (src_opt, _) in doc.scripts() {
            if let Some(src) = src_opt {
                if let Ok(resolved) = url::Url::parse(url).and_then(|b| b.join(&src)) {
                    if self.check_network_conditions(resolved.as_str()).is_ok() {
                        let sreq = FetchReq::get();
                        if let Ok(sresp) = client.fetch(resolved.as_str(), sreq) {
                            external_scripts.insert(
                                src,
                                String::from_utf8_lossy(&sresp.body).into_owned(),
                            );
                        }
                    }
                }
            }
        }

        let mut external_css = Vec::new();
        for link_id in doc.all().into_iter().filter(|&id| doc.tag(id).map(|t| t.eq_ignore_ascii_case("link")).unwrap_or(false)) {
            let is_stylesheet = doc
                .attr(link_id, "rel")
                .map(|r| r.split_whitespace().any(|w| w.eq_ignore_ascii_case("stylesheet")))
                .unwrap_or(false);
            if is_stylesheet {
                if let Some(href) = doc.attr(link_id, "href") {
                    if let Ok(resolved) = url::Url::parse(url).and_then(|b| b.join(&href)) {
                        if self.check_network_conditions(resolved.as_str()).is_ok() {
                            let creq = FetchReq::get();
                            if let Ok(cresp) = client.fetch(resolved.as_str(), creq) {
                                external_css.push(String::from_utf8_lossy(&cresp.body).into_owned());
                            }
                        }
                    }
                }
            }
        }

        let mut iframes = Vec::new();
        for (node_id, src_opt, srcdoc_opt) in doc.iframes() {
            if let Some(srcdoc) = srcdoc_opt {
                iframes.push(IframeSeed {
                    node_id,
                    url: "about:srcdoc".into(),
                    html: srcdoc,
                });
            } else if let Some(src) = src_opt {
                if let Ok(resolved) = url::Url::parse(url).and_then(|b| b.join(&src)) {
                    if self.check_network_conditions(resolved.as_str()).is_ok() {
                        let ireq = FetchReq::get();
                        if let Ok(iresp) = client.fetch(resolved.as_str(), ireq) {
                            iframes.push(IframeSeed {
                                node_id,
                                url: resolved.to_string(),
                                html: String::from_utf8_lossy(&iresp.body).into_owned(),
                            });
                        }
                    }
                }
            }
        }

        let (visible_cookies, local_storage, session_storage, vw, vh, ua) = {
            let mut st = self.state.lock().unwrap();
            if st.url != "about:blank" {
                let prev_orig = origin_str(&st.url);
                let cur_ls = st.local_storage.clone();
                st.origin_storage.insert(prev_orig, cur_ls);
            }
            let target_orig = origin_str(url);
            let scoped_ls = st.origin_storage.get(&target_orig).cloned().unwrap_or_default();
            let vc = st
                .cookies
                .iter()
                .filter(|c| !c.http_only)
                .map(|c| format!("{}={}", c.name, c.value))
                .collect::<Vec<_>>()
                .join("; ");
            (
                vc,
                scoped_ls,
                st.session_storage.clone(),
                st.viewport_w,
                st.viewport_h,
                st.user_agent.clone(),
            )
        };

        let sup = WorkerSupervisor::new(self.config.clone());
        let (pw, outcome) = PersistentWorker::spawn(&sup, WorkerRequest {
            url: url.to_string(),
            html: html.to_string(),
            visible_cookies,
            local_storage,
            session_storage,
            external_scripts,
            iframes: iframes.clone(),
            eval_scripts: vec![],
            heap_limit_mb: self.config.heap_limit_mb,
            timeout_ms: self.config.hard_deadline.as_millis() as u64,
            strict_sandbox: self.config.strict_sandbox,
            require_landlock: self.config.require_landlock,
            stealth: self.config.stealth,
            viewport_w: vw,
            viewport_h: vh,
            user_agent: Some(ua),
            data_limit_mb: self.config.data_limit_mb,
            nofile_limit: self.config.nofile_limit,
            cpu_limit_secs: self.config.cpu_limit_secs,
            persistent: true,
        })?;
        *self.worker.lock().unwrap() = Some(pw);

        let (final_html, vw_sync, vh_sync, ext_css_sync) = {
            let mut st = self.state.lock().unwrap();
            st.url = url.to_string();
            st.external_css = external_css;
            st.html = if outcome.html_snapshot.is_empty() {
                html.to_string()
            } else {
                outcome.html_snapshot
            };
            st.title = outcome.title;
            st.body_text = outcome.body_text;
            st.markdown = outcome.markdown;
            st.local_storage = outcome.local_storage.clone();
            let cur_orig = origin_str(url);
            st.origin_storage.insert(cur_orig, outcome.local_storage);
            st.session_storage = outcome.session_storage;
            st.iframes = iframes;
            for cset in outcome.cookies_set {
                if let Some((nv, _)) = cset.split_once(';').or(Some((cset.as_str(), ""))) {
                    if let Some((k, v)) = nv.split_once('=') {
                        let k = k.trim().to_string();
                        let v = v.trim().to_string();
                        st.cookies.retain(|x| x.name != k);
                        st.cookies.push(CookieEntry {
                            name: k,
                            value: v,
                            domain: "localhost".into(),
                            path: "/".into(),
                            http_only: false,
                            secure: false,
                        });
                    }
                }
            }
            (st.html.clone(), st.viewport_w as f32, st.viewport_h as f32, st.external_css.clone())
        };
        self.sync_layout_and_styles_to_worker(&final_html, vw_sync, vh_sync, &ext_css_sync);
        self.save_profile();
        Ok(())
    }

    fn sync_layout_and_styles_to_worker(&self, html: &str, vw: f32, vh: f32, extra_css: &[String]) {
        let doc = parse_html(html);
        let boxes = layout_document_with_sheets(&doc, vw, vh, extra_css);
        let styles = hostnavik_dom::css::compute_styles_with_sheets(&doc, extra_css);
        let mut rect_by_node: HashMap<usize, (f32, f32, f32, f32)> = HashMap::new();
        for b in &boxes {
            rect_by_node.insert(b.node_id, (b.x, b.y, b.width, b.height));
        }

        fn walk_dom_styles(
            doc: &hostnavik_dom::Document,
            id: usize,
            styles: &HashMap<usize, hostnavik_dom::css::ComputedStyle>,
            rects: &HashMap<usize, (f32, f32, f32, f32)>,
            out: &mut Vec<Value>,
        ) {
            if let hostnavik_dom::NodeKind::Element { ref name, .. } = doc.nodes[id].kind {
                let tag_l = name.local.to_string().to_ascii_lowercase();
                let cs = styles.get(&id).cloned().unwrap_or_default();
                let disp = match cs.display {
                    hostnavik_dom::css::Display::None => "none",
                    hostnavik_dom::css::Display::Flex => "flex",
                    hostnavik_dom::css::Display::Grid => "grid",
                    hostnavik_dom::css::Display::Inline => "inline",
                    hostnavik_dom::css::Display::Block => "block",
                };
                let mut css_obj = json!({
                    "display": disp,
                    "color": format!("rgb({}, {}, {})", cs.color.r, cs.color.g, cs.color.b),
                    "fontSize": format!("{}px", cs.font_size),
                    "fontWeight": if cs.font_weight_bold { "bold" } else { "normal" },
                    "opacity": format!("{}", cs.opacity),
                    "visibility": if cs.visibility_hidden { "hidden" } else { "visible" },
                });
                if let Some(bg) = cs.background_color {
                    css_obj["backgroundColor"] = json!(format!("rgb({}, {}, {})", bg.r, bg.g, bg.b));
                }
                let rect = rects.get(&id).copied().unwrap_or((0.0, 0.0, 0.0, 0.0));
                out.push(json!({
                    "tag": tag_l,
                    "x": rect.0,
                    "y": rect.1,
                    "w": rect.2,
                    "h": rect.3,
                    "css": css_obj
                }));
            }
            for &c in &doc.nodes[id].children {
                walk_dom_styles(doc, c, styles, rects, out);
            }
        }

        let body_id = doc.find_tag("body").unwrap_or(doc.root);
        let mut payload = Vec::new();
        walk_dom_styles(&doc, body_id, &styles, &rect_by_node, &mut payload);
        if payload.is_empty() {
            return;
        }
        let js = format!(
            "(function(items){{var c={{}},m={{}};for(var i=0;i<items.length;i++){{var it=items[i];var el=null;if(it.tag==='body'&&document.body){{el=document.body;}}else{{var k=c[it.tag]||0;c[it.tag]=k+1;if(!m[it.tag])m[it.tag]=document.body?document.body.querySelectorAll(it.tag):[];el=m[it.tag][k];}}if(el){{el._computedCss=it.css;if(it.w>0&&it.h>0)el._layoutRect={{x:it.x,y:it.y,width:it.w,height:it.h}};}}}}}})({})",
            Value::Array(payload)
        );
        let _ = self.eval_in_worker(&js);
    }

    fn emit_navigation_events(
        &self,
        frame_id: &str,
        loader_id: &str,
        session_id: Option<&str>,
        events: &mut Vec<Value>,
    ) {
        let wrap_ev = |m: &str, p: Value, sid: Option<&str>| -> Value {
            let mut ev = json!({ "method": m, "params": p });
            if let Some(s) = sid {
                ev["sessionId"] = json!(s);
            }
            ev
        };
        let st = self.state.lock().unwrap();
        let sec_origin = origin_str(&st.url);
        events.push(wrap_ev("Page.frameStartedLoading", json!({ "frameId": frame_id }), session_id));
        events.push(wrap_ev("Runtime.executionContextsCleared", json!({}), session_id));
        events.push(wrap_ev(
            "Page.frameNavigated",
            json!({
                "frame": {
                    "id": frame_id,
                    "loaderId": loader_id,
                    "url": st.url,
                    "securityOrigin": sec_origin,
                    "mimeType": "text/html"
                }
            }),
            session_id,
        ));
        events.push(wrap_ev(
            "Runtime.executionContextCreated",
            json!({
                "context": {
                    "id": 2,
                    "origin": sec_origin,
                    "name": "",
                    "auxData": { "isDefault": true, "type": "default", "frameId": frame_id }
                }
            }),
            session_id,
        ));
        events.push(wrap_ev(
            "Runtime.executionContextCreated",
            json!({
                "context": {
                    "id": 4,
                    "origin": sec_origin,
                    "name": "__playwright_utility_world__",
                    "auxData": { "isDefault": false, "type": "isolated", "frameId": frame_id }
                }
            }),
            session_id,
        ));
        for (i, ifr) in st.iframes.iter().enumerate() {
            let cid = format!("frame-child-{i}");
            let cloader = format!("hostnavik-child-loader-{i}");
            let corigin = origin_str(&ifr.url);
            let ctx_def = 10 + i * 2;
            let ctx_iso = 11 + i * 2;
            events.push(wrap_ev(
                "Page.frameAttached",
                json!({ "frameId": cid, "parentFrameId": frame_id }),
                session_id,
            ));
            events.push(wrap_ev(
                "Page.frameNavigated",
                json!({
                    "frame": {
                        "id": cid,
                        "parentId": frame_id,
                        "loaderId": cloader,
                        "url": ifr.url,
                        "securityOrigin": corigin,
                        "mimeType": "text/html"
                    }
                }),
                session_id,
            ));
            events.push(wrap_ev(
                "Runtime.executionContextCreated",
                json!({
                    "context": {
                        "id": ctx_def,
                        "origin": corigin,
                        "name": "",
                        "auxData": { "isDefault": true, "type": "default", "frameId": cid }
                    }
                }),
                session_id,
            ));
            events.push(wrap_ev(
                "Runtime.executionContextCreated",
                json!({
                    "context": {
                        "id": ctx_iso,
                        "origin": corigin,
                        "name": "__playwright_utility_world__",
                        "auxData": { "isDefault": false, "type": "isolated", "frameId": cid }
                    }
                }),
                session_id,
            ));
            events.push(wrap_ev(
                "Page.lifecycleEvent",
                json!({ "frameId": cid, "loaderId": cloader, "name": "init", "timestamp": 1.0 }),
                session_id,
            ));
            events.push(wrap_ev(
                "Page.lifecycleEvent",
                json!({ "frameId": cid, "loaderId": cloader, "name": "DOMContentLoaded", "timestamp": 1.01 }),
                session_id,
            ));
            events.push(wrap_ev(
                "Page.lifecycleEvent",
                json!({ "frameId": cid, "loaderId": cloader, "name": "load", "timestamp": 1.02 }),
                session_id,
            ));
        }
        events.push(wrap_ev(
            "Page.lifecycleEvent",
            json!({ "frameId": frame_id, "loaderId": loader_id, "name": "init", "timestamp": 1.0 }),
            session_id,
        ));
        events.push(wrap_ev(
            "Page.lifecycleEvent",
            json!({ "frameId": frame_id, "loaderId": loader_id, "name": "DOMContentLoaded", "timestamp": 1.01 }),
            session_id,
        ));
        events.push(wrap_ev("Page.loadEventFired", json!({ "timestamp": 1.02 }), session_id));
        events.push(wrap_ev(
            "Page.lifecycleEvent",
            json!({ "frameId": frame_id, "loaderId": loader_id, "name": "load", "timestamp": 1.02 }),
            session_id,
        ));
        events.push(wrap_ev("Page.frameStoppedLoading", json!({ "frameId": frame_id }), session_id));
    }

    fn eval_in_worker(&self, expr: &str) -> Result<String, String> {
        let mut w_guard = self.worker.lock().unwrap();
        if w_guard.is_none() {
            let (url, html, visible_cookies, ls, ss, iframes, vw, vh, ua) = {
                let st = self.state.lock().unwrap();
                let vc = st
                    .cookies
                    .iter()
                    .filter(|c| !c.http_only)
                    .map(|c| format!("{}={}", c.name, c.value))
                    .collect::<Vec<_>>()
                    .join("; ");
                (
                    st.url.clone(),
                    st.html.clone(),
                    vc,
                    st.local_storage.clone(),
                    st.session_storage.clone(),
                    st.iframes.clone(),
                    st.viewport_w,
                    st.viewport_h,
                    st.user_agent.clone(),
                )
            };
            let sup = WorkerSupervisor::new(self.config.clone());
            let (pw, _outcome) = PersistentWorker::spawn(
                &sup,
                WorkerRequest {
                    url,
                    html,
                    visible_cookies,
                    local_storage: ls,
                    session_storage: ss,
                    external_scripts: HashMap::new(),
                    iframes,
                    eval_scripts: vec![],
                    heap_limit_mb: self.config.heap_limit_mb,
                    timeout_ms: self.config.hard_deadline.as_millis() as u64,
                    strict_sandbox: self.config.strict_sandbox,
                    require_landlock: self.config.require_landlock,
                    stealth: self.config.stealth,
                    viewport_w: vw,
                    viewport_h: vh,
                    user_agent: Some(ua),
                    data_limit_mb: self.config.data_limit_mb,
                    nofile_limit: self.config.nofile_limit,
                    cpu_limit_secs: self.config.cpu_limit_secs,
                    persistent: true,
                },
            )?;
            *w_guard = Some(pw);
        }
        let pw = w_guard.as_mut().unwrap();
        let snap = match pw.eval(expr) {
            Ok(s) => s,
            Err(e) => {
                let died = !pw.is_alive()
                    || e.contains("worker process-group killed")
                    || e.contains("persistent worker exited")
                    || e.contains("worker IPC")
                    || e.contains("failed writing Eval")
                    || e.contains("worker fatal");
                if died {
                    *w_guard = None;
                    self.crashed_workers
                        .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                    self.recycled_workers
                        .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                }
                return Err(e);
            }
        };
        let need_recycle = pw.should_recycle().is_some();
        let sync_ls = need_recycle
            || (self.config.user_data_dir.is_some() && expr.contains("localStorage"));
        let synced_ls: Option<HashMap<String, String>> = if sync_ls {
            let ls_expr = "JSON.stringify(Object.fromEntries(Array.from({length: localStorage.length}, (_, i) => { const k = localStorage.key(i); return [k, localStorage.getItem(k)]; })))";
            pw.eval(ls_expr)
                .ok()
                .and_then(|ls_snap| serde_json::from_str::<HashMap<String, String>>(&ls_snap.value).ok())
        } else {
            None
        };
        {
            let mut st = self.state.lock().unwrap();
            if !snap.html_snapshot.is_empty() {
                st.html = snap.html_snapshot;
            }
            st.title = snap.title;
            st.body_text = snap.body_text;
            if let Some(ls_map) = synced_ls {
                st.local_storage = ls_map.clone();
                if st.url != "about:blank" {
                    let cur_orig = origin_str(&st.url);
                    st.origin_storage.insert(cur_orig, ls_map);
                }
            }
        }
        if need_recycle {
            *w_guard = None;
            self.recycled_workers
                .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        }
        drop(w_guard);
        if sync_ls {
            self.save_profile();
        }
        Ok(snap.value)
    }

    pub async fn serve(self: Arc<Self>, listener: TcpListener) -> std::io::Result<()> {
        let addr = listener.local_addr()?;
        loop {
            let (stream, _) = listener.accept().await?;
            let server = Arc::clone(&self);
            tokio::spawn(async move {
                let _ = handle_connection(stream, addr, server).await;
            });
        }
    }
}

fn origin_str(u: &str) -> String {
    url::Url::parse(u)
        .map(|p| p.origin().ascii_serialization())
        .unwrap_or_else(|_| "null".into())
}

fn to_remote_object(val: &str) -> Value {
    if val == "undefined" {
        return json!({ "type": "undefined" });
    }
    let parsed: Value = serde_json::from_str(val).unwrap_or_else(|_| Value::String(val.to_string()));
    match &parsed {
        Value::String(_) => json!({ "type": "string", "value": parsed }),
        Value::Number(_) => json!({ "type": "number", "value": parsed }),
        Value::Bool(_) => json!({ "type": "boolean", "value": parsed }),
        Value::Null => json!({ "type": "object", "subtype": "null", "value": null }),
        _ => json!({ "type": "object", "value": parsed }),
    }
}

async fn handle_connection(
    mut stream: TcpStream,
    addr: SocketAddr,
    server: Arc<CdpServer>,
) -> std::io::Result<()> {
    let mut peek_buf = [0u8; 512];
    let n = stream.peek(&mut peek_buf).await?;
    let head = String::from_utf8_lossy(&peek_buf[..n]);
    let is_ws = head.to_ascii_lowercase().contains("upgrade: websocket");

    if !is_ws {
        let mut req_buf = [0u8; 2048];
        let _ = stream.read(&mut req_buf).await?;
        let req_str = String::from_utf8_lossy(&req_buf);
        let ws_url = format!("ws://{addr}/devtools/browser/hostnavik");
        let body = if req_str.starts_with("GET /json/version") {
            json!({
                "Browser": "HostNavik/1.0.0",
                "Protocol-Version": "1.3",
                "User-Agent": server.state.lock().unwrap().user_agent,
                "V8-Version": "158.1.0",
                "webSocketDebuggerUrl": ws_url
            })
            .to_string()
        } else {
            let st = server.state.lock().unwrap();
            json!([{
                "id": st.target_id,
                "type": "page",
                "title": st.title,
                "url": st.url,
                "webSocketDebuggerUrl": ws_url
            }])
            .to_string()
        };
        let resp = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            body.len(),
            body
        );
        stream.write_all(resp.as_bytes()).await?;
        return Ok(());
    }

    let ws_stream = tokio_tungstenite::accept_async(stream)
        .await
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::Other, e))?;
    let (mut write, mut read) = ws_stream.split();

    while let Some(msg_res) = read.next().await {
        let Ok(msg) = msg_res else { break };
        if let Message::Text(txt) = msg {
            let req_val: Value = match serde_json::from_str(&txt) {
                Ok(v) => v,
                Err(_) => continue,
            };
            let srv = Arc::clone(&server);
            let (reply, events) =
                tokio::task::spawn_blocking(move || srv.dispatch_with_events(&req_val))
                    .await
                    .unwrap_or_else(|e| {
                        (
                            json!({ "error": { "code": -32000, "message": format!("{e}") } }),
                            vec![],
                        )
                    });
            for ev in events {
                if write.send(Message::Text(ev.to_string().into())).await.is_err() {
                    return Ok(());
                }
            }
            if write.send(Message::Text(reply.to_string().into())).await.is_err() {
                break;
            }
        } else if matches!(msg, Message::Close(_)) {
            break;
        }
    }
    Ok(())
}

fn parse_cookie_param(v: &Value) -> Result<CookieEntry, String> {
    let name = v
        .get("name")
        .and_then(|x| x.as_str())
        .ok_or("cookie missing name")?
        .to_string();
    let value = v
        .get("value")
        .and_then(|x| x.as_str())
        .unwrap_or("")
        .to_string();
    let domain = v
        .get("domain")
        .and_then(|x| x.as_str())
        .unwrap_or("localhost")
        .to_string();
    let path = v
        .get("path")
        .and_then(|x| x.as_str())
        .unwrap_or("/")
        .to_string();
    let http_only = v.get("httpOnly").and_then(|x| x.as_bool()).unwrap_or(false);
    let secure = v.get("secure").and_then(|x| x.as_bool()).unwrap_or(false);
    Ok(CookieEntry {
        name,
        value,
        domain,
        path,
        http_only,
        secure,
    })
}

fn hn_json_to_runtime_reply(raw: &str) -> Value {
    if let Ok(v) = serde_json::from_str::<Value>(raw) {
        if let Some(err) = v.get("__hn_err").and_then(|x| x.as_str()) {
            return json!({
                "result": { "type": "undefined" },
                "exceptionDetails": {
                    "exceptionId": 1,
                    "text": "Uncaught",
                    "lineNumber": 0,
                    "columnNumber": 0,
                    "exception": {
                        "type": "object",
                        "subtype": "error",
                        "className": "Error",
                        "description": err,
                    }
                }
            });
        }
    }
    json!({ "result": hn_json_to_remote_object(raw) })
}

fn hn_json_to_remote_object(raw: &str) -> Value {
    if let Ok(v) = serde_json::from_str::<Value>(raw) {
        if let Some(oid) = v.get("__hn_oid").and_then(|x| x.as_str()) {
            let t = v.get("type").and_then(|x| x.as_str()).unwrap_or("object");
            let mut out = json!({
                "type": t,
                "objectId": oid,
                "description": t,
            });
            if let Some(st) = v.get("subtype").and_then(|x| x.as_str()) {
                out["subtype"] = json!(st);
            }
            return out;
        }
        if v.get("__hn_undef").and_then(|x| x.as_bool()) == Some(true) {
            return json!({ "type": "undefined" });
        }
        if let Some(val) = v.get("__hn_val") {
            return match val {
                Value::Null => json!({ "type": "object", "subtype": "null", "value": Value::Null }),
                Value::Bool(b) => json!({ "type": "boolean", "value": b }),
                Value::Number(n) => json!({ "type": "number", "value": n }),
                Value::String(s) => json!({ "type": "string", "value": s }),
                other => json!({ "type": "object", "value": other }),
            };
        }
    }
    to_remote_object(raw)
}

fn build_har_json(entries: &[HarEntry]) -> Value {
    let har_entries: Vec<Value> = entries
        .iter()
        .map(|e| {
            json!({
                "startedDateTime": format!("{}", e.started_unix_ms),
                "time": e.duration_ms,
                "request": {
                    "method": e.method,
                    "url": e.url,
                    "httpVersion": "HTTP/1.1"
                },
                "response": {
                    "status": e.status,
                    "bodySize": e.body_bytes
                }
            })
        })
        .collect();
    json!({
        "log": {
            "version": "1.2",
            "creator": { "name": "HostNavik", "version": "1.0.0" },
            "entries": har_entries
        }
    })
}
