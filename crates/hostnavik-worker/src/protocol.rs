//! Typed IPC protocol between the Rust broker (`WorkerSupervisor`) and the
//! isolated `hostnavik-worker` process.

use crate::sandbox::SandboxReport;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;

pub const MAX_IPC_FRAME_BYTES: usize = 4 * 1024 * 1024;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ExternalScript {
    pub url: String,
    pub source: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IframeSeed {
    pub node_id: usize,
    pub url: String,
    pub html: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WorkerRequest {
    pub url: String,
    pub html: String,
    /// Non-HttpOnly cookies visible to JS `document.cookie` for this origin.
    pub visible_cookies: String,
    /// Pre-seeded localStorage entries for this origin.
    pub local_storage: HashMap<String, String>,
    /// Pre-seeded sessionStorage entries for this origin.
    pub session_storage: HashMap<String, String>,
    /// External scripts fetched by the broker before execution (keyed by src).
    pub external_scripts: HashMap<String, String>,
    /// Pre-fetched or srcdoc iframe HTML payloads.
    pub iframes: Vec<IframeSeed>,
    /// Extra JS snippets to evaluate after page scripts (for CDP Runtime.evaluate / tests).
    pub eval_scripts: Vec<String>,
    pub heap_limit_mb: usize,
    pub timeout_ms: u64,
    pub strict_sandbox: bool,
    pub require_landlock: bool,
    pub stealth: bool,
    pub viewport_w: u32,
    pub viewport_h: u32,
    pub user_agent: Option<String>,
    pub data_limit_mb: u64,
    pub nofile_limit: u64,
    pub cpu_limit_secs: u64,
    #[serde(default)]
    pub persistent: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type")]
pub enum WorkerToBroker {
    FetchRequest {
        id: u64,
        url: String,
        method: String,
        headers: HashMap<String, String>,
        body: Option<String>,
    },
    Done(WorkerOutcome),
    Ready(WorkerOutcome),
    EvalResult {
        id: u64,
        ok: bool,
        value: String,
        error: Option<String>,
        title: String,
        body_text: String,
        html_snapshot: String,
    },
    Fatal {
        error: String,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type")]
pub enum BrokerToWorker {
    Start(WorkerRequest),
    FetchResponse {
        id: u64,
        ok: bool,
        status: u16,
        body: String,
        headers: HashMap<String, String>,
        error: Option<String>,
    },
    Eval {
        id: u64,
        expression: String,
    },
    Shutdown,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SubmittedForm {
    pub action: String,
    pub method: String,
    pub fields: Vec<(String, String)>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UploadedFileRecord {
    pub input_name: String,
    pub file_name: String,
    pub mime_type: String,
    pub size: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IframeResult {
    pub node_id: usize,
    pub url: String,
    pub title: String,
    pub body_text: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct WorkerOutcome {
    pub status: String,
    pub error: Option<String>,
    pub title: String,
    pub body_text: String,
    pub markdown: String,
    pub html_snapshot: String,
    pub console: Vec<String>,
    pub script_errors: Vec<String>,
    pub eval_results: Vec<Result<String, String>>,
    pub cookies_set: Vec<String>,
    pub local_storage: HashMap<String, String>,
    pub session_storage: HashMap<String, String>,
    pub submitted_forms: Vec<SubmittedForm>,
    pub uploaded_files: Vec<UploadedFileRecord>,
    pub iframe_results: Vec<IframeResult>,
    pub postmessage_rejections: Vec<String>,
    pub element_count: usize,
    pub sandbox: SandboxReport,
    pub peak_rss_kb: u64,
    pub elapsed_ms: u64,
}
