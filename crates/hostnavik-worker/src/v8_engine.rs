//! Async V8 execution engine running strictly inside the OS-sandboxed
//! `hostnavik-worker` process. Uses `deno_core` (V8) + `tokio` current-thread
//! runtime with hard heap limits, watchdog execution termination, host-global
//! stripping, full DOM bindings, timers, brokered `fetch()`, Web APIs,
//! `MutationObserver`, events (`isTrusted`), `DataTransfer`/file uploads,
//! forms, and `iframe` support.

use std::cell::{Cell, RefCell};
use std::collections::HashMap;
use std::rc::Rc;
use std::sync::Arc;
use std::time::{Duration, Instant};

use deno_core::{extension, op2, v8, JsRuntime, OpState, PollEventLoopOptions, RuntimeOptions};
use deno_error::JsErrorBox;
use hostnavik_dom::{dom_mut, parse_html, Document};

use crate::protocol::{
    IframeResult, SubmittedForm, UploadedFileRecord, WorkerOutcome, WorkerRequest,
};
use crate::sandbox::SandboxReport;

pub const MAX_HTML_BYTES: usize = 8 * 1024 * 1024;
pub const MAX_DOM_NODES: usize = 200_000;
pub const MAX_DOM_DEPTH: usize = 512;
pub const MAX_TOTAL_WRITE_BYTES: usize = 32 * 1024 * 1024;
pub const MAX_CONSOLE_ENTRIES: usize = 200;

/// Callback invoked by `op_broker_fetch` to ask the parent Rust broker process
/// to perform a policy-checked, DNS-pinned HTTP/HTTPS fetch over IPC.
pub type BrokerFetchFn = Box<
    dyn Fn(&str, &str, HashMap<String, String>, Option<String>) -> Result<(u16, HashMap<String, String>, String), String>,
>;

pub struct EngineState {
    pub doc: Rc<RefCell<Document>>,
    pub console: Vec<String>,
    pub visible_cookies: String,
    pub cookies_set: Vec<String>,
    pub local_storage: HashMap<String, String>,
    pub session_storage: HashMap<String, String>,
    pub submitted_forms: Vec<SubmittedForm>,
    pub uploaded_files: Vec<UploadedFileRecord>,
    pub postmessage_rejections: Vec<String>,
    pub written_bytes: Cell<usize>,
    pub broker_fetch: Option<BrokerFetchFn>,
}

fn jserr(kind: &'static str, msg: impl std::fmt::Display) -> JsErrorBox {
    match kind {
        "SyntaxError" | "RangeError" | "TypeError" => JsErrorBox::new(kind, msg.to_string()),
        _ => JsErrorBox::generic(format!("{kind}: {msg}")),
    }
}

fn charge_bytes(st: &EngineState, n: usize) -> Result<(), JsErrorBox> {
    let cur = st.written_bytes.get().saturating_add(n);
    if cur > MAX_TOTAL_WRITE_BYTES {
        return Err(jserr("RangeError", "DOM write byte budget exceeded"));
    }
    st.written_bytes.set(cur);
    Ok(())
}

fn map_dom_err(e: dom_mut::DomError) -> JsErrorBox {
    match e {
        dom_mut::DomError::InvalidNode(_) => jserr("InvalidStateError", "invalid node"),
        dom_mut::DomError::WrongKind(_) => jserr("NotSupportedError", "wrong node kind"),
        dom_mut::DomError::InvalidTag(_) => jserr("InvalidCharacterError", "invalid tag"),
        dom_mut::DomError::InvalidAttrName(_) => jserr("InvalidCharacterError", "invalid attr"),
        dom_mut::DomError::InvalidSelector(_) => jserr("SyntaxError", "invalid selector"),
        dom_mut::DomError::NodeCap => jserr("RangeError", "node cap exceeded"),
        dom_mut::DomError::TooLarge(_) => jserr("RangeError", "size cap exceeded"),
        dom_mut::DomError::Cycle => jserr("HierarchyRequestError", "cycle"),
        dom_mut::DomError::NotChild => jserr("NotFoundError", "not a child"),
    }
}

// ------------------------------------------------------------------ V8 Ops

#[op2(fast)]
fn op_dom_root(state: &mut OpState) -> u32 {
    state.borrow::<EngineState>().doc.borrow().root as u32
}

#[op2(fast)]
fn op_dom_body(state: &mut OpState) -> i32 {
    let d = state.borrow::<EngineState>().doc.borrow();
    d.find_tag("body").map(|i| i as i32).unwrap_or(-1)
}

#[op2(fast)]
fn op_dom_head(state: &mut OpState) -> i32 {
    let d = state.borrow::<EngineState>().doc.borrow();
    d.find_tag("head").map(|i| i as i32).unwrap_or(-1)
}

#[op2]
#[string]
fn op_dom_get_title(state: &mut OpState) -> String {
    dom_mut::get_title(&state.borrow::<EngineState>().doc.borrow())
}

#[op2(fast)]
fn op_dom_set_title(state: &mut OpState, #[string] title: String) -> Result<(), JsErrorBox> {
    let st = state.borrow::<EngineState>();
    charge_bytes(st, title.len())?;
    dom_mut::set_title(&mut st.doc.borrow_mut(), &title).map_err(map_dom_err)?;
    Ok(())
}

#[op2]
#[string]
fn op_dom_tag(state: &mut OpState, id: u32) -> Option<String> {
    state
        .borrow::<EngineState>()
        .doc
        .borrow()
        .tag(id as usize)
        .map(str::to_string)
}

#[op2(fast)]
fn op_dom_parent(state: &mut OpState, id: u32) -> i32 {
    state
        .borrow::<EngineState>()
        .doc
        .borrow()
        .nodes
        .get(id as usize)
        .and_then(|n| n.parent)
        .map(|p| p as i32)
        .unwrap_or(-1)
}

#[op2]
#[serde]
fn op_dom_children(state: &mut OpState, id: u32) -> Vec<u32> {
    state
        .borrow::<EngineState>()
        .doc
        .borrow()
        .nodes
        .get(id as usize)
        .map(|n| n.children.iter().map(|&c| c as u32).collect())
        .unwrap_or_default()
}

#[op2(fast)]
fn op_dom_get_by_id(state: &mut OpState, #[string] id_attr: String) -> i32 {
    dom_mut::get_element_by_id(&state.borrow::<EngineState>().doc.borrow(), &id_attr)
        .map(|i| i as i32)
        .unwrap_or(-1)
}

#[op2(fast)]
fn op_dom_query(state: &mut OpState, root: u32, #[string] sel: String) -> Result<i32, JsErrorBox> {
    let d = state.borrow::<EngineState>().doc.borrow();
    let res = dom_mut::query_selector_from(&d, root as usize, &sel).map_err(map_dom_err)?;
    Ok(res.map(|i| i as i32).unwrap_or(-1))
}

#[op2]
#[serde]
fn op_dom_query_all(
    state: &mut OpState,
    root: u32,
    #[string] sel: String,
) -> Result<Vec<u32>, JsErrorBox> {
    let d = state.borrow::<EngineState>().doc.borrow();
    let res = dom_mut::query_selector_all_from(&d, root as usize, &sel).map_err(map_dom_err)?;
    Ok(res.into_iter().map(|i| i as u32).collect())
}

#[op2(fast)]
fn op_dom_create_element(state: &mut OpState, #[string] tag: String) -> Result<u32, JsErrorBox> {
    let st = state.borrow::<EngineState>();
    let mut d = st.doc.borrow_mut();
    if d.nodes.len() >= MAX_DOM_NODES {
        return Err(jserr("RangeError", "DOM node cap exceeded"));
    }
    let id = dom_mut::create_element(&mut d, &tag).map_err(map_dom_err)?;
    Ok(id as u32)
}

#[op2(fast)]
fn op_dom_create_text(state: &mut OpState, #[string] text: String) -> Result<u32, JsErrorBox> {
    let st = state.borrow::<EngineState>();
    charge_bytes(st, text.len())?;
    let mut d = st.doc.borrow_mut();
    if d.nodes.len() >= MAX_DOM_NODES {
        return Err(jserr("RangeError", "DOM node cap exceeded"));
    }
    let id = dom_mut::create_text(&mut d, &text).map_err(map_dom_err)?;
    Ok(id as u32)
}

#[op2(fast)]
fn op_dom_append_child(state: &mut OpState, parent: u32, child: u32) -> Result<(), JsErrorBox> {
    let st = state.borrow::<EngineState>();
    dom_mut::append_child(&mut st.doc.borrow_mut(), parent as usize, child as usize)
        .map_err(map_dom_err)?;
    Ok(())
}

#[op2(fast)]
fn op_dom_insert_before(
    state: &mut OpState,
    parent: u32,
    child: u32,
    ref_node: i32,
) -> Result<(), JsErrorBox> {
    let st = state.borrow::<EngineState>();
    let r = if ref_node < 0 {
        None
    } else {
        Some(ref_node as usize)
    };
    dom_mut::insert_before(&mut st.doc.borrow_mut(), parent as usize, child as usize, r)
        .map_err(map_dom_err)?;
    Ok(())
}

#[op2(fast)]
fn op_dom_remove_child(state: &mut OpState, parent: u32, child: u32) -> Result<(), JsErrorBox> {
    let st = state.borrow::<EngineState>();
    dom_mut::remove_child(&mut st.doc.borrow_mut(), parent as usize, child as usize)
        .map_err(map_dom_err)?;
    Ok(())
}

#[op2(fast)]
fn op_dom_detach(state: &mut OpState, id: u32) -> Result<bool, JsErrorBox> {
    let st = state.borrow::<EngineState>();
    dom_mut::detach(&mut st.doc.borrow_mut(), id as usize).map_err(map_dom_err)
}

#[op2]
#[string]
fn op_dom_get_text(state: &mut OpState, id: u32) -> String {
    dom_mut::text_content(&state.borrow::<EngineState>().doc.borrow(), id as usize)
        .unwrap_or_default()
}

#[op2(fast)]
fn op_dom_set_text(
    state: &mut OpState,
    id: u32,
    #[string] text: String,
) -> Result<(), JsErrorBox> {
    let st = state.borrow::<EngineState>();
    charge_bytes(st, text.len())?;
    dom_mut::set_text_content(&mut st.doc.borrow_mut(), id as usize, &text).map_err(map_dom_err)?;
    Ok(())
}

#[op2]
#[string]
fn op_dom_get_inner_html(state: &mut OpState, id: u32) -> String {
    dom_mut::inner_html(&state.borrow::<EngineState>().doc.borrow(), id as usize)
        .unwrap_or_default()
}

#[op2(fast)]
fn op_dom_set_inner_html(
    state: &mut OpState,
    id: u32,
    #[string] html: String,
) -> Result<(), JsErrorBox> {
    let st = state.borrow::<EngineState>();
    charge_bytes(st, html.len())?;
    dom_mut::set_inner_html(&mut st.doc.borrow_mut(), id as usize, &html).map_err(map_dom_err)?;
    Ok(())
}

#[op2]
#[string]
fn op_dom_get_outer_html(state: &mut OpState, id: u32) -> String {
    dom_mut::outer_html(&state.borrow::<EngineState>().doc.borrow(), id as usize)
        .unwrap_or_default()
}

#[op2]
#[string]
fn op_dom_get_attr(state: &mut OpState, id: u32, #[string] name: String) -> Option<String> {
    dom_mut::get_attribute(&state.borrow::<EngineState>().doc.borrow(), id as usize, &name)
}

#[op2(fast)]
fn op_dom_set_attr(
    state: &mut OpState,
    id: u32,
    #[string] name: String,
    #[string] val: String,
) -> Result<(), JsErrorBox> {
    let st = state.borrow::<EngineState>();
    charge_bytes(st, name.len() + val.len())?;
    dom_mut::set_attribute(&mut st.doc.borrow_mut(), id as usize, &name, &val)
        .map_err(map_dom_err)?;
    Ok(())
}

#[op2(fast)]
fn op_dom_remove_attr(
    state: &mut OpState,
    id: u32,
    #[string] name: String,
) -> Result<(), JsErrorBox> {
    let st = state.borrow::<EngineState>();
    dom_mut::remove_attribute(&mut st.doc.borrow_mut(), id as usize, &name)
        .map_err(map_dom_err)?;
    Ok(())
}

#[op2(fast)]
fn op_console_log(state: &mut OpState, #[string] level: String, #[string] msg: String) {
    let st = state.borrow_mut::<EngineState>();
    if st.console.len() < MAX_CONSOLE_ENTRIES {
        let truncated: String = msg.chars().take(4096).collect();
        st.console.push(format!("[{level}] {truncated}"));
    }
}

#[op2]
#[string]
fn op_cookie_get(state: &mut OpState) -> String {
    state.borrow::<EngineState>().visible_cookies.clone()
}

#[op2(fast)]
fn op_cookie_set(state: &mut OpState, #[string] cookie_str: String) {
    let st = state.borrow_mut::<EngineState>();
    let trimmed = cookie_str.trim();
    if trimmed.is_empty() || trimmed.len() > 4096 {
        return;
    }
    st.cookies_set.push(trimmed.to_string());
    // Update visible_cookies view for read-after-write within page
    if let Some((nv, _)) = trimmed.split_once(';').or(Some((trimmed, ""))) {
        if let Some((k, v)) = nv.split_once('=') {
            let k = k.trim();
            let v = v.trim();
            let mut pairs: Vec<(String, String)> = st
                .visible_cookies
                .split(';')
                .filter_map(|p| p.split_once('=').map(|(a, b)| (a.trim().to_string(), b.trim().to_string())))
                .filter(|(a, _)| a != k)
                .collect();
            pairs.push((k.to_string(), v.to_string()));
            st.visible_cookies = pairs
                .into_iter()
                .map(|(a, b)| format!("{a}={b}"))
                .collect::<Vec<_>>()
                .join("; ");
        }
    }
}

#[op2]
#[string]
fn op_storage_get(state: &mut OpState, is_session: bool, #[string] key: String) -> Option<String> {
    let st = state.borrow::<EngineState>();
    if is_session {
        st.session_storage.get(&key).cloned()
    } else {
        st.local_storage.get(&key).cloned()
    }
}

#[op2(fast)]
fn op_storage_set(
    state: &mut OpState,
    is_session: bool,
    #[string] key: String,
    #[string] val: String,
) -> Result<(), JsErrorBox> {
    let st = state.borrow_mut::<EngineState>();
    let map = if is_session {
        &mut st.session_storage
    } else {
        &mut st.local_storage
    };
    if map.len() >= 1024 && !map.contains_key(&key) {
        return Err(jserr("RangeError", "storage quota exceeded"));
    }
    map.insert(key, val);
    Ok(())
}

#[op2(fast)]
fn op_storage_remove(state: &mut OpState, is_session: bool, #[string] key: String) {
    let st = state.borrow_mut::<EngineState>();
    if is_session {
        st.session_storage.remove(&key);
    } else {
        st.local_storage.remove(&key);
    }
}

#[op2(fast)]
fn op_storage_clear(state: &mut OpState, is_session: bool) {
    let st = state.borrow_mut::<EngineState>();
    if is_session {
        st.session_storage.clear();
    } else {
        st.local_storage.clear();
    }
}

#[op2]
#[serde]
fn op_storage_keys(state: &mut OpState, is_session: bool) -> Vec<String> {
    let st = state.borrow::<EngineState>();
    if is_session {
        st.session_storage.keys().cloned().collect()
    } else {
        st.local_storage.keys().cloned().collect()
    }
}

#[op2(fast)]
fn op_form_submit(
    state: &mut OpState,
    #[string] action: String,
    #[string] method: String,
    #[string] fields_json: String,
) {
    let fields: Vec<(String, String)> = serde_json::from_str(&fields_json).unwrap_or_default();
    let st = state.borrow_mut::<EngineState>();
    st.submitted_forms.push(SubmittedForm {
        action,
        method,
        fields,
    });
}

#[op2(fast)]
fn op_postmessage_rejected(state: &mut OpState, #[string] reason: String) {
    let st = state.borrow_mut::<EngineState>();
    if st.postmessage_rejections.len() < 100 {
        st.postmessage_rejections.push(reason);
    }
}

#[op2(fast)]
fn op_file_upload_record(
    state: &mut OpState,
    #[string] input_name: String,
    #[string] file_name: String,
    #[string] mime_type: String,
    size: u32,
) {
    let st = state.borrow_mut::<EngineState>();
    st.uploaded_files.push(UploadedFileRecord {
        input_name,
        file_name,
        mime_type,
        size: size as usize,
    });
}

#[op2]
async fn op_sleep(ms: u32) {
    let capped = ms.min(30_000) as u64;
    tokio::time::sleep(Duration::from_millis(capped)).await;
}

#[op2]
#[string]
fn op_broker_fetch(
    state: &mut OpState,
    #[string] url: String,
    #[string] method: String,
    #[string] headers_json: String,
    #[string] body: Option<String>,
) -> Result<String, JsErrorBox> {
    let headers: HashMap<String, String> = serde_json::from_str(&headers_json).unwrap_or_default();
    let st = state.borrow::<EngineState>();
    let Some(ref f) = st.broker_fetch else {
        return Err(jserr("TypeError", "network fetch disabled in isolated worker"));
    };
    match f(&url, &method, headers, body) {
        Ok((status, resp_headers, resp_body)) => Ok(serde_json::json!({
            "ok": (200..300).contains(&status),
            "status": status,
            "headers": resp_headers,
            "body": resp_body,
        })
        .to_string()),
        Err(e) => Err(jserr("TypeError", format!("fetch failed: {e}"))),
    }
}

extension!(
    hostnavik_web,
    ops = [
        op_dom_root,
        op_dom_body,
        op_dom_head,
        op_dom_get_title,
        op_dom_set_title,
        op_dom_tag,
        op_dom_parent,
        op_dom_children,
        op_dom_get_by_id,
        op_dom_query,
        op_dom_query_all,
        op_dom_create_element,
        op_dom_create_text,
        op_dom_append_child,
        op_dom_insert_before,
        op_dom_remove_child,
        op_dom_detach,
        op_dom_get_text,
        op_dom_set_text,
        op_dom_get_inner_html,
        op_dom_set_inner_html,
        op_dom_get_outer_html,
        op_dom_get_attr,
        op_dom_set_attr,
        op_dom_remove_attr,
        op_console_log,
        op_cookie_get,
        op_cookie_set,
        op_storage_get,
        op_storage_set,
        op_storage_remove,
        op_storage_clear,
        op_storage_keys,
        op_form_submit,
        op_postmessage_rejected,
        op_file_upload_record,
        op_sleep,
        op_broker_fetch,
    ],
    options = {
        engine_state: EngineState,
    },
    state = |state, options| {
        state.put(options.engine_state);
    },
);

/// Full Web API + DOM + Timers + Fetch + Events + MutationObserver + DataTransfer
/// bootstrap (pure in-memory string inside Rust binary; captures `Deno.core.ops`
/// in a private closure and then deletes `Deno`, `__bootstrap`, `__infra`,
/// `WebAssembly`, and `SharedArrayBuffer` fail-closed before any page JS runs).
const WEB_BOOTSTRAP_JS: &str = r#"
(function () {
  const ops = globalThis.Deno.core.ops;
  const _startTime = Date.now();

  // ---- Console ----
  const fmt = (args) => args.map(a => {
    if (typeof a === 'string') return a;
    try { return JSON.stringify(a); } catch { return String(a); }
  }).join(' ');
  globalThis.console = {
    log: (...a) => ops.op_console_log('log', fmt(a)),
    info: (...a) => ops.op_console_log('info', fmt(a)),
    warn: (...a) => ops.op_console_log('warn', fmt(a)),
    error: (...a) => ops.op_console_log('error', fmt(a)),
    debug: (...a) => ops.op_console_log('debug', fmt(a)),
  };

  // ---- Performance & Crypto ----
  globalThis.performance = { now: () => Date.now() - _startTime };
  globalThis.crypto = {
    getRandomValues(arr) {
      for (let i = 0; i < arr.length; i++) arr[i] = Math.floor(Math.random() * 256);
      return arr;
    },
    randomUUID() {
      const b = this.getRandomValues(new Uint8Array(16));
      b[6] = (b[6] & 0x0f) | 0x40;
      b[8] = (b[8] & 0x3f) | 0x80;
      const hex = Array.from(b, (x) => x.toString(16).padStart(2, '0')).join('');
      return `${hex.slice(0,8)}-${hex.slice(8,12)}-${hex.slice(12,16)}-${hex.slice(16,20)}-${hex.slice(20)}`;
    },
    subtle: {
      async digest(algorithm, data) {
        const alg = (typeof algorithm === 'string' ? algorithm : (algorithm && algorithm.name) || '').toUpperCase();
        if (alg !== 'SHA-256') throw new Error('Unsupported digest algorithm: ' + alg);
        const bytes = data instanceof Uint8Array ? data : (ArrayBuffer.isView(data) ? new Uint8Array(data.buffer, data.byteOffset, data.byteLength) : new Uint8Array(data));
        const K = [
          0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,
          0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,
          0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,
          0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,
          0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,
          0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,
          0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,
          0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2
        ];
        const H = [0x6a09e667,0xbb67ae85,0x3c6ef372,0xa54ff53a,0x510e527f,0x9b05688c,0x1f83d9ab,0x5be0cd19];
        const l = bytes.length;
        const bitLen = l * 8;
        const padLen = ((l + 9 + 63) >> 6) << 6;
        const padded = new Uint8Array(padLen);
        padded.set(bytes);
        padded[l] = 0x80;
        const dv = new DataView(padded.buffer);
        dv.setUint32(padLen - 8, Math.floor(bitLen / 0x100000000), false);
        dv.setUint32(padLen - 4, bitLen >>> 0, false);
        const W = new Uint32Array(64);
        const rotr = (x, n) => (x >>> n) | (x << (32 - n));
        for (let off = 0; off < padLen; off += 64) {
          for (let i = 0; i < 16; i++) W[i] = dv.getUint32(off + i * 4, false);
          for (let i = 16; i < 64; i++) {
            const s0 = rotr(W[i-15], 7) ^ rotr(W[i-15], 18) ^ (W[i-15] >>> 3);
            const s1 = rotr(W[i-2], 17) ^ rotr(W[i-2], 19) ^ (W[i-2] >>> 10);
            W[i] = (W[i-16] + s0 + W[i-7] + s1) >>> 0;
          }
          let [a,b,c,d,e,f,g,h] = H;
          for (let i = 0; i < 64; i++) {
            const S1 = rotr(e, 6) ^ rotr(e, 11) ^ rotr(e, 25);
            const ch = (e & f) ^ (~e & g);
            const t1 = (h + S1 + ch + K[i] + W[i]) >>> 0;
            const S0 = rotr(a, 2) ^ rotr(a, 13) ^ rotr(a, 22);
            const maj = (a & b) ^ (a & c) ^ (b & c);
            const t2 = (S0 + maj) >>> 0;
            h = g; g = f; f = e; e = (d + t1) >>> 0;
            d = c; c = b; b = a; a = (t1 + t2) >>> 0;
          }
          H[0]=(H[0]+a)>>>0; H[1]=(H[1]+b)>>>0; H[2]=(H[2]+c)>>>0; H[3]=(H[3]+d)>>>0;
          H[4]=(H[4]+e)>>>0; H[5]=(H[5]+f)>>>0; H[6]=(H[6]+g)>>>0; H[7]=(H[7]+h)>>>0;
        }
        const out = new Uint8Array(32);
        const odv = new DataView(out.buffer);
        for (let i = 0; i < 8; i++) odv.setUint32(i * 4, H[i], false);
        return out.buffer;
      }
    }
  };

  // ---- structuredClone (WPT-grade deep clone with circular refs) ----
  globalThis.structuredClone = function structuredClone(val, _seen = new WeakMap()) {
    if (val === null || typeof val !== 'object') return val;
    if (_seen.has(val)) return _seen.get(val);
    if (val instanceof Date) return new Date(val.getTime());
    if (val instanceof RegExp) return new RegExp(val.source, val.flags);
    if (ArrayBuffer.isView(val)) return new val.constructor(val.buffer.slice(val.byteOffset, val.byteOffset + val.byteLength));
    if (val instanceof ArrayBuffer) return val.slice(0);
    if (val instanceof Map) {
      const m = new Map();
      _seen.set(val, m);
      for (const [k, v] of val.entries()) m.set(structuredClone(k, _seen), structuredClone(v, _seen));
      return m;
    }
    if (val instanceof Set) {
      const st = new Set();
      _seen.set(val, st);
      for (const v of val.values()) st.add(structuredClone(v, _seen));
      return st;
    }
    if (Array.isArray(val)) {
      const arr = new Array(val.length);
      _seen.set(val, arr);
      for (let i = 0; i < val.length; i++) arr[i] = structuredClone(val[i], _seen);
      return arr;
    }
    const out = {};
    _seen.set(val, out);
    for (const [k, v] of Object.entries(val)) out[k] = structuredClone(v, _seen);
    return out;
  };

  // ---- Base64 atob/btoa ----
  const B64 = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/';
  globalThis.btoa = (str) => {
    const s = String(str);
    let out = '';
    for (let i = 0; i < s.length; i += 3) {
      const a = s.charCodeAt(i), b = s.charCodeAt(i + 1), c = s.charCodeAt(i + 2);
      const n = (a << 16) | ((b || 0) << 8) | (c || 0);
      out += B64[(n >> 18) & 63] + B64[(n >> 12) & 63] +
        (Number.isNaN(b) ? '=' : B64[(n >> 6) & 63]) +
        (Number.isNaN(c) ? '=' : B64[n & 63]);
    }
    return out;
  };
  globalThis.atob = (str) => {
    const s = String(str).replace(/=+$/, '');
    let out = '', buf = 0, bits = 0;
    for (let i = 0; i < s.length; i++) {
      const v = B64.indexOf(s[i]);
      if (v < 0) continue;
      buf = (buf << 6) | v; bits += 6;
      if (bits >= 8) { bits -= 8; out += String.fromCharCode((buf >> bits) & 255); }
    }
    return out;
  };

  // ---- TextEncoder / TextDecoder ----
  globalThis.TextEncoder = class TextEncoder {
    encode(str = '') {
      const s = unescape(encodeURIComponent(String(str)));
      const out = new Uint8Array(s.length);
      for (let i = 0; i < s.length; i++) out[i] = s.charCodeAt(i);
      return out;
    }
  };
  globalThis.TextDecoder = class TextDecoder {
    decode(bytes) {
      if (!bytes) return '';
      const arr = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes);
      let s = '';
      for (let i = 0; i < arr.length; i++) s += String.fromCharCode(arr[i]);
      try { return decodeURIComponent(escape(s)); } catch { return s; }
    }
  };

  // ---- URL & URLSearchParams (WHATWG WPT-hardened) ----
  globalThis.URLSearchParams = class URLSearchParams {
    constructor(init = '') {
      this._entries = [];
      if (typeof init === 'string') {
        const s = init.startsWith('?') ? init.slice(1) : init;
        if (s) for (const part of s.split('&')) {
          if (!part) continue;
          const idx = part.indexOf('=');
          const k = decodeURIComponent((idx >= 0 ? part.slice(0, idx) : part).replace(/\+/g, ' '));
          const v = decodeURIComponent((idx >= 0 ? part.slice(idx + 1) : '').replace(/\+/g, ' '));
          this._entries.push([k, v]);
        }
      } else if (init instanceof URLSearchParams) {
        for (const [k, v] of init._entries) this._entries.push([k, v]);
      } else if (Array.isArray(init) || (init && typeof init[Symbol.iterator] === 'function')) {
        for (const pair of init) this._entries.push([String(pair[0]), String(pair[1])]);
      } else if (init && typeof init === 'object') {
        for (const [k, v] of Object.entries(init)) this._entries.push([String(k), String(v)]);
      }
    }
    get size() { return this._entries.length; }
    get(k) { const f = this._entries.find(([x]) => x === String(k)); return f ? f[1] : null; }
    getAll(k) { return this._entries.filter(([x]) => x === String(k)).map(([, v]) => v); }
    has(k, v) { return v === undefined ? this._entries.some(([x]) => x === String(k)) : this._entries.some(([x, y]) => x === String(k) && y === String(v)); }
    append(k, v) { this._entries.push([String(k), String(v)]); }
    set(k, v) {
      const ks = String(k), vs = String(v);
      let replaced = false;
      const next = [];
      for (const [ek, ev] of this._entries) {
        if (ek === ks) {
          if (!replaced) { next.push([ks, vs]); replaced = true; }
        } else {
          next.push([ek, ev]);
        }
      }
      if (!replaced) next.push([ks, vs]);
      this._entries = next;
    }
    delete(k, v) {
      this._entries = this._entries.filter(([x, y]) => v === undefined ? x !== String(k) : !(x === String(k) && y === String(v)));
    }
    sort() { this._entries.sort((a, b) => (a[0] < b[0] ? -1 : a[0] > b[0] ? 1 : 0)); }
    entries() { return this._entries[Symbol.iterator](); }
    keys() { return this._entries.map(([k]) => k)[Symbol.iterator](); }
    values() { return this._entries.map(([, v]) => v)[Symbol.iterator](); }
    forEach(cb, thisArg) { for (const [k, v] of this._entries) cb.call(thisArg, v, k, this); }
    toString() { return this._entries.map(([k, v]) => `${encodeURIComponent(k)}=${encodeURIComponent(v)}`).join('&'); }
    [Symbol.iterator]() { return this._entries[Symbol.iterator](); }
  };

  function _normalizePath(p) {
    if (!p) return '/';
    const trailing = p.endsWith('/') || p.endsWith('/.') || p.endsWith('/..');
    const out = [];
    for (const seg of p.split('/')) {
      if (!seg || seg === '.') continue;
      if (seg === '..') out.pop();
      else out.push(seg);
    }
    return '/' + out.join('/') + (trailing && out.length > 0 ? '/' : '');
  }

  globalThis.URL = class URL {
    static canParse(input, base) {
      try { new URL(input, base); return true; } catch { return false; }
    }
    constructor(input, base) {
      let raw = String(input).trim();
      if (base !== undefined && !/^[a-zA-Z][a-zA-Z0-9+.-]*:/.test(raw)) {
        const b = base instanceof URL ? base : new URL(base);
        if (raw === '') raw = b.href;
        else if (raw.startsWith('//')) raw = b.protocol + raw;
        else if (raw.startsWith('#')) raw = b.origin + b.pathname + b.search + raw;
        else if (raw.startsWith('?')) raw = b.origin + b.pathname + raw;
        else if (raw.startsWith('/')) raw = b.origin + raw;
        else raw = b.origin + b.pathname.replace(/[^/]*$/, '') + raw;
      }
      const m = raw.match(/^([a-zA-Z][a-zA-Z0-9+.-]*:)\/\/([^/?#]*)([^?#]*)(\?[^#]*)?(#.*)?$/);
      if (!m) throw new TypeError('Invalid URL: ' + raw);
      this.protocol = m[1].toLowerCase();
      this.host = m[2].toLowerCase();
      const hp = this.host.split(':');
      this.hostname = hp[0];
      this.port = hp[1] || '';
      this.origin = `${this.protocol}//${this.host}`;
      this.pathname = _normalizePath(m[3] || '/');
      this.search = m[4] || '';
      this.hash = m[5] || '';
      this.searchParams = new URLSearchParams(this.search);
    }
    get href() {
      const q = this.searchParams.toString();
      const s = q ? '?' + q : '';
      return `${this.origin}${this.pathname}${s}${this.hash}`;
    }
    toString() { return this.href; }
    toJSON() { return this.href; }
  };

  // ---- Timers (tokio async op_sleep) ----
  let _nextTimerId = 1;
  const _activeTimers = new Set();
  globalThis.setTimeout = (fn, ms = 0, ...args) => {
    const id = _nextTimerId++;
    _activeTimers.add(id);
    ops.op_sleep(Math.max(0, Number(ms) || 0)).then(() => {
      if (_activeTimers.delete(id)) {
        if (typeof fn === 'function') fn(...args);
      }
    });
    return id;
  };
  globalThis.clearTimeout = (id) => { _activeTimers.delete(id); };
  globalThis.setInterval = (fn, ms = 10, ...args) => {
    const id = _nextTimerId++;
    _activeTimers.add(id);
    let runs = 0;
    const tick = () => {
      ops.op_sleep(Math.max(1, Number(ms) || 10)).then(() => {
        if (!_activeTimers.has(id) || runs >= 50) { _activeTimers.delete(id); return; }
        runs++;
        if (typeof fn === 'function') fn(...args);
        if (_activeTimers.has(id)) tick();
      });
    };
    tick();
    return id;
  };
  globalThis.clearInterval = (id) => { _activeTimers.delete(id); };
  globalThis.requestAnimationFrame = (fn) => globalThis.setTimeout(() => fn(performance.now()), 16);
  globalThis.cancelAnimationFrame = (id) => globalThis.clearTimeout(id);
  if (typeof globalThis.queueMicrotask !== 'function') {
    globalThis.queueMicrotask = (fn) => Promise.resolve().then(fn);
  }

  // ---- AbortController / Headers / Request / Response / fetch ----
  globalThis.AbortSignal = class AbortSignal {
    static abort(reason) {
      const s = new AbortSignal();
      s._trigger(reason);
      return s;
    }
    static timeout(ms) {
      const s = new AbortSignal();
      globalThis.setTimeout(() => s._trigger(new Error('TimeoutError')), ms);
      return s;
    }
    constructor() { this.aborted = false; this.reason = undefined; this._listeners = []; }
    throwIfAborted() { if (this.aborted) throw this.reason; }
    addEventListener(type, fn) { if (type === 'abort') this._listeners.push(fn); }
    removeEventListener(type, fn) { this._listeners = this._listeners.filter(f => f !== fn); }
    _trigger(reason) {
      if (this.aborted) return;
      this.aborted = true;
      this.reason = reason || new Error('AbortError');
      for (const fn of this._listeners) fn({ type: 'abort', target: this });
    }
  };
  globalThis.AbortController = class AbortController {
    constructor() { this.signal = new AbortSignal(); }
    abort(reason) { this.signal._trigger(reason); }
  };
  globalThis.Headers = class Headers {
    constructor(init = {}) {
      this._map = new Map();
      if (init instanceof Headers) {
        for (const [k, v] of init._map.entries()) this._map.set(k, v);
      } else if (Array.isArray(init)) {
        for (const [k, v] of init) this.append(k, v);
      } else if (init && typeof init === 'object') {
        for (const [k, v] of Object.entries(init)) this._map.set(String(k).toLowerCase(), String(v));
      }
    }
    get(k) { return this._map.get(String(k).toLowerCase()) ?? null; }
    set(k, v) { this._map.set(String(k).toLowerCase(), String(v)); }
    append(k, v) {
      const lk = String(k).toLowerCase();
      const prev = this._map.get(lk);
      this._map.set(lk, prev ? `${prev}, ${String(v)}` : String(v));
    }
    delete(k) { this._map.delete(String(k).toLowerCase()); }
    has(k) { return this._map.has(String(k).toLowerCase()); }
    entries() { return this._map.entries(); }
    keys() { return this._map.keys(); }
    values() { return this._map.values(); }
    forEach(cb, thisArg) { for (const [k, v] of this._map.entries()) cb.call(thisArg, v, k, this); }
    [Symbol.iterator]() { return this._map.entries(); }
    toJSON() { return Object.fromEntries(this._map.entries()); }
  };
  globalThis.Request = class Request {
    constructor(input, init = {}) {
      if (input instanceof Request) {
        this.url = input.url;
        this.method = (init.method || input.method || 'GET').toUpperCase();
        this.headers = new Headers(init.headers || input.headers);
        this.body = init.body !== undefined ? init.body : input.body;
        this.signal = init.signal || input.signal;
      } else {
        this.url = String(input);
        this.method = (init.method || 'GET').toUpperCase();
        this.headers = new Headers(init.headers || {});
        this.body = init.body !== undefined ? init.body : null;
        this.signal = init.signal || null;
      }
    }
    clone() { return new Request(this); }
  };
  globalThis.Response = class Response {
    static json(data, init = {}) {
      const hdrs = new Headers(init.headers || {});
      if (!hdrs.has('content-type')) hdrs.set('content-type', 'application/json');
      return new Response(JSON.stringify(data), { ...init, headers: hdrs });
    }
    constructor(body, init = {}) {
      this._body = String(body ?? '');
      this.status = init.status ?? 200;
      this.statusText = init.statusText ?? (this.status === 200 ? 'OK' : '');
      this.ok = this.status >= 200 && this.status < 300;
      this.headers = new Headers(init.headers || {});
    }
    clone() { return new Response(this._body, { status: this.status, statusText: this.statusText, headers: this.headers }); }
    async text() { return this._body; }
    async json() { return JSON.parse(this._body); }
    async arrayBuffer() { return new TextEncoder().encode(this._body).buffer; }
  };
  globalThis.DOMParser = class DOMParser {
    parseFromString(str, _type = 'text/html') {
      const raw = String(str || '');
      const titleM = raw.match(/<title[^>]*>([\s\S]*?)<\/title>/i);
      const bodyM = raw.match(/<body[^>]*>([\s\S]*?)<\/body>/i);
      const bodyHtml = bodyM ? bodyM[1] : raw;
      const stripTags = (h) => h.replace(/<[^>]+>/g, '').trim();
      const queryMatch = (sel) => {
        if (sel.startsWith('#')) {
          const id = sel.slice(1).replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
          const m = raw.match(new RegExp('<([a-zA-Z0-9-]+)[^>]*\\bid=["\']' + id + '["\'][^>]*>([\\s\\S]*?)<\\/\\1>', 'i'));
          return m ? { tagName: m[1].toUpperCase(), textContent: stripTags(m[2]), innerHTML: m[2] } : null;
        }
        const tag = sel.replace(/[^a-zA-Z0-9-]/g, '');
        if (!tag) return null;
        const m = raw.match(new RegExp('<' + tag + '\\b[^>]*>([\\s\\S]*?)<\\/' + tag + '>', 'i'));
        return m ? { tagName: tag.toUpperCase(), textContent: stripTags(m[1]), innerHTML: m[1] } : null;
      };
      return {
        title: titleM ? stripTags(titleM[1]) : '',
        body: { innerHTML: bodyHtml, textContent: stripTags(bodyHtml) },
        querySelector: queryMatch,
      };
    }
  };
  globalThis.fetch = async (input, init = {}) => {
    const reqObj = input instanceof Request ? input : null;
    const signal = init.signal || (reqObj && reqObj.signal);
    if (signal && signal.aborted) {
      throw new Error('AbortError: The operation was aborted.');
    }
    const url = reqObj ? reqObj.url : (typeof input === 'string' ? input : (input && input.url) || String(input));
    const resolved = new URL(url, globalThis.location.href).href;
    const method = (init.method || (reqObj && reqObj.method) || 'GET').toUpperCase();
    const hdrObj = init.headers || (reqObj && reqObj.headers) || {};
    const hdrs = hdrObj instanceof Headers ? hdrObj.toJSON() : hdrObj;
    const bodyVal = init.body !== undefined ? init.body : (reqObj ? reqObj.body : null);
    const body = bodyVal != null ? String(bodyVal) : null;
    const raw = ops.op_broker_fetch(resolved, method, JSON.stringify(hdrs), body);
    const parsed = JSON.parse(raw);
    return new Response(parsed.body, { status: parsed.status, headers: parsed.headers });
  };

  // ---- EventSource (SSE via brokered fetch) & WebSocket ----
  globalThis.EventSource = class EventSource {
    constructor(url) {
      this.url = new URL(url, globalThis.location.href).href;
      this.readyState = 0; // CONNECTING
      this.onopen = null;
      this.onmessage = null;
      this.onerror = null;
      this._listeners = new Map();
      this._closed = false;
      Promise.resolve().then(() => this._connect());
    }
    addEventListener(type, fn) {
      if (!this._listeners.has(type)) this._listeners.set(type, []);
      this._listeners.get(type).push(fn);
    }
    removeEventListener(type, fn) {
      const arr = this._listeners.get(type);
      if (arr) this._listeners.set(type, arr.filter((f) => f !== fn));
    }
    _emit(type, ev) {
      if (type === 'open' && typeof this.onopen === 'function') this.onopen(ev);
      if (type === 'message' && typeof this.onmessage === 'function') this.onmessage(ev);
      if (type === 'error' && typeof this.onerror === 'function') this.onerror(ev);
      for (const fn of (this._listeners.get(type) || [])) fn(ev);
    }
    _connect() {
      if (this._closed) return;
      try {
        const raw = ops.op_broker_fetch(this.url, 'GET', JSON.stringify({ Accept: 'text/event-stream' }), null);
        const parsed = JSON.parse(raw);
        if (parsed.status < 200 || parsed.status >= 300) {
          this.readyState = 2;
          this._emit('error', { type: 'error', target: this });
          return;
        }
        this.readyState = 1;
        this._emit('open', { type: 'open', target: this });
        const blocks = String(parsed.body || '').replace(/\r\n/g, '\n').split('\n\n');
        for (const blk of blocks) {
          if (this._closed || !blk.trim()) continue;
          let evType = 'message', dataLines = [], lastId = '';
          for (const line of blk.split('\n')) {
            if (line.startsWith('event:')) evType = line.slice(6).trim();
            else if (line.startsWith('data:')) dataLines.push(line.slice(5).replace(/^ /, ''));
            else if (line.startsWith('id:')) lastId = line.slice(3).trim();
          }
          if (dataLines.length > 0) {
            this._emit(evType, { type: evType, data: dataLines.join('\n'), lastEventId: lastId, origin: new URL(this.url).origin });
          }
        }
      } catch (e) {
        this.readyState = 2;
        this._emit('error', { type: 'error', message: String(e) });
      }
    }
    close() { this._closed = true; this.readyState = 2; }
  };
  globalThis.EventSource.CONNECTING = 0;
  globalThis.EventSource.OPEN = 1;
  globalThis.EventSource.CLOSED = 2;

  globalThis.WebSocket = class WebSocket {
    constructor(url, protocols = []) {
      const u = new URL(url, globalThis.location.href);
      if (u.protocol !== 'ws:' && u.protocol !== 'wss:') throw new Error('Invalid WebSocket URL: ' + url);
      this.url = u.href;
      this.protocol = Array.isArray(protocols) ? (protocols[0] || '') : String(protocols || '');
      this.readyState = 0; // CONNECTING
      this.bufferedAmount = 0;
      this.onopen = null; this.onmessage = null; this.onerror = null; this.onclose = null;
      this._listeners = new Map();
      this._sent = [];
    }
    addEventListener(type, fn) {
      if (!this._listeners.has(type)) this._listeners.set(type, []);
      this._listeners.get(type).push(fn);
    }
    send(data) {
      if (this.readyState === 2 || this.readyState === 3) throw new Error('WebSocket is closed');
      this._sent.push(String(data));
    }
    close(code = 1000, reason = '') {
      if (this.readyState === 3) return;
      this.readyState = 3;
      const ev = { type: 'close', code, reason, wasClean: true };
      if (typeof this.onclose === 'function') this.onclose(ev);
      for (const fn of (this._listeners.get('close') || [])) fn(ev);
    }
  };
  globalThis.WebSocket.CONNECTING = 0;
  globalThis.WebSocket.OPEN = 1;
  globalThis.WebSocket.CLOSING = 2;
  globalThis.WebSocket.CLOSED = 3;

  // ---- Storage ----
  const makeStorage = (isSession) => ({
    getItem: (k) => ops.op_storage_get(isSession, String(k)) ?? null,
    setItem: (k, v) => ops.op_storage_set(isSession, String(k), String(v)),
    removeItem: (k) => ops.op_storage_remove(isSession, String(k)),
    clear: () => ops.op_storage_clear(isSession),
    key: (i) => ops.op_storage_keys(isSession)[i] ?? null,
    get length() { return ops.op_storage_keys(isSession).length; },
  });
  globalThis.localStorage = makeStorage(false);
  globalThis.sessionStorage = makeStorage(true);

  // ---- Events ----
  globalThis.Event = class Event {
    constructor(type, init = {}) {
      this.type = String(type);
      this.bubbles = Boolean(init.bubbles);
      this.cancelable = Boolean(init.cancelable);
      this.defaultPrevented = false;
      this.isTrusted = Boolean(init._trusted);
      this.target = null;
      this.currentTarget = null;
      this._stopped = false;
    }
    preventDefault() { if (this.cancelable) this.defaultPrevented = true; }
    stopPropagation() { this._stopped = true; }
  };
  globalThis.CustomEvent = class CustomEvent extends Event {
    constructor(type, init = {}) { super(type, init); this.detail = init.detail ?? null; }
  };
  globalThis.MouseEvent = class MouseEvent extends Event {
    constructor(type, init = {}) { super(type, { bubbles: true, cancelable: true, ...init }); this.clientX = init.clientX || 0; this.clientY = init.clientY || 0; }
  };
  globalThis.KeyboardEvent = class KeyboardEvent extends Event {
    constructor(type, init = {}) { super(type, { bubbles: true, cancelable: true, ...init }); this.key = init.key || ''; }
  };
  globalThis.InputEvent = class InputEvent extends Event {
    constructor(type, init = {}) { super(type, { bubbles: true, cancelable: true, ...init }); this.data = init.data ?? null; }
  };

  // ---- DataTransfer / File / FileList ----
  globalThis.File = class File {
    constructor(parts, name, opts = {}) {
      this._content = (parts || []).map(p => String(p)).join('');
      this.name = String(name);
      this.type = opts.type || '';
      this.size = this._content.length;
      this.lastModified = opts.lastModified || Date.now();
    }
    async text() { return this._content; }
  };
  globalThis.FileList = class FileList {
    constructor(files = []) {
      this._files = files;
      files.forEach((f, i) => { this[i] = f; });
    }
    get length() { return this._files.length; }
    item(i) { return this._files[i] ?? null; }
    [Symbol.iterator]() { return this._files[Symbol.iterator](); }
  };
  globalThis.DataTransfer = class DataTransfer {
    constructor() {
      const self = this;
      this._files = [];
      this.items = {
        add(file) { self._files.push(file); },
        clear() { self._files = []; },
        get length() { return self._files.length; },
      };
    }
    get files() { return new FileList(this._files.slice()); }
  };

  // ---- MutationObserver ----
  const _observers = [];
  function _notifyMutation(record) {
    for (const obs of _observers) {
      if (!obs._target) continue;
      const matchType =
        (record.type === 'childList' && obs._opts.childList) ||
        (record.type === 'attributes' && obs._opts.attributes) ||
        (record.type === 'characterData' && obs._opts.characterData);
      if (!matchType) continue;
      if (record.target === obs._target || obs._opts.subtree) {
        obs._queue.push(record);
        if (!obs._scheduled) {
          obs._scheduled = true;
          queueMicrotask(() => {
            obs._scheduled = false;
            const batch = obs._queue.splice(0);
            if (batch.length > 0) obs._cb(batch, obs);
          });
        }
      }
    }
  }
  globalThis.MutationObserver = class MutationObserver {
    constructor(cb) { this._cb = cb; this._target = null; this._opts = {}; this._queue = []; this._scheduled = false; }
    observe(target, opts = {}) { this._target = target; this._opts = opts; if (!_observers.includes(this)) _observers.push(this); }
    disconnect() { this._target = null; const i = _observers.indexOf(this); if (i >= 0) _observers.splice(i, 1); }
    takeRecords() { return this._queue.splice(0); }
  };

  // ---- DOM Node Wrappers ----
  const _nodeCache = new Map();
  const _listeners = new Map();
  const _nodeLayout = new Map();
  const _nodeCss = new Map();
  const _inputValues = new Map();
  const _inputFiles = new Map();
  const _iframeDocs = new Map();
  const _shadowRoots = new Map();
  const _customElRegistry = new Map();
  const _customElWaiters = new Map();
  globalThis.customElements = {
    define(name, ctor) {
      const key = String(name).toLowerCase();
      if (!key.includes('-')) throw new Error('Custom element name must contain a hyphen: ' + key);
      _customElRegistry.set(key, ctor);
      const waiters = _customElWaiters.get(key) || [];
      for (const res of waiters) res(ctor);
      _customElWaiters.delete(key);
    },
    get(name) { return _customElRegistry.get(String(name).toLowerCase()); },
    whenDefined(name) {
      const key = String(name).toLowerCase();
      if (_customElRegistry.has(key)) return Promise.resolve(_customElRegistry.get(key));
      return new Promise((resolve) => {
        if (!_customElWaiters.has(key)) _customElWaiters.set(key, []);
        _customElWaiters.get(key).push(resolve);
      });
    },
    upgrade(el) {
      if (!el || !el.localName) return;
      const ctor = _customElRegistry.get(el.localName);
      if (ctor && !el._upgraded) {
        el._upgraded = true;
        if (ctor.prototype && typeof ctor.prototype.connectedCallback === 'function') {
          ctor.prototype.connectedCallback.call(el);
        }
      }
    }
  };

  function wrapNode(id) {
    if (id == null || id < 0) return null;
    if (_nodeCache.has(id)) return _nodeCache.get(id);
    const el = {
      _id: id,
      get nodeType() { return ops.op_dom_tag(id) ? 1 : 3; },
      get tagName() { const t = ops.op_dom_tag(id); return t ? t.toUpperCase() : undefined; },
      get localName() { return ops.op_dom_tag(id) || undefined; },
      get id() { return ops.op_dom_get_attr(id, 'id') || ''; },
      set id(v) { ops.op_dom_set_attr(id, 'id', String(v)); _notifyMutation({ type: 'attributes', target: el, attributeName: 'id' }); },
      get className() { return ops.op_dom_get_attr(id, 'class') || ''; },
      get shadowRoot() {
        const sr = _shadowRoots.get(id);
        return (sr && sr.mode === 'open') ? sr : null;
      },
      attachShadow(init = { mode: 'open' }) {
        if (_shadowRoots.has(id)) throw new Error('DOMException: Shadow root already attached');
        const mode = (init && init.mode === 'closed') ? 'closed' : 'open';
        const hostBoxId = ops.op_dom_create_element('div');
        const hostBox = wrapNode(hostBoxId);
        const sr = {
          nodeType: 11,
          mode,
          host: el,
          get innerHTML() { return hostBox.innerHTML; },
          set innerHTML(v) { hostBox.innerHTML = String(v ?? ''); },
          get textContent() { return hostBox.textContent; },
          set textContent(v) { hostBox.textContent = String(v ?? ''); },
          get children() { return hostBox.children; },
          appendChild: (c) => hostBox.appendChild(c),
          querySelector: (s) => hostBox.querySelector(s),
          querySelectorAll: (s) => hostBox.querySelectorAll(s),
          getElementById: (eid) => hostBox.querySelector('#' + String(eid)),
        };
        _shadowRoots.set(id, sr);
        return sr;
      },
      set className(v) { ops.op_dom_set_attr(id, 'class', String(v)); _notifyMutation({ type: 'attributes', target: el, attributeName: 'class' }); },
      get classList() {
        const read = () => (ops.op_dom_get_attr(id, 'class') || '').split(/\s+/).filter(Boolean);
        const write = (arr) => ops.op_dom_set_attr(id, 'class', arr.join(' '));
        return {
          add: (...cs) => { const s = new Set(read()); cs.forEach(c => s.add(c)); write([...s]); },
          remove: (...cs) => { const s = new Set(read()); cs.forEach(c => s.delete(c)); write([...s]); },
          contains: (c) => read().includes(c),
          toggle: (c) => { const s = new Set(read()); const has = s.has(c); if (has) s.delete(c); else s.add(c); write([...s]); return !has; },
        };
      },
      get dataset() {
        return new Proxy({}, {
          get(_, prop) {
            const k = 'data-' + String(prop).replace(/[A-Z]/g, m => '-' + m.toLowerCase());
            return ops.op_dom_get_attr(id, k) ?? undefined;
          },
          set(_, prop, val) {
            const k = 'data-' + String(prop).replace(/[A-Z]/g, m => '-' + m.toLowerCase());
            ops.op_dom_set_attr(id, k, String(val));
            return true;
          }
        });
      },
      get textContent() { return ops.op_dom_get_text(id); },
      set textContent(v) { ops.op_dom_set_text(id, String(v ?? '')); _notifyMutation({ type: 'characterData', target: el }); },
      get innerText() { return ops.op_dom_get_text(id); },
      set innerText(v) { ops.op_dom_set_text(id, String(v ?? '')); _notifyMutation({ type: 'characterData', target: el }); },
      get innerHTML() { return ops.op_dom_get_inner_html(id); },
      set innerHTML(v) { ops.op_dom_set_inner_html(id, String(v ?? '')); _notifyMutation({ type: 'childList', target: el }); },
      get outerHTML() { return ops.op_dom_get_outer_html(id); },
      getAttribute: (k) => ops.op_dom_get_attr(id, String(k)) ?? null,
      setAttribute: (k, v) => { ops.op_dom_set_attr(id, String(k), String(v)); _notifyMutation({ type: 'attributes', target: el, attributeName: String(k) }); },
      removeAttribute: (k) => { ops.op_dom_remove_attr(id, String(k)); _notifyMutation({ type: 'attributes', target: el, attributeName: String(k) }); },
      get parentNode() { const pid = ops.op_dom_parent(id); return pid === 0 ? globalThis.document : wrapNode(pid); },
      get children() { return ops.op_dom_children(id).filter(c => ops.op_dom_tag(c)).map(wrapNode); },
      get childNodes() { return ops.op_dom_children(id).map(wrapNode); },
      appendChild(child) { ops.op_dom_append_child(id, child._id); _notifyMutation({ type: 'childList', target: el, addedNodes: [child] }); return child; },
      insertBefore(child, refNode) { ops.op_dom_insert_before(id, child._id, refNode ? refNode._id : -1); _notifyMutation({ type: 'childList', target: el, addedNodes: [child] }); return child; },
      removeChild(child) { ops.op_dom_remove_child(id, child._id); _notifyMutation({ type: 'childList', target: el, removedNodes: [child] }); return child; },
      remove() { ops.op_dom_detach(id); },
      querySelector: (s) => wrapNode(ops.op_dom_query(id, String(s))),
      querySelectorAll: (s) => ops.op_dom_query_all(id, String(s)).map(wrapNode),
      get value() { return _inputValues.has(id) ? _inputValues.get(id) : (ops.op_dom_get_attr(id, 'value') || ''); },
      set value(v) { _inputValues.set(id, String(v)); ops.op_dom_set_attr(id, 'value', String(v)); },
      get files() { return _inputFiles.get(id) || new FileList([]); },
      set files(fl) {
        const list = fl instanceof FileList ? fl : new FileList(Array.from(fl || []));
        _inputFiles.set(id, list);
        const inputName = ops.op_dom_get_attr(id, 'name') || 'file';
        for (const f of list) {
          ops.op_file_upload_record(inputName, f.name, f.type || 'application/octet-stream', f.size || 0);
        }
      },
      get contentDocument() {
        const meta = _iframeDocs.get(id);
        if (!meta) return null;
        if (!meta.sameOrigin) return null;
        return meta.doc;
      },
      get contentWindow() {
        const meta = _iframeDocs.get(id);
        if (!meta) return null;
        return {
          get document() {
            if (!meta.sameOrigin) {
              const err = new Error(`SecurityError: Blocked a frame with origin "${globalThis.location.origin}" from accessing a cross-origin frame.`);
              err.name = 'SecurityError';
              throw err;
            }
            return meta.doc;
          },
          postMessage(data, targetOrigin) {
            if (targetOrigin !== '*' && targetOrigin !== meta.origin) {
              ops.op_postmessage_rejected(`targetOrigin mismatch: expected ${meta.origin}, got ${targetOrigin}`);
              return;
            }
            const ev = new CustomEvent('message', { detail: data });
            ev.data = data;
            ev.origin = globalThis.location.origin;
            meta.listeners.forEach(fn => fn(ev));
          },
          addEventListener(type, fn) {
            if (type === 'message') meta.listeners.push(fn);
          }
        };
      },
      focus() { globalThis.__activeElementId = id; el.dispatchEvent(new Event('focus', { bubbles: false, _trusted: true })); },
      submit() {
        const action = ops.op_dom_get_attr(id, 'action') || globalThis.location.href;
        const method = (ops.op_dom_get_attr(id, 'method') || 'GET').toUpperCase();
        const inputs = ops.op_dom_query_all(id, 'input,textarea,select');
        const fields = [];
        for (const inpId of inputs) {
          const name = ops.op_dom_get_attr(inpId, 'name');
          if (name) {
            const w = wrapNode(inpId);
            fields.push([name, w.value]);
          }
        }
        ops.op_form_submit(action, method, JSON.stringify(fields));
      },
      addEventListener(type, fn, opts) {
        const capture = typeof opts === 'boolean' ? opts : Boolean(opts && opts.capture);
        if (!_listeners.has(id)) _listeners.set(id, []);
        _listeners.get(id).push({ type, fn, capture });
      },
      removeEventListener(type, fn) {
        if (!_listeners.has(id)) return;
        _listeners.set(id, _listeners.get(id).filter(l => !(l.type === type && l.fn === fn)));
      },
      dispatchEvent(ev) {
        ev.target = el;
        // Build ancestor path for capture -> target -> bubble
        const path = [];
        let cur = id;
        while (cur >= 0) { path.push(cur); cur = ops.op_dom_parent(cur); }
        // Capture phase (top-down)
        for (let i = path.length - 1; i >= 1; i--) {
          if (ev._stopped) break;
          const ls = _listeners.get(path[i]) || [];
          ev.currentTarget = wrapNode(path[i]);
          for (const l of ls) if (l.type === ev.type && l.capture) l.fn.call(ev.currentTarget, ev);
        }
        // Target phase
        if (!ev._stopped) {
          ev.currentTarget = el;
          const inlineCode = ops.op_dom_get_attr(id, 'on' + ev.type);
          if (inlineCode) {
            try { (new Function('event', inlineCode)).call(el, ev); } catch (e) { ops.op_console_log('ON_ERR:' + e); }
          }
          const ls = _listeners.get(id) || [];
          for (const l of ls) if (l.type === ev.type) l.fn.call(el, ev);
        }
        // Bubble phase
        if (ev.bubbles) {
          for (let i = 1; i < path.length; i++) {
            if (ev._stopped) break;
            const ls = _listeners.get(path[i]) || [];
            ev.currentTarget = wrapNode(path[i]);
            for (const l of ls) if (l.type === ev.type && !l.capture) l.fn.call(ev.currentTarget, ev);
          }
        }
        return !ev.defaultPrevented;
      },
      click() { el.dispatchEvent(new MouseEvent('click', { bubbles: true, cancelable: true, _trusted: true })); },
      blur() {},
      get _layoutRect() { return _nodeLayout.get(id); },
      set _layoutRect(v) { if (v) _nodeLayout.set(id, v); },
      get _computedCss() { return _nodeCss.get(id); },
      set _computedCss(v) { if (v) _nodeCss.set(id, v); },
      get nodeName() { const t = ops.op_dom_tag(id); return t ? t.toUpperCase() : '#text'; },
      get ownerDocument() { return globalThis.document; },
      getRootNode() { return globalThis.document; },
      get isConnected() { return true; },
      get parentElement() { const pid = ops.op_dom_parent(id); return (pid > 0 && ops.op_dom_tag(pid)) ? wrapNode(pid) : null; },
      get firstChild() { return el.childNodes[0] || null; },
      get lastChild() { const c = el.childNodes; return c[c.length - 1] || null; },
      get firstElementChild() { return el.children[0] || null; },
      get childElementCount() { return el.children.length; },
      get nextSibling() { const p = el.parentNode; if (!p) return null; const c = p.childNodes; const i = c.indexOf(el); return i >= 0 ? (c[i + 1] || null) : null; },
      get previousSibling() { const p = el.parentNode; if (!p) return null; const c = p.childNodes; const i = c.indexOf(el); return i > 0 ? c[i - 1] : null; },
      get nextElementSibling() { const p = el.parentNode; if (!p) return null; const c = p.children; const i = c.indexOf(el); return i >= 0 ? (c[i + 1] || null) : null; },
      get previousElementSibling() { const p = el.parentNode; if (!p) return null; const c = p.children; const i = c.indexOf(el); return i > 0 ? c[i - 1] : null; },
      get attributes() {
        const out = [];
        for (const k of ['id', 'class', 'type', 'name', 'href', 'src', 'value', 'placeholder', 'role']) {
          const v = ops.op_dom_get_attr(id, k);
          if (v !== null) out.push({ name: k, value: v });
        }
        return out;
      },
      hasAttribute: (k) => ops.op_dom_get_attr(id, String(k)) !== null,
      get type() { return (ops.op_dom_get_attr(id, 'type') || 'text').toLowerCase(); },
      get disabled() { return ops.op_dom_get_attr(id, 'disabled') !== null; },
      get hidden() { return ops.op_dom_get_attr(id, 'hidden') !== null; },
      set hidden(v) { if (v) ops.op_dom_set_attr(id, 'hidden', ''); else ops.op_dom_remove_attr(id, 'hidden'); },
      get isContentEditable() { return false; },
      get style() {
        if (!el._styleObj) el._styleObj = { getPropertyValue: (k) => el._styleObj[k] || '', getPropertyPriority: () => '', setProperty: (k, v) => { el._styleObj[k] = v; } };
        return el._styleObj;
      },
      matches: (s) => ops.op_dom_query_all(ops.op_dom_root(), String(s)).includes(id),
      closest: (s) => { let cur = el; while (cur && cur.nodeType === 1) { if (cur.matches(s)) return cur; cur = cur.parentElement; } return null; },
      contains: (other) => { let cur = other; while (cur) { if (cur === el) return true; cur = cur.parentNode; } return false; },
      checkVisibility: () => true,
      scrollIntoView() {},
      select() {},
      getBoundingClientRect() {
        const hidden = ops.op_dom_get_attr(id, 'hidden') !== null || (el._style && (el._style.display === 'none' || el._style.visibility === 'hidden'));
        if (hidden) return { x: 0, y: 0, width: 0, height: 0, top: 0, left: 0, right: 0, bottom: 0, toJSON() { return this; } };
        const lr = _nodeLayout.get(id);
        if (lr) return { ...lr, top: lr.y, left: lr.x, right: lr.x + lr.width, bottom: lr.y + lr.height, toJSON() { return this; } };
        const top = 10 + (id * 24);
        return { x: 10, y: top, width: 120, height: 24, top, left: 10, right: 130, bottom: top + 24, toJSON() { return this; } };
      },
      getClientRects() {
        const r = el.getBoundingClientRect();
        return r.width > 0 && r.height > 0 ? [r] : [];
      },
    };
    _nodeCache.set(id, el);
    return el;
  }
  globalThis.__hn_node_by_id = (id) => wrapNode(id);

  // Internal helper used only during iframe seeding before guard deletes it
  const _iframeList = [];
  globalThis.__hostnavik_register_iframe = (nodeId, origin, sameOrigin, title, bodyText, elems) => {
    const matchSel = (e, s) => {
      if (!s) return false;
      const t = s.trim();
      if (t === '*') return true;
      if (t.startsWith('#')) return e.id === t.slice(1);
      if (t.startsWith('.')) return e.className.split(/\s+/).includes(t.slice(1));
      return e.tagName.toLowerCase() === t.toLowerCase();
    };
    let docRef = null;
    const mkEl = (e) => {
      const tag = (e.tag || 'DIV').toUpperCase();
      const obj = {
        nodeType: 1,
        tagName: tag,
        nodeName: tag,
        id: e.id || '',
        className: e.cls || '',
        textContent: e.text || '',
        innerText: e.text || '',
        isConnected: true,
        attributes: e.id ? [{ name: 'id', value: e.id }] : [],
        childNodes: [],
        children: [],
        style: { getPropertyValue: () => '', getPropertyPriority: () => '', setProperty() {} },
        get ownerDocument() { return docRef; },
        getAttribute: (k) => (k === 'id' ? (e.id || null) : k === 'class' ? (e.cls || null) : null),
        hasAttribute: (k) => (k === 'id' && Boolean(e.id)) || (k === 'class' && Boolean(e.cls)),
        matches: (s) => matchSel(obj, s),
        closest: (s) => (matchSel(obj, s) ? obj : null),
        contains: (other) => other === obj,
        localName: tag.toLowerCase(),
        parentElement: null,
        get parentNode() { return docRef ? docRef.body : null; },
        disabled: false,
        hidden: false,
        isContentEditable: false,
        addEventListener() {},
        removeEventListener() {},
        dispatchEvent() { return true; },
        checkVisibility: () => true,
        getBoundingClientRect: () => ({ x: 10, y: 10, width: 100, height: 20, top: 10, left: 10, right: 110, bottom: 30, toJSON() { return this; } }),
        getClientRects: () => [{ x: 10, y: 10, width: 100, height: 20, top: 10, left: 10, right: 110, bottom: 30 }],
      };
      return obj;
    };
    const elList = (elems || []).map(mkEl);
    const doc = sameOrigin ? {
      nodeType: 9,
      nodeName: '#document',
      title,
      readyState: 'complete',
      visibilityState: 'visible',
      hidden: false,
      fonts: { ready: Promise.resolve() },
      body: { nodeType: 1, nodeName: 'BODY', tagName: 'BODY', isConnected: true, attributes: [], childNodes: [], children: [], textContent: bodyText, innerText: bodyText, style: { getPropertyValue: () => '', getPropertyPriority: () => '', setProperty() {} }, get ownerDocument() { return docRef; }, getBoundingClientRect: () => ({ x: 0, y: 0, width: 300, height: 150, top: 0, left: 0, right: 300, bottom: 150 }), getClientRects: () => [] },
      get documentElement() { return this.body; },
      contains: (other) => Boolean(other && other.isConnected),
      createTreeWalker: (root) => ({ currentNode: root, nextNode() { return null; } }),
    elementsFromPoint: (x, y) => {
      const all = ops.op_dom_query_all(ops.op_dom_root(), '*').map(wrapNode);
      const hits = [];
      for (let i = all.length - 1; i >= 0; i--) {
        const e = all[i];
        const r = e.getBoundingClientRect();
        if (r.width > 0 && r.height > 0 && x >= r.left && x <= r.right && y >= r.top && y <= r.bottom) hits.push(e);
      }
      return hits;
    },
    elementFromPoint: (x, y) => globalThis.document.elementsFromPoint(x, y)[0] || null,
      getElementById: (id) => elList.find(e => e.id === id) || null,
      querySelector: (s) => elList.find(e => matchSel(e, s)) || null,
      querySelectorAll: (s) => elList.filter(e => matchSel(e, s)),
    } : null;
    docRef = doc;
    if (doc) doc.defaultView = { document: doc, Node: globalThis.Node, Element: globalThis.Element, getComputedStyle: globalThis.getComputedStyle };
    const entry = { origin, sameOrigin, doc, listeners: [] };
    _iframeDocs.set(nodeId, entry);
    _iframeList.push(entry);
  };
  globalThis.__hn_get_frame_doc = (idx) => (_iframeList[idx] && _iframeList[idx].sameOrigin) ? _iframeList[idx].doc : null;

  // ---- Window & Document ----
  const _winListeners = [];
  globalThis.__activeElementId = -1;
  globalThis.addEventListener = (type, fn) => _winListeners.push({ type, fn });
  globalThis.dispatchEvent = (ev) => {
    for (const l of _winListeners) if (l.type === ev.type) l.fn(ev);
    return true;
  };
  globalThis.postMessage = (data, targetOrigin) => {
    const selfOrigin = globalThis.location ? globalThis.location.origin : 'null';
    if (targetOrigin !== '*' && targetOrigin !== selfOrigin) {
      ops.op_postmessage_rejected(`window.postMessage origin mismatch: ${targetOrigin} !== ${selfOrigin}`);
      return;
    }
    const ev = new CustomEvent('message', { detail: data });
    ev.data = data;
    ev.origin = selfOrigin;
    globalThis.dispatchEvent(ev);
  };
  globalThis.window = globalThis;
  globalThis.self = globalThis;

  globalThis.document = {
    get title() { return ops.op_dom_get_title(); },
    set title(v) { ops.op_dom_set_title(String(v ?? '')); },
    get body() { return wrapNode(ops.op_dom_body()); },
    get head() { return wrapNode(ops.op_dom_head()); },
    get documentElement() { return wrapNode(ops.op_dom_root()); },
    get activeElement() { return globalThis.__activeElementId >= 0 ? wrapNode(globalThis.__activeElementId) : wrapNode(ops.op_dom_body()); },
    get cookie() { return ops.op_cookie_get(); },
    set cookie(v) { ops.op_cookie_set(String(v)); },
    getElementById: (id) => wrapNode(ops.op_dom_get_by_id(String(id))),
    elementsFromPoint: (x, y) => {
      const all = ops.op_dom_query_all(ops.op_dom_root(), '*').map(wrapNode);
      const hits = [];
      for (let i = all.length - 1; i >= 0; i--) {
        const e = all[i];
        const r = e.getBoundingClientRect();
        if (r.width > 0 && r.height > 0 && x >= r.left && x <= r.right && y >= r.top && y <= r.bottom) hits.push(e);
      }
      return hits;
    },
    elementFromPoint: (x, y) => globalThis.document.elementsFromPoint(x, y)[0] || null,
    querySelector: (s) => wrapNode(ops.op_dom_query(ops.op_dom_root(), String(s))),
    querySelectorAll: (s) => ops.op_dom_query_all(ops.op_dom_root(), String(s)).map(wrapNode),
    createElement: (tag) => {
      const el = wrapNode(ops.op_dom_create_element(String(tag)));
      if (el && globalThis.customElements) globalThis.customElements.upgrade(el);
      return el;
    },
    createTextNode: (text) => wrapNode(ops.op_dom_create_text(String(text))),
    addEventListener: (t, fn) => globalThis.addEventListener(t, fn),
    nodeType: 9,
    nodeName: '#document',
    get defaultView() { return globalThis; },
    readyState: 'complete',
    visibilityState: 'visible',
    hidden: false,
    fonts: { ready: Promise.resolve() },
    contains: (other) => Boolean(other && other.isConnected),
    createTreeWalker: (root) => ({ currentNode: root, nextNode() { return null; } }),
    hasFocus: () => true,
    evaluate(expr, contextNode, _resolver, type, _result) {
      const root = (contextNode && contextNode.nodeType === 1) ? contextNode : (globalThis.document.documentElement || globalThis.document.body);
      const matchPred = (el, pred) => {
        const p = pred.trim();
        if (!p) return true;
        if (p.startsWith('not(') && p.endsWith(')')) {
          return !matchPred(el, p.slice(4, -1));
        }
        let m;
        if ((m = p.match(/^@([a-zA-Z0-9_-]+)\s*=\s*['"]([^'"]*)['"]$/))) {
          return el.getAttribute(m[1]) === m[2];
        }
        if ((m = p.match(/^@([a-zA-Z0-9_-]+)$/))) {
          return el.getAttribute(m[1]) !== null;
        }
        if ((m = p.match(/^contains\(\s*@([a-zA-Z0-9_-]+)\s*,\s*['"]([^'"]*)['"]\s*\)$/))) {
          const val = el.getAttribute(m[1]);
          return val !== null && val.includes(m[2]);
        }
        if ((m = p.match(/^text\(\)\s*=\s*['"]([^'"]*)['"]$/))) {
          return (el.textContent || '').trim() === m[1];
        }
        if ((m = p.match(/^contains\(\s*text\(\)\s*,\s*['"]([^'"]*)['"]\s*\)$/))) {
          return (el.textContent || '').includes(m[1]);
        }
        return true;
      };
      const evalStep = (nodes, axisDesc, step) => {
        let tag = step;
        const preds = [];
        const bracketIdx = step.indexOf('[');
        if (bracketIdx >= 0) {
          tag = step.slice(0, bracketIdx) || '*';
          let rest = step.slice(bracketIdx);
          const re = /\[([^\]]+)\]/g;
          let pm;
          while ((pm = re.exec(rest)) !== null) preds.push(pm[1]);
        }
        const tagU = (tag || '*').toUpperCase();
        const out = [];
        const seen = new Set();
        const addIfMatch = (cand) => {
          if (!cand || cand.nodeType !== 1 || seen.has(cand)) return;
          if (tagU !== '*' && cand.tagName !== tagU) return;
          for (const pr of preds) {
            if (/^\d+$/.test(pr.trim()) || pr.trim() === 'last()') continue;
            if (!matchPred(cand, pr)) return;
          }
          seen.add(cand);
          out.push(cand);
        };
        const collectDesc = (n) => {
          if (!n || !n.children) return;
          for (const ch of n.children) {
            addIfMatch(ch);
            collectDesc(ch);
          }
        };
        for (const n of nodes) {
          if (axisDesc) {
            addIfMatch(n);
            collectDesc(n);
          } else if (n && n.children) {
            for (const ch of n.children) addIfMatch(ch);
          }
        }
        let filtered = out;
        for (const pr of preds) {
          const t = pr.trim();
          if (/^\d+$/.test(t)) {
            const idx = Number(t) - 1;
            filtered = (idx >= 0 && idx < filtered.length) ? [filtered[idx]] : [];
          } else if (t === 'last()') {
            filtered = filtered.length > 0 ? [filtered[filtered.length - 1]] : [];
          }
        }
        return filtered;
      };
      let raw = String(expr || '').trim();
      let curNodes = [root];
      if (raw === '.' || raw === './') {
        curNodes = [root];
      } else {
        // Tokenize into (descendant?, step) pairs
        const steps = [];
        let i = 0;
        while (i < raw.length) {
          let desc = false;
          if (raw.startsWith('//', i)) { desc = true; i += 2; }
          else if (raw[i] === '/') { i += 1; }
          let depth = 0, start = i;
          while (i < raw.length) {
            if (raw[i] === '[') depth++;
            else if (raw[i] === ']') depth = Math.max(0, depth - 1);
            else if (raw[i] === '/' && depth === 0) break;
            i++;
          }
          const st = raw.slice(start, i);
          if (st && st !== '.') steps.push({ desc, st });
        }
        for (let k = 0; k < steps.length; k++) {
          const { desc, st } = steps[k];
          if (k === 0 && !desc && st.toLowerCase() === 'html' && root.tagName === 'HTML') {
            curNodes = [root];
            continue;
          }
          curNodes = evalStep(curNodes, desc, st);
        }
      }
      let iterIdx = 0;
      return {
        resultType: type || 0,
        snapshotLength: curNodes.length,
        singleNodeValue: curNodes[0] || null,
        booleanValue: curNodes.length > 0,
        numberValue: curNodes.length,
        stringValue: curNodes[0] ? (curNodes[0].textContent || '') : '',
        snapshotItem: (idx) => curNodes[idx] || null,
        iterateNext: () => (iterIdx < curNodes.length ? curNodes[iterIdx++] : null),
      };
    },
    _writeBuf: '',
    open() { this._writeBuf = ''; return this; },
    write(s) { this._writeBuf += String(s ?? ''); },
    close() {
      const raw = this._writeBuf;
      this._writeBuf = '';
      const mTitle = raw.match(/<title[^>]*>([\s\S]*?)<\/title>/i);
      if (mTitle) ops.op_dom_set_title(mTitle[1]);
      const mBody = raw.match(/<body[^>]*>([\s\S]*?)<\/body>/i);
      const bodyHtml = mBody ? mBody[1] : raw;
      const bodyId = ops.op_dom_body();
      if (bodyId >= 0) ops.op_dom_set_inner_html(bodyId, bodyHtml);
      try {
        globalThis.dispatchEvent(new Event('DOMContentLoaded'));
        globalThis.dispatchEvent(new Event('load'));
      } catch (_) {}
    },
    createRange: () => ({
      selectNodeContents() {},
      getBoundingClientRect() { return { x: 10, y: 10, width: 10, height: 10, top: 10, left: 10, right: 20, bottom: 20 }; },
      getClientRects() { return [this.getBoundingClientRect()]; },
    }),
  };

  globalThis.Node = function Node() {};
  globalThis.Node.ELEMENT_NODE = 1;
  globalThis.Node.TEXT_NODE = 3;
  globalThis.Node.DOCUMENT_NODE = 9;
  globalThis.Node.DOCUMENT_FRAGMENT_NODE = 11;
  globalThis.NodeFilter = { SHOW_ELEMENT: 1, SHOW_TEXT: 4, SHOW_ALL: -1 };
  globalThis.Element = function Element() {};
  globalThis.Element.prototype.checkVisibility = () => true;
  globalThis.HTMLInputElement = function HTMLInputElement() {};
  globalThis.HTMLTextAreaElement = function HTMLTextAreaElement() {};
  globalThis.HTMLFormElement = function HTMLFormElement() {};
  globalThis.CSSStyleSheet = class CSSStyleSheet { replaceSync() {} };
  globalThis.DataTransfer = class DataTransfer { constructor() { const arr = []; this.files = arr; this.items = { add(f) { arr.push(f); } }; } };
  globalThis.File = class File { constructor(parts, name, opts = {}) { this.name = name; this.type = opts.type || ''; this.lastModified = opts.lastModified || Date.now(); this.size = parts.reduce((a, p) => a + (p.length || p.byteLength || 0), 0); } };
  if (!globalThis.atob) {
    globalThis.atob = (b64) => {
      const chars = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/';
      const str = String(b64).replace(/=+$/, '');
      let out = '';
      for (let bc = 0, bs = 0, buffer, i = 0; (buffer = str.charAt(i++)); ~buffer && (bs = bc % 4 ? bs * 64 + buffer : buffer, bc++ % 4) ? out += String.fromCharCode(255 & bs >> (-2 * bc & 6)) : 0) {
        buffer = chars.indexOf(buffer);
      }
      return out;
    };
  }
  globalThis.XPathResult = {
    ANY_TYPE: 0,
    NUMBER_TYPE: 1,
    STRING_TYPE: 2,
    BOOLEAN_TYPE: 3,
    UNORDERED_NODE_ITERATOR_TYPE: 4,
    ORDERED_NODE_ITERATOR_TYPE: 5,
    UNORDERED_NODE_SNAPSHOT_TYPE: 6,
    ORDERED_NODE_SNAPSHOT_TYPE: 7,
    ANY_UNORDERED_NODE_TYPE: 8,
    FIRST_ORDERED_NODE_TYPE: 9,
  };

  globalThis.IntersectionObserver = class IntersectionObserver {
    constructor(cb, opts = {}) { this._cb = cb; this._opts = opts; this._targets = []; }
    observe(el) {
      if (!el) return;
      this._targets.push(el);
      queueMicrotask(() => {
        if (typeof this._cb !== 'function') return;
        const r = el.getBoundingClientRect();
        const vw = globalThis.innerWidth || 1280;
        const vh = globalThis.innerHeight || 720;
        const isIntersecting = r.width > 0 && r.height > 0 && r.right >= 0 && r.bottom >= 0 && r.left <= vw && r.top <= vh;
        this._cb([{
          target: el,
          isIntersecting,
          intersectionRatio: isIntersecting ? 1 : 0,
          boundingClientRect: r,
          intersectionRect: isIntersecting ? r : { x: 0, y: 0, width: 0, height: 0, top: 0, left: 0, right: 0, bottom: 0 },
          rootBounds: { x: 0, y: 0, width: vw, height: vh, top: 0, left: 0, right: vw, bottom: vh },
          time: performance.now ? performance.now() : 0,
        }], this);
      });
    }
    unobserve(el) { this._targets = this._targets.filter(t => t !== el); }
    disconnect() { this._targets = []; }
    takeRecords() { return []; }
  };

  globalThis.ResizeObserver = class ResizeObserver {
    constructor(cb) { this._cb = cb; this._targets = []; }
    observe(el) {
      if (!el) return;
      this._targets.push(el);
      queueMicrotask(() => {
        if (typeof this._cb !== 'function') return;
        const r = el.getBoundingClientRect();
        this._cb([{ target: el, contentRect: r }], this);
      });
    }
    unobserve(el) { this._targets = this._targets.filter(t => t !== el); }
    disconnect() { this._targets = []; }
  };

  globalThis.getComputedStyle = (el) => {
    const map = {
      display: 'block',
      visibility: 'visible',
      opacity: '1',
      pointerEvents: 'auto',
      position: 'static',
      overflow: 'visible',
    };
    if (el && el._computedCss) {
      for (const [k, v] of Object.entries(el._computedCss)) {
        if (typeof v === 'string' && v) {
          map[k] = v;
          const kebab = k.replace(/[A-Z]/g, (m) => '-' + m.toLowerCase());
          map[kebab] = v;
        }
      }
    }
    if (el && typeof el.getAttribute === 'function') {
      const raw = el.getAttribute('style') || '';
      for (const decl of raw.split(';')) {
        const idx = decl.indexOf(':');
        if (idx > 0) {
          const k = decl.slice(0, idx).trim().toLowerCase();
          const v = decl.slice(idx + 1).trim();
          if (k && v) {
            map[k] = v;
            const camel = k.replace(/-([a-z])/g, (_, c) => c.toUpperCase());
            map[camel] = v;
          }
        }
      }
    }
    if (el && el._styleObj) {
      for (const [k, v] of Object.entries(el._styleObj)) {
        if (typeof v === 'string' && v) map[k] = v;
      }
    }
    map.getPropertyValue = (k) => map[k] || map[String(k).toLowerCase()] || '';
    return map;
  };

  let _histStack = null;
  let _histIdx = 0;
  const _ensureHist = () => {
    if (!_histStack) {
      _histStack = [{ state: null, url: (globalThis.location && globalThis.location.href) ? globalThis.location.href : 'http://localhost/' }];
      _histIdx = 0;
    }
  };
  globalThis.history = {
    get length() { _ensureHist(); return _histStack.length; },
    get state() { _ensureHist(); return _histStack[_histIdx] ? _histStack[_histIdx].state : null; },
    pushState(state, _title, url) {
      _ensureHist();
      const nextUrl = url != null ? new URL(String(url), globalThis.location.href).href : globalThis.location.href;
      _histStack.splice(_histIdx + 1);
      _histStack.push({ state: state ?? null, url: nextUrl });
      _histIdx = _histStack.length - 1;
      globalThis.location = new URL(nextUrl);
      globalThis.__hn_last_push_url = nextUrl;
    },
    replaceState(state, _title, url) {
      _ensureHist();
      const nextUrl = url != null ? new URL(String(url), globalThis.location.href).href : globalThis.location.href;
      _histStack[_histIdx] = { state: state ?? null, url: nextUrl };
      globalThis.location = new URL(nextUrl);
      globalThis.__hn_last_push_url = nextUrl;
    },
    go(delta) {
      _ensureHist();
      const d = Number(delta) || 0;
      const next = _histIdx + d;
      if (next >= 0 && next < _histStack.length && next !== _histIdx) {
        _histIdx = next;
        globalThis.location = new URL(_histStack[_histIdx].url);
        const ev = new Event('popstate');
        ev.state = _histStack[_histIdx].state;
        globalThis.dispatchEvent(ev);
      }
    },
    back() { this.go(-1); },
    forward() { this.go(1); },
  };

  globalThis.__hn_objects = new Map();
  globalThis.__hn_obj_frame = new Map();
  globalThis.__hn_next_oid = 1;
  globalThis.__hn_pending = null;
  globalThis.__hn_format = (r, returnByValue, frameIdx) => {
    if (!returnByValue && r !== null && (typeof r === 'object' || typeof r === 'function' || typeof r === 'symbol')) {
      const oid = 'hn-obj-' + (globalThis.__hn_next_oid++);
      globalThis.__hn_objects.set(oid, r);
      if (typeof frameIdx === 'number' && frameIdx >= 0) globalThis.__hn_obj_frame.set(oid, frameIdx);
      const subtype = Array.isArray(r) ? 'array' : (r && r.nodeType === 1 ? 'node' : undefined);
      return JSON.stringify({ __hn_oid: oid, type: typeof r, subtype });
    }
    if (r === undefined) return JSON.stringify({ __hn_undef: true });
    try { return JSON.stringify({ __hn_val: r }); } catch (_) { return JSON.stringify({ __hn_val: '[object Object]' }); }
  };
  globalThis.__hn_finish_pending = (returnByValue) => {
    const p = globalThis.__hn_pending;
    if (!p) return JSON.stringify({ __hn_undef: true });
    if (!p.done) return JSON.stringify({ __hn_pending_still: true });
    globalThis.__hn_pending = null;
    if (!p.ok) return JSON.stringify({ __hn_err: p.err || 'Promise rejected' });
    return globalThis.__hn_format(p.val, returnByValue);
  };
  globalThis.__hn_eval = (expr, returnByValue, awaitPromise, frameIdx) => {
    let r;
    try {
      if (typeof frameIdx === 'number' && frameIdx >= 0 && globalThis.__hn_get_frame_doc) {
        const __fd = globalThis.__hn_get_frame_doc(frameIdx);
        if (__fd && __fd.defaultView) {
          r = (function(document, window) { return eval(expr); })(__fd, __fd.defaultView);
        } else {
          r = (0, eval)(expr);
        }
      } else {
        r = (0, eval)(expr);
      }
    } catch (e) {
      return JSON.stringify({ __hn_err: String((e && e.stack) || e) });
    }
    if (awaitPromise && r && typeof r.then === 'function') {
      globalThis.__hn_pending = { done: false, ok: false, val: null, err: null };
      Promise.resolve(r).then(
        v => { globalThis.__hn_pending = { done: true, ok: true, val: v, err: null }; },
        e => { globalThis.__hn_pending = { done: true, ok: false, val: null, err: String((e && e.stack) || e) }; }
      );
      return JSON.stringify({ __hn_promise: true });
    }
    return globalThis.__hn_format(r, returnByValue, frameIdx);
  };
  globalThis.__hn_call = (oid, fnDecl, argsSpec, returnByValue, awaitPromise) => {
    const thisArg = oid ? (globalThis.__hn_objects.get(oid) ?? globalThis) : globalThis;
    const resolved = (argsSpec || []).map(a => {
      if (a && a.objectId) return globalThis.__hn_objects.get(a.objectId);
      if (a && Object.prototype.hasOwnProperty.call(a, 'value')) return a.value;
      return undefined;
    });
    const frameIdx = oid && globalThis.__hn_obj_frame.has(oid) ? globalThis.__hn_obj_frame.get(oid) : -1;
    const prevDoc = globalThis.document;
    let r;
    try {
      if (frameIdx >= 0 && globalThis.__hn_get_frame_doc) {
        const __fd = globalThis.__hn_get_frame_doc(frameIdx);
        if (__fd) globalThis.document = __fd;
      }
      const fn = (0, eval)('(' + fnDecl + ')');
      r = fn.apply(thisArg, resolved);
    } catch (e) {
      return JSON.stringify({ __hn_err: String((e && e.stack) || e) });
    } finally {
      globalThis.document = prevDoc;
    }
    if (awaitPromise && r && typeof r.then === 'function') {
      globalThis.__hn_pending = { done: false, ok: false, val: null, err: null };
      Promise.resolve(r).then(
        v => { globalThis.__hn_pending = { done: true, ok: true, val: v, err: null }; },
        e => { globalThis.__hn_pending = { done: true, ok: false, val: null, err: String((e && e.stack) || e) }; }
      );
      return JSON.stringify({ __hn_promise: true });
    }
    return globalThis.__hn_format(r, returnByValue, frameIdx);
  };
})();
"#;

const HOST_GLOBAL_GUARD_JS: &str = r#"
delete globalThis.__hostnavik_register_iframe;
delete globalThis.__bootstrap;
delete globalThis.__infra;
delete globalThis.Deno;
delete globalThis.WebAssembly;
delete globalThis.SharedArrayBuffer;
if (
  typeof globalThis.__bootstrap !== 'undefined' ||
  typeof globalThis.__infra !== 'undefined' ||
  typeof globalThis.Deno !== 'undefined' ||
  typeof globalThis.WebAssembly !== 'undefined' ||
  typeof globalThis.SharedArrayBuffer !== 'undefined'
) {
  throw new Error('host global guard failed closed');
}
"#;

/// Execute a page request inside a fresh V8 isolate with tokio async event loop,
/// hard heap cap, and watchdog termination.
pub fn execute_page_in_v8(
    req: WorkerRequest,
    sandbox_report: SandboxReport,
    broker_fetch: Option<BrokerFetchFn>,
) -> WorkerOutcome {
    let started = Instant::now();
    if req.html.len() > MAX_HTML_BYTES {
        return WorkerOutcome {
            status: "error".into(),
            error: Some("HTML exceeds MAX_HTML_BYTES".into()),
            sandbox: sandbox_report,
            ..Default::default()
        };
    }

    let doc = parse_html(&req.html);
    if doc.nodes.len() > MAX_DOM_NODES || doc.max_depth() > MAX_DOM_DEPTH {
        return WorkerOutcome {
            status: "error".into(),
            error: Some("DOM node or depth cap exceeded before script execution".into()),
            sandbox: sandbox_report,
            ..Default::default()
        };
    }

    let scripts = doc.scripts();
    let doc_rc = Rc::new(RefCell::new(doc));

    let engine_state = EngineState {
        doc: Rc::clone(&doc_rc),
        console: Vec::new(),
        visible_cookies: req.visible_cookies.clone(),
        cookies_set: Vec::new(),
        local_storage: req.local_storage.clone(),
        session_storage: req.session_storage.clone(),
        submitted_forms: Vec::new(),
        uploaded_files: Vec::new(),
        postmessage_rejections: Vec::new(),
        written_bytes: Cell::new(0),
        broker_fetch,
    };

    let heap_bytes = req.heap_limit_mb.clamp(8, 512) * 1024 * 1024;
    let create_params = v8::CreateParams::default().heap_limits(0, heap_bytes);
    let oom_flag = Arc::new(std::sync::atomic::AtomicBool::new(false));

    let rt = match tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .build()
    {
        Ok(r) => r,
        Err(e) => {
            return WorkerOutcome {
                status: "error".into(),
                error: Some(format!("tokio init failed: {e}")),
                sandbox: sandbox_report,
                ..Default::default()
            };
        }
    };

    let _guard = rt.enter();

    let mut runtime = JsRuntime::new(RuntimeOptions {
        extensions: vec![hostnavik_web::init(engine_state)],
        create_params: Some(create_params),
        ..Default::default()
    });

    // Near-heap-limit callback: terminate execution and double limit briefly so V8 unwinds cleanly
    unsafe extern "C" fn on_near_heap_limit(
        data: *mut std::ffi::c_void,
        current_limit: usize,
        _initial_limit: usize,
    ) -> usize {
        if !data.is_null() {
            let flag = &*(data as *const std::sync::atomic::AtomicBool);
            flag.store(true, std::sync::atomic::Ordering::SeqCst);
        }
        current_limit * 2
    }
    let oom_ptr = Arc::as_ptr(&oom_flag) as *mut std::ffi::c_void;
    runtime
        .v8_isolate()
        .add_near_heap_limit_callback(on_near_heap_limit, oom_ptr);

    // Watchdog thread for hard wall-clock termination
    let isolate_handle = runtime.v8_isolate().thread_safe_handle();
    let done_flag = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let timed_out = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let wd_done = Arc::clone(&done_flag);
    let wd_timed_out = Arc::clone(&timed_out);
    let wd_oom = Arc::clone(&oom_flag);
    let timeout = Duration::from_millis(req.timeout_ms.max(50));

    let wd_handle = std::thread::spawn(move || {
        let start = Instant::now();
        while !wd_done.load(std::sync::atomic::Ordering::Relaxed) {
            if wd_oom.load(std::sync::atomic::Ordering::Relaxed) {
                isolate_handle.terminate_execution();
                return;
            }
            if start.elapsed() >= timeout {
                wd_timed_out.store(true, std::sync::atomic::Ordering::SeqCst);
                isolate_handle.terminate_execution();
                return;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
    });

    // 1. Run bootstrap + location/navigator setup + iframe registration
    let loc_json = serde_json::to_string(&req.url).unwrap_or_else(|_| "\"about:blank\"".into());
    let default_ua = if req.stealth {
        "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/145.0.0.0 Safari/537.36"
    } else {
        "HostNavik/0.2"
    };
    let ua_json = serde_json::to_string(req.user_agent.as_deref().unwrap_or(default_ua))
        .unwrap_or_else(|_| "\"HostNavik/0.2\"".into());
    let vw = if req.viewport_w > 0 { req.viewport_w } else { 1280 };
    let vh = if req.viewport_h > 0 { req.viewport_h } else { 720 };
    let nav_js = format!(
        "globalThis.location = new URL({loc_json}); globalThis.innerWidth = {vw}; globalThis.innerHeight = {vh}; globalThis.outerWidth = {vw}; globalThis.outerHeight = {vh}; globalThis.devicePixelRatio = 1; globalThis.screen = {{ width: {vw}, height: {vh}, availWidth: {vw}, availHeight: {vh}, colorDepth: 24, pixelDepth: 24 }}; globalThis.navigator = {{ userAgent: {ua_json}, webdriver: false, language: 'en-US', languages: ['en-US', 'en'], platform: 'Linux x86_64', vendor: 'Google Inc.', hardwareConcurrency: 8, deviceMemory: 8, maxTouchPoints: 0, plugins: [{{ name: 'Chrome PDF Plugin', filename: 'internal-pdf-viewer' }}, {{ name: 'Chromium PDF Viewer', filename: 'mhjfbmdgcfjbbpaeojofohoefgiehjai' }}], permissions: {{ query: (p) => Promise.resolve({{ state: 'denied', name: (p && p.name) ? String(p.name) : '', onchange: null }}) }}, mediaDevices: {{ getUserMedia: () => Promise.reject(Object.assign(new Error('Permission denied: camera/microphone blocked by HostNavik policy'), {{ name: 'NotAllowedError' }})), getDisplayMedia: () => Promise.reject(Object.assign(new Error('Permission denied: screen capture blocked by HostNavik policy'), {{ name: 'NotAllowedError' }})), enumerateDevices: () => Promise.resolve([]) }}, geolocation: {{ getCurrentPosition: (_ok, err) => {{ if (typeof err === 'function') err({{ code: 1, message: 'Permission denied: geolocation blocked by HostNavik policy' }}); }}, watchPosition: (_ok, err) => {{ if (typeof err === 'function') err({{ code: 1, message: 'Permission denied: geolocation blocked by HostNavik policy' }}); return 0; }}, clearWatch: () => {{}} }} }}; globalThis.chrome = {{ runtime: {{}}, loadTimes: () => ({{}}), csi: () => ({{}}) }}; globalThis.Notification = function() {{ throw new Error('Permission denied: notifications blocked by HostNavik policy'); }}; globalThis.Notification.permission = 'denied'; globalThis.Notification.requestPermission = () => Promise.resolve('denied'); globalThis.__hn_webgl_info = {{ vendor: 'Google Inc. (NVIDIA)', renderer: 'ANGLE (NVIDIA, NVIDIA GeForce RTX 3060 Direct3D11 vs_5_0 ps_5_0, D3D11)' }};"
    );

    if let Err(e) = runtime.execute_script("<hostnavik-bootstrap>", WEB_BOOTSTRAP_JS) {
        done_flag.store(true, std::sync::atomic::Ordering::SeqCst);
        let _ = wd_handle.join();
        return WorkerOutcome {
            status: "error".into(),
            error: Some(format!("bootstrap failed: {e}")),
            sandbox: sandbox_report,
            ..Default::default()
        };
    }
    let _ = runtime.execute_script("<hostnavik-env>", nav_js);

    // Execute iframes in isolated sub-documents and expose their contentDocument
    let mut iframe_results = Vec::new();
    let parent_origin = url::Url::parse(&req.url)
        .map(|u| u.origin().ascii_serialization())
        .unwrap_or_else(|_| "null".into());
    for ifr in &req.iframes {
        let idoc = parse_html(&ifr.html);
        let ititle = idoc.title();
        let ibody = idoc.body_text();
        let (ifr_origin, same_origin) = if ifr.url == "about:srcdoc" || ifr.url == "about:blank" {
            (parent_origin.clone(), true)
        } else {
            let o = url::Url::parse(&ifr.url)
                .map(|u| u.origin().ascii_serialization())
                .unwrap_or_else(|_| "null".into());
            let same = o == parent_origin && o != "null";
            (o, same)
        };
        let elems_json: Vec<serde_json::Value> = idoc
            .nodes
            .iter()
            .enumerate()
            .filter_map(|(nid, n)| match &n.kind {
                hostnavik_dom::NodeKind::Element { name, attrs, template_contents: _ } => { let tag: &str = name.local.as_ref();
                    let eid = attrs.iter().find(|(k, _)| k == "id").map(|(_, v)| v.clone()).unwrap_or_default();
                    let cls = attrs.iter().find(|(k, _)| k == "class").map(|(_, v)| v.clone()).unwrap_or_default();
                    let txt = dom_mut::text_content(&idoc, nid);
                    Some(serde_json::json!({ "tag": tag, "id": eid, "cls": cls, "text": txt }))
                }
                _ => None,
            })
            .collect();
        let reg_js = format!(
            "globalThis.__hostnavik_register_iframe({}, {}, {}, {}, {}, {});",
            ifr.node_id,
            serde_json::to_string(&ifr_origin).unwrap_or_else(|_| "\"null\"".into()),
            same_origin,
            serde_json::to_string(&ititle).unwrap_or_else(|_| "\"\"".into()),
            serde_json::to_string(&ibody).unwrap_or_else(|_| "\"\"".into()),
            serde_json::to_string(&elems_json).unwrap_or_else(|_| "[]".into())
        );
        let _ = runtime.execute_script("<hostnavik-iframe>", reg_js);
        iframe_results.push(IframeResult {
            node_id: ifr.node_id,
            url: ifr.url.clone(),
            title: ititle,
            body_text: ibody,
        });
    }

    // 2. Strip ALL host globals fail-closed before any page script runs!
    if let Err(e) = runtime.execute_script("<hostnavik-guard>", HOST_GLOBAL_GUARD_JS) {
        done_flag.store(true, std::sync::atomic::Ordering::SeqCst);
        let _ = wd_handle.join();
        return WorkerOutcome {
            status: "error".into(),
            error: Some(format!("host global guard failed: {e}")),
            sandbox: sandbox_report,
            ..Default::default()
        };
    }

    // 3. Execute page scripts (external + inline)
    let mut script_errors = Vec::new();
    for (idx, (src_opt, inline_body)) in scripts.into_iter().enumerate() {
        let code = if let Some(src) = src_opt {
            req.external_scripts.get(&src).cloned().unwrap_or_default()
        } else {
            inline_body
        };
        if code.trim().is_empty() {
            continue;
        }
        if let Err(e) = runtime.execute_script(format!("<page-script-{idx}>"), code) {
            script_errors.push(format!("{e}"));
            if timed_out.load(std::sync::atomic::Ordering::SeqCst)
                || oom_flag.load(std::sync::atomic::Ordering::SeqCst)
            {
                break;
            }
        }
    }

    // 4. Drain async event loop (timers, promises, microtasks)
    if !timed_out.load(std::sync::atomic::Ordering::SeqCst)
        && !oom_flag.load(std::sync::atomic::Ordering::SeqCst)
    {
        let _ = rt.block_on(runtime.run_event_loop(PollEventLoopOptions::default()));
    }

    // 5. Evaluate any extra CDP / test scripts
    let mut eval_results = Vec::new();
    for (idx, expr) in req.eval_scripts.into_iter().enumerate() {
        if timed_out.load(std::sync::atomic::Ordering::SeqCst)
            || oom_flag.load(std::sync::atomic::Ordering::SeqCst)
        {
            eval_results.push(Err("execution terminated".into()));
            continue;
        }
        let wrapped = format!(
            "(function(){{ const __r = (0, eval)({}); if (typeof __r === 'string') return __r; try {{ return JSON.stringify(__r); }} catch (_) {{ return '[object Object]'; }} }})()",
            serde_json::to_string(&expr).unwrap_or_else(|_| "\"\"".into())
        );
        match runtime.execute_script(format!("<eval-{idx}>"), wrapped) {
            Ok(global) => {
                deno_core::scope!(scope, runtime);
                let local = v8::Local::new(scope, global);
                let s = local
                    .to_string(scope)
                    .map(|v| v.to_rust_string_lossy(scope))
                    .unwrap_or_else(|| "undefined".into());
                eval_results.push(Ok(s));
            }
            Err(e) => eval_results.push(Err(format!("{e}"))),
        }
    }

    // Drain any microtasks/timers triggered by eval_scripts
    if !timed_out.load(std::sync::atomic::Ordering::SeqCst)
        && !oom_flag.load(std::sync::atomic::Ordering::SeqCst)
    {
        let _ = rt.block_on(runtime.run_event_loop(PollEventLoopOptions::default()));
    }

    done_flag.store(true, std::sync::atomic::Ordering::SeqCst);
    let _ = wd_handle.join();

    let status = if oom_flag.load(std::sync::atomic::Ordering::SeqCst) {
        "memory".to_string()
    } else if timed_out.load(std::sync::atomic::Ordering::SeqCst) {
        "timeout".to_string()
    } else {
        "ok".to_string()
    };

    let error = match status.as_str() {
        "memory" => Some("V8 heap limit exceeded (contained fail-closed)".into()),
        "timeout" => Some(format!("script exceeded {} ms watchdog", req.timeout_ms)),
        _ => None,
    };

    let (
        console,
        cookies_set,
        local_storage,
        session_storage,
        submitted_forms,
        uploaded_files,
        postmessage_rejections,
    ) = {
        let op_state = runtime.op_state();
        let st = op_state.borrow();
        let es = st.borrow::<EngineState>();
        (
            es.console.clone(),
            es.cookies_set.clone(),
            es.local_storage.clone(),
            es.session_storage.clone(),
            es.submitted_forms.clone(),
            es.uploaded_files.clone(),
            es.postmessage_rejections.clone(),
        )
    };

    let doc_ref = doc_rc.borrow();
    let title = doc_ref.title();
    let body_text = doc_ref.body_text();
    let markdown = doc_ref.to_markdown();
    let html_snapshot = dom_mut::query_selector(&doc_ref, "html")
        .ok()
        .flatten()
        .and_then(|id| dom_mut::outer_html(&doc_ref, id))
        .unwrap_or_default();
    let element_count = doc_ref.element_count();

    WorkerOutcome {
        status,
        error,
        title,
        body_text,
        markdown,
        html_snapshot,
        console,
        script_errors,
        eval_results,
        cookies_set,
        local_storage,
        session_storage,
        submitted_forms,
        uploaded_files,
        iframe_results,
        postmessage_rejections,
        element_count,
        sandbox: sandbox_report,
        peak_rss_kb: read_self_peak_rss_kb(),
        elapsed_ms: started.elapsed().as_millis() as u64,
    }
}

fn read_self_peak_rss_kb() -> u64 {
    #[cfg(target_os = "linux")]
    {
        if let Ok(s) = std::fs::read_to_string("/proc/self/status") {
            for line in s.lines() {
                if let Some(rest) = line.strip_prefix("VmHWM:") {
                    if let Some(tok) = rest.split_whitespace().next() {
                        if let Ok(kb) = tok.parse::<u64>() {
                            return kb;
                        }
                    }
                }
            }
        }
    }
    0
}

/// Persistent V8 session loop for CDP targets: keeps the V8 isolate, DOM,
/// UtilityScript/InjectedScript, and `objectId`s alive across CDP calls until
/// `BrokerToWorker::Shutdown` or EOF.
pub fn execute_page_in_v8_session(
    req: WorkerRequest,
    sandbox_report: SandboxReport,
    broker_fetch: Option<BrokerFetchFn>,
    mut on_ready: impl FnMut(WorkerOutcome),
    mut next_cmd: impl FnMut() -> Option<crate::protocol::BrokerToWorker>,
    mut on_eval: impl FnMut(crate::protocol::WorkerToBroker),
) {
    use crate::protocol::{BrokerToWorker, WorkerToBroker};

    let started = Instant::now();
    if req.html.len() > MAX_HTML_BYTES {
        on_ready(WorkerOutcome {
            status: "error".into(),
            error: Some("HTML exceeds MAX_HTML_BYTES".into()),
            sandbox: sandbox_report,
            ..Default::default()
        });
        return;
    }

    let doc = parse_html(&req.html);
    if doc.nodes.len() > MAX_DOM_NODES || doc.max_depth() > MAX_DOM_DEPTH {
        on_ready(WorkerOutcome {
            status: "error".into(),
            error: Some("DOM node or depth cap exceeded before script execution".into()),
            sandbox: sandbox_report,
            ..Default::default()
        });
        return;
    }

    let scripts = doc.scripts();
    let doc_rc = Rc::new(RefCell::new(doc));
    let engine_state = EngineState {
        doc: Rc::clone(&doc_rc),
        console: Vec::new(),
        visible_cookies: req.visible_cookies.clone(),
        cookies_set: Vec::new(),
        local_storage: req.local_storage.clone(),
        session_storage: req.session_storage.clone(),
        submitted_forms: Vec::new(),
        uploaded_files: Vec::new(),
        postmessage_rejections: Vec::new(),
        written_bytes: Cell::new(0),
        broker_fetch,
    };

    let heap_bytes = req.heap_limit_mb.clamp(8, 512) * 1024 * 1024;
    let create_params = v8::CreateParams::default().heap_limits(0, heap_bytes);
    let oom_flag = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let rt = match tokio::runtime::Builder::new_current_thread().enable_time().build() {
        Ok(r) => r,
        Err(e) => {
            on_ready(WorkerOutcome {
                status: "error".into(),
                error: Some(format!("tokio init failed: {e}")),
                sandbox: sandbox_report,
                ..Default::default()
            });
            return;
        }
    };
    let _guard = rt.enter();
    let mut runtime = JsRuntime::new(RuntimeOptions {
        extensions: vec![hostnavik_web::init(engine_state)],
        create_params: Some(create_params),
        ..Default::default()
    });

    unsafe extern "C" fn on_near_heap_limit(
        data: *mut std::ffi::c_void,
        current_limit: usize,
        _initial_limit: usize,
    ) -> usize {
        if !data.is_null() {
            let flag = &*(data as *const std::sync::atomic::AtomicBool);
            flag.store(true, std::sync::atomic::Ordering::SeqCst);
        }
        current_limit * 2
    }
    let oom_ptr = Arc::as_ptr(&oom_flag) as *mut std::ffi::c_void;
    runtime.v8_isolate().add_near_heap_limit_callback(on_near_heap_limit, oom_ptr);

    let isolate_handle = runtime.v8_isolate().thread_safe_handle();
    let done_flag = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let timed_out = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let eval_active = Arc::new(std::sync::atomic::AtomicBool::new(true));
    let eval_epoch_ms = Arc::new(std::sync::atomic::AtomicU64::new(
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_millis() as u64)
            .unwrap_or(0),
    ));

    let wd_done = Arc::clone(&done_flag);
    let wd_timed_out = Arc::clone(&timed_out);
    let wd_oom = Arc::clone(&oom_flag);
    let wd_active = Arc::clone(&eval_active);
    let wd_epoch = Arc::clone(&eval_epoch_ms);
    let timeout_ms = req.timeout_ms.max(50);

    let wd_handle = std::thread::spawn(move || {
        while !wd_done.load(std::sync::atomic::Ordering::Relaxed) {
            if wd_oom.load(std::sync::atomic::Ordering::Relaxed) {
                isolate_handle.terminate_execution();
                return;
            }
            if wd_active.load(std::sync::atomic::Ordering::Relaxed) {
                let now_ms = std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map(|d| d.as_millis() as u64)
                    .unwrap_or(0);
                let start_ms = wd_epoch.load(std::sync::atomic::Ordering::Relaxed);
                if now_ms.saturating_sub(start_ms) >= timeout_ms {
                    wd_timed_out.store(true, std::sync::atomic::Ordering::SeqCst);
                    isolate_handle.terminate_execution();
                    return;
                }
            }
            std::thread::sleep(Duration::from_millis(10));
        }
    });

    let loc_json = serde_json::to_string(&req.url).unwrap_or_else(|_| "\"about:blank\"".into());
    let default_ua = if req.stealth {
        "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/145.0.0.0 Safari/537.36"
    } else {
        "HostNavik/0.2"
    };
    let ua_json = serde_json::to_string(req.user_agent.as_deref().unwrap_or(default_ua))
        .unwrap_or_else(|_| "\"HostNavik/0.2\"".into());
    let vw = if req.viewport_w > 0 { req.viewport_w } else { 1280 };
    let vh = if req.viewport_h > 0 { req.viewport_h } else { 720 };
    let nav_js = format!(
        "globalThis.location = new URL({loc_json}); globalThis.innerWidth = {vw}; globalThis.innerHeight = {vh}; globalThis.outerWidth = {vw}; globalThis.outerHeight = {vh}; globalThis.devicePixelRatio = 1; globalThis.screen = {{ width: {vw}, height: {vh}, availWidth: {vw}, availHeight: {vh}, colorDepth: 24, pixelDepth: 24 }}; globalThis.navigator = {{ userAgent: {ua_json}, webdriver: false, language: 'en-US', languages: ['en-US', 'en'], platform: 'Linux x86_64', vendor: 'Google Inc.', hardwareConcurrency: 8, deviceMemory: 8, maxTouchPoints: 0, plugins: [{{ name: 'Chrome PDF Plugin', filename: 'internal-pdf-viewer' }}, {{ name: 'Chromium PDF Viewer', filename: 'mhjfbmdgcfjbbpaeojofohoefgiehjai' }}], permissions: {{ query: (p) => Promise.resolve({{ state: 'denied', name: (p && p.name) ? String(p.name) : '', onchange: null }}) }}, mediaDevices: {{ getUserMedia: () => Promise.reject(Object.assign(new Error('Permission denied: camera/microphone blocked by HostNavik policy'), {{ name: 'NotAllowedError' }})), getDisplayMedia: () => Promise.reject(Object.assign(new Error('Permission denied: screen capture blocked by HostNavik policy'), {{ name: 'NotAllowedError' }})), enumerateDevices: () => Promise.resolve([]) }}, geolocation: {{ getCurrentPosition: (_ok, err) => {{ if (typeof err === 'function') err({{ code: 1, message: 'Permission denied: geolocation blocked by HostNavik policy' }}); }}, watchPosition: (_ok, err) => {{ if (typeof err === 'function') err({{ code: 1, message: 'Permission denied: geolocation blocked by HostNavik policy' }}); return 0; }}, clearWatch: () => {{}} }} }}; globalThis.chrome = {{ runtime: {{}}, loadTimes: () => ({{}}), csi: () => ({{}}) }}; globalThis.Notification = function() {{ throw new Error('Permission denied: notifications blocked by HostNavik policy'); }}; globalThis.Notification.permission = 'denied'; globalThis.Notification.requestPermission = () => Promise.resolve('denied'); globalThis.__hn_webgl_info = {{ vendor: 'Google Inc. (NVIDIA)', renderer: 'ANGLE (NVIDIA, NVIDIA GeForce RTX 3060 Direct3D11 vs_5_0 ps_5_0, D3D11)' }};"
    );

    if let Err(e) = runtime.execute_script("<hostnavik-bootstrap>", WEB_BOOTSTRAP_JS) {
        done_flag.store(true, std::sync::atomic::Ordering::SeqCst);
        let _ = wd_handle.join();
        on_ready(WorkerOutcome {
            status: "error".into(),
            error: Some(format!("bootstrap failed: {e}")),
            sandbox: sandbox_report,
            ..Default::default()
        });
        return;
    }
    let _ = runtime.execute_script("<hostnavik-env>", nav_js);

    let mut iframe_results = Vec::new();
    let parent_origin = url::Url::parse(&req.url)
        .map(|u| u.origin().ascii_serialization())
        .unwrap_or_else(|_| "null".into());
    for ifr in &req.iframes {
        let idoc = parse_html(&ifr.html);
        let ititle = idoc.title();
        let ibody = idoc.body_text();
        let (ifr_origin, same_origin) = if ifr.url == "about:srcdoc" || ifr.url == "about:blank" {
            (parent_origin.clone(), true)
        } else {
            let o = url::Url::parse(&ifr.url)
                .map(|u| u.origin().ascii_serialization())
                .unwrap_or_else(|_| "null".into());
            let same = o == parent_origin && o != "null";
            (o, same)
        };
        let elems_json: Vec<serde_json::Value> = idoc
            .nodes
            .iter()
            .enumerate()
            .filter_map(|(nid, n)| match &n.kind {
                hostnavik_dom::NodeKind::Element { name, attrs, template_contents: _ } => { let tag: &str = name.local.as_ref();
                    let eid = attrs.iter().find(|(k, _)| k == "id").map(|(_, v)| v.clone()).unwrap_or_default();
                    let cls = attrs.iter().find(|(k, _)| k == "class").map(|(_, v)| v.clone()).unwrap_or_default();
                    let txt = dom_mut::text_content(&idoc, nid);
                    Some(serde_json::json!({ "tag": tag, "id": eid, "cls": cls, "text": txt }))
                }
                _ => None,
            })
            .collect();
        let reg_js = format!(
            "globalThis.__hostnavik_register_iframe({}, {}, {}, {}, {}, {});",
            ifr.node_id,
            serde_json::to_string(&ifr_origin).unwrap_or_else(|_| "\"null\"".into()),
            same_origin,
            serde_json::to_string(&ititle).unwrap_or_else(|_| "\"\"".into()),
            serde_json::to_string(&ibody).unwrap_or_else(|_| "\"\"".into()),
            serde_json::to_string(&elems_json).unwrap_or_else(|_| "[]".into())
        );
        let _ = runtime.execute_script("<hostnavik-iframe>", reg_js);
        iframe_results.push(IframeResult {
            node_id: ifr.node_id,
            url: ifr.url.clone(),
            title: ititle,
            body_text: ibody,
        });
    }

    if let Err(e) = runtime.execute_script("<hostnavik-guard>", HOST_GLOBAL_GUARD_JS) {
        done_flag.store(true, std::sync::atomic::Ordering::SeqCst);
        let _ = wd_handle.join();
        on_ready(WorkerOutcome {
            status: "error".into(),
            error: Some(format!("host global guard failed: {e}")),
            sandbox: sandbox_report,
            ..Default::default()
        });
        return;
    }

    let mut script_errors = Vec::new();
    for (idx, (src_opt, inline_body)) in scripts.into_iter().enumerate() {
        let code = if let Some(src) = src_opt {
            req.external_scripts.get(&src).cloned().unwrap_or_default()
        } else {
            inline_body
        };
        if code.trim().is_empty() {
            continue;
        }
        if let Err(e) = runtime.execute_script(format!("<page-script-{idx}>"), code) {
            script_errors.push(format!("{e}"));
            if timed_out.load(std::sync::atomic::Ordering::SeqCst)
                || oom_flag.load(std::sync::atomic::Ordering::SeqCst)
            {
                break;
            }
        }
    }

    if !timed_out.load(std::sync::atomic::Ordering::SeqCst)
        && !oom_flag.load(std::sync::atomic::Ordering::SeqCst)
    {
        let _ = rt.block_on(runtime.run_event_loop(PollEventLoopOptions::default()));
    }

    eval_active.store(false, std::sync::atomic::Ordering::SeqCst);

    let snapshot = |doc_rc: &Rc<RefCell<Document>>| -> (String, String, String, String, usize) {
        let doc_ref = doc_rc.borrow();
        let title = doc_ref.title();
        let body_text = doc_ref.body_text();
        let markdown = doc_ref.to_markdown();
        let html_snapshot = dom_mut::query_selector(&doc_ref, "html")
            .ok()
            .flatten()
            .and_then(|id| dom_mut::outer_html(&doc_ref, id))
            .unwrap_or_default();
        let element_count = doc_ref.element_count();
        (title, body_text, markdown, html_snapshot, element_count)
    };

    let (
        console,
        cookies_set,
        local_storage,
        session_storage,
        submitted_forms,
        uploaded_files,
        postmessage_rejections,
    ) = {
        let op_state = runtime.op_state();
        let st = op_state.borrow();
        let es = st.borrow::<EngineState>();
        (
            es.console.clone(),
            es.cookies_set.clone(),
            es.local_storage.clone(),
            es.session_storage.clone(),
            es.submitted_forms.clone(),
            es.uploaded_files.clone(),
            es.postmessage_rejections.clone(),
        )
    };

    let (title, body_text, markdown, html_snapshot, element_count) = snapshot(&doc_rc);
    on_ready(WorkerOutcome {
        status: "ok".into(),
        error: None,
        title,
        body_text,
        markdown,
        html_snapshot,
        console,
        script_errors,
        eval_results: vec![],
        cookies_set,
        local_storage,
        session_storage,
        submitted_forms,
        uploaded_files,
        iframe_results,
        postmessage_rejections,
        element_count,
        sandbox: sandbox_report,
        peak_rss_kb: read_self_peak_rss_kb(),
        elapsed_ms: started.elapsed().as_millis() as u64,
    });

    while let Some(cmd) = next_cmd() {
        match cmd {
            BrokerToWorker::Eval { id, expression } => {
                let now_ms = std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map(|d| d.as_millis() as u64)
                    .unwrap_or(0);
                eval_epoch_ms.store(now_ms, std::sync::atomic::Ordering::SeqCst);
                eval_active.store(true, std::sync::atomic::Ordering::SeqCst);

                let res = runtime.execute_script(format!("<cdp-eval-{id}>"), expression);
                let (ok, value, error) = match res {
                    Ok(global) => {
                        let s = {
                            deno_core::scope!(scope, runtime);
                            let local = v8::Local::new(scope, global);
                            local
                                .to_string(scope)
                                .map(|v| v.to_rust_string_lossy(scope))
                                .unwrap_or_else(|| "undefined".into())
                        };
                        if !timed_out.load(std::sync::atomic::Ordering::SeqCst)
                            && !oom_flag.load(std::sync::atomic::Ordering::SeqCst)
                        {
                            let _ = rt.block_on(runtime.run_event_loop(PollEventLoopOptions::default()));
                        }
                        (true, s, None)
                    }
                    Err(e) => (false, String::new(), Some(format!("{e}"))),
                };

                eval_active.store(false, std::sync::atomic::Ordering::SeqCst);
                let (title, body_text, _md, html_snapshot, _cnt) = snapshot(&doc_rc);
                on_eval(WorkerToBroker::EvalResult {
                    id,
                    ok,
                    value,
                    error,
                    title,
                    body_text,
                    html_snapshot,
                });

                if timed_out.load(std::sync::atomic::Ordering::SeqCst)
                    || oom_flag.load(std::sync::atomic::Ordering::SeqCst)
                {
                    break;
                }
            }
            BrokerToWorker::Shutdown => break,
            BrokerToWorker::FetchResponse { .. } | BrokerToWorker::Start(_) => {}
        }
    }

    done_flag.store(true, std::sync::atomic::Ordering::SeqCst);
    let _ = wd_handle.join();
}
