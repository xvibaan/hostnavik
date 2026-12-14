//! Real JavaScript isolate backed by `deno_core` (V8), behind the `v8`
//! cargo feature. Original HostNavik code; only the public deno_core API
//! is used (no Deno/Obscura code copied).
//!
//! Why a worker thread: `deno_core::JsRuntime` is `!Send` (it owns `Rc`
//! state), while [`crate::js::JsIsolate`] requires `Send` so a page worker
//! can own its isolate. So the runtime lives on one dedicated thread —
//! exactly the per-worker isolate shape the spike design calls for — and
//! `eval` talks to it over a channel. Dropping the isolate terminates any
//! running script via the thread-safe V8 handle, then closes the channel
//! so the worker thread exits and the isolate is disposed there.
//!
//! Scope (honest limits):
//! - Synchronous scripts only. There is no event-loop polling, so a script
//!   returning a Promise stringifies as `[object Promise]` and async ops /
//!   timers never complete. Wiring `poll_event_loop` needs an async
//!   runtime decision that is out of this bounded round.
//! - Bare `eval` registers no ops, disables the same builtin ops as the
//!   DOM extension, and deletes the `Deno` global before user code runs
//!   (Team3 P0 hardening: previously bare eval could reach
//!   `Deno.core.ops`). `run_page` registers only the allowlisted DOM
//!   ops (`crate::dom_js`): page JS gets document/console wrappers, no
//!   network, no filesystem, no host globals. Both paths also delete
//!   `globalThis.__bootstrap` (and `__infra`) before user code: deleting
//!   `Deno` alone left `__bootstrap.core.ops` reachable, i.e. direct
//!   dispatch of the whole op table, bypassing the allowlisted DOM
//!   wrappers. See [`HOST_GLOBAL_GUARD_JS`].
//! - Watchdog: every `eval`/`run_page` has a script timeout
//!   ([`DEFAULT_SCRIPT_TIMEOUT_MS`]); on expiry the host terminates V8
//!   execution and returns a timeout error instead of blocking forever
//!   on the reply channel. Input caps bound HTML/eval/script sizes, and
//!   a parsed page over the node/depth/attr caps is refused before any
//!   script runs. This is still in-process V8, NOT a renderer sandbox:
//!   arbitrary website JS remains trusted-JS-only (P0-3 open).
//! - Heap limit: `v8::Isolate::create_params().heap_limits(0, max)` plus a
//!   near-heap-limit callback that terminates execution and doubles the
//!   reported limit so V8 can unwind instead of aborting the process.
//!   Note: under GC pressure V8 may post delayed foreground tasks that
//!   expect a tokio context (upstream `test_heap_limits` enters one);
//!   plain synchronous eval does not need it. Verify the heap-limit path
//!   live before relying on it (see team2/code.md).

use std::cell::RefCell;
use std::rc::Rc;
use std::sync::mpsc::{channel, sync_channel, Sender, SyncSender};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use crate::dom_js::{self, DomBinding, DomCaps};
use crate::{dom_mut, parse_html, Document};

use deno_core::v8;
use deno_core::{Extension, JsRuntime, RuntimeOptions};

use crate::js::JsIsolate;

/// Default per-isolate V8 heap cap: 64 MiB. A page that needs more should
/// ask explicitly via [`V8Isolate::with_heap_limit`]; the point of the cap
/// is bounded RAM per worker, not generosity.
pub const DEFAULT_HEAP_LIMIT_BYTES: usize = 64 * 1024 * 1024;

/// Default watchdog for one `eval` / one whole `run_page` (parse +
/// all inline scripts): 5 s. A hung page must error, not hang the host.
pub const DEFAULT_SCRIPT_TIMEOUT_MS: u64 = 5_000;
/// Max HTML bytes accepted by `run_page` (parse input bound).
pub const MAX_HTML_BYTES: usize = 8 * 1024 * 1024;
/// Max source bytes accepted by one bare `eval`.
pub const MAX_EVAL_SOURCE_BYTES: usize = 1024 * 1024;
/// Max inline `<script>` blocks executed for one page.
pub const MAX_PAGE_SCRIPTS: usize = 256;
/// Max total inline script bytes executed for one page.
pub const MAX_PAGE_SCRIPT_BYTES_TOTAL: usize = 4 * 1024 * 1024;
/// Max DOM depth accepted before scripts run. `Document::walk` /
/// `text_of` / layout in `lib.rs` are recursive, so an unbounded-depth
/// page is a stack-overflow (process abort) vector; refusing deep
/// pages here keeps `run_page` safe until those walks are iterative.
pub const MAX_DOM_DEPTH: usize = 512;

/// Host-global guard, executed after runtime/DOM setup and before any
/// user code, on both the bare-eval and page paths.
///
/// Why: deno_core leaves two globals that carry the full op table —
/// `Deno.core.ops` and `__bootstrap.core.ops` (the same ops object;
/// ~100-125 dispatchable ops, including builtin ops beyond the DOM
/// allowlist). Deleting only `Deno` (the earlier hardening) left
/// `__bootstrap.core.ops` open to page JS and bare eval. `__infra`
/// (deno_core infra helpers) is normally already deleted by deno_core's
/// own core script; deleting it again is a harmless no-op if absent.
///
/// Timing: this must run AFTER `dom_js::BOOTSTRAP_JS` on the page path.
/// That bootstrap reads `Deno.core.ops` once and captures the ops object
/// in its closure, then deletes `Deno` itself; every DOM/console wrapper
/// afterwards calls the captured ops, never a global. So deleting
/// `__bootstrap`/`Deno` after setup closes direct op dispatch without
/// breaking the allowlisted DOM surface (proven by the page tests,
/// which mutate the DOM and log to console after this guard runs).
/// Upstream Deno likewise deletes `__bootstrap` before user code; the
/// captured-bootstrap view deno_core keeps in Rust is only reinstalled
/// as a parameter for its own extension-script loading, not on the
/// global for `execute_script` user code.
///
/// Fail closed: if either ops-bearing global survives the deletes
/// (e.g. a future deno_core makes it non-configurable), the guard
/// throws and the caller refuses to run user code at all, instead of
/// running it with the op table exposed. `WebAssembly` /
/// `SharedArrayBuffer` deletes are best-effort here (external-memory
/// bound, see dom_js bootstrap); only the ops-bearing globals gate.
const HOST_GLOBAL_GUARD_JS: &str = concat!(
    "delete globalThis.__bootstrap;",
    "delete globalThis.__infra;",
    "delete globalThis.Deno;",
    "delete globalThis.WebAssembly;",
    "delete globalThis.SharedArrayBuffer;",
    "if (typeof globalThis.__bootstrap !== 'undefined'",
    " || typeof globalThis.Deno !== 'undefined')",
    " { throw new Error('host global guard failed'); }"
);

enum Request {
    Eval {
        source: String,
        reply: SyncSender<Result<String, String>>,
    },
    RunPage {
        html: String,
        reply: SyncSender<Result<PageOutcome, String>>,
    },
}

/// Result of running one page: parse + inline scripts against the real
/// DOM binding, then snapshot. Page-controlled strings (title, body,
/// console) are data, never instructions.
#[derive(Debug, Clone)]
pub struct PageOutcome {
    pub title: String,
    pub body_text: String,
    pub console: Vec<String>,
    pub script_errors: Vec<String>,
    pub elements: usize,
}

/// One deno_core/V8 isolate on its own thread. `Send` (channel + handle),
/// not `Sync`: one owner at a time, matching the per-page worker model.
pub struct V8Isolate {
    requests: Option<Sender<Request>>,
    /// Published by the worker once the isolate exists, so `terminate`
    /// and `Drop` can interrupt a running (e.g. infinite-loop) script
    /// from another thread. `IsolateHandle` is `Send + Sync` by design.
    handle: Arc<Mutex<Option<v8::IsolateHandle>>>,
    heap_limit_bytes: usize,
    timeout_ms: u64,
    /// Set when a timeout could not unwind the worker: every further
    /// request is refused (fail closed) instead of queueing behind a
    /// possibly-stuck script.
    poisoned: bool,
}

impl V8Isolate {
    pub fn new() -> Self {
        Self::with_heap_limit(DEFAULT_HEAP_LIMIT_BYTES)
    }

    pub fn with_heap_limit(heap_limit_bytes: usize) -> Self {
        Self::with_limits(heap_limit_bytes, DEFAULT_SCRIPT_TIMEOUT_MS)
    }

    pub fn with_limits(heap_limit_bytes: usize, timeout_ms: u64) -> Self {
        let (tx, rx) = channel::<Request>();
        let handle: Arc<Mutex<Option<v8::IsolateHandle>>> =
            Arc::new(Mutex::new(None));
        let worker_handle = Arc::clone(&handle);
        std::thread::Builder::new()
            .name("hostnavik-v8-isolate".into())
            .spawn(move || worker_loop(rx, worker_handle, heap_limit_bytes))
            .expect("spawn v8 isolate worker thread");
        V8Isolate {
            requests: Some(tx),
            handle,
            heap_limit_bytes,
            timeout_ms: timeout_ms.max(1),
            poisoned: false,
        }
    }

    pub fn heap_limit_bytes(&self) -> usize {
        self.heap_limit_bytes
    }

    pub fn timeout_ms(&self) -> u64 {
        self.timeout_ms
    }

    /// Wait for a worker reply under the watchdog. On timeout: terminate
    /// V8 execution, give the worker a short grace period to unwind,
    /// then return a timeout error (the late reply is discarded). If
    /// even the grace period expires, poison the isolate fail-closed.
    fn wait_reply<T>(
        &mut self,
        reply_rx: std::sync::mpsc::Receiver<Result<T, String>>,
        what: &str,
    ) -> Result<T, String> {
        use std::sync::mpsc::RecvTimeoutError;
        match reply_rx.recv_timeout(Duration::from_millis(self.timeout_ms)) {
            Ok(result) => result,
            Err(RecvTimeoutError::Disconnected) => {
                Err(format!("v8 worker thread exited during {what}"))
            }
            Err(RecvTimeoutError::Timeout) => {
                self.terminate();
                match reply_rx.recv_timeout(Duration::from_secs(2)) {
                    Ok(_) => {
                        self.cancel_terminate();
                        Err(format!(
                            "script timeout: {what} exceeded {} ms, execution terminated",
                            self.timeout_ms
                        ))
                    }
                    Err(_) => {
                        self.poisoned = true;
                        Err(format!(
                            "script timeout: {what} exceeded {} ms and worker did not unwind; isolate poisoned",
                            self.timeout_ms
                        ))
                    }
                }
            }
        }
    }

    fn check_usable(&self) -> Result<(), String> {
        if self.poisoned {
            return Err(
                "v8 isolate poisoned after unresponsive script; create a new isolate"
                    .into(),
            );
        }
        Ok(())
    }

    /// Interrupt a script currently running on the worker thread (the
    /// in-flight `eval` then returns an "execution terminated" error).
    /// No-op if the isolate has not finished starting or already exited.
    /// Parse `html`, run its inline <script> blocks in order against
    /// the DOM binding (fresh runtime + fresh doc_id per page, so stale
    /// wrappers cannot exist), and snapshot the mutated DOM.
    pub fn run_page(&mut self, html: &str) -> Result<PageOutcome, String> {
        self.check_usable()?;
        if html.len() > MAX_HTML_BYTES {
            return Err(format!(
                "page HTML exceeds {MAX_HTML_BYTES} byte limit"
            ));
        }
        let (reply_tx, reply_rx) = sync_channel::<Result<PageOutcome, String>>(1);
        let Some(tx) = self.requests.as_ref() else {
            return Err("v8 isolate already shut down".into());
        };
        tx.send(Request::RunPage { html: html.to_string(), reply: reply_tx })
            .map_err(|_| "v8 worker thread exited before run_page".to_string())?;
        self.wait_reply(reply_rx, "run_page")
    }

    pub fn terminate(&self) {
        if let Ok(slot) = self.handle.lock() {
            if let Some(handle) = slot.as_ref() {
                handle.terminate_execution();
            }
        }
    }

    fn cancel_terminate(&self) {
        if let Ok(slot) = self.handle.lock() {
            if let Some(handle) = slot.as_ref() {
                handle.cancel_terminate_execution();
            }
        }
    }
}

impl Default for V8Isolate {
    fn default() -> Self {
        Self::new()
    }
}

impl JsIsolate for V8Isolate {
    fn eval(&mut self, source: &str) -> Result<String, String> {
        self.check_usable()?;
        if source.len() > MAX_EVAL_SOURCE_BYTES {
            return Err(format!(
                "eval source exceeds {MAX_EVAL_SOURCE_BYTES} byte limit"
            ));
        }
        let (reply_tx, reply_rx) = sync_channel::<Result<String, String>>(1);
        let Some(tx) = self.requests.as_ref() else {
            return Err("v8 isolate already shut down".into());
        };
        tx.send(Request::Eval { source: source.to_string(), reply: reply_tx })
            .map_err(|_| "v8 worker thread exited before eval".to_string())?;
        self.wait_reply(reply_rx, "eval")
    }

    fn engine_name(&self) -> &'static str {
        "deno_core-v8"
    }
}

impl Drop for V8Isolate {
    fn drop(&mut self) {
        // Interrupt first so a hung script unwinds, then close the
        // channel: the worker loop ends and drops the JsRuntime on its
        // own thread. Deliberately no join — if termination somehow
        // fails, Drop must not hang the owner thread with it.
        self.terminate();
        self.requests = None;
    }
}

fn make_runtime(
    heap_limit_bytes: usize,
    handle_slot: &Arc<Mutex<Option<v8::IsolateHandle>>>,
    extension: Option<deno_core::Extension>,
) -> JsRuntime {
    let create_params =
        v8::Isolate::create_params().heap_limits(0, heap_limit_bytes);
    let mut runtime = JsRuntime::new(RuntimeOptions {
        create_params: Some(create_params),
        extensions: extension.into_iter().collect(),
        ..Default::default()
    });
    let cb_handle = runtime.v8_isolate().thread_safe_handle();
    runtime.add_near_heap_limit_callback(move |current_limit, _initial| {
        cb_handle.terminate_execution();
        current_limit.saturating_mul(2).max(current_limit + 1)
    });
    if let Ok(mut slot) = handle_slot.lock() {
        *slot = Some(runtime.v8_isolate().thread_safe_handle());
    }
    runtime
}

fn worker_loop(
    rx: std::sync::mpsc::Receiver<Request>,
    handle_slot: Arc<Mutex<Option<v8::IsolateHandle>>>,
    heap_limit_bytes: usize,
) {
    // deno_core/V8 posts delayed foreground tasks that require a tokio
    // context on this thread; without it the process aborts (proven on
    // S1 aarch64, 2026-12-14). One current-thread runtime per isolate,
    // entered for the worker's whole life. No tasks are spawned on it.
    let tokio_rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("build per-isolate tokio runtime");
    let _tokio_guard = tokio_rt.enter();

    let mut runtime: Option<JsRuntime> = None;
    // Page doc/console kept alive beside the runtime that uses them.
    let mut page_keepalive: Option<(Rc<RefCell<Document>>, Rc<RefCell<dom_js::ConsoleBuffer>>)> = None;
    let mut next_doc_id: u32 = 1;

    while let Ok(req) = rx.recv() {
        match req {
            Request::Eval { source, reply } => {
                if runtime.is_none() {
                    // Bare eval gets NO host surface: same builtin-op
                    // denylist as the DOM extension, and the ops-bearing
                    // Deno/__bootstrap globals deleted before any user
                    // code runs. (Previously Deno.core.ops was reachable
                    // here, then __bootstrap.core.ops still was.)
                    let guard = Extension {
                        name: "hostnavik_eval_guard",
                        middleware_fn: Some(Box::new(|op| {
                            if dom_js::DISABLED_BUILTIN_OPS.contains(&op.name) {
                                op.disable()
                            } else {
                                op
                            }
                        })),
                        ..Default::default()
                    };
                    let mut rt =
                        make_runtime(heap_limit_bytes, &handle_slot, Some(guard));
                    // Fail closed: if the guard cannot close the host
                    // globals, refuse this eval (runtime stays None, so
                    // a later eval retries on a fresh runtime) instead
                    // of running user code with the op table exposed.
                    if let Err(err) = rt.execute_script(
                        "<hostnavik-eval-guard>",
                        HOST_GLOBAL_GUARD_JS.to_string(),
                    ) {
                        let _ = reply.send(Err(format!(
                            "host global guard failed: {}",
                            clean_js_error(&err)
                        )));
                        continue;
                    }
                    runtime = Some(rt);
                }
                let result = eval_on_runtime(runtime.as_mut().unwrap(), &source);
                let _ = reply.send(result);
            }
            Request::RunPage { html, reply } => {
                // Fresh runtime + fresh doc_id per page: old wrappers
                // and globals cannot leak into the new page.
                runtime = None;
                page_keepalive = None;
                let result = run_page_on_worker(
                    &html,
                    heap_limit_bytes,
                    &handle_slot,
                    next_doc_id,
                );
                next_doc_id = next_doc_id.wrapping_add(1).max(1);
                match result {
                    Ok((rt, keepalive, outcome)) => {
                        runtime = Some(rt);
                        page_keepalive = Some(keepalive);
                        let _ = reply.send(Ok(outcome));
                    }
                    Err(e) => {
                        let _ = reply.send(Err(e));
                    }
                }
            }
        }
    }
    // Channel closed: runtime (and the V8 isolate) drops here, on the
    // thread that created it.
    drop(page_keepalive);
    drop(runtime);
}

fn run_page_on_worker(
    html: &str,
    heap_limit_bytes: usize,
    handle_slot: &Arc<Mutex<Option<v8::IsolateHandle>>>,
    doc_id: u32,
) -> Result<(JsRuntime, (Rc<RefCell<Document>>, Rc<RefCell<dom_js::ConsoleBuffer>>), PageOutcome), String> {
    if html.len() > MAX_HTML_BYTES {
        return Err(format!("page HTML exceeds {MAX_HTML_BYTES} byte limit"));
    }
    let doc: Document = parse_html(html);
    validate_parsed_page(&doc)?;
    // Inline scripts in document order (external src not fetched: no
    // network in this round, labelled limit). Iterative DFS: the
    // recursive Document::all() must not see an unvalidated tree.
    let mut scripts: Vec<String> = Vec::new();
    let mut script_bytes_total = 0usize;
    for id in iterative_document_order(&doc) {
        if doc.tag(id) != Some("script") {
            continue;
        }
        if let Some(src) = dom_mut::text_content(&doc, id) {
            if src.trim().is_empty() {
                continue;
            }
            script_bytes_total = script_bytes_total.saturating_add(src.len());
            if scripts.len() >= MAX_PAGE_SCRIPTS
                || script_bytes_total > MAX_PAGE_SCRIPT_BYTES_TOTAL
            {
                return Err(
                    "page inline script count/size limit exceeded".into(),
                );
            }
            scripts.push(src);
        }
    }
    let doc_rc = Rc::new(RefCell::new(doc));
    let DomBinding { extension, doc: _, console, doc_id: _ } =
        dom_js::dom_extension(Rc::clone(&doc_rc), doc_id, DomCaps::default());
    let mut runtime = make_runtime(heap_limit_bytes, handle_slot, Some(extension));
    runtime
        .execute_script("<hostnavik-dom-bootstrap>", dom_js::BOOTSTRAP_JS.to_string())
        .map_err(|err| format!("bootstrap failed: {}", clean_js_error(&err)))?;
    // Close the ops-bearing host globals before any page script runs.
    // BOOTSTRAP_JS has already captured Deno.core.ops in its closure
    // (and deleted Deno), so the allowlisted DOM/console wrappers keep
    // working; what this removes is page JS dispatching ops directly
    // via __bootstrap.core.ops. Guard failure refuses the page
    // (fail closed) rather than running scripts with ops exposed.
    runtime
        .execute_script(
            "<hostnavik-host-global-guard>",
            HOST_GLOBAL_GUARD_JS.to_string(),
        )
        .map_err(|err| format!("bootstrap failed: {}", clean_js_error(&err)))?;
    let mut script_errors = Vec::new();
    for (i, src) in scripts.iter().enumerate() {
        if let Err(err) = runtime.execute_script(
            format!("<hostnavik-page-script-{i}>"),
            src.clone(),
        ) {
            script_errors.push(clean_js_error(&err));
        }
    }
    let outcome = {
        let doc = doc_rc.borrow();
        let console = console
            .borrow()
            .entries
            .iter()
            .map(|e| format!("{}: {}", e.level, e.message))
            .collect();
        PageOutcome {
            title: doc.title(),
            body_text: doc.body_text(),
            console,
            script_errors,
            elements: doc.nodes.iter().filter(|n| matches!(n.kind, crate::NodeKind::Element { .. })).count(),
        }
    };
    Ok((runtime, (doc_rc, console), outcome))
}

/// Refuse a parsed page that would break resource bounds before any
/// script runs: arena size, DOM depth (recursive walks in lib.rs),
/// and per-element attribute count/name/value sizes (linear attr scans
/// in dom_mut are O(attrs) per lookup). All checks are iterative.
fn validate_parsed_page(doc: &Document) -> Result<(), String> {
    if doc.nodes.len() > dom_mut::MAX_NODES {
        return Err(format!(
            "page DOM exceeds {} node limit",
            dom_mut::MAX_NODES
        ));
    }
    for node in &doc.nodes {
        if let crate::NodeKind::Element { attrs, .. } = &node.kind {
            if attrs.len() > dom_mut::MAX_ATTRS_PER_ELEMENT {
                return Err("page element attribute count limit exceeded".into());
            }
            for (name, value) in attrs {
                if name.len() > dom_mut::MAX_ATTR_NAME_LEN
                    || value.len() > dom_mut::MAX_ATTR_VALUE_LEN
                {
                    return Err("page attribute size limit exceeded".into());
                }
            }
        }
    }
    // Iterative depth check with a visited bound (corrupt-arena safe).
    let mut stack: Vec<(usize, usize)> = vec![(doc.root, 0)];
    let mut visited = 0usize;
    while let Some((id, depth)) = stack.pop() {
        if depth > MAX_DOM_DEPTH {
            return Err(format!("page DOM exceeds {MAX_DOM_DEPTH} depth limit"));
        }
        visited += 1;
        if visited > doc.nodes.len() || id >= doc.nodes.len() {
            break;
        }
        for &child in &doc.nodes[id].children {
            stack.push((child, depth + 1));
        }
    }
    Ok(())
}

/// Document-order node ids, iteratively (no recursion on page trees).
fn iterative_document_order(doc: &Document) -> Vec<usize> {
    let mut out = Vec::new();
    let mut stack: Vec<usize> = vec![doc.root];
    let mut seen = vec![false; doc.nodes.len()];
    while let Some(id) = stack.pop() {
        if id >= doc.nodes.len() || seen[id] {
            continue;
        }
        seen[id] = true;
        out.push(id);
        for &child in doc.nodes[id].children.iter().rev() {
            stack.push(child);
        }
    }
    out
}

fn eval_on_runtime(
    runtime: &mut JsRuntime,
    source: &str,
) -> Result<String, String> {
    let global = runtime
        .execute_script("<hostnavik>", source.to_string())
        .map_err(|err| clean_js_error(&err))?;
    deno_core::scope!(scope, runtime);
    let local = v8::Local::new(scope, global);
    Ok(local.to_rust_string_lossy(scope))
}

/// One clean line for callers (CDP/MCP): the exception message, without
/// the multi-line stack `JsError`'s Display would include.
fn clean_js_error(err: &deno_core::error::JsError) -> String {
    let msg = err.exception_message.trim();
    let raw = if !msg.is_empty() {
        msg.to_string()
    } else {
        match (&err.name, &err.message) {
            (Some(name), Some(message)) => format!("{name}: {message}"),
            (None, Some(message)) => message.clone(),
            _ => "uncaught JavaScript error".to_string(),
        }
    };
    sanitize_error_text(&raw)
}

/// Page-controlled error text headed for host logs/UI: one line, no
/// control characters (log-injection), hard length cap.
fn sanitize_error_text(raw: &str) -> String {
    const MAX_ERROR_CHARS: usize = 512;
    let mut out: String = raw
        .chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .take(MAX_ERROR_CHARS)
        .collect();
    if raw.chars().count() > MAX_ERROR_CHARS {
        out.push_str("...[truncated]");
    }
    out.trim().to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn eval_returns_result_string() {
        let mut iso = V8Isolate::new();
        assert_eq!(iso.engine_name(), "deno_core-v8");
        assert_eq!(iso.eval("1 + 1").unwrap(), "2");
        assert_eq!(iso.eval("'a' + 'b'").unwrap(), "ab");
        assert_eq!(iso.eval("undefined").unwrap(), "undefined");
    }

    #[test]
    fn eval_state_persists_across_calls() {
        let mut iso = V8Isolate::new();
        assert_eq!(iso.eval("var hostnavik_x = 40").unwrap(), "undefined");
        assert_eq!(iso.eval("hostnavik_x + 2").unwrap(), "42");
    }

    #[test]
    fn eval_error_is_clean_single_message() {
        let mut iso = V8Isolate::new();
        let err = iso.eval("throw new Error('boom')").unwrap_err();
        assert!(err.contains("boom"), "err={err}");
        assert!(!err.contains('\n'), "err should be one line: {err:?}");
        let syntax = iso.eval("1 +").unwrap_err();
        assert!(syntax.contains("SyntaxError"), "syntax={syntax}");
        // Isolate stays usable after an exception.
        assert_eq!(iso.eval("2 + 2").unwrap(), "4");
    }

    #[test]
    fn run_page_dom_binding_mutates_real_dom() {
        let mut iso = V8Isolate::new();
        let html = "<html><head><title>Before</title></head><body>            <h1 id='h'>old</h1><ul id='rows'></ul><script>            let s=0; for(let i=0;i<200000;i++){s+=i%17;}            document.title='After '+s;            document.getElementById('h').textContent='sum='+s;            let h=''; for(let r=0;r<500;r++){h+='<li class=\"row\">row '+r+'</li>';}            document.getElementById('rows').innerHTML=h;            console.log('rows='+document.querySelectorAll('.row').length);            </script></body></html>";
        let out = iso.run_page(html).unwrap();
        assert_eq!(out.title, "After 1599970", "errors={:?}", out.script_errors);
        assert!(out.body_text.contains("sum=1599970"), "body={}", out.body_text);
        assert!(out.body_text.contains("row 499"), "body tail missing");
        assert_eq!(out.console, vec!["log: rows=500".to_string()]);
        assert!(out.script_errors.is_empty(), "{:?}", out.script_errors);
        // Host surface stays closed inside page JS.
        let out2 = iso.run_page(
            "<body><p id=x></p><script>document.getElementById('x').textContent=             [typeof Deno, typeof fetch, typeof process, typeof require].join(',');</script></body>",
        ).unwrap();
        assert!(out2.body_text.contains("undefined,undefined,undefined,undefined"), "{}", out2.body_text);
    }

    #[test]
    fn host_surface_closed_in_eval_and_page() {
        // Bare eval: no Deno/fetch/process/require/Bun host globals, and
        // no deno_core-internal __bootstrap/__infra (the __bootstrap
        // global carried the whole op table: __bootstrap.core.ops).
        let mut iso = V8Isolate::new();
        let kinds = iso
            .eval(
                "[typeof Deno, typeof fetch, typeof process, typeof require, \
                 typeof Bun, typeof XMLHttpRequest, typeof WebSocket, \
                 typeof Worker, typeof navigator, typeof location, \
                 typeof setTimeout, typeof importScripts, \
                 typeof localStorage, typeof WebAssembly, typeof SharedArrayBuffer, \
                 typeof __bootstrap, typeof __infra].join(',')",
            )
            .unwrap();
        assert_eq!(
            kinds,
            "undefined,undefined,undefined,undefined,undefined,undefined,\
             undefined,undefined,undefined,undefined,undefined,undefined,\
             undefined,undefined,undefined,undefined,undefined",
            "host surface leaked into bare eval"
        );
        // Direct op dispatch must be unreachable, not just unlisted:
        // both spellings of the op table throw instead of dispatching.
        assert_eq!(
            iso.eval(
                "(() => { try { return typeof __bootstrap.core.ops; } \
                 catch (e) { return e.name; } })()"
            )
            .unwrap(),
            "ReferenceError"
        );
        assert_eq!(
            iso.eval("Object.keys(globalThis).filter(k => k.startsWith('__')).join(',')")
                .unwrap(),
            ""
        );
        // Guard persists on the reused runtime (second eval, same isolate).
        assert_eq!(iso.eval("typeof __bootstrap").unwrap(), "undefined");
        // Page JS: same closed surface through the DOM binding, while the
        // allowlisted DOM/console surface (closure-captured ops) still
        // works after the guard deleted the globals.
        let out = iso
            .run_page(
                "<body><p id=x></p><script>\
                 document.getElementById('x').textContent = \
                 [typeof Deno, typeof fetch, typeof process, typeof require, \
                  typeof Bun, typeof XMLHttpRequest, typeof WebSocket, \
                  typeof Worker, typeof navigator, typeof location, \
                  typeof setTimeout, typeof importScripts, \
                  typeof localStorage, typeof WebAssembly, typeof SharedArrayBuffer, \
                  typeof __bootstrap, typeof __infra].join(',');\
                 console.log('dom-after-guard=' + document.querySelectorAll('p').length);\
                 try { __bootstrap.core.ops.op_dom_bootstrap(); \
                       document.title = 'OPS-LEAKED'; } \
                 catch (e) { document.title = 'ops-blocked:' + e.name; }\
                 </script></body>",
            )
            .unwrap();
        assert!(
            out.body_text.contains(
                "undefined,undefined,undefined,undefined,undefined,undefined,\
                 undefined,undefined,undefined,undefined,undefined,undefined,\
                 undefined,undefined,undefined,undefined,undefined"
            ),
            "host surface leaked into page JS: {}",
            out.body_text
        );
        assert_eq!(out.title, "ops-blocked:ReferenceError", "title={}", out.title);
        assert_eq!(out.console, vec!["log: dom-after-guard=1".to_string()]);
        assert!(out.script_errors.is_empty(), "{:?}", out.script_errors);
    }

    #[test]
    fn infinite_loop_times_out_and_isolate_recovers() {
        let mut iso =
            V8Isolate::with_limits(DEFAULT_HEAP_LIMIT_BYTES, 300);
        let start = std::time::Instant::now();
        let err = iso.eval("while (true) {}").unwrap_err();
        assert!(err.contains("script timeout"), "err={err}");
        assert!(
            start.elapsed() < Duration::from_secs(4),
            "watchdog too slow: {:?}",
            start.elapsed()
        );
        // Isolate usable again after termination.
        assert_eq!(iso.eval("6 * 7").unwrap(), "42");
        // Same for a hung page script.
        let err = iso
            .run_page("<body><script>while (true) {}</script></body>")
            .unwrap_err();
        assert!(err.contains("script timeout"), "err={err}");
        let out = iso
            .run_page("<body><p>alive</p></body>")
            .unwrap();
        assert!(out.body_text.contains("alive"));
    }

    #[test]
    fn input_and_page_caps_fail_closed() {
        let mut iso = V8Isolate::new();
        // Oversize eval source / HTML refused before the worker.
        let big_src = "1".repeat(MAX_EVAL_SOURCE_BYTES + 1);
        assert!(iso.eval(&big_src).unwrap_err().contains("byte limit"));
        let big_html = "x".repeat(MAX_HTML_BYTES + 1);
        assert!(iso.run_page(&big_html).unwrap_err().contains("byte limit"));
        // Deep nesting refused, not a stack-overflow abort.
        let deep = format!(
            "<body>{}x{}</body>",
            "<div>".repeat(MAX_DOM_DEPTH + 50),
            "</div>".repeat(MAX_DOM_DEPTH + 50)
        );
        let err = iso.run_page(&deep).unwrap_err();
        assert!(err.contains("depth limit"), "err={err}");
        // Node-count cap refused before scripts run.
        let many = format!("<body>{}</body>", "<br>".repeat(dom_mut::MAX_NODES));
        let err = iso.run_page(&many).unwrap_err();
        assert!(err.contains("node limit"), "err={err}");
        // Attribute-count cap refused.
        let attrs: String = (0..=dom_mut::MAX_ATTRS_PER_ELEMENT)
            .map(|i| format!(" data-a{i}='v'"))
            .collect();
        let err = iso
            .run_page(&format!("<body><p{attrs}>x</p></body>"))
            .unwrap_err();
        assert!(err.contains("attribute count"), "err={err}");
        // Too many inline scripts refused.
        let scripts = "<script>1</script>".repeat(MAX_PAGE_SCRIPTS + 1);
        let err = iso
            .run_page(&format!("<body>{scripts}</body>"))
            .unwrap_err();
        assert!(err.contains("script count/size"), "err={err}");
    }

    #[test]
    fn cumulative_dom_write_budget_bounds_arena() {
        // Per-write cap is 1,000,000 B; writing that 40 times (churn on the
        // same node) must hit the 32 MiB cumulative budget, proving the
        // Rust arena cannot grow without bound outside the V8 heap cap.
        let mut iso = V8Isolate::new();
        let out = iso
            .run_page(
                "<body><p id=x></p><script>\
                 const el = document.getElementById('x');\
                 const chunk = 'y'.repeat(1000000);\
                 let ok = 0, blocked = '';\
                 for (let i = 0; i < 40; i++) {\
                   try { el.textContent = chunk; ok++; }\
                   catch (e) { blocked = e.name; break; }\
                 }\
                 document.title = ok + ':' + blocked;\
                 </script></body>",
            )
            .unwrap();
        assert!(out.script_errors.is_empty(), "{:?}", out.script_errors);
        // 33 x 1,000,000 B fits the 32 MiB budget; the 34th is refused.
        assert_eq!(out.title, "33:RangeError", "title={}", out.title);
    }

    #[test]
    fn error_text_sanitized_and_selector_not_echoed() {
        let mut iso = V8Isolate::new();
        // Huge multi-line page error: one line, capped, no control chars.
        let err = iso
            .eval("throw new Error('a'.repeat(5000) + '\\nINJECTED')")
            .unwrap_err();
        assert!(!err.contains('\n'), "err={err:?}");
        assert!(err.len() < 600, "err len {}", err.len());
        assert!(!err.contains("INJECTED"));
        // Invalid selector error must not echo the page-supplied string.
        let out = iso
            .run_page(
                "<body><script>try { document.querySelector('#SECRETTOKEN123!'); }\
                 catch (e) { document.title = e.name + '|' + e.message; }</script></body>",
            )
            .unwrap();
        assert!(out.title.starts_with("SyntaxError|"), "title={}", out.title);
        assert!(!out.title.contains("SECRETTOKEN123"), "title={}", out.title);
    }

    /// Heap-cap path: allocation loop must error (terminated), not abort
    /// the process or OOM the machine. Ignored by default because it is
    /// the heavy/flaky one; run explicitly when verifying the feature
    /// build: `cargo test --features v8 -- --ignored heap_limit`.
    #[test]
    #[ignore = "heavy: run explicitly to verify heap-limit termination"]
    fn heap_limit_terminates_allocation_loop() {
        let mut iso = V8Isolate::with_heap_limit(16 * 1024 * 1024);
        let err = iso
            .eval("let s = ''; while (true) { s += 'Hello'; }")
            .unwrap_err();
        assert!(err.contains("terminated"), "err={err}");
    }
}
