//! V8 <-> DOM binding layer (Team2, 2026-12-14). Original HostNavik code.
//!
//! STATUS: wired in (manager integration, 2026-12-14): `lib.rs` exposes
//! `dom_mut` + `dom_js` (feature `v8`), the `js_v8` worker builds this
//! extension per page and runs [`BOOTSTRAP_JS`] before page scripts
//! (`V8Isolate::run_page`, CLI `run <file>`). Parity stays 6/42 and
//! P0 0/15: binding working is not a parity-row flip (see round REPORT).
//!
//! Design: `hostnavik-v8-2026-12-14/team2/dom-binding.md`. One page = one
//! worker thread = one deno_core isolate = one arena [`Document`]. JS only
//! ever holds thin wrappers carrying an integer node id inside a closure
//! `WeakMap`; every read/write crosses an allowlisted op into the Rust
//! arena synchronously (read-after-write, no diff/sync step). No fs / net /
//! env / process op is registered by this extension, and the bootstrap
//! deletes the `Deno` global so page JS cannot dispatch ops directly.
//!
//! ## `crate::dom_mut` interface (Team1, landed in parallel)
//!
//! This file calls Team1's pure functions with their actual signatures:
//! `text_content -> Option<String>`, `set_text_content -> DomResult<()>`,
//! `inner_html/outer_html -> Option<String>`, `set_inner_html -> DomResult<()>`,
//! `get_attribute -> Option<String>`, `set_attribute/remove_attribute`,
//! `create_element/create_text -> DomResult<usize>`, `append_child`,
//! `insert_before`, `remove_child`, `detach -> DomResult<bool>`,
//! `query_selector_from/query_selector_all_from`
//! (scoped), `get_element_by_id -> Option<usize>`, `get_title -> String`,
//! `set_title -> DomResult<bool>`, and
//! `DomError::{InvalidNode(usize), WrongKind(usize), InvalidTag(String),
//! InvalidAttrName(String), InvalidSelector(String), NodeCap,
//! TooLarge(&str), Cycle, NotChild}`. Their contract (never panic on bad
//! id/kind, caps inside `set_inner_html`, cycle rejection) matches what
//! this layer needs; this layer still validates id/kind/caps first, so a
//! forged id from page JS is rejected before `dom_mut` is even called.
//!
//! `outerHTML` (Team3, 2026-12-14): the getter calls
//! `dom_mut::outer_html` (landed in the same parallel round; an earlier
//! local tag+attrs+`inner_html` serializer was dropped in its favour so
//! there is exactly one fragment serializer). The setter parses the
//! fragment into a detached temp element
//! carrying the *parent's* tag (so `li`/`tr`/`td` context survives via
//! `set_inner_html`'s fragment wrapper), then moves the parsed roots in
//! before the element and detaches it; a parse/cap error therefore
//! leaves the original element untouched.
//!
////! ## Error shape
//!
//! Ops return `Result<T, deno_error::JsErrorBox>` with a DOM-ish error
//! class (`SyntaxError`, `InvalidStateError`, `HierarchyRequestError`,
//! `NotFoundError`, `NotSupportedError`, `TypeError`, `RangeError`,
//! `InvalidCharacterError`), so page JS sees spec-shaped errors. This
//! needs one Cargo.toml line from the manager (deno_core 0.414 does not
//! re-export `JsErrorBox`, and `Result<T, String>` does not compile as an
//! op return — both verified against the local registry source and a
//! scratch build):
//!
//! ```toml
//! deno_error = { version = "=0.7.1", optional = true }  # + "dep:deno_error" in feature v8
//! ```
//!
//! Bad id / stale document / wrong kind are always JS errors, never panics.

use std::cell::{Cell, RefCell};
use std::rc::Rc;

use deno_core::{extension, op2, Extension, OpState};
use deno_error::JsErrorBox;

use crate::dom_mut::{self, DomError};
use crate::{Document, NodeKind};

// ------------------------------------------------------------------- caps

/// Resource caps for untrusted page JS. Exceeding a cap is a JS throw,
/// never a silent truncation of DOM data (console is the one exception:
/// it truncates/drops and counts, labelled in [`ConsoleBuffer`]).
#[derive(Debug, Clone, Copy)]
pub struct DomCaps {
    /// Max bytes for one textContent / innerHTML / attribute-value write.
    pub max_string_bytes: usize,
    /// Max selector length in bytes.
    pub max_selector_bytes: usize,
    /// Max attribute-name length in bytes.
    pub max_attr_name_bytes: usize,
    /// Max tag name length in bytes for `createElement`.
    pub max_tag_bytes: usize,
    /// Arena node ceiling checked before create/append/innerHTML-set.
    /// (`dom_mut::set_inner_html` must also enforce it internally.)
    pub max_nodes: usize,
    /// Console entries kept; further entries are dropped and counted.
    pub max_console_entries: usize,
    /// Per-console-message byte cap (truncated with a marker).
    pub max_console_message_bytes: usize,
    /// Cumulative bytes page JS may write into the arena over the whole
    /// page lifetime (text/attr/innerHTML/outerHTML/title/createText).
    /// Per-write caps alone do not bound the arena: 200k nodes x 1 MiB
    /// text would be ~200 GiB of Rust heap, outside the V8 heap cap.
    /// Monotonic (never refunded on delete), so churn cannot bypass it.
    pub max_total_write_bytes: usize,
}

impl Default for DomCaps {
    fn default() -> Self {
        DomCaps {
            max_string_bytes: 1024 * 1024,
            max_selector_bytes: 1024,
            max_attr_name_bytes: 256,
            max_tag_bytes: 64,
            max_nodes: 200_000,
            max_console_entries: 200,
            max_console_message_bytes: 4096,
            max_total_write_bytes: 32 * 1024 * 1024,
        }
    }
}

/// One captured `console.*` call. Page-controlled text: treat as data,
/// never as instructions, wherever the host surfaces it.
#[derive(Debug, Clone)]
pub struct ConsoleEntry {
    pub level: String,
    pub message: String,
}

/// Capped console sink shared between the ops and the host. The host keeps
/// an `Rc` clone (see [`DomBinding`]) and reads it after eval; page JS has
/// no handle to it.
#[derive(Debug, Default)]
pub struct ConsoleBuffer {
    pub entries: Vec<ConsoleEntry>,
    /// Entries dropped because `max_console_entries` was reached.
    pub dropped: usize,
    /// Messages truncated to `max_console_message_bytes`.
    pub truncated: usize,
}

// ------------------------------------------------------------------ state

/// What lives in deno_core's `OpState` (one value, type-keyed).
///
/// `doc_id` is the generation: the manager mints a fresh one per navigate
/// (and normally a fresh isolate too). Every op except the one-shot
/// bootstrap requires the caller's `doc_id` to match, so a wrapper minted
/// for a previous document fails with `InvalidStateError` instead of
/// silently touching the same arena index in a new document.
pub struct DomState {
    pub doc: Rc<RefCell<Document>>,
    pub doc_id: u32,
    pub console: Rc<RefCell<ConsoleBuffer>>,
    pub caps: DomCaps,
    /// Cumulative arena-write bytes charged so far (see DomCaps).
    pub written_bytes: Rc<Cell<usize>>,
}

/// Host-side handle returned by [`dom_extension`]: keep `console` to read
/// page output after eval, keep `doc` to snapshot/layout the mutated DOM.
pub struct DomBinding {
    pub extension: Extension,
    pub doc: Rc<RefCell<Document>>,
    pub console: Rc<RefCell<ConsoleBuffer>>,
    pub doc_id: u32,
}

/// Build the extension for one document. Manager wiring (in `js_v8.rs`
/// worker, before any page script):
///
/// ```ignore
/// let binding = dom_js::dom_extension(doc_rc, doc_id, DomCaps::default());
/// let mut runtime = JsRuntime::new(RuntimeOptions {
///     extensions: vec![binding.extension],
///     module_loader: None, // default: dynamic import() rejects (no fs/net)
///     ..Default::default()
/// });
/// runtime.execute_script("<hostnavik-dom-bootstrap>", dom_js::BOOTSTRAP_JS)?;
/// ```
pub fn dom_extension(
    doc: Rc<RefCell<Document>>,
    doc_id: u32,
    caps: DomCaps,
) -> DomBinding {
    let console = Rc::new(RefCell::new(ConsoleBuffer::default()));
    let state = DomState {
        doc: Rc::clone(&doc),
        doc_id,
        console: Rc::clone(&console),
        caps,
        written_bytes: Rc::new(Cell::new(0)),
    };
    DomBinding {
        extension: hostnavik_dom::init(state),
        doc,
        console,
        doc_id,
    }
}

// ------------------------------------------------------------- validation

// NOTE: op signatures spell out Result<T, JsErrorBox> — the op2 macro
// parses the return type syntactically and rejects a type alias
// (verified by scratch build failure).

fn err(name: &'static str, message: impl std::fmt::Display) -> JsErrorBox {
    // Bare deno_core only materializes builtin error classes; a custom
    // class like "HierarchyRequestError" throws `undefined` into JS
    // (verified in scratch run). So DOM names ride in the message prefix
    // and the bootstrap rethrows an Error with that exact `name`.
    match name {
        "SyntaxError" | "RangeError" | "TypeError" => {
            JsErrorBox::new(name, message.to_string())
        }
        _ => JsErrorBox::generic(format!("{name}: {message}")),
    }
}

fn map_dom_error(e: DomError) -> JsErrorBox {
    match e {
        DomError::InvalidNode(_) => {
            err("InvalidStateError", "node id does not exist in this document")
        }
        DomError::WrongKind(_) => {
            err("NotSupportedError", "operation not supported on this node kind")
        }
        // Page-controlled strings are NOT echoed back in error messages:
        // an error may land in host logs, and the page must not choose
        // what the host logs (secret/path-shaped smuggling via errors).
        DomError::InvalidTag(_) => {
            err("InvalidCharacterError", "invalid tag name")
        }
        DomError::InvalidAttrName(_) => {
            err("InvalidCharacterError", "invalid attribute name")
        }
        DomError::InvalidSelector(_) => {
            err("SyntaxError", "invalid/unsupported selector")
        }
        DomError::NodeCap => err("RangeError", "document node limit exceeded"),
        DomError::TooLarge(what) => {
            err("RangeError", format!("{what} exceeds size cap"))
        }
        DomError::Cycle => {
            err("HierarchyRequestError", "operation would create a cycle")
        }
        DomError::NotChild => {
            err("NotFoundError", "node is not a child of the given parent")
        }
    }
}

/// Clone the shared handles out of `OpState` first, so no `OpState` borrow
/// is held while `dom_mut` runs (ops never call back into JS, so there is
/// no reentrancy path; this keeps it that way by construction).
struct Handles {
    doc: Rc<RefCell<Document>>,
    console: Rc<RefCell<ConsoleBuffer>>,
    caps: DomCaps,
    written_bytes: Rc<Cell<usize>>,
}

fn handles(state: &OpState, doc_id: u32) -> Result<Handles, JsErrorBox> {
    let st = state
        .try_borrow::<DomState>()
        .ok_or_else(|| err("InvalidStateError", "DOM binding not installed"))?;
    if st.doc_id != doc_id {
        return Err(err(
            "InvalidStateError",
            "stale document handle (page navigated); wrapper no longer valid",
        ));
    }
    Ok(Handles {
        doc: Rc::clone(&st.doc),
        console: Rc::clone(&st.console),
        caps: st.caps,
        written_bytes: Rc::clone(&st.written_bytes),
    })
}

fn borrow_doc(h: &Handles) -> Result<std::cell::Ref<'_, Document>, JsErrorBox> {
    h.doc
        .try_borrow()
        .map_err(|_| err("InvalidStateError", "document is busy"))
}

fn borrow_doc_mut(h: &Handles) -> Result<std::cell::RefMut<'_, Document>, JsErrorBox> {
    h.doc
        .try_borrow_mut()
        .map_err(|_| err("InvalidStateError", "document is busy"))
}

/// Bounds-check a JS-supplied id. This is the line that keeps a forged id
/// from ever reaching an indexing helper that would panic.
fn node_index(doc: &Document, id: u32) -> Result<usize, JsErrorBox> {
    let idx = usize::try_from(id)
        .map_err(|_| err("InvalidStateError", "node id out of range"))?;
    if idx >= doc.nodes.len() {
        return Err(err(
            "InvalidStateError",
            "node id does not exist in this document",
        ));
    }
    Ok(idx)
}

fn kind_of(doc: &Document, idx: usize) -> &'static str {
    match &doc.nodes[idx].kind {
        NodeKind::Document => "document",
        NodeKind::Doctype { .. } => "doctype",
        NodeKind::Element { .. } => "element",
        NodeKind::Text(_) => "text",
        NodeKind::Comment(_) => "comment",
    }
}

fn require_kind(doc: &Document, idx: usize, allowed: &[&str], what: &str) -> Result<(), JsErrorBox> {
    let kind = kind_of(doc, idx);
    if allowed.contains(&kind) {
        Ok(())
    } else {
        Err(err(
            "NotSupportedError",
            format!("{what} is not supported on a {kind} node"),
        ))
    }
}

fn check_len(value: &str, cap: usize, what: &str) -> Result<(), JsErrorBox> {
    if value.len() > cap {
        Err(err(
            "RangeError",
            format!("{what} exceeds {cap} byte limit"),
        ))
    } else {
        Ok(())
    }
}

/// Charge `bytes` against the cumulative arena-write budget. Charged
/// before the mutation runs and never refunded (a failed write still
/// consumed the attempt), so repeated write/delete churn is bounded.
fn charge_write(h: &Handles, bytes: usize) -> Result<(), JsErrorBox> {
    let total = h.written_bytes.get().saturating_add(bytes);
    if total > h.caps.max_total_write_bytes {
        return Err(err(
            "RangeError",
            "page DOM write budget exceeded",
        ));
    }
    h.written_bytes.set(total);
    Ok(())
}

fn check_node_budget(doc: &Document, caps: &DomCaps) -> Result<(), JsErrorBox> {
    if doc.nodes.len() >= caps.max_nodes {
        Err(err("RangeError", "document node limit exceeded"))
    } else {
        Ok(())
    }
}

fn to_u32_id(idx: usize) -> Result<u32, JsErrorBox> {
    u32::try_from(idx).map_err(|_| err("RangeError", "node id exceeds u32 range"))
}

/// `[document, documentElement, head, body]` arena ids, `-1` for absent.
/// Iterative scan over the arena (no recursive walk, no `all()` alloc
/// beyond the result). First match in arena order is document order for
/// html/head/body in a parsed document.
fn root_ids(doc: &Document) -> Vec<i64> {
    let mut html = -1i64;
    let mut head = -1i64;
    let mut body = -1i64;
    for (i, node) in doc.nodes.iter().enumerate() {
        if let NodeKind::Element { name, .. } = &node.kind {
            match &*name.local {
                "html" if html < 0 => html = i as i64,
                "head" if head < 0 => head = i as i64,
                "body" if body < 0 => body = i as i64,
                _ => {}
            }
        }
        if html >= 0 && head >= 0 && body >= 0 {
            break;
        }
    }
    vec![doc.root as i64, html, head, body]
}

// -------------------------------------------------------------------- ops
//
// Allowlist: these 25 ops are the ONLY ops this extension registers. All
// synchronous, none call back into JS, none touch fs/net/env/process.
// First arg of every op except `op_dom_bootstrap` is the generation
// (`doc_id`) the wrapper was minted under.

/// One-shot, called by the bootstrap before `Deno` is deleted.
/// Returns `[doc_id, document, documentElement, head, body]` (`-1` absent).
#[op2]
fn op_dom_bootstrap(state: &mut OpState) -> Result<Vec<i64>, JsErrorBox> {
    let st = state
        .try_borrow::<DomState>()
        .ok_or_else(|| err("InvalidStateError", "DOM binding not installed"))?;
    let doc_id = st.doc_id;
    let doc_rc = Rc::clone(&st.doc);
    let doc = doc_rc
        .try_borrow()
        .map_err(|_| err("InvalidStateError", "document is busy"))?;
    let mut out = vec![i64::from(doc_id)];
    out.extend(root_ids(&doc));
    Ok(out)
}

/// Current roots (head/body can be replaced by mutation, so the bootstrap
/// asks fresh on each `document.body` / `.head` / `.documentElement` get).
#[op2]
fn op_dom_roots(state: &mut OpState, doc_id: u32) -> Result<Vec<i64>, JsErrorBox> {
    let h = handles(state, doc_id)?;
    let doc = borrow_doc(&h)?;
    Ok(root_ids(&doc))
}

/// `[kind, tag]` for wrapper construction; tag is `""` for non-elements,
/// doctype name for doctype. Tag never changes, so JS caches it.
#[op2]
fn op_dom_node_info(state: &mut OpState, doc_id: u32, id: u32) -> Result<Vec<String>, JsErrorBox> {
    let h = handles(state, doc_id)?;
    let doc = borrow_doc(&h)?;
    let idx = node_index(&doc, id)?;
    let tag = match &doc.nodes[idx].kind {
        NodeKind::Element { name, .. } => name.local.to_string(),
        NodeKind::Doctype { name } => name.clone(),
        _ => String::new(),
    };
    Ok(vec![kind_of(&doc, idx).to_string(), tag])
}

#[op2]
fn op_dom_parent(state: &mut OpState, doc_id: u32, id: u32) -> Result<Option<u32>, JsErrorBox> {
    let h = handles(state, doc_id)?;
    let doc = borrow_doc(&h)?;
    let idx = node_index(&doc, id)?;
    match doc.nodes[idx].parent {
        Some(p) => Ok(Some(to_u32_id(p)?)),
        None => Ok(None),
    }
}

/// Element children only (spec `children`), snapshot ids in order.
#[op2]
fn op_dom_children(state: &mut OpState, doc_id: u32, id: u32) -> Result<Vec<u32>, JsErrorBox> {
    let h = handles(state, doc_id)?;
    let doc = borrow_doc(&h)?;
    let idx = node_index(&doc, id)?;
    require_kind(&doc, idx, &["element", "document"], "children")?;
    let mut out = Vec::new();
    for &child in &doc.nodes[idx].children {
        // Arena invariant: children are valid indices. Still checked, so a
        // corrupt arena yields an error, not a panic.
        if child < doc.nodes.len()
            && matches!(doc.nodes[child].kind, NodeKind::Element { .. })
        {
            out.push(to_u32_id(child)?);
        }
    }
    Ok(out)
}

#[op2(fast)]
fn op_dom_is_connected(state: &mut OpState, doc_id: u32, id: u32) -> Result<bool, JsErrorBox> {
    let h = handles(state, doc_id)?;
    let doc = borrow_doc(&h)?;
    let mut idx = node_index(&doc, id)?;
    // Iterative parent walk with a hard step bound (arena size), so a
    // corrupt parent cycle cannot hang the worker.
    for _ in 0..=doc.nodes.len() {
        if idx == doc.root {
            return Ok(true);
        }
        match doc.nodes[idx].parent {
            Some(p) if p < doc.nodes.len() => idx = p,
            _ => return Ok(false),
        }
    }
    Ok(false)
}

#[op2]
#[string]
fn op_dom_title_get(state: &mut OpState, doc_id: u32) -> Result<String, JsErrorBox> {
    let h = handles(state, doc_id)?;
    let doc = borrow_doc(&h)?;
    Ok(dom_mut::get_title(&doc))
}

#[op2(fast)]
fn op_dom_title_set(
    state: &mut OpState,
    doc_id: u32,
    #[string] value: &str,
) -> Result<(), JsErrorBox> {
    let h = handles(state, doc_id)?;
    check_len(value, h.caps.max_string_bytes, "title")?;
    charge_write(&h, value.len())?;
    let mut doc = borrow_doc_mut(&h)?;
    dom_mut::set_title(&mut doc, value).map(|_| ()).map_err(map_dom_error)
}

#[op2]
fn op_dom_get_element_by_id(
    state: &mut OpState,
    doc_id: u32,
    #[string] id_attr: &str,
) -> Result<Option<u32>, JsErrorBox> {
    let h = handles(state, doc_id)?;
    check_len(id_attr, 4096, "id")?;
    if id_attr.is_empty() {
        return Ok(None); // spec: empty id never matches
    }
    let doc = borrow_doc(&h)?;
    match dom_mut::get_element_by_id(&doc, id_attr) {
        Some(idx) if idx < doc.nodes.len() => Ok(Some(to_u32_id(idx)?)),
        _ => Ok(None),
    }
}

/// `all=false` returns at most one id (querySelector), `all=true` every
/// match in document order. Root may be the document or an element
/// (scoped query); selector semantics live in `dom_mut`.
#[op2]
fn op_dom_query(
    state: &mut OpState,
    doc_id: u32,
    root_id: u32,
    #[string] selector: &str,
    all: bool,
) -> Result<Vec<u32>, JsErrorBox> {
    let h = handles(state, doc_id)?;
    check_len(selector, h.caps.max_selector_bytes, "selector")?;
    let doc = borrow_doc(&h)?;
    let root = node_index(&doc, root_id)?;
    require_kind(&doc, root, &["element", "document"], "querySelector")?;
    let found = if all {
        dom_mut::query_selector_all_from(&doc, root, selector).map_err(map_dom_error)?
    } else {
        match dom_mut::query_selector_from(&doc, root, selector).map_err(map_dom_error)? {
            Some(idx) => vec![idx],
            None => Vec::new(),
        }
    };
    let mut out = Vec::with_capacity(found.len());
    for idx in found {
        if idx < doc.nodes.len() {
            out.push(to_u32_id(idx)?);
        }
    }
    Ok(out)
}

#[op2(fast)]
fn op_dom_create_element(
    state: &mut OpState,
    doc_id: u32,
    #[string] tag: &str,
) -> Result<u32, JsErrorBox> {
    let h = handles(state, doc_id)?;
    check_len(tag, h.caps.max_tag_bytes, "tag name")?;
    if tag.is_empty() {
        return Err(err("InvalidCharacterError", "tag name must not be empty"));
    }
    charge_write(&h, tag.len())?;
    let mut doc = borrow_doc_mut(&h)?;
    check_node_budget(&doc, &h.caps)?;
    let idx = dom_mut::create_element(&mut doc, tag).map_err(map_dom_error)?;
    if idx >= doc.nodes.len() {
        return Err(err("InvalidStateError", "create_element returned a bad id"));
    }
    to_u32_id(idx)
}

#[op2(fast)]
fn op_dom_create_text(
    state: &mut OpState,
    doc_id: u32,
    #[string] text: &str,
) -> Result<u32, JsErrorBox> {
    let h = handles(state, doc_id)?;
    check_len(text, h.caps.max_string_bytes, "text node data")?;
    charge_write(&h, text.len())?;
    let mut doc = borrow_doc_mut(&h)?;
    check_node_budget(&doc, &h.caps)?;
    let idx = dom_mut::create_text(&mut doc, text).map_err(map_dom_error)?;
    if idx >= doc.nodes.len() {
        return Err(err("InvalidStateError", "create_text returned a bad id"));
    }
    to_u32_id(idx)
}

#[op2]
#[string]
fn op_dom_text_get(state: &mut OpState, doc_id: u32, id: u32) -> Result<String, JsErrorBox> {
    let h = handles(state, doc_id)?;
    let doc = borrow_doc(&h)?;
    let idx = node_index(&doc, id)?;
    // Document textContent is `null` in JS (handled in bootstrap, no op
    // call); doctype has no textContent surface in v1.
    require_kind(&doc, idx, &["element", "text", "comment"], "textContent")?;
    dom_mut::text_content(&doc, idx)
        .ok_or_else(|| err("NotSupportedError", "textContent not available on this node"))
}

#[op2(fast)]
fn op_dom_text_set(
    state: &mut OpState,
    doc_id: u32,
    id: u32,
    #[string] value: &str,
) -> Result<(), JsErrorBox> {
    let h = handles(state, doc_id)?;
    check_len(value, h.caps.max_string_bytes, "textContent")?;
    charge_write(&h, value.len())?;
    let mut doc = borrow_doc_mut(&h)?;
    let idx = node_index(&doc, id)?;
    require_kind(&doc, idx, &["element", "text", "comment"], "textContent")?;
    dom_mut::set_text_content(&mut doc, idx, value).map_err(map_dom_error)
}

#[op2]
#[string]
fn op_dom_inner_html_get(state: &mut OpState, doc_id: u32, id: u32) -> Result<String, JsErrorBox> {
    let h = handles(state, doc_id)?;
    let doc = borrow_doc(&h)?;
    let idx = node_index(&doc, id)?;
    require_kind(&doc, idx, &["element"], "innerHTML")?;
    dom_mut::inner_html(&doc, idx)
        .ok_or_else(|| err("NotSupportedError", "innerHTML not available on this node"))
}

#[op2(fast)]
fn op_dom_inner_html_set(
    state: &mut OpState,
    doc_id: u32,
    id: u32,
    #[string] value: &str,
) -> Result<(), JsErrorBox> {
    let h = handles(state, doc_id)?;
    check_len(value, h.caps.max_string_bytes, "innerHTML")?;
    charge_write(&h, value.len())?;
    let mut doc = borrow_doc_mut(&h)?;
    let idx = node_index(&doc, id)?;
    require_kind(&doc, idx, &["element"], "innerHTML")?;
    check_node_budget(&doc, &h.caps)?;
    // One crossing for the whole fragment; scripts inside never execute
    // (no auto-execution exists), handler attributes stay inert data.
    dom_mut::set_inner_html(&mut doc, idx, value).map_err(map_dom_error)
}

// ------------------------------------------------------------- outerHTML

#[op2]
#[string]
fn op_dom_outer_html_get(state: &mut OpState, doc_id: u32, id: u32) -> Result<String, JsErrorBox> {
    let h = handles(state, doc_id)?;
    let doc = borrow_doc(&h)?;
    let idx = node_index(&doc, id)?;
    require_kind(&doc, idx, &["element"], "outerHTML")?;
    dom_mut::outer_html(&doc, idx)
        .ok_or_else(|| err("NotSupportedError", "outerHTML not available on this node"))
}

/// `el.outerHTML = html`: replace the element with the parsed fragment.
/// Spec: throws `NoModificationAllowedError` when the element has no
/// parent or its parent is the document (i.e. `documentElement`).
/// Safety/atomicity: the fragment is parsed into a detached temp element
/// with the parent's tag first (context-correct for `li`/`tr`/`td`/...,
/// caps inside `set_inner_html`); only after that succeeds are the new
/// roots moved in before `idx` and `idx` detached, so a bad/oversized
/// fragment leaves the document untouched (the temp stays detached in
/// the append-only arena). Scripts in the fragment stay inert, exactly
/// like the `innerHTML` setter. Known edge: a void/text-only parent
/// (`img`, `title`, `script`, ...) can only hold an element child via
/// artificial `appendChild`; `set_inner_html` then rejects or text-parses
/// the fragment, before any mutation of the real tree.
#[op2(fast)]
fn op_dom_outer_html_set(
    state: &mut OpState,
    doc_id: u32,
    id: u32,
    #[string] value: &str,
) -> Result<(), JsErrorBox> {
    let h = handles(state, doc_id)?;
    check_len(value, h.caps.max_string_bytes, "outerHTML")?;
    charge_write(&h, value.len())?;
    let mut doc = borrow_doc_mut(&h)?;
    let idx = node_index(&doc, id)?;
    require_kind(&doc, idx, &["element"], "outerHTML")?;
    let parent = match doc.nodes[idx].parent {
        Some(p) if p < doc.nodes.len() => p,
        _ => {
            return Err(err(
                "NoModificationAllowedError",
                "outerHTML setter: element has no parent",
            ))
        }
    };
    let parent_tag = match &doc.nodes[parent].kind {
        NodeKind::Element { name, .. } => name.local.to_string(),
        NodeKind::Document => {
            return Err(err(
                "NoModificationAllowedError",
                "outerHTML setter: parent is the document",
            ))
        }
        _ => {
            return Err(err(
                "NoModificationAllowedError",
                "outerHTML setter: parent is not an element",
            ))
        }
    };
    check_node_budget(&doc, &h.caps)?;
    // Parse into a detached temp with the parent's tag for fragment
    // context. On error nothing in the real tree has changed.
    let temp = dom_mut::create_element(&mut doc, &parent_tag).map_err(map_dom_error)?;
    if temp >= doc.nodes.len() {
        return Err(err("InvalidStateError", "create_element returned a bad id"));
    }
    dom_mut::set_inner_html(&mut doc, temp, value).map_err(map_dom_error)?;
    // Snapshot + pre-validate the parsed roots before moving any of them,
    // so the move loop cannot half-apply on a kind surprise.
    let roots: Vec<usize> = doc.nodes[temp].children.clone();
    for &root in &roots {
        if root >= doc.nodes.len()
            || matches!(
                doc.nodes[root].kind,
                NodeKind::Document | NodeKind::Doctype { .. }
            )
        {
            return Err(err(
                "InvalidStateError",
                "outerHTML fragment produced an uninsertable node",
            ));
        }
    }
    for root in roots {
        dom_mut::insert_before(&mut doc, parent, root, Some(idx)).map_err(map_dom_error)?;
    }
    dom_mut::detach(&mut doc, idx).map(|_| ()).map_err(map_dom_error)
}

#[op2]
#[string]
fn op_dom_attr_get(
    state: &mut OpState,
    doc_id: u32,
    id: u32,
    #[string] name: &str,
) -> Result<Option<String>, JsErrorBox> {
    let h = handles(state, doc_id)?;
    check_len(name, h.caps.max_attr_name_bytes, "attribute name")?;
    let doc = borrow_doc(&h)?;
    let idx = node_index(&doc, id)?;
    require_kind(&doc, idx, &["element"], "getAttribute")?;
    Ok(dom_mut::get_attribute(&doc, idx, name))
}

#[op2(fast)]
fn op_dom_attr_set(
    state: &mut OpState,
    doc_id: u32,
    id: u32,
    #[string] name: &str,
    #[string] value: &str,
) -> Result<(), JsErrorBox> {
    let h = handles(state, doc_id)?;
    check_len(name, h.caps.max_attr_name_bytes, "attribute name")?;
    check_len(value, h.caps.max_string_bytes, "attribute value")?;
    if name.is_empty() {
        return Err(err("InvalidCharacterError", "attribute name must not be empty"));
    }
    charge_write(&h, name.len().saturating_add(value.len()))?;
    let mut doc = borrow_doc_mut(&h)?;
    let idx = node_index(&doc, id)?;
    require_kind(&doc, idx, &["element"], "setAttribute")?;
    dom_mut::set_attribute(&mut doc, idx, name, value).map_err(map_dom_error)
}

#[op2(fast)]
fn op_dom_attr_remove(
    state: &mut OpState,
    doc_id: u32,
    id: u32,
    #[string] name: &str,
) -> Result<bool, JsErrorBox> {
    let h = handles(state, doc_id)?;
    check_len(name, h.caps.max_attr_name_bytes, "attribute name")?;
    let mut doc = borrow_doc_mut(&h)?;
    let idx = node_index(&doc, id)?;
    require_kind(&doc, idx, &["element"], "removeAttribute")?;
    dom_mut::remove_attribute(&mut doc, idx, name).map_err(map_dom_error)
}

#[op2(fast)]
fn op_dom_append_child(
    state: &mut OpState,
    doc_id: u32,
    parent_id: u32,
    child_id: u32,
) -> Result<(), JsErrorBox> {
    let h = handles(state, doc_id)?;
    let mut doc = borrow_doc_mut(&h)?;
    let parent = node_index(&doc, parent_id)?;
    let child = node_index(&doc, child_id)?;
    require_kind(&doc, parent, &["element", "document"], "appendChild")?;
    require_kind(&doc, child, &["element", "text", "comment"], "appendChild")?;
    if parent == child {
        return Err(err(
            "HierarchyRequestError",
            "a node cannot be appended to itself",
        ));
    }
    // Cycle check here too (dom_mut must also reject): child must not be
    // an ancestor of parent. Iterative, step-bounded.
    let mut cursor = Some(parent);
    for _ in 0..=doc.nodes.len() {
        match cursor {
            Some(c) if c == child => {
                return Err(err(
                    "HierarchyRequestError",
                    "appendChild would create a cycle",
                ));
            }
            Some(c) if c < doc.nodes.len() => cursor = doc.nodes[c].parent,
            _ => break,
        }
    }
    dom_mut::append_child(&mut doc, parent, child).map_err(map_dom_error)
}

/// Detach only: the node stays in the arena (index never reused), so an
/// existing JS wrapper keeps working on the detached subtree, matching
/// browser semantics. Removing the document node is an error.
#[op2(fast)]
fn op_dom_remove(state: &mut OpState, doc_id: u32, id: u32) -> Result<(), JsErrorBox> {
    let h = handles(state, doc_id)?;
    let mut doc = borrow_doc_mut(&h)?;
    let idx = node_index(&doc, id)?;
    require_kind(
        &doc,
        idx,
        &["element", "text", "comment", "doctype"],
        "remove",
    )?;
    if doc.nodes[idx].parent.is_none() {
        return Ok(()); // spec: remove() on a detached node is a no-op
    }
    dom_mut::detach(&mut doc, idx).map(|_| ()).map_err(map_dom_error)
}

/// `parent.removeChild(child)`: unlike `remove()`, a non-child is a
/// `NotFoundError` (spec), never a silent no-op. The child stays in the
/// arena detached, so its JS wrapper keeps working. Parent may be the
/// document (e.g. removing the doctype) or an element.
#[op2(fast)]
fn op_dom_remove_child(
    state: &mut OpState,
    doc_id: u32,
    parent_id: u32,
    child_id: u32,
) -> Result<(), JsErrorBox> {
    let h = handles(state, doc_id)?;
    let mut doc = borrow_doc_mut(&h)?;
    let parent = node_index(&doc, parent_id)?;
    let child = node_index(&doc, child_id)?;
    require_kind(&doc, parent, &["element", "document"], "removeChild")?;
    require_kind(
        &doc,
        child,
        &["element", "text", "comment", "doctype"],
        "removeChild",
    )?;
    if doc.nodes[child].parent != Some(parent) {
        return Err(err(
            "NotFoundError",
            "node is not a child of the given parent",
        ));
    }
    dom_mut::remove_child(&mut doc, parent, child).map_err(map_dom_error)
}

/// Capped console sink. Never writes to stdout, never throws back into
/// page JS for size reasons (truncate/drop + count instead).
#[op2(fast)]
fn op_dom_console(
    state: &mut OpState,
    doc_id: u32,
    #[string] level: &str,
    #[string] message: &str,
) -> Result<(), JsErrorBox> {
    let h = handles(state, doc_id)?;
    let level = match level {
        "log" | "info" | "warn" | "error" | "debug" => level,
        _ => "log",
    };
    let mut buf = h
        .console
        .try_borrow_mut()
        .map_err(|_| err("InvalidStateError", "console buffer is busy"))?;
    if buf.entries.len() >= h.caps.max_console_entries {
        buf.dropped += 1;
        return Ok(());
    }
    let mut message = message.to_string();
    if message.len() > h.caps.max_console_message_bytes {
        let mut cut = h.caps.max_console_message_bytes;
        while cut > 0 && !message.is_char_boundary(cut) {
            cut -= 1;
        }
        message.truncate(cut);
        message.push_str("...[truncated]");
        buf.truncated += 1;
    }
    buf.entries.push(ConsoleEntry {
        level: level.to_string(),
        message,
    });
    Ok(())
}

// -------------------------------------------------------------- extension

/// deno_core builtin ops that page JS must never reach even if the
/// `Deno` global deletion is somehow bypassed. Disabling is by name via
/// extension middleware (pattern verified against deno_core 0.414's
/// `examples/disable_ops.rs`). Core-internal ops the runtime itself needs
/// at startup are deliberately NOT in this list; the primary barrier is
/// bootstrap deleting `globalThis.Deno`, this is defense in depth.
/// Integration must confirm the runtime still boots with this list
/// (scratch-tested by Team2; see team2/NOTES.md).
pub(crate) const DISABLED_BUILTIN_OPS: &[&str] = &[
    "op_print",
    "op_panic",
    "op_resources",
    "op_close",
    "op_try_close",
    "op_cancel_read",
    "op_read",
    "op_read_all",
    "op_write",
    "op_write_all",
    "op_read_sync",
    "op_write_sync",
    "op_pipe",
    "op_shutdown",
    "op_import_sync",
    "op_import_sync_with_source",
];

extension!(
    hostnavik_dom,
    ops = [
        op_dom_bootstrap,
        op_dom_roots,
        op_dom_node_info,
        op_dom_parent,
        op_dom_children,
        op_dom_is_connected,
        op_dom_title_get,
        op_dom_title_set,
        op_dom_get_element_by_id,
        op_dom_query,
        op_dom_create_element,
        op_dom_create_text,
        op_dom_text_get,
        op_dom_text_set,
        op_dom_inner_html_get,
        op_dom_inner_html_set,
        op_dom_outer_html_get,
        op_dom_outer_html_set,
        op_dom_attr_get,
        op_dom_attr_set,
        op_dom_attr_remove,
        op_dom_append_child,
        op_dom_remove,
        op_dom_remove_child,
        op_dom_console,
    ],
    options = { state: DomState },
    middleware = |op| {
        if DISABLED_BUILTIN_OPS.contains(&op.name) {
            op.disable()
        } else {
            op
        }
    },
    state = |op_state: &mut OpState, options| {
        op_state.put(options.state);
    },
    docs = "HostNavik DOM binding: allowlisted DOM + console ops only. No fs/net/env/process ops."
);

// -------------------------------------------------------------- bootstrap

/// JS bootstrap, executed once per isolate before any page script.
/// Defines `window`/`self`/`document`/`console`/`Element`/`Node`/
/// `Document`, captures the ops in a closure, then deletes `globalThis.Deno`
/// so page JS cannot dispatch ops directly. ASCII only (deno_core
/// extension-source rule, kept here too so it can move into `js = [...]`
/// later without change).
///
/// Deliberate v1 deviations (labelled, not faked): `querySelectorAll` /
/// `children` return plain Array snapshots, not live NodeList/
/// HTMLCollection; `document.readyState` is the constant `"complete"`
/// (scripts run after parse); no events/timers/fetch/location/navigator/
/// classList/dataset/style — those are `undefined`, never fake values.
pub const BOOTSTRAP_JS: &str = r##"
(() => {
  "use strict";
  const ops = Deno.core.ops;
  const boot = ops.op_dom_bootstrap();
  const docId = boot[0];
  delete globalThis.Deno;
  // Wasm linear memory and SharedArrayBuffer allocate OUTSIDE the V8
  // heap cap (probed: 1 GiB wasm memory under a 64 MiB heap limit).
  // Until external-memory accounting exists, both stay deleted
  // (labelled deviation: wasm pages do not run yet). Plain
  // ArrayBuffer has the same external-memory property and cannot be
  // deleted; that residual is documented, not hidden.
  delete globalThis.WebAssembly;
  delete globalThis.SharedArrayBuffer;

  const handles = new WeakMap(); // wrapper -> node id (never a visible prop)
  const cache = new Map();       // node id -> WeakRef<wrapper> (identity ===)
  const registry = (typeof FinalizationRegistry === "function")
    ? new FinalizationRegistry((id) => {
        const ref = cache.get(id);
        if (ref && !ref.deref()) cache.delete(id);
      })
    : null;

  // Builtin-class op errors (SyntaxError etc.) pass through; DOM error
  // names arrive as a "Name: message" prefix on a generic Error and are
  // rethrown with the exact DOM name.
  function call(fn, ...args) {
    try {
      return fn(docId, ...args);
    } catch (e) {
      const msg = String((e && e.message) || e);
      const m = /^([A-Za-z]+Error): ([\s\S]*)$/.exec(msg);
      if (m && (!e || e.name === "Error")) {
        const out = new Error(m[2]);
        out.name = m[1];
        throw out;
      }
      throw e;
    }
  }

  function handleOf(self, what) {
    const id = handles.get(self);
    if (id === undefined) {
      const e = new Error(what + " called on a non-DOM object");
      e.name = "TypeError";
      throw e;
    }
    return id;
  }

  let documentWrapper = null;

  function wrap(id) {
    if (id === null || id === undefined || id < 0) return null;
    const hit = cache.get(id);
    if (hit) {
      const existing = hit.deref();
      if (existing) return existing;
      cache.delete(id);
    }
    const info = call(ops.op_dom_node_info, id);
    const kind = info[0];
    const tag = info[1];
    let obj;
    if (kind === "document") obj = Object.create(Document.prototype);
    else if (kind === "element") obj = Object.create(Element.prototype);
    else obj = Object.create(Node.prototype);
    Object.defineProperty(obj, "__hn_kind", { value: kind });
    Object.defineProperty(obj, "__hn_tag", { value: tag });
    handles.set(obj, id);
    if (typeof WeakRef === "function") {
      cache.set(id, new WeakRef(obj));
      if (registry) registry.register(obj, id);
    }
    return obj;
  }

  function wrapAll(ids) {
    const out = new Array(ids.length);
    for (let i = 0; i < ids.length; i++) out[i] = wrap(ids[i]);
    return out;
  }

  class Node {
    get nodeType() {
      switch (this.__hn_kind) {
        case "element": return 1;
        case "text": return 3;
        case "comment": return 8;
        case "document": return 9;
        case "doctype": return 10;
        default: return 0;
      }
    }
    get nodeName() {
      switch (this.__hn_kind) {
        case "element": return this.__hn_tag.toUpperCase();
        case "text": return "#text";
        case "comment": return "#comment";
        case "document": return "#document";
        case "doctype": return this.__hn_tag;
        default: return "#node";
      }
    }
    get ownerDocument() {
      return this.__hn_kind === "document" ? null : documentWrapper;
    }
    get parentNode() {
      const p = call(ops.op_dom_parent, handleOf(this, "parentNode"));
      return wrap(p);
    }
    get parentElement() {
      const p = this.parentNode;
      return (p && p.__hn_kind === "element") ? p : null;
    }
    get isConnected() {
      return call(ops.op_dom_is_connected, handleOf(this, "isConnected"));
    }
    contains(other) {
      if (!other || !handles.has(other)) return false;
      let cur = other;
      for (let steps = 0; cur && steps < 100000; steps++) {
        if (cur === this) return true;
        cur = cur.parentNode;
      }
      return false;
    }
    get textContent() {
      if (this.__hn_kind === "document") return null;
      return call(ops.op_dom_text_get, handleOf(this, "textContent"));
    }
    set textContent(value) {
      if (this.__hn_kind === "document") return; // spec: no-op
      const text = (value === null || value === undefined) ? "" : String(value);
      call(ops.op_dom_text_set, handleOf(this, "textContent"), text);
    }
    get nodeValue() {
      if (this.__hn_kind === "text" || this.__hn_kind === "comment") {
        return this.textContent;
      }
      return null;
    }
    set nodeValue(value) {
      if (this.__hn_kind === "text" || this.__hn_kind === "comment") {
        this.textContent = value;
      }
    }
    appendChild(child) {
      const parentId = handleOf(this, "appendChild");
      const childId = handleOf(child, "appendChild argument");
      call(ops.op_dom_append_child, parentId, childId);
      return child;
    }
    remove() {
      call(ops.op_dom_remove, handleOf(this, "remove"));
    }
    removeChild(child) {
      const parentId = handleOf(this, "removeChild");
      const childId = handleOf(child, "removeChild argument");
      call(ops.op_dom_remove_child, parentId, childId);
      return child;
    }
  }

  class Element extends Node {
    get tagName() { return this.__hn_tag.toUpperCase(); }
    get localName() { return this.__hn_tag; }
    get id() { return this.getAttribute("id") || ""; }
    set id(value) { this.setAttribute("id", String(value)); }
    get className() { return this.getAttribute("class") || ""; }
    set className(value) { this.setAttribute("class", String(value)); }
    getAttribute(name) {
      return call(ops.op_dom_attr_get, handleOf(this, "getAttribute"),
        String(name).toLowerCase());
    }
    setAttribute(name, value) {
      call(ops.op_dom_attr_set, handleOf(this, "setAttribute"),
        String(name).toLowerCase(), String(value));
    }
    hasAttribute(name) {
      return this.getAttribute(name) !== null;
    }
    removeAttribute(name) {
      call(ops.op_dom_attr_remove, handleOf(this, "removeAttribute"),
        String(name).toLowerCase());
    }
    get innerHTML() {
      return call(ops.op_dom_inner_html_get, handleOf(this, "innerHTML"));
    }
    set innerHTML(value) {
      const html = (value === null || value === undefined) ? "" : String(value);
      call(ops.op_dom_inner_html_set, handleOf(this, "innerHTML"), html);
    }
    get outerHTML() {
      return call(ops.op_dom_outer_html_get, handleOf(this, "outerHTML"));
    }
    set outerHTML(value) {
      const html = (value === null || value === undefined) ? "" : String(value);
      call(ops.op_dom_outer_html_set, handleOf(this, "outerHTML"), html);
    }
    get children() {
      // Plain Array snapshot (labelled deviation, not live HTMLCollection).
      return wrapAll(call(ops.op_dom_children, handleOf(this, "children")));
    }
    get childElementCount() { return this.children.length; }
    querySelector(selector) {
      const ids = call(ops.op_dom_query, handleOf(this, "querySelector"),
        String(selector), false);
      return ids.length ? wrap(ids[0]) : null;
    }
    querySelectorAll(selector) {
      // Plain Array snapshot (labelled deviation, not live NodeList).
      return wrapAll(call(ops.op_dom_query, handleOf(this, "querySelectorAll"),
        String(selector), true));
    }
  }

  class Document extends Node {
    get title() { return call(ops.op_dom_title_get); }
    set title(value) { call(ops.op_dom_title_set, String(value)); }
    get readyState() { return "complete"; }
    get documentElement() { return wrap(call(ops.op_dom_roots)[1]); }
    get head() { return wrap(call(ops.op_dom_roots)[2]); }
    get body() { return wrap(call(ops.op_dom_roots)[3]); }
    getElementById(id) {
      return wrap(call(ops.op_dom_get_element_by_id, String(id)));
    }
    querySelector(selector) {
      const ids = call(ops.op_dom_query, handleOf(this, "querySelector"),
        String(selector), false);
      return ids.length ? wrap(ids[0]) : null;
    }
    querySelectorAll(selector) {
      return wrapAll(call(ops.op_dom_query, handleOf(this, "querySelectorAll"),
        String(selector), true));
    }
    createElement(tag) {
      const id = call(ops.op_dom_create_element, String(tag).toLowerCase());
      return wrap(id);
    }
    createTextNode(text) {
      const id = call(ops.op_dom_create_text, String(text));
      return wrap(id);
    }
  }

  function formatArg(value) {
    if (typeof value === "string") return value;
    if (value instanceof Error) return value.name + ": " + value.message;
    if (value && handles.has(value)) {
      return "<" + String(value.nodeName).toLowerCase() + ">";
    }
    try {
      const s = JSON.stringify(value);
      return s === undefined ? String(value) : s;
    } catch (_e) {
      return String(value);
    }
  }
  function makeConsole(level) {
    return function (...args) {
      try {
        // Truncate JS-side so a huge message never crosses into Rust
        // just to be truncated there (op cap is the second line).
        call(ops.op_dom_console, level,
          args.map(formatArg).join(" ").slice(0, 8192));
      } catch (_e) { /* console must never break page script */ }
    };
  }

  documentWrapper = wrap(boot[1]);
  globalThis.document = documentWrapper;
  globalThis.window = globalThis;
  globalThis.self = globalThis;
  globalThis.Node = Node;
  globalThis.Element = Element;
  globalThis.Document = Document;
  globalThis.console = {
    log: makeConsole("log"),
    info: makeConsole("info"),
    warn: makeConsole("warn"),
    error: makeConsole("error"),
    debug: makeConsole("debug"),
  };
})();
"##;
