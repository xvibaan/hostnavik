//! HostNavik stack spike (original code, MIT; credits in CREDITS.md,
//! third-party notices in NOTICES.md).
//!
//! Real: html5ever parsing into our own index-arena DOM, Taffy layout,
//! tiny-skia painting to PNG, parallel page workers, CDP-like JSON-RPC and
//! MCP tool surface over that DOM.
//! JavaScript: stub by default (labelled, never faked). With
//! `--features v8`, `js_v8::V8Isolate` runs a real deno_core (V8) isolate
//! on a dedicated worker thread; see `js` module and README.

use std::borrow::Cow;
use std::cell::RefCell;
use std::collections::HashMap;

use html5ever::interface::tree_builder::{ElementFlags, NodeOrText, QuirksMode, TreeSink};
use html5ever::tendril::{StrTendril, TendrilSink};
use html5ever::{parse_document, Attribute, LocalName, Namespace, QualName};
use serde_json::{json, Value};

/// Real deno_core/V8 isolate; only compiled with `--features v8`.
#[cfg(feature = "v8")]
pub mod js_v8;

/// Pure-Rust DOM mutation/query core over the arena (DOM binding round).
pub mod dom_mut;

/// V8 <-> DOM binding: allowlisted ops + JS bootstrap (feature `v8`).
#[cfg(feature = "v8")]
pub mod dom_js;

/// HTTP fetch mode (std-only, SSRF-guarded; see module docs).
pub mod fetch;

// ---------------------------------------------------------------- own DOM

#[derive(Debug, Clone)]
pub enum NodeKind {
    Document,
    Doctype { name: String },
    Element { name: QualName, attrs: Vec<(String, String)>, template_contents: Option<usize> },
    Text(String),
    Comment(String),
}

#[derive(Debug, Clone)]
pub struct Node {
    pub kind: NodeKind,
    pub parent: Option<usize>,
    pub children: Vec<usize>,
}

#[derive(Debug, Clone)]
pub struct Document {
    pub nodes: Vec<Node>,
    pub root: usize,
    pub quirks: String,
}

impl Document {
    pub fn tag(&self, id: usize) -> Option<&str> {
        match &self.nodes[id].kind {
            NodeKind::Element { name, .. } => Some(&name.local),
            _ => None,
        }
    }
    pub fn attr(&self, id: usize, key: &str) -> Option<&str> {
        match &self.nodes[id].kind {
            NodeKind::Element { attrs, .. } => {
                attrs.iter().find(|(k, _)| k == key).map(|(_, v)| v.as_str())
            }
            _ => None,
        }
    }
    fn walk(&self, id: usize, out: &mut Vec<usize>) {
        out.push(id);
        for &c in &self.nodes[id].children {
            self.walk(c, out);
        }
    }
    pub fn all(&self) -> Vec<usize> {
        let mut v = Vec::new();
        self.walk(self.root, &mut v);
        v
    }
    pub fn find_tag(&self, tag: &str) -> Option<usize> {
        self.all().into_iter().find(|&id| self.tag(id) == Some(tag))
    }
    pub fn text_of(&self, id: usize) -> String {
        let mut parts = Vec::new();
        let mut ids = Vec::new();
        self.walk(id, &mut ids);
        for i in ids {
            if let NodeKind::Text(t) = &self.nodes[i].kind {
                let t = t.trim();
                if !t.is_empty() {
                    parts.push(t.to_string());
                }
            }
        }
        parts.join(" ")
    }
    pub fn title(&self) -> String {
        self.find_tag("title").map(|id| self.text_of(id)).unwrap_or_default()
    }
    pub fn body_text(&self) -> String {
        match self.find_tag("body") {
            Some(id) => self.text_of(id),
            None => self.text_of(self.root),
        }
    }
    pub fn links(&self) -> Vec<String> {
        self.all()
            .into_iter()
            .filter(|&id| self.tag(id) == Some("a"))
            .filter_map(|id| self.attr(id, "href").map(str::to_string))
            .collect()
    }
    pub fn element_count(&self) -> usize {
        self.all().iter().filter(|&&id| self.tag(id).is_some()).count()
    }
    fn to_json(&self, id: usize, depth: usize) -> Value {
        let children: Vec<Value> = if depth > 64 {
            vec![]
        } else {
            self.nodes[id].children.iter().map(|&c| self.to_json(c, depth + 1)).collect()
        };
        match &self.nodes[id].kind {
            NodeKind::Document => json!({"nodeType":9,"nodeName":"#document","children":children}),
            NodeKind::Doctype { name } => json!({"nodeType":10,"nodeName":name,"children":children}),
            NodeKind::Element { name, attrs, .. } => json!({
                "nodeType":1,"nodeName":name.local.to_uppercase(),"localName":&*name.local,
                "attributes": attrs.iter().flat_map(|(k,v)| [k.clone(), v.clone()]).collect::<Vec<_>>(),
                "children":children}),
            NodeKind::Text(t) => json!({"nodeType":3,"nodeName":"#text","nodeValue":t,"children":children}),
            NodeKind::Comment(t) => json!({"nodeType":8,"nodeName":"#comment","nodeValue":t,"children":children}),
        }
    }
}

// ------------------------------------------------------- html5ever sink

struct Sink {
    nodes: RefCell<Vec<Node>>,
    quirks: RefCell<String>,
}

impl Sink {
    fn new() -> Self {
        Sink {
            nodes: RefCell::new(vec![Node { kind: NodeKind::Document, parent: None, children: vec![] }]),
            quirks: RefCell::new("no-quirks".into()),
        }
    }
    fn push(&self, kind: NodeKind) -> usize {
        let mut n = self.nodes.borrow_mut();
        n.push(Node { kind, parent: None, children: vec![] });
        n.len() - 1
    }
    fn detach(&self, id: usize) {
        let mut n = self.nodes.borrow_mut();
        if let Some(p) = n[id].parent.take() {
            n[p].children.retain(|&c| c != id);
        }
    }
    fn append_node(&self, parent: usize, child: usize) {
        self.detach(child);
        let mut n = self.nodes.borrow_mut();
        n[child].parent = Some(parent);
        n[parent].children.push(child);
    }
    fn append_text(&self, parent: usize, text: &str) {
        let mut n = self.nodes.borrow_mut();
        if let Some(&last) = n[parent].children.last() {
            if let NodeKind::Text(t) = &mut n[last].kind {
                t.push_str(text);
                return;
            }
        }
        drop(n);
        let id = self.push(NodeKind::Text(text.to_string()));
        self.append_node(parent, id);
    }
    fn append_child(&self, parent: usize, child: NodeOrText<usize>) {
        match child {
            NodeOrText::AppendNode(id) => self.append_node(parent, id),
            NodeOrText::AppendText(t) => self.append_text(parent, &t),
        }
    }
}

#[derive(Debug)]
pub struct NameRef {
    ns: Namespace,
    local: LocalName,
}
impl html5ever::interface::tree_builder::ElemName for NameRef {
    fn ns(&self) -> &Namespace { &self.ns }
    fn local_name(&self) -> &LocalName { &self.local }
}

impl TreeSink for Sink {
    type Handle = usize;
    type Output = Document;
    type ElemName<'a> = NameRef;

    fn finish(self) -> Document {
        Document { nodes: self.nodes.into_inner(), root: 0, quirks: self.quirks.into_inner() }
    }
    fn parse_error(&self, _msg: Cow<'static, str>) {}
    fn get_document(&self) -> usize { 0 }
    fn elem_name<'a>(&'a self, target: &'a usize) -> NameRef {
        match &self.nodes.borrow()[*target].kind {
            NodeKind::Element { name, .. } => {
                NameRef { ns: name.ns.clone(), local: name.local.clone() }
            }
            _ => panic!("elem_name on non-element"),
        }
    }
    fn create_element(&self, name: QualName, attrs: Vec<Attribute>, flags: ElementFlags) -> usize {
        let attrs = attrs
            .into_iter()
            .map(|a| (a.name.local.to_string(), a.value.to_string()))
            .collect();
        let template_contents = if flags.template {
            Some(self.push(NodeKind::Document))
        } else {
            None
        };
        self.push(NodeKind::Element { name, attrs, template_contents })
    }
    fn create_comment(&self, text: StrTendril) -> usize {
        self.push(NodeKind::Comment(text.to_string()))
    }
    fn create_pi(&self, _target: StrTendril, _data: StrTendril) -> usize {
        self.push(NodeKind::Comment(String::new()))
    }
    fn append(&self, parent: &usize, child: NodeOrText<usize>) {
        self.append_child(*parent, child);
    }
    fn append_based_on_parent_node(&self, element: &usize, prev: &usize, child: NodeOrText<usize>) {
        if self.nodes.borrow()[*element].parent.is_some() {
            self.append_before_sibling(element, child);
        } else {
            self.append_child(*prev, child);
        }
    }
    fn append_doctype_to_document(&self, name: StrTendril, _pub: StrTendril, _sys: StrTendril) {
        let id = self.push(NodeKind::Doctype { name: name.to_string() });
        self.append_node(0, id);
    }
    fn get_template_contents(&self, target: &usize) -> usize {
        match &self.nodes.borrow()[*target].kind {
            NodeKind::Element { template_contents: Some(id), .. } => *id,
            _ => panic!("not a template element"),
        }
    }
    fn same_node(&self, x: &usize, y: &usize) -> bool { x == y }
    fn set_quirks_mode(&self, mode: QuirksMode) {
        *self.quirks.borrow_mut() = format!("{mode:?}");
    }
    fn append_before_sibling(&self, sibling: &usize, child: NodeOrText<usize>) {
        let parent = self.nodes.borrow()[*sibling].parent.expect("sibling has parent");
        match child {
            NodeOrText::AppendText(t) => {
                // merge into previous text sibling if present, else insert text node
                let prev = {
                    let n = self.nodes.borrow();
                    let kids = &n[parent].children;
                    kids.iter().position(|&c| c == *sibling)
                        .and_then(|i| i.checked_sub(1).map(|j| kids[j]))
                };
                if let Some(p) = prev {
                    if let NodeKind::Text(existing) = &mut self.nodes.borrow_mut()[p].kind {
                        existing.push_str(&t);
                        return;
                    }
                }
                let id = self.push(NodeKind::Text(t.to_string()));
                self.insert_before(parent, *sibling, id);
            }
            NodeOrText::AppendNode(id) => self.insert_before(parent, *sibling, id),
        }
    }
    fn add_attrs_if_missing(&self, target: &usize, attrs: Vec<Attribute>) {
        let mut n = self.nodes.borrow_mut();
        if let NodeKind::Element { attrs: existing, .. } = &mut n[*target].kind {
            for a in attrs {
                let k = a.name.local.to_string();
                if !existing.iter().any(|(ek, _)| *ek == k) {
                    existing.push((k, a.value.to_string()));
                }
            }
        }
    }
    fn remove_from_parent(&self, target: &usize) { self.detach(*target); }
    fn reparent_children(&self, node: &usize, new_parent: &usize) {
        let kids: Vec<usize> = self.nodes.borrow()[*node].children.clone();
        for k in kids {
            self.append_node(*new_parent, k);
        }
    }
}

impl Sink {
    fn insert_before(&self, parent: usize, sibling: usize, id: usize) {
        self.detach(id);
        let mut n = self.nodes.borrow_mut();
        n[id].parent = Some(parent);
        let pos = n[parent].children.iter().position(|&c| c == sibling).unwrap_or(n[parent].children.len());
        n[parent].children.insert(pos, id);
    }
}

/// Parse HTML with Servo's html5ever into our own DOM.
pub fn parse_html(html: &str) -> Document {
    parse_document(Sink::new(), Default::default()).one(html)
}

// ---------------------------------------------------------------- layout

#[derive(Debug, Clone)]
pub struct LayoutBox {
    pub tag: String,
    pub text_len: usize,
    pub x: f32,
    pub y: f32,
    pub w: f32,
    pub h: f32,
    pub depth: usize,
}

const BLOCK_TAGS: &[&str] = &[
    "body", "header", "main", "footer", "section", "article", "div", "p", "h1", "h2", "h3",
    "h4", "ul", "ol", "li", "nav", "aside", "figure", "blockquote", "pre", "table", "form",
];

/// Taffy block/flex-column layout of the body's block tree.
/// Leaf height is a crude text estimate (no font shaping in this spike).
pub fn layout(doc: &Document, viewport_w: f32) -> Vec<LayoutBox> {
    use taffy::prelude::*;
    let body = doc.find_tag("body").unwrap_or(doc.root);
    let mut tree: TaffyTree<()> = TaffyTree::new();
    let mut meta: HashMap<NodeId, (String, usize, usize)> = HashMap::new();

    fn build(
        doc: &Document,
        tree: &mut TaffyTree<()>,
        meta: &mut HashMap<taffy::NodeId, (String, usize, usize)>,
        id: usize,
        depth: usize,
    ) -> Option<taffy::NodeId> {
        use taffy::prelude::*;
        let tag = doc.tag(id)?;
        if !BLOCK_TAGS.contains(&tag) {
            return None;
        }
        let kids: Vec<taffy::NodeId> = doc.nodes[id]
            .children
            .iter()
            .filter_map(|&c| build(doc, tree, meta, c, depth + 1))
            .collect();
        let text_len = doc.text_of(id).len();
        let mut style = if kids.is_empty() {
            // leaf: estimate wrapped lines at ~90 chars, 18px line + padding
            let lines = ((text_len as f32) / 90.0).ceil().max(1.0);
            Style {
                size: Size { width: Dimension::AUTO, height: Dimension::from_length(lines * 18.0 + 8.0) },
                margin: Rect { left: length(0.0), right: length(0.0), top: length(2.0), bottom: length(2.0) },
                ..Default::default()
            }
        } else {
            Style {
                display: Display::Flex,
                flex_direction: FlexDirection::Column,
                align_items: AlignItems::STRETCH,
                padding: Rect {
                    left: length(8.0), right: length(8.0),
                    top: length(4.0), bottom: length(4.0),
                },
                gap: Size { width: length(0.0), height: length(4.0) },
                ..Default::default()
            }
        };
        if depth == 0 {
            // root (body) fills the viewport width; children stretch to it
            style.size.width = Dimension::from_percent(1.0);
            style.align_items = AlignItems::STRETCH;
        }
        let node = if kids.is_empty() {
            tree.new_leaf(style).ok()?
        } else {
            tree.new_with_children(style, &kids).ok()?
        };
        meta.insert(node, (tag.to_string(), text_len, depth));
        Some(node)
    }

    let Some(root) = build(doc, &mut tree, &mut meta, body, 0) else {
        return vec![];
    };
    if tree
        .compute_layout(root, Size { width: AvailableSpace::Definite(viewport_w), height: AvailableSpace::MaxContent })
        .is_err()
    {
        return vec![];
    }
    fn collect(
        tree: &TaffyTree<()>,
        meta: &HashMap<taffy::NodeId, (String, usize, usize)>,
        node: taffy::NodeId,
        ox: f32,
        oy: f32,
        out: &mut Vec<LayoutBox>,
    ) {
        let Ok(l) = tree.layout(node) else { return };
        let (x, y) = (ox + l.location.x, oy + l.location.y);
        if let Some((tag, text_len, depth)) = meta.get(&node) {
            out.push(LayoutBox {
                tag: tag.clone(), text_len: *text_len,
                x, y, w: l.size.width, h: l.size.height, depth: *depth,
            });
        }
        if let Ok(kids) = tree.children(node) {
            for k in kids {
                collect(tree, meta, k, x, y, out);
            }
        }
    }
    let mut out = Vec::new();
    collect(&tree, &meta, root, 0.0, 0.0, &mut out);
    out
}

// ----------------------------------------------------------------- paint

/// Paint layout boxes with tiny-skia. Text is a placeholder bar (no font
/// rasterizer in this spike) — labelled as such, not real text rendering.
pub fn paint_png(boxes: &[LayoutBox], width: u32, height: u32) -> Result<Vec<u8>, String> {
    use tiny_skia::{Color, FillRule, Paint, PathBuilder, Pixmap, Transform};
    let mut pixmap = Pixmap::new(width, height).ok_or("pixmap alloc failed")?;
    pixmap.fill(Color::WHITE);
    const PALETTE: [(u8, u8, u8); 6] = [
        (219, 234, 254), (220, 252, 231), (254, 249, 195),
        (255, 228, 230), (237, 233, 254), (255, 237, 213),
    ];
    for b in boxes {
        if b.y > height as f32 {
            continue;
        }
        let (r, g, bl) = PALETTE[b.depth % PALETTE.len()];
        let mut paint = Paint::default();
        paint.set_color_rgba8(r, g, bl, 255);
        paint.anti_alias = true;
        let mut pb = PathBuilder::new();
        pb.push_rect(tiny_skia::Rect::from_xywh(b.x, b.y, b.w.max(1.0), b.h.max(1.0)).ok_or("bad rect")?);
        if let Some(path) = pb.finish() {
            pixmap.fill_path(&path, &paint, FillRule::Winding, Transform::identity(), None);
        }
        // text-placeholder bar(s)
        if b.text_len > 0 && b.h >= 10.0 {
            let mut bar = Paint::default();
            bar.set_color_rgba8(71, 85, 105, 255);
            let bw = ((b.text_len as f32) * 4.0).min((b.w - 16.0).max(0.0));
            if bw > 4.0 {
                let mut pb = PathBuilder::new();
                if let Some(rect) = tiny_skia::Rect::from_xywh(b.x + 8.0, b.y + 5.0, bw, 5.0) {
                    pb.push_rect(rect);
                    if let Some(path) = pb.finish() {
                        pixmap.fill_path(&path, &bar, FillRule::Winding, Transform::identity(), None);
                    }
                }
            }
        }
    }
    pixmap.encode_png().map_err(|e| e.to_string())
}

// ------------------------------------------------------------ JS isolate

/// JS engine boundary. Design target: one deno_core (V8) isolate per worker
/// thread, no shared JS heap across pages, DOM handles passed as integer ids
/// into the Rust arena above (no JS object graph mirroring the DOM), ops
/// allow-listed per page origin. That keeps per-page RAM bounded by one
/// isolate + one arena and makes a hung page killable by dropping its worker.
///
/// STATUS: stub by default; real with `--features v8`
/// (`js_v8::V8Isolate`, deno_core on a dedicated worker thread). The stub
/// `eval` always errors — it never fakes a JS result.
pub mod js {
    pub trait JsIsolate: Send {
        fn eval(&mut self, source: &str) -> Result<String, String>;
        fn engine_name(&self) -> &'static str;
    }
    pub struct StubIsolate;
    impl JsIsolate for StubIsolate {
        fn eval(&mut self, _source: &str) -> Result<String, String> {
            Err("stub: no JS engine integrated (build with --features v8)".into())
        }
        fn engine_name(&self) -> &'static str { "stub-none" }
    }

    #[cfg(feature = "v8")]
    pub use crate::js_v8::V8Isolate;

    /// The isolate this build provides: real V8 with `--features v8`,
    /// the labelled stub otherwise. Callers (CDP/MCP evaluate) go through
    /// here so feature wiring lives in exactly one place.
    pub fn new_isolate() -> Box<dyn JsIsolate> {
        #[cfg(feature = "v8")]
        {
            Box::new(crate::js_v8::V8Isolate::new())
        }
        #[cfg(not(feature = "v8"))]
        {
            Box::new(StubIsolate)
        }
    }

    /// True when this build has a real JS engine (for honest stub flags
    /// in the CDP/MCP surface).
    pub const HAS_REAL_ENGINE: bool = cfg!(feature = "v8");
}

// ------------------------------------------------------- page processing

#[derive(Debug, Clone)]
pub struct PageSummary {
    pub title: String,
    pub elements: usize,
    pub links: usize,
    pub boxes: usize,
    pub png_bytes: usize,
}

/// Full real pipeline for one page: parse -> layout -> paint (in memory).
pub fn process_page(html: &str) -> PageSummary {
    let doc = parse_html(html);
    let boxes = layout(&doc, 800.0);
    let png = paint_png(&boxes, 800, 600).unwrap_or_default();
    PageSummary {
        title: doc.title(),
        elements: doc.element_count(),
        links: doc.links().len(),
        boxes: boxes.len(),
        png_bytes: png.len(),
    }
}

/// Deterministic synthetic page (~`sections` blocks) for benchmarking.
pub fn synthetic_page(seed: usize, sections: usize) -> String {
    let mut s = format!(
        "<!DOCTYPE html><html><head><title>Page {seed}</title></head><body><header><h1>Page {seed}</h1></header><main>"
    );
    for i in 0..sections {
        s.push_str(&format!(
            "<section><h2>Section {i}</h2><p>{}</p><a href=\"https://example.org/{seed}/{i}\">link {i}</a></section>",
            "Lorem ipsum dolor sit amet consectetur adipiscing elit sed do eiusmod. ".repeat(3)
        ));
    }
    s.push_str("</main><footer><p>done</p></footer></body></html>");
    s
}

/// Parallel worker pool: `workers` threads, each page processed end-to-end by
/// exactly one worker (the shape a per-worker V8 isolate would slot into).
/// Work is claimed via an atomic counter — no central queue lock per page.
pub fn process_parallel(pages: &[String], workers: usize) -> Vec<PageSummary> {
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Mutex;
    let next = AtomicUsize::new(0);
    let results: Mutex<Vec<(usize, PageSummary)>> = Mutex::new(Vec::with_capacity(pages.len()));
    std::thread::scope(|scope| {
        for _ in 0..workers.max(1) {
            scope.spawn(|| loop {
                let i = next.fetch_add(1, Ordering::Relaxed);
                if i >= pages.len() {
                    break;
                }
                let summary = process_page(&pages[i]);
                results.lock().unwrap().push((i, summary));
            });
        }
    });
    let mut out = results.into_inner().unwrap();
    out.sort_by_key(|(i, _)| *i);
    out.into_iter().map(|(_, s)| s).collect()
}

pub fn process_sequential(pages: &[String]) -> Vec<PageSummary> {
    pages.iter().map(|p| process_page(p)).collect()
}

/// Current RSS in KiB from /proc (Linux); None elsewhere.
pub fn rss_kib() -> Option<u64> {
    let status = std::fs::read_to_string("/proc/self/status").ok()?;
    status.lines().find(|l| l.starts_with("VmRSS:"))
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|v| v.parse().ok())
}

// ------------------------------------------------------------ CDP / MCP

/// One browser session state shared by the CDP-like and MCP surfaces.
#[derive(Default)]
pub struct Session {
    pub doc: Option<Document>,
    pub url: String,
    /// Lazily created on first evaluate, so sessions that never run JS
    /// never pay for an isolate (real V8 with `--features v8`, the
    /// labelled stub otherwise). One isolate per session/page.
    pub isolate: Option<Box<dyn js::JsIsolate>>,
}

impl Session {
    fn eval_js(&mut self, source: &str) -> Result<String, String> {
        let isolate = self.isolate.get_or_insert_with(js::new_isolate);
        isolate.eval(source)
    }
}

fn err(id: &Value, code: i64, message: &str) -> Value {
    json!({"id": id, "error": {"code": code, "message": message}})
}

/// CDP-like JSON-RPC. Real: Page.navigate with inline `html`, DOM.getDocument
/// over the real DOM, Runtime.evaluate with `--features v8` (labelled stub
/// error without it). Stub (labelled): url-only navigate (no network stack
/// in spike). Token guard: if `token` is
/// Some, every request must carry a matching top-level "token" field.
pub fn handle_cdp(session: &mut Session, req: &Value, token: Option<&str>) -> Value {
    let id = req.get("id").cloned().unwrap_or(Value::Null);
    if let Some(expected) = token {
        if req.get("token").and_then(Value::as_str) != Some(expected) {
            return err(&id, -32001, "unauthorized: bad or missing token");
        }
    }
    let method = req.get("method").and_then(Value::as_str).unwrap_or("");
    let params = req.get("params").cloned().unwrap_or(json!({}));
    match method {
        "Page.navigate" => {
            let url = params.get("url").and_then(Value::as_str).unwrap_or("about:blank");
            match params.get("html").and_then(Value::as_str) {
                Some(html) => {
                    session.doc = Some(parse_html(html));
                    session.url = url.to_string();
                    json!({"id": id, "result": {"frameId": "main", "url": url, "stub": false,
                        "title": session.doc.as_ref().unwrap().title()}})
                }
                None => err(&id, -32000, "stub: url-only navigate needs network stack (not in spike); pass inline html"),
            }
        }
        "DOM.getDocument" => match &session.doc {
            Some(doc) => json!({"id": id, "result": {"root": doc.to_json(doc.root, 0)}}),
            None => err(&id, -32000, "no document: Page.navigate first"),
        },
        "Runtime.evaluate" => {
            let src = params.get("expression").and_then(Value::as_str).unwrap_or("").to_string();
            match session.eval_js(&src) {
                Ok(v) => json!({"id": id, "result": {"result": {"type": "string", "value": v}}}),
                Err(e) => err(&id, -32000, &e),
            }
        }
        "Page.captureScreenshot" => match &session.doc {
            Some(doc) => {
                let boxes = layout(doc, 800.0);
                match paint_png(&boxes, 800, 600) {
                    Ok(png) => json!({"id": id, "result": {
                        "format": "png", "bytes": png.len(),
                        "note": "real tiny-skia paint of layout boxes; text is placeholder bars, no font rasterizer"}}),
                    Err(e) => err(&id, -32000, &e),
                }
            }
            None => err(&id, -32000, "no document: Page.navigate first"),
        },
        _ => err(&id, -32601, &format!("method not found (spike surface): {method}")),
    }
}

/// MCP tool list (honest stub flags per tool).
pub fn mcp_tools_list() -> Value {
    json!({"tools": [
        {"name": "navigate", "description": "Parse inline HTML into the session DOM (url-only fetch is stub)",
         "inputSchema": {"type": "object", "properties": {"url": {"type": "string"}, "html": {"type": "string"}}},
         "stub": false},
        {"name": "snapshot", "description": "Title, visible text and links from the real parsed DOM",
         "inputSchema": {"type": "object", "properties": {}}, "stub": false},
        {"name": "click", "description": "STUB: no input dispatch / JS event loop yet",
         "inputSchema": {"type": "object", "properties": {"selector": {"type": "string"}}}, "stub": true},
        {"name": "evaluate",
         "description": if js::HAS_REAL_ENGINE {
             "Evaluate JS in the session's deno_core/V8 isolate (sync scripts only)"
         } else {
             "STUB: no JS engine in this build (rebuild with --features v8)"
         },
         "inputSchema": {"type": "object", "properties": {"expression": {"type": "string"}}},
         "stub": !js::HAS_REAL_ENGINE},
    ]})
}

pub fn handle_mcp_call(session: &mut Session, name: &str, args: &Value) -> Value {
    match name {
        "navigate" => {
            let req = json!({"id": 1, "method": "Page.navigate", "params": args});
            handle_cdp(session, &req, None)
        }
        "snapshot" => match &session.doc {
            Some(doc) => json!({"content": [{"type": "text", "text": json!({
                "url": session.url, "title": doc.title(),
                "text": doc.body_text(), "links": doc.links()}).to_string()}]}),
            None => json!({"isError": true, "content": [{"type": "text", "text": "no document: navigate first"}]}),
        },
        "click" => json!({"isError": true, "content": [{"type": "text",
            "text": "stub: click not implemented (no input dispatch / JS event loop)"}]}),
        "evaluate" => {
            let src = args.get("expression").and_then(Value::as_str).unwrap_or("").to_string();
            match session.eval_js(&src) {
                Ok(v) => json!({"content": [{"type": "text", "text": v}]}),
                Err(e) => json!({"isError": true, "content": [{"type": "text", "text": e}]}),
            }
        }
        _ => json!({"isError": true, "content": [{"type": "text", "text": format!("unknown tool: {name}")}]}),
    }
}
