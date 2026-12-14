//! Pure-Rust DOM mutation/query core for HostNavik (original code, MIT).
//!
//! Free functions over the index-arena [`Document`] in `lib.rs`. This is the
//! layer the V8 ops (design: `hostnavik-v8-2026-12-14/team2/dom-binding.md`)
//! will call: every id coming from JS is validated here, nothing panics on a
//! bad id / wrong kind / oversized input — callers get `Option`/`Result`.
//!
//! Semantics notes (labelled deviations from full DOM spec):
//! - `text_content` is the spec raw concat (no trim/join — that is
//!   `Document::text_of`, kept for snapshot/layout). Document/Doctype → `None`
//!   (spec `null`); Text/Comment → their own data.
//! - Selector subset: `tag`, `*`, `#id`, `.class`, `[attr]`,
//!   `[attr=value]` (value quoted — spaces/commas/`]` inside quotes are
//!   fine — or a bare CSS ident), compounds (`tag.class`, `tag#id`, `.a.b`),
//!   descendant combinator (whitespace), comma groups. No `>`/`+`/`~`/
//!   pseudo/other attribute operators (`^=`/`~=`/`$=`/`*=`/`|=`/case flag).
//!   Anything outside the subset or malformed (`[id=]`, `[id==x]`, `#123`,
//!   `[data-n=1]`, unclosed quote/bracket, empty group) returns
//!   `Err(InvalidSelector)`, never a guessed or silently-empty result.
//!   Scoped queries only match descendants of the scope root, and ancestor
//!   compounds may match up to and including the scope root (not beyond it).
//! - Attribute names: lowercased on HTML-namespace elements (spec
//!   `setAttribute` in an HTML document); case is preserved exactly on
//!   foreign elements (SVG/MathML), so parsed `viewBox` stays `viewBox`
//!   for get/set/remove and never duplicates as `viewbox`.
//! - `<template>`: `inner_html` serializes the template-contents fragment
//!   (where the parser puts the children), and `set_inner_html` writes
//!   into that same fragment, so parsed and script-set templates agree.
//! - `outer_html` serializes the element itself (tag + attrs + contents);
//!   `None` for bad ids and non-elements (spec: `outerHTML` is Element-only).
//! - `set_inner_html` parses via the existing whole-document `parse_html`
//!   with a context wrapper (ul/table/tbody/tr/select/…), then transplants
//!   the fragment nodes into this arena with index remapping. It is NOT a
//!   true html5ever fragment parse: exotic context cases (foster parenting,
//!   `<template>` contents, plaintext) may differ from a browser. Scripts in
//!   the fragment become inert elements — nothing here executes them.
//! - Arena is append-only: removed/replaced nodes are detached, never freed
//!   or index-recycled, so stale ids stay safe (they just point at a detached
//!   subtree, like a browser wrapper would).
//! - Caps below bound arena growth / string sizes so a page script cannot
//!   OOM the worker through this layer. Cap hits are errors, not truncation.

use std::fmt;

use html5ever::{ns, LocalName, QualName};

use crate::{parse_html, Document, Node, NodeKind};

/// Hard cap on arena size (nodes ever created in one document, detached
/// included). 500-row innerHTML ≈ 1k nodes; this leaves huge headroom while
/// still bounding a runaway mutation loop.
pub const MAX_NODES: usize = 200_000;
/// Cap on one text node / `set_text_content` value (bytes).
pub const MAX_TEXT_LEN: usize = 1_000_000;
/// Cap on one attribute value (bytes).
pub const MAX_ATTR_VALUE_LEN: usize = 100_000;
/// Cap on one `set_inner_html` input (bytes).
pub const MAX_HTML_LEN: usize = 4_000_000;
/// Cap on selector string length (bytes).
pub const MAX_SELECTOR_LEN: usize = 1_024;
/// Cap on attributes per element via `set_attribute` (adding a NEW name
/// past the cap errors; updating an existing one always works). Bounds
/// the linear attr scan: without it 50k attrs made `set_attribute` O(n²)
/// (27.2s debug, verifier V1). Real pages stay far below this.
pub const MAX_ATTRS_PER_ELEMENT: usize = 512;
/// Cap on one attribute name (bytes) via `set_attribute`/`remove_attribute`.
pub const MAX_ATTR_NAME_LEN: usize = 256;
/// Cap on a `create_element` tag name (bytes).
pub const MAX_TAG_LEN: usize = 128;
/// Selector complexity caps (Team3 P0 hardening, 2026-12-14): length alone
/// does not bound matching cost — a 1 KiB selector can hold ~500 compounds
/// and ancestor matching is O(nodes x depth x compounds). Real selectors
/// stay far below these; exceeding one is `InvalidSelector`, never a
/// silently truncated match.
pub const MAX_SELECTOR_GROUPS: usize = 16;
pub const MAX_SELECTOR_COMPOUNDS: usize = 64;
pub const MAX_SELECTOR_PARTS_PER_COMPOUND: usize = 32;

/// Error payloads carry page-controlled strings; cap what an error can
/// echo into host logs (selector/tag/attr name). 64 chars is enough to
/// debug, not enough to smuggle a secret-sized blob through an error.
fn capped_echo(s: &str) -> String {
    const MAX_ECHO_CHARS: usize = 64;
    if s.chars().count() <= MAX_ECHO_CHARS {
        s.to_string()
    } else {
        let mut out: String = s.chars().take(MAX_ECHO_CHARS).collect();
        out.push_str("...[truncated]");
        out
    }
}

const VOID_TAGS: &[&str] = &[
    "area", "base", "br", "col", "embed", "hr", "img", "input", "link", "meta", "source",
    "track", "wbr", "basefont", "bgsound", "frame", "keygen", "param",
];
/// Elements whose text children serialize unescaped (HTML fragment
/// serialization algorithm).
const RAW_TEXT_TAGS: &[&str] = &[
    "script", "style", "xmp", "iframe", "noembed", "noframes", "plaintext",
];

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DomError {
    /// Id outside the arena.
    InvalidNode(usize),
    /// Node exists but is the wrong kind for this operation.
    WrongKind(usize),
    /// `create_element` tag name is not a valid HTML tag name.
    InvalidTag(String),
    /// Attribute name empty or containing forbidden characters.
    InvalidAttrName(String),
    /// Selector outside the supported subset or malformed.
    InvalidSelector(String),
    /// Arena would exceed [`MAX_NODES`].
    NodeCap,
    /// A string input exceeded its cap (which cap, in bytes).
    TooLarge(&'static str),
    /// append/insert would create a cycle (child is parent or its ancestor).
    Cycle,
    /// `remove_child`: the node is not a child of the given parent.
    NotChild,
}

impl fmt::Display for DomError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            DomError::InvalidNode(id) => write!(f, "invalid node id {id}"),
            DomError::WrongKind(id) => write!(f, "node {id} has wrong kind for this operation"),
            DomError::InvalidTag(t) => write!(f, "invalid tag name {t:?}"),
            DomError::InvalidAttrName(n) => write!(f, "invalid attribute name {n:?}"),
            DomError::InvalidSelector(s) => write!(f, "invalid/unsupported selector {s:?}"),
            DomError::NodeCap => write!(f, "node cap {MAX_NODES} reached"),
            DomError::TooLarge(what) => write!(f, "{what} exceeds size cap"),
            DomError::Cycle => write!(f, "operation would create a cycle"),
            DomError::NotChild => write!(f, "node is not a child of the given parent"),
        }
    }
}

impl std::error::Error for DomError {}

pub type DomResult<T> = Result<T, DomError>;

// ------------------------------------------------------------ validation

fn node(doc: &Document, id: usize) -> Option<&Node> {
    doc.nodes.get(id)
}

fn require(doc: &Document, id: usize) -> DomResult<&Node> {
    node(doc, id).ok_or(DomError::InvalidNode(id))
}

/// Tag name (lowercase local name) if `id` is an element.
pub fn tag_name(doc: &Document, id: usize) -> Option<&str> {
    match &node(doc, id)?.kind {
        NodeKind::Element { name, .. } => Some(&name.local),
        _ => None,
    }
}

/// DOM nodeType: 1 element, 3 text, 8 comment, 9 document, 10 doctype.
pub fn node_type(doc: &Document, id: usize) -> Option<u16> {
    Some(match node(doc, id)?.kind {
        NodeKind::Element { .. } => 1,
        NodeKind::Text(_) => 3,
        NodeKind::Comment(_) => 8,
        NodeKind::Document => 9,
        NodeKind::Doctype { .. } => 10,
    })
}

pub fn parent(doc: &Document, id: usize) -> Option<usize> {
    node(doc, id)?.parent.filter(|&p| p < doc.nodes.len())
}

/// Element children only (spec `children`), in document order.
pub fn children_elements(doc: &Document, id: usize) -> Vec<usize> {
    match node(doc, id) {
        Some(n) => n
            .children
            .iter()
            .copied()
            .filter(|&c| tag_name(doc, c).is_some())
            .collect(),
        None => Vec::new(),
    }
}

/// Iterative pre-order descendants of `root` (excluding `root` itself),
/// cycle-safe against a corrupt arena: each node is visited at most once.
fn descendants(doc: &Document, root: usize) -> Vec<usize> {
    let mut out = Vec::new();
    let Some(start) = node(doc, root) else { return out };
    let mut seen = vec![false; doc.nodes.len()];
    seen[root] = true;
    let mut stack: Vec<usize> = start.children.iter().rev().copied().collect();
    while let Some(id) = stack.pop() {
        if id >= doc.nodes.len() || seen[id] {
            continue;
        }
        seen[id] = true;
        out.push(id);
        for &c in doc.nodes[id].children.iter().rev() {
            stack.push(c);
        }
    }
    out
}

fn check_node_cap(doc: &Document, adding: usize) -> DomResult<()> {
    if doc.nodes.len().saturating_add(adding) > MAX_NODES {
        Err(DomError::NodeCap)
    } else {
        Ok(())
    }
}

fn push_node(doc: &mut Document, kind: NodeKind) -> DomResult<usize> {
    check_node_cap(doc, 1)?;
    doc.nodes.push(Node { kind, parent: None, children: Vec::new() });
    Ok(doc.nodes.len() - 1)
}

// ------------------------------------------------------------ textContent

/// Spec `textContent` getter: raw concatenation of descendant text nodes in
/// document order (comments excluded, script/style text included). No
/// trim/join. `None` for Document/Doctype/bad id.
pub fn text_content(doc: &Document, id: usize) -> Option<String> {
    match &node(doc, id)?.kind {
        NodeKind::Document | NodeKind::Doctype { .. } => None,
        NodeKind::Text(t) | NodeKind::Comment(t) => Some(t.clone()),
        NodeKind::Element { .. } => {
            let mut out = String::new();
            for d in descendants(doc, id) {
                if let NodeKind::Text(t) = &doc.nodes[d].kind {
                    out.push_str(t);
                }
            }
            Some(out)
        }
    }
}

/// Spec `textContent` setter. Element: all children detached, one Text node
/// added (none if `text` is empty). A single existing Text child is reused
/// in place (stable id, allocation reuse — the hot bench path). Text/Comment
/// node: its data is replaced. Document/Doctype: `Err(WrongKind)`.
pub fn set_text_content(doc: &mut Document, id: usize, text: &str) -> DomResult<()> {
    if text.len() > MAX_TEXT_LEN {
        return Err(DomError::TooLarge("textContent"));
    }
    match &require(doc, id)?.kind {
        NodeKind::Text(_) | NodeKind::Comment(_) => {
            match &mut doc.nodes[id].kind {
                NodeKind::Text(t) | NodeKind::Comment(t) => {
                    t.clear();
                    t.push_str(text);
                }
                _ => unreachable!(),
            }
            Ok(())
        }
        NodeKind::Element { .. } => {
            // Fast path: exactly one child and it is Text → reuse in place.
            if doc.nodes[id].children.len() == 1 {
                let only = doc.nodes[id].children[0];
                if only < doc.nodes.len() {
                    if let NodeKind::Text(t) = &mut doc.nodes[only].kind {
                        if text.is_empty() {
                            // fall through to detach-all below
                        } else {
                            t.clear();
                            t.push_str(text);
                            return Ok(());
                        }
                    }
                }
            }
            detach_all_children(doc, id);
            if !text.is_empty() {
                let t = push_node(doc, NodeKind::Text(text.to_string()))?;
                doc.nodes[t].parent = Some(id);
                doc.nodes[id].children.push(t);
            }
            Ok(())
        }
        NodeKind::Document | NodeKind::Doctype { .. } => Err(DomError::WrongKind(id)),
    }
}

fn detach_all_children(doc: &mut Document, id: usize) {
    let kids = std::mem::take(&mut doc.nodes[id].children);
    for k in kids {
        if k < doc.nodes.len() && doc.nodes[k].parent == Some(id) {
            doc.nodes[k].parent = None;
        }
    }
}

// ------------------------------------------------------------ attributes

/// Foreign element = not in the HTML namespace (parsed `<svg>`/`<math>`
/// subtrees). Attribute case is preserved there (`viewBox`,
/// `preserveAspectRatio`); HTML elements lowercase, per spec.
fn is_foreign(name: &QualName) -> bool {
    name.ns != ns!(html)
}

/// Validate an attribute name and resolve its stored form for an element:
/// lowercased for HTML, exact case for foreign. Length-capped so a script
/// cannot grow memory (or serialization size) through giant names.
fn normalize_attr_name(name: &str, foreign: bool) -> DomResult<String> {
    if name.len() > MAX_ATTR_NAME_LEN {
        return Err(DomError::TooLarge("attribute name"));
    }
    if name.is_empty()
        || name.chars().any(|c| c.is_whitespace() || c.is_control() || "\"'>/=".contains(c))
    {
        return Err(DomError::InvalidAttrName(capped_echo(name)));
    }
    Ok(if foreign { name.to_string() } else { name.to_ascii_lowercase() })
}

pub fn get_attribute(doc: &Document, id: usize, name: &str) -> Option<String> {
    match &node(doc, id)?.kind {
        NodeKind::Element { name: el_name, attrs, .. } => {
            let key = if is_foreign(el_name) {
                name.to_string()
            } else {
                name.to_ascii_lowercase()
            };
            attrs.iter().find(|(k, _)| *k == key).map(|(_, v)| v.clone())
        }
        _ => None,
    }
}

pub fn has_attribute(doc: &Document, id: usize, name: &str) -> bool {
    get_attribute(doc, id, name).is_some()
}

pub fn set_attribute(doc: &mut Document, id: usize, name: &str, value: &str) -> DomResult<()> {
    if value.len() > MAX_ATTR_VALUE_LEN {
        return Err(DomError::TooLarge("attribute value"));
    }
    match &mut doc.nodes.get_mut(id).ok_or(DomError::InvalidNode(id))?.kind {
        NodeKind::Element { name: el_name, attrs, .. } => {
            let name = normalize_attr_name(name, is_foreign(el_name))?;
            if let Some(slot) = attrs.iter_mut().find(|(k, _)| *k == name) {
                slot.1.clear();
                slot.1.push_str(value);
            } else {
                if attrs.len() >= MAX_ATTRS_PER_ELEMENT {
                    return Err(DomError::TooLarge("attribute count"));
                }
                attrs.push((name, value.to_string()));
            }
            Ok(())
        }
        _ => Err(DomError::WrongKind(id)),
    }
}

/// Returns `true` if an attribute was actually removed.
pub fn remove_attribute(doc: &mut Document, id: usize, name: &str) -> DomResult<bool> {
    match &mut doc.nodes.get_mut(id).ok_or(DomError::InvalidNode(id))?.kind {
        NodeKind::Element { name: el_name, attrs, .. } => {
            let name = normalize_attr_name(name, is_foreign(el_name))?;
            let before = attrs.len();
            attrs.retain(|(k, _)| *k != name);
            Ok(attrs.len() != before)
        }
        _ => Err(DomError::WrongKind(id)),
    }
}

// ------------------------------------------------------------ creation / tree mutation

fn valid_tag_name(tag: &str) -> bool {
    let mut chars = tag.chars();
    match chars.next() {
        Some(c) if c.is_ascii_alphabetic() => {}
        _ => return false,
    }
    chars.all(|c| c.is_ascii_alphanumeric() || c == '-')
}

/// `document.createElement`: detached element, tag lowercased (HTML document
/// behaviour). Note: `template` gets no `template_contents` node here.
pub fn create_element(doc: &mut Document, tag: &str) -> DomResult<usize> {
    if tag.len() > MAX_TAG_LEN {
        return Err(DomError::TooLarge("tag name"));
    }
    if !valid_tag_name(tag) {
        return Err(DomError::InvalidTag(capped_echo(tag)));
    }
    let local = tag.to_ascii_lowercase();
    let name = QualName::new(None, ns!(html), LocalName::from(local.as_str()));
    push_node(doc, NodeKind::Element { name, attrs: Vec::new(), template_contents: None })
}

pub fn create_text(doc: &mut Document, text: &str) -> DomResult<usize> {
    if text.len() > MAX_TEXT_LEN {
        return Err(DomError::TooLarge("text node"));
    }
    push_node(doc, NodeKind::Text(text.to_string()))
}

fn check_appendable(doc: &Document, parent_id: usize, child: usize) -> DomResult<()> {
    match &require(doc, parent_id)?.kind {
        NodeKind::Element { .. } | NodeKind::Document => {}
        _ => return Err(DomError::WrongKind(parent_id)),
    }
    match &require(doc, child)?.kind {
        NodeKind::Document | NodeKind::Doctype { .. } => return Err(DomError::WrongKind(child)),
        _ => {}
    }
    // Cycle check: child must not be parent_id or one of its ancestors.
    let mut cur = Some(parent_id);
    let mut steps = 0usize;
    while let Some(c) = cur {
        if c == child {
            return Err(DomError::Cycle);
        }
        steps += 1;
        if steps > doc.nodes.len() {
            break; // corrupt parent chain; stop rather than loop forever
        }
        cur = doc.nodes.get(c).and_then(|n| n.parent).filter(|&p| p < doc.nodes.len());
    }
    Ok(())
}

/// Detach `id` from its parent (subtree stays intact in the arena).
/// Returns `true` if it had a parent.
pub fn detach(doc: &mut Document, id: usize) -> DomResult<bool> {
    require(doc, id)?;
    match doc.nodes[id].parent.take() {
        Some(p) => {
            if p < doc.nodes.len() {
                doc.nodes[p].children.retain(|&c| c != id);
            }
            Ok(true)
        }
        None => Ok(false),
    }
}

/// `parent.appendChild(child)`: moves `child` if it already has a parent.
pub fn append_child(doc: &mut Document, parent_id: usize, child: usize) -> DomResult<()> {
    check_appendable(doc, parent_id, child)?;
    detach(doc, child)?;
    doc.nodes[child].parent = Some(parent_id);
    doc.nodes[parent_id].children.push(child);
    Ok(())
}

/// `parent.insertBefore(child, reference)`; `reference: None` = append.
pub fn insert_before(
    doc: &mut Document,
    parent_id: usize,
    child: usize,
    reference: Option<usize>,
) -> DomResult<()> {
    check_appendable(doc, parent_id, child)?;
    if let Some(r) = reference {
        require(doc, r)?;
        if doc.nodes[r].parent != Some(parent_id) {
            return Err(DomError::NotChild);
        }
        if r == child {
            return Ok(()); // spec: inserting before itself is a no-op move
        }
    }
    detach(doc, child)?;
    doc.nodes[child].parent = Some(parent_id);
    let pos = reference
        .and_then(|r| doc.nodes[parent_id].children.iter().position(|&c| c == r))
        .unwrap_or(doc.nodes[parent_id].children.len());
    doc.nodes[parent_id].children.insert(pos, child);
    Ok(())
}

/// `parent.removeChild(child)`.
pub fn remove_child(doc: &mut Document, parent_id: usize, child: usize) -> DomResult<()> {
    require(doc, parent_id)?;
    require(doc, child)?;
    if doc.nodes[child].parent != Some(parent_id) {
        return Err(DomError::NotChild);
    }
    detach(doc, child)?;
    Ok(())
}

// ------------------------------------------------------------ queries

/// First element (document order) whose `id` attribute equals `id`.
/// Empty `id` never matches (spec `getElementById("")` → null).
pub fn get_element_by_id(doc: &Document, id: &str) -> Option<usize> {
    if id.is_empty() {
        return None;
    }
    descendants(doc, doc.root)
        .into_iter()
        .find(|&n| get_attribute(doc, n, "id").as_deref() == Some(id))
}

/// All elements with this tag (case-insensitive; `"*"` = every element),
/// document order.
pub fn get_elements_by_tag_name(doc: &Document, tag: &str) -> Vec<usize> {
    let tag = tag.to_ascii_lowercase();
    descendants(doc, doc.root)
        .into_iter()
        .filter(|&n| match tag_name(doc, n) {
            Some(t) => tag == "*" || t == tag,
            None => false,
        })
        .collect()
}

/// Elements carrying all whitespace-separated classes in `class`
/// (spec `getElementsByClassName`). Empty input → empty result.
pub fn get_elements_by_class_name(doc: &Document, class: &str) -> Vec<usize> {
    let wanted: Vec<&str> = class.split_whitespace().collect();
    if wanted.is_empty() {
        return Vec::new();
    }
    descendants(doc, doc.root)
        .into_iter()
        .filter(|&n| has_classes(doc, n, &wanted))
        .collect()
}

fn has_classes(doc: &Document, id: usize, wanted: &[&str]) -> bool {
    match get_attribute(doc, id, "class") {
        Some(cls) => {
            let have: Vec<&str> = cls.split_whitespace().collect();
            wanted.iter().all(|w| have.contains(w))
        }
        None => false,
    }
}

#[derive(Debug, Default)]
struct Compound {
    tag: Option<String>, // None = any element (absent or `*`)
    ids: Vec<String>,    // `#a#b` is valid CSS; all must equal the id attr
    classes: Vec<String>,
    attrs: Vec<(String, Option<String>)>, // [name] / [name=value], name as written
}

/// Character-level selector parser. Splitting on whitespace/commas first
/// (the old approach) broke valid `[attr="a b"]` / `[id="a,b"]`; this
/// parser only treats whitespace/commas as separators OUTSIDE brackets
/// and quotes, and rejects malformed input instead of guessing.
struct SelParser {
    chars: Vec<char>,
    pos: usize,
    whole: String,
}

impl SelParser {
    fn err<T>(&self) -> DomResult<T> {
        Err(DomError::InvalidSelector(self.whole.clone()))
    }
    fn peek(&self) -> Option<char> {
        self.chars.get(self.pos).copied()
    }
    fn peek2(&self) -> Option<char> {
        self.chars.get(self.pos + 1).copied()
    }
    fn bump(&mut self) -> Option<char> {
        let c = self.peek()?;
        self.pos += 1;
        Some(c)
    }
    /// Skip CSS whitespace; returns true if any was consumed.
    fn skip_ws(&mut self) -> bool {
        let start = self.pos;
        while matches!(self.peek(), Some(' ' | '\t' | '\n' | '\r' | '\x0c')) {
            self.pos += 1;
        }
        self.pos > start
    }
    fn is_ident_start(c: char) -> bool {
        c.is_ascii_alphabetic() || c == '_' || (c as u32) >= 0x80
    }
    fn is_ident_char(c: char) -> bool {
        c.is_ascii_alphanumeric() || c == '-' || c == '_' || (c as u32) >= 0x80
    }
    /// Strict CSS ident: `#123`, `.456`, `[data-n=1]`, `#-1` are errors
    /// (browsers throw SyntaxError), `-a`/`--a`/`_a` are fine. Backslash
    /// escapes are outside the subset and error rather than mis-match.
    fn parse_ident(&mut self) -> DomResult<String> {
        let mut out = String::new();
        match self.peek() {
            Some('-') => {
                match self.peek2() {
                    Some(c) if Self::is_ident_start(c) || c == '-' => {
                        out.push(self.bump().unwrap());
                    }
                    _ => return self.err(),
                }
            }
            Some(c) if Self::is_ident_start(c) => {}
            _ => return self.err(),
        }
        while let Some(c) = self.peek() {
            if !Self::is_ident_char(c) {
                break;
            }
            out.push(c);
            self.pos += 1;
        }
        if out.is_empty() || out == "-" {
            return self.err();
        }
        Ok(out)
    }
    /// Quoted attribute value: spaces, commas, `]` inside are literal.
    /// Backslash escapes the next character (`\"`, `\\`, …).
    fn parse_string(&mut self) -> DomResult<String> {
        let quote = self.bump().expect("caller checked quote");
        let mut out = String::new();
        loop {
            match self.bump() {
                None => return self.err(), // unclosed quote
                Some(c) if c == quote => return Ok(out),
                Some('\n' | '\r' | '\x0c') => return self.err(),
                Some('\\') => match self.bump() {
                    Some(c) if !matches!(c, '\n' | '\r' | '\x0c') => out.push(c),
                    _ => return self.err(),
                },
                Some(c) => out.push(c),
            }
        }
    }
    /// `[ name ]` / `[ name = value ]`, whitespace allowed around every
    /// token. Other operators (`^=`, `~=`, …) and the `i`/`s` case flag
    /// are outside the subset and error.
    fn parse_attr(&mut self) -> DomResult<(String, Option<String>)> {
        self.bump(); // '['
        self.skip_ws();
        let mut name = self.parse_ident()?;
        if self.peek() == Some(':') {
            // Namespaced name as written, e.g. [xlink:href].
            self.bump();
            let local = self.parse_ident()?;
            name.push(':');
            name.push_str(&local);
        }
        self.skip_ws();
        let value = match self.peek() {
            Some(']') => None,
            Some('=') => {
                self.bump();
                self.skip_ws();
                let v = match self.peek() {
                    Some('"' | '\'') => self.parse_string()?,
                    // Bare value must be a CSS ident: [id=], [id==x] and
                    // [data-n=1] all error here, never silently empty.
                    _ => self.parse_ident()?,
                };
                self.skip_ws();
                Some(v)
            }
            _ => return self.err(),
        };
        if self.bump() != Some(']') {
            return self.err();
        }
        // Name kept as written: get_attribute resolves case per element
        // (HTML lowercases, SVG preserves viewBox).
        Ok((name, value))
    }
    fn parse_compound(&mut self) -> DomResult<Compound> {
        let mut comp = Compound::default();
        let mut any = false;
        match self.peek() {
            Some('*') => {
                self.bump();
                any = true; // universal: tag stays None
            }
            Some(c) if Self::is_ident_start(c) || c == '-' => {
                comp.tag = Some(self.parse_ident()?.to_ascii_lowercase());
                any = true;
            }
            _ => {}
        }
        loop {
            match self.peek() {
                Some('#') => {
                    self.bump();
                    comp.ids.push(self.parse_ident()?);
                    any = true;
                }
                Some('.') => {
                    self.bump();
                    comp.classes.push(self.parse_ident()?);
                    any = true;
                }
                Some('[') => {
                    comp.attrs.push(self.parse_attr()?);
                    any = true;
                }
                _ => break,
            }
        }
        if !any {
            return self.err();
        }
        Ok(comp)
    }
    /// One comma group: compounds joined by the descendant combinator.
    fn parse_chain(&mut self) -> DomResult<Vec<Compound>> {
        self.skip_ws();
        let mut chain = vec![self.parse_compound()?];
        loop {
            let had_ws = self.skip_ws();
            match self.peek() {
                None | Some(',') => return Ok(chain),
                Some(_) if had_ws => chain.push(self.parse_compound()?),
                // Adjacent junk the compound did not consume (`p>span`,
                // `p:…`, `p+span`): outside the subset, error.
                Some(_) => return self.err(),
            }
        }
    }
}

/// Parse into comma groups, each a chain of compounds (descendant combinator).
fn parse_selector(sel: &str) -> DomResult<Vec<Vec<Compound>>> {
    if sel.len() > MAX_SELECTOR_LEN {
        return Err(DomError::InvalidSelector(capped_echo(sel)));
    }
    let mut p = SelParser { chars: sel.chars().collect(), pos: 0, whole: capped_echo(sel) };
    let mut groups = vec![p.parse_chain()?];
    while p.peek() == Some(',') {
        p.bump();
        // Empty group (`,,`, trailing comma) errors inside parse_chain.
        groups.push(p.parse_chain()?);
    }
    if p.pos != p.chars.len() {
        return Err(DomError::InvalidSelector(capped_echo(sel)));
    }
    // Complexity cap before any matching runs (see MAX_SELECTOR_* docs).
    let compounds: usize = groups.iter().map(Vec::len).sum();
    let over_part_cap = groups.iter().flatten().any(|c| {
        c.ids.len() + c.classes.len() + c.attrs.len()
            > MAX_SELECTOR_PARTS_PER_COMPOUND
    });
    if groups.len() > MAX_SELECTOR_GROUPS
        || compounds > MAX_SELECTOR_COMPOUNDS
        || over_part_cap
    {
        return Err(DomError::InvalidSelector(capped_echo(sel)));
    }
    Ok(groups)
}

fn matches_compound(doc: &Document, id: usize, comp: &Compound) -> bool {
    let Some(tag) = tag_name(doc, id) else { return false };
    if let Some(t) = &comp.tag {
        if tag != t {
            return false;
        }
    }
    for want_id in &comp.ids {
        if get_attribute(doc, id, "id").as_deref() != Some(want_id.as_str()) {
            return false;
        }
    }
    for (name, want) in &comp.attrs {
        match (get_attribute(doc, id, name), want) {
            (Some(_), None) => {}
            (Some(got), Some(w)) if &got == w => {}
            _ => return false,
        }
    }
    if !comp.classes.is_empty() {
        let wanted: Vec<&str> = comp.classes.iter().map(String::as_str).collect();
        if !has_classes(doc, id, &wanted) {
            return false;
        }
    }
    true
}

/// Does `id` match the whole chain, with ancestor compounds matched against
/// ancestors up to and including `scope`?
fn matches_chain(doc: &Document, scope: usize, id: usize, chain: &[Compound]) -> bool {
    let Some((last, rest)) = chain.split_last() else { return false };
    if !matches_compound(doc, id, last) {
        return false;
    }
    // Walk ancestors once, consuming `rest` right-to-left.
    let mut need = rest.len();
    let mut cur = parent(doc, id);
    let mut steps = 0usize;
    while need > 0 {
        let Some(a) = cur else { return false };
        if matches_compound(doc, a, &rest[need - 1]) {
            need -= 1;
        }
        if a == scope {
            break;
        }
        steps += 1;
        if steps > doc.nodes.len() {
            break;
        }
        cur = parent(doc, a);
    }
    need == 0
}

fn query_all_from(doc: &Document, scope: usize, sel: &str) -> DomResult<Vec<usize>> {
    require(doc, scope)?;
    let groups = parse_selector(sel)?;
    Ok(descendants(doc, scope)
        .into_iter()
        .filter(|&n| groups.iter().any(|g| matches_chain(doc, scope, n, g)))
        .collect())
}

/// `document.querySelector(sel)` — first match in document order.
pub fn query_selector(doc: &Document, sel: &str) -> DomResult<Option<usize>> {
    Ok(query_all_from(doc, doc.root, sel)?.into_iter().next())
}

/// `document.querySelectorAll(sel)` — snapshot `Vec`, document order
/// (not a live NodeList; labelled deviation).
pub fn query_selector_all(doc: &Document, sel: &str) -> DomResult<Vec<usize>> {
    query_all_from(doc, doc.root, sel)
}

/// `el.querySelector(sel)` — descendants of `scope` only.
pub fn query_selector_from(doc: &Document, scope: usize, sel: &str) -> DomResult<Option<usize>> {
    Ok(query_all_from(doc, scope, sel)?.into_iter().next())
}

/// `el.querySelectorAll(sel)` — descendants of `scope` only.
pub fn query_selector_all_from(doc: &Document, scope: usize, sel: &str) -> DomResult<Vec<usize>> {
    query_all_from(doc, scope, sel)
}

// ------------------------------------------------------------ innerHTML

fn escape_text(out: &mut String, s: &str) {
    for c in s.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '\u{a0}' => out.push_str("&nbsp;"),
            _ => out.push(c),
        }
    }
}

fn escape_attr(out: &mut String, s: &str) {
    for c in s.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '"' => out.push_str("&quot;"),
            '\u{a0}' => out.push_str("&nbsp;"),
            _ => out.push(c),
        }
    }
}

enum SerEvent {
    Enter(usize, bool), // node id, raw-text context
    Exit(String),       // closing tag name
}

/// Children to serialize for an element: a `<template>` serializes its
/// template-contents fragment (where the parser puts its children), not
/// its own child list — otherwise parsed templates read as empty.
fn serial_children(doc: &Document, id: usize) -> Vec<usize> {
    match &doc.nodes[id].kind {
        NodeKind::Element { name, template_contents: Some(tc), .. }
            if &*name.local == "template" =>
        {
            doc.nodes.get(*tc).map(|n| n.children.clone()).unwrap_or_default()
        }
        _ => doc.nodes[id].children.clone(),
    }
}

/// Serialize `roots` (each root included) iteratively, so a deep DOM
/// cannot overflow the stack. Void elements get no closing tag,
/// script/style text is emitted raw, template contents are inlined.
fn serialize_roots(doc: &Document, roots: &[(usize, bool)]) -> String {
    let mut out = String::new();
    let mut stack: Vec<SerEvent> =
        roots.iter().rev().map(|&(c, raw)| SerEvent::Enter(c, raw)).collect();
    let mut seen = vec![false; doc.nodes.len()];
    while let Some(ev) = stack.pop() {
        match ev {
            SerEvent::Exit(tag) => {
                out.push_str("</");
                out.push_str(&tag);
                out.push('>');
            }
            SerEvent::Enter(nid, raw) => {
                if nid >= doc.nodes.len() || seen[nid] {
                    continue;
                }
                seen[nid] = true;
                match &doc.nodes[nid].kind {
                    NodeKind::Text(t) => {
                        if raw {
                            out.push_str(t);
                        } else {
                            escape_text(&mut out, t);
                        }
                    }
                    NodeKind::Comment(t) => {
                        out.push_str("<!--");
                        out.push_str(t);
                        out.push_str("-->");
                    }
                    NodeKind::Element { name, attrs, .. } => {
                        let tag: &str = &name.local;
                        out.push('<');
                        out.push_str(tag);
                        for (k, v) in attrs {
                            out.push(' ');
                            out.push_str(k);
                            out.push_str("=\"");
                            escape_attr(&mut out, v);
                            out.push('"');
                        }
                        out.push('>');
                        if VOID_TAGS.contains(&tag) && !is_foreign(name) {
                            continue; // no children, no closing tag
                        }
                        let child_raw = RAW_TEXT_TAGS.contains(&tag);
                        stack.push(SerEvent::Exit(tag.to_string()));
                        for &c in serial_children(doc, nid).iter().rev() {
                            stack.push(SerEvent::Enter(c, child_raw));
                        }
                    }
                    NodeKind::Document | NodeKind::Doctype { .. } => {}
                }
            }
        }
    }
    out
}

/// `el.innerHTML` getter: serialize children (template-contents for
/// `<template>`). `None` for bad id; non-element nodes serialize their
/// children (usually empty → `""`).
pub fn inner_html(doc: &Document, id: usize) -> Option<String> {
    node(doc, id)?;
    let raw = matches!(tag_name(doc, id), Some(t) if RAW_TEXT_TAGS.contains(&t));
    let roots: Vec<(usize, bool)> =
        serial_children(doc, id).into_iter().map(|c| (c, raw)).collect();
    Some(serialize_roots(doc, &roots))
}

/// `el.outerHTML` getter: serialize the element itself — tag, attributes
/// (escaped), contents, closing tag; void elements get no closing tag,
/// `<template>` includes its contents. `None` for a bad id or a
/// non-element (spec: `outerHTML` exists on Element only).
pub fn outer_html(doc: &Document, id: usize) -> Option<String> {
    match &node(doc, id)?.kind {
        NodeKind::Element { .. } => Some(serialize_roots(doc, &[(id, false)])),
        _ => None,
    }
}

/// Wrapper used to parse a fragment in roughly the right context via the
/// whole-document parser: (prefix, suffix, tag whose children are the
/// fragment). `None` wrapper = plain body context.
fn fragment_wrapper(target_tag: &str) -> (&'static str, &'static str, &'static str) {
    match target_tag {
        "ul" | "ol" | "menu" => ("<ul>", "</ul>", "ul"),
        "table" => ("<table>", "</table>", "table"),
        "thead" | "tbody" | "tfoot" => ("<table><tbody>", "</tbody></table>", "tbody"),
        "tr" => ("<table><tbody><tr>", "</tr></tbody></table>", "tr"),
        "select" => ("<select>", "</select>", "select"),
        "head" => ("<head>", "</head>", "head"), // handled specially below
        _ => ("", "", "body"),
    }
}

/// Clone the subtrees rooted at `roots` from `frag` into `doc`, remapping
/// indices (including `template_contents`). Returns the new root ids in
/// order. Caller must have cap-checked; this still errors on cap rather
/// than partially mutating… except nodes already pushed stay in the arena
/// detached (append-only arena — harmless, ids never reused).
fn transplant(doc: &mut Document, frag: &Document, roots: &[usize]) -> DomResult<Vec<usize>> {
    enum Attach {
        Top,             // fragment root: parent set by caller
        ChildOf(usize),  // new parent id
        TemplateOf(usize), // new element id whose template_contents this is
    }
    let mut new_roots: Vec<usize> = Vec::with_capacity(roots.len());
    // Stack entries processed so siblings keep document order: push reversed.
    let mut stack: Vec<(usize, Attach)> =
        roots.iter().rev().map(|&r| (r, Attach::Top)).collect();
    let mut root_slots: Vec<Option<usize>> = vec![None; roots.len()];
    // Track which top-level slot each Top entry belongs to via a parallel stack.
    let mut slot_stack: Vec<Option<usize>> =
        (0..roots.len()).rev().map(Some).collect();
    while let Some((fid, attach)) = stack.pop() {
        let slot = slot_stack.pop().flatten();
        let Some(fnode) = frag.nodes.get(fid) else { continue };
        let kind = match &fnode.kind {
            NodeKind::Document => NodeKind::Document,
            NodeKind::Doctype { name } => NodeKind::Doctype { name: name.clone() },
            NodeKind::Element { name, attrs, .. } => NodeKind::Element {
                name: name.clone(),
                attrs: attrs.clone(),
                template_contents: None, // filled when its subtree is cloned
            },
            NodeKind::Text(t) => NodeKind::Text(t.clone()),
            NodeKind::Comment(t) => NodeKind::Comment(t.clone()),
        };
        let template_src = match &fnode.kind {
            NodeKind::Element { template_contents, .. } => *template_contents,
            _ => None,
        };
        let new_id = push_node(doc, kind)?;
        match attach {
            Attach::Top => {
                if let Some(s) = slot {
                    root_slots[s] = Some(new_id);
                }
            }
            Attach::ChildOf(p) => {
                doc.nodes[new_id].parent = Some(p);
                doc.nodes[p].children.push(new_id);
            }
            Attach::TemplateOf(el) => {
                if let NodeKind::Element { template_contents, .. } = &mut doc.nodes[el].kind {
                    *template_contents = Some(new_id);
                }
            }
        }
        // Children first (reversed), then template contents; order between
        // the two groups does not matter, sibling order does.
        if let Some(tc) = template_src {
            stack.push((tc, Attach::TemplateOf(new_id)));
            slot_stack.push(None);
        }
        for &c in fnode.children.iter().rev() {
            stack.push((c, Attach::ChildOf(new_id)));
            slot_stack.push(None);
        }
    }
    for s in root_slots {
        if let Some(id) = s {
            new_roots.push(id);
        }
    }
    Ok(new_roots)
}

fn count_subtree(frag: &Document, roots: &[usize]) -> usize {
    let mut count = 0usize;
    let mut seen = vec![false; frag.nodes.len()];
    let mut stack: Vec<usize> = roots.to_vec();
    while let Some(id) = stack.pop() {
        if id >= frag.nodes.len() || seen[id] {
            continue;
        }
        seen[id] = true;
        count += 1;
        stack.extend(frag.nodes[id].children.iter().copied());
        if let NodeKind::Element { template_contents: Some(tc), .. } = &frag.nodes[id].kind {
            stack.push(*tc);
        }
    }
    count
}

/// `el.innerHTML = html`. Parses `html` in a context wrapper for the target
/// tag (see module docs for the honest limitation), transplants the result,
/// detaches old children. `title`/`textarea` targets treat input as text
/// (RCDATA); void elements reject with `WrongKind`. On any error the target
/// is left unmodified.
pub fn set_inner_html(doc: &mut Document, id: usize, html: &str) -> DomResult<()> {
    if html.len() > MAX_HTML_LEN {
        return Err(DomError::TooLarge("innerHTML"));
    }
    let tag = match &require(doc, id)?.kind {
        NodeKind::Element { name, .. } => name.local.to_string(),
        _ => return Err(DomError::WrongKind(id)),
    };
    if VOID_TAGS.contains(&tag.as_str()) {
        return Err(DomError::WrongKind(id));
    }
    if tag == "title" || tag == "textarea" {
        return set_text_content(doc, id, html);
    }
    if tag == "script" || tag == "style" {
        return set_text_content(doc, id, html);
    }

    let (prefix, suffix, container_tag) = fragment_wrapper(&tag);
    // `head` content must be parsed inside <head>; the generic document
    // template below puts the wrapper in <body>, where head-only elements
    // (title/meta/link) still parse as elements in body position, so the
    // body wrapper is acceptable for head too — but use a real head
    // document for correctness.
    let source = if tag == "head" {
        format!("<!DOCTYPE html><html><head>{html}</head><body></body></html>")
    } else if tag == "html" {
        format!("<!DOCTYPE html><html>{html}</html>")
    } else if tag == "template" {
        // Parse inside a real <template> so table rows etc. land in its
        // contents fragment exactly as a parsed template's would.
        format!(
            "<!DOCTYPE html><html><head></head><body><template>{html}</template></body></html>"
        )
    } else {
        format!(
            "<!DOCTYPE html><html><head></head><body>{prefix}{html}{suffix}</body></html>"
        )
    };
    let frag = parse_html(&source);
    let container = if tag == "html" {
        get_elements_by_tag_name(&frag, "html").into_iter().next()
    } else if tag == "template" {
        // First template in document order is our wrapper, even if the
        // fragment itself contains nested templates.
        get_elements_by_tag_name(&frag, "template").into_iter().next()
    } else {
        get_elements_by_tag_name(&frag, container_tag).into_iter().next()
    }
    .ok_or(DomError::WrongKind(id))?;
    // For a template the fragment roots live in its contents node.
    let roots: Vec<usize> = if tag == "template" {
        serial_children(&frag, container)
    } else {
        frag.nodes[container].children.clone()
    };

    // A script-created template has no contents node yet; creating one
    // costs one arena slot, counted in the cap check below.
    let need_contents_node = tag == "template"
        && matches!(
            &doc.nodes[id].kind,
            NodeKind::Element { template_contents: None, .. }
        );
    // Cap-check BEFORE mutating the target.
    check_node_cap(doc, count_subtree(&frag, &roots) + need_contents_node as usize)?;
    let new_roots = transplant(doc, &frag, &roots)?;

    if tag == "template" {
        // Write into the contents fragment (same place the parser and
        // the getter use), and clear any stray direct children so the
        // two never disagree.
        let contents = match &doc.nodes[id].kind {
            NodeKind::Element { template_contents: Some(tc), .. } => *tc,
            _ => {
                let tc = push_node(doc, NodeKind::Document)?;
                if let NodeKind::Element { template_contents, .. } = &mut doc.nodes[id].kind {
                    *template_contents = Some(tc);
                }
                tc
            }
        };
        detach_all_children(doc, contents);
        detach_all_children(doc, id);
        for r in new_roots {
            doc.nodes[r].parent = Some(contents);
            doc.nodes[contents].children.push(r);
        }
        return Ok(());
    }
    detach_all_children(doc, id);
    for r in new_roots {
        doc.nodes[r].parent = Some(id);
        doc.nodes[id].children.push(r);
    }
    Ok(())
}

// ------------------------------------------------------------ document.title

/// `document.title` getter: first `<title>` text with leading/trailing
/// whitespace stripped and internal runs collapsed (spec). `""` if none.
pub fn get_title(doc: &Document) -> String {
    match get_elements_by_tag_name(doc, "title").into_iter().next() {
        Some(t) => text_content(doc, t)
            .unwrap_or_default()
            .split_whitespace()
            .collect::<Vec<_>>()
            .join(" "),
        None => String::new(),
    }
}

/// `document.title = v`: rewrite existing `<title>`, else create one in
/// `<head>`. Returns `false` (no-op) when there is neither title nor head.
pub fn set_title(doc: &mut Document, title: &str) -> DomResult<bool> {
    // Validate before creating anything: an over-cap error must not
    // leave an empty <title> behind (verifier V1 minor FAIL).
    if title.len() > MAX_TEXT_LEN {
        return Err(DomError::TooLarge("textContent"));
    }
    if let Some(t) = get_elements_by_tag_name(doc, "title").into_iter().next() {
        set_text_content(doc, t, title)?;
        return Ok(true);
    }
    let Some(head) = get_elements_by_tag_name(doc, "head").into_iter().next() else {
        return Ok(false);
    };
    let el = create_element(doc, "title")?;
    append_child(doc, head, el)?;
    set_text_content(doc, el, title)?;
    Ok(true)
}

// ------------------------------------------------------------ tests

#[cfg(test)]
mod tests {
    use super::*;
    use crate::parse_html;

    fn doc() -> Document {
        parse_html(
            "<!DOCTYPE html><html><head><title>  My   Page </title></head><body>\
             <div id=\"app\" class=\"wrap main\"><p class=\"row\">a  b</p>\
             <p class=\"row hot\">c<span>d</span><!--note--></p></div>\
             <ul id=\"list\"><li>one</li><li>two</li></ul>\
             <div id=\"result\">0</div></body></html>",
        )
    }

    #[test]
    fn text_content_raw_no_trim_join() {
        let d = doc();
        let app = get_element_by_id(&d, "app").unwrap();
        // raw concat: "a  b" + "c" + "d", comment excluded, no join spaces
        assert_eq!(text_content(&d, app).as_deref(), Some("a  bcd"));
        assert_eq!(text_content(&d, d.root), None); // Document → null
        assert_eq!(text_content(&d, 999_999), None); // bad id, no panic
    }

    #[test]
    fn set_text_content_replaces_and_reuses() {
        let mut d = doc();
        let result = get_element_by_id(&d, "result").unwrap();
        let text_id = d.nodes[result].children[0];
        let before = d.nodes.len();
        set_text_content(&mut d, result, "19999900000").unwrap();
        assert_eq!(text_content(&d, result).as_deref(), Some("19999900000"));
        // single text child reused in place: same id, arena did not grow
        assert_eq!(d.nodes[result].children, vec![text_id]);
        assert_eq!(d.nodes.len(), before);

        let app = get_element_by_id(&d, "app").unwrap();
        set_text_content(&mut d, app, "hello").unwrap();
        assert_eq!(text_content(&d, app).as_deref(), Some("hello"));
        assert_eq!(children_elements(&d, app).len(), 0);
        set_text_content(&mut d, app, "").unwrap();
        assert_eq!(d.nodes[app].children.len(), 0);
        assert_eq!(text_content(&d, app).as_deref(), Some(""));

        assert_eq!(set_text_content(&mut d, 999_999, "x"), Err(DomError::InvalidNode(999_999)));
        let root = d.root;
        assert!(matches!(set_text_content(&mut d, root, "x"), Err(DomError::WrongKind(_))));
        let huge = "x".repeat(MAX_TEXT_LEN + 1);
        assert!(matches!(set_text_content(&mut d, app, &huge), Err(DomError::TooLarge(_))));
    }

    #[test]
    fn attributes_get_set_remove() {
        let mut d = doc();
        let app = get_element_by_id(&d, "app").unwrap();
        assert_eq!(get_attribute(&d, app, "class").as_deref(), Some("wrap main"));
        assert!(has_attribute(&d, app, "ID")); // case-insensitive name
        set_attribute(&mut d, app, "data-X", "1").unwrap();
        assert_eq!(get_attribute(&d, app, "data-x").as_deref(), Some("1"));
        set_attribute(&mut d, app, "data-x", "2").unwrap(); // overwrite, no dup
        assert_eq!(get_attribute(&d, app, "data-x").as_deref(), Some("2"));
        assert!(remove_attribute(&mut d, app, "data-x").unwrap());
        assert!(!remove_attribute(&mut d, app, "data-x").unwrap());
        assert_eq!(get_attribute(&d, app, "data-x"), None);
        // bad inputs: errors, never panic
        assert!(matches!(set_attribute(&mut d, app, "a b", "v"), Err(DomError::InvalidAttrName(_))));
        assert!(matches!(set_attribute(&mut d, 999_999, "a", "v"), Err(DomError::InvalidNode(_))));
        let text = d.nodes[get_element_by_id(&d, "result").unwrap()].children[0];
        assert!(matches!(set_attribute(&mut d, text, "a", "v"), Err(DomError::WrongKind(_))));
    }

    #[test]
    fn create_append_remove_detach() {
        let mut d = doc();
        let list = get_element_by_id(&d, "list").unwrap();
        let li = create_element(&mut d, "LI").unwrap(); // lowercased
        assert_eq!(tag_name(&d, li), Some("li"));
        let t = create_text(&mut d, "three").unwrap();
        append_child(&mut d, li, t).unwrap();
        append_child(&mut d, list, li).unwrap();
        assert_eq!(get_elements_by_tag_name(&d, "li").len(), 3);
        assert_eq!(text_content(&d, list).as_deref(), Some("onetwothree"));

        // move semantics: appending elsewhere detaches from old parent
        let app = get_element_by_id(&d, "app").unwrap();
        append_child(&mut d, app, li).unwrap();
        assert_eq!(parent(&d, li), Some(app));
        assert_eq!(get_elements_by_tag_name(&d, "li").len(), 3);

        // insert_before + remove_child + detach
        let first = children_elements(&d, list)[0];
        let li0 = create_element(&mut d, "li").unwrap();
        insert_before(&mut d, list, li0, Some(first)).unwrap();
        assert_eq!(children_elements(&d, list)[0], li0);
        remove_child(&mut d, list, li0).unwrap();
        assert_eq!(parent(&d, li0), None);
        assert_eq!(remove_child(&mut d, list, li0), Err(DomError::NotChild));
        assert!(detach(&mut d, li).unwrap());
        assert!(!detach(&mut d, li).unwrap());

        // cycle + bad id + bad tag: errors, no panic
        assert_eq!(append_child(&mut d, list, list), Err(DomError::Cycle));
        let body = get_elements_by_tag_name(&d, "body")[0];
        assert_eq!(append_child(&mut d, list, body), Err(DomError::Cycle));
        assert!(matches!(append_child(&mut d, 999_999, li), Err(DomError::InvalidNode(_))));
        assert!(matches!(create_element(&mut d, "1bad"), Err(DomError::InvalidTag(_))));
        assert!(matches!(create_element(&mut d, "a b"), Err(DomError::InvalidTag(_))));
        assert!(matches!(create_element(&mut d, ""), Err(DomError::InvalidTag(_))));
    }

    #[test]
    fn queries_id_tag_class_selector() {
        let d = doc();
        assert!(get_element_by_id(&d, "app").is_some());
        assert_eq!(get_element_by_id(&d, ""), None);
        assert_eq!(get_element_by_id(&d, "nope"), None);
        assert_eq!(get_elements_by_tag_name(&d, "P").len(), 2);
        assert_eq!(get_elements_by_tag_name(&d, "*").len(), d.element_count());
        assert_eq!(get_elements_by_class_name(&d, "row").len(), 2);
        assert_eq!(get_elements_by_class_name(&d, "row hot").len(), 1);
        assert_eq!(get_elements_by_class_name(&d, "").len(), 0);

        // simple selector forms
        assert_eq!(query_selector(&d, "#app").unwrap(), get_element_by_id(&d, "app"));
        assert_eq!(query_selector_all(&d, ".row").unwrap().len(), 2);
        assert_eq!(query_selector_all(&d, "p").unwrap().len(), 2);
        assert_eq!(query_selector_all(&d, "p.hot").unwrap().len(), 1);
        assert_eq!(query_selector_all(&d, "div#app.wrap").unwrap().len(), 1);
        assert_eq!(query_selector_all(&d, ".row, li").unwrap().len(), 4);
        assert_eq!(query_selector_all(&d, "#app span").unwrap().len(), 1);
        assert_eq!(query_selector(&d, ".missing").unwrap(), None);
        assert_eq!(query_selector_all(&d, "[id]").unwrap().len(), 3);
        assert_eq!(query_selector_all(&d, "[id=\"app\"]").unwrap().len(), 1);
        assert_eq!(query_selector_all(&d, "[id=nope]").unwrap().len(), 0);
        // scoped: descendants only, scope itself excluded
        let app = get_element_by_id(&d, "app").unwrap();
        assert_eq!(query_selector_all_from(&d, app, "p").unwrap().len(), 2);
        assert_eq!(query_selector_from(&d, app, "#app").unwrap(), None);
        // unsupported / malformed: Err, no panic, no guess
        for bad in ["", "p > span", "p:first-child", "[href", "[]", "p..x", "#", ".", "p,", ",p"] {
            assert!(
                matches!(query_selector(&d, bad), Err(DomError::InvalidSelector(_))),
                "selector {bad:?} should error"
            );
        }
        assert!(matches!(query_selector_from(&d, 999_999, "p"), Err(DomError::InvalidNode(_))));
    }

    #[test]
    fn inner_html_get_escapes_and_void() {
        let d = parse_html(
            "<body><div id=\"x\" title=\"a&quot;b&amp;c\">1 &lt; 2 &amp; 3<br><img src=\"i.png\">\
             <script>if (a<b) { go(); }</script><!--hi--></div></body>",
        );
        let x = get_element_by_id(&d, "x").unwrap();
        let html = inner_html(&d, x).unwrap();
        assert!(html.contains("1 &lt; 2 &amp; 3"), "{html}");
        assert!(html.contains("<br>"), "{html}");
        assert!(!html.contains("</br>"), "{html}");
        assert!(html.contains("<img src=\"i.png\">"), "{html}");
        assert!(html.contains("<script>if (a<b) { go(); }</script>"), "{html}");
        assert!(html.contains("<!--hi-->"), "{html}");
        // attribute escaping on the element itself via parent serialization
        let body = get_elements_by_tag_name(&d, "body")[0];
        assert!(inner_html(&d, body).unwrap().contains("title=\"a&quot;b&amp;c\""));
        assert_eq!(inner_html(&d, 999_999), None);
    }

    #[test]
    fn inner_html_set_rows_and_context() {
        let mut d = doc();
        let app = get_element_by_id(&d, "app").unwrap();
        let rows: String = (0..500).map(|i| format!("<div class=\"row\">row {i}</div>")).collect();
        set_inner_html(&mut d, app, &rows).unwrap();
        assert_eq!(query_selector_all_from(&d, app, ".row").unwrap().len(), 500);
        assert_eq!(query_selector_all(&d, "#app .row").unwrap().len(), 500);

        // round-trip: serialize, re-set, structure stable
        let html1 = inner_html(&d, app).unwrap();
        set_inner_html(&mut d, app, &html1).unwrap();
        assert_eq!(inner_html(&d, app).unwrap(), html1);

        // context: <li> into <ul>, <tr> into <tbody>
        let list = get_element_by_id(&d, "list").unwrap();
        set_inner_html(&mut d, list, "<li>a</li><li>b</li><li>c</li>").unwrap();
        assert_eq!(children_elements(&d, list).len(), 3);
        let mut d2 = parse_html("<body><table><tbody id=\"tb\"></tbody></table></body>");
        let tb = get_element_by_id(&d2, "tb").unwrap();
        set_inner_html(&mut d2, tb, "<tr><td>1</td><td>2</td></tr>").unwrap();
        assert_eq!(get_elements_by_tag_name(&d2, "td").len(), 2);

        // old children detached but still addressable (append-only arena)
        let old_first = children_elements(&d, list)[0];
        set_inner_html(&mut d, list, "<li>new</li>").unwrap();
        assert_eq!(parent(&d, old_first), None);
        assert_eq!(text_content(&d, old_first).as_deref(), Some("a"));

        // errors leave target untouched
        let before = inner_html(&d, list).unwrap();
        assert!(matches!(set_inner_html(&mut d, 999_999, "<p>x</p>"), Err(DomError::InvalidNode(_))));
        let huge = "x".repeat(MAX_HTML_LEN + 1);
        assert!(matches!(set_inner_html(&mut d, list, &huge), Err(DomError::TooLarge(_))));
        assert_eq!(inner_html(&d, list).unwrap(), before);
    }

    #[test]
    fn title_get_set() {
        let mut d = doc();
        assert_eq!(get_title(&d), "My Page"); // whitespace collapsed
        assert!(set_title(&mut d, "New Title").unwrap());
        assert_eq!(get_title(&d), "New Title");
        assert_eq!(d.title(), "New Title"); // existing snapshot helper agrees

        // no title but head exists → created in head
        let mut d2 = parse_html("<html><head></head><body>x</body></html>");
        assert_eq!(get_title(&d2), "");
        assert!(set_title(&mut d2, "Made").unwrap());
        assert_eq!(get_title(&d2), "Made");
        let head = get_elements_by_tag_name(&d2, "head")[0];
        assert_eq!(query_selector_from(&d2, head, "title").unwrap().is_some(), true);
    }

    #[test]
    fn selector_attr_whitespace_and_quoted_values() {
        let d = parse_html(
            "<body><div id=\"app\" data-x=\"a b\" data-y=\"a]b\" data-z=\"a,b\">\
             <p class=\"row\" data-n=\"1\">one</p></div><ul><li>i</li></ul></body>",
        );
        // Whitespace / comma / bracket inside a quoted value is literal,
        // not a combinator or group separator (V1 FAIL).
        assert_eq!(query_selector_all(&d, "[data-x=\"a b\"]").unwrap().len(), 1);
        assert_eq!(query_selector_all(&d, "[data-x='a b']").unwrap().len(), 1);
        assert_eq!(query_selector_all(&d, "[data-y=\"a]b\"]").unwrap().len(), 1);
        assert_eq!(query_selector_all(&d, "[data-z=\"a,b\"]").unwrap().len(), 1);
        assert_eq!(query_selector_all(&d, "[data-x=\"a b\"], li").unwrap().len(), 2);
        // Spaces around every token inside the brackets are valid CSS.
        assert_eq!(query_selector_all(&d, "[ id = app ]").unwrap().len(), 1);
        assert_eq!(query_selector_all(&d, "[ data-x = \"a b\" ]").unwrap().len(), 1);
        assert_eq!(query_selector_all(&d, "div [ data-n = \"1\" ]").unwrap().len(), 1);
        assert_eq!(query_selector_all(&d, "p.row[data-n=\"1\"]").unwrap().len(), 1);
        assert_eq!(query_selector_all(&d, "[data-x=\"a  b\"]").unwrap().len(), 0);
        assert_eq!(query_selector_all(&d, "[ID=app]").unwrap().len(), 1); // HTML name case
    }

    #[test]
    fn selector_malformed_errors_not_silently_empty() {
        let d = doc();
        for bad in [
            "[id=]", "[id==app]", "[]", "[=app]", "[id", "[id=\"app]", "[id='app']x",
            "[id = ]", "#123", ".456", "#-1", "[data-n=1]", "[href^=x]", "[class~=row]",
            "[id=app i]", "p > span", "p>span", "p+span", "p~span", "p:first-child",
            "div,,p", "div,", ",div", "*div", "div*", "#", ".", "[id=app]]", "\\#app",
        ] {
            assert!(
                matches!(query_selector(&d, bad), Err(DomError::InvalidSelector(_))),
                "selector {bad:?} should error, not silently match nothing"
            );
        }
        // Valid forms that must keep working.
        assert_eq!(query_selector_all(&d, "[id=\"1\"]").unwrap().len(), 0);
        assert_eq!(query_selector_all(&d, "#app#app").unwrap().len(), 1);
        assert_eq!(query_selector_all(&d, "#app#other").unwrap().len(), 0);
        let d2 = parse_html("<body><div class=\"-a _b\">x</div></body>");
        assert_eq!(query_selector_all(&d2, ".-a").unwrap().len(), 1);
        assert_eq!(query_selector_all(&d2, "._b").unwrap().len(), 1);
    }

    #[test]
    fn attr_count_and_name_caps() {
        let mut d = doc();
        let app = get_element_by_id(&d, "app").unwrap();
        // Name length cap at the exact boundary.
        let ok_name = "a".repeat(MAX_ATTR_NAME_LEN);
        set_attribute(&mut d, app, &ok_name, "v").unwrap();
        let long_name = "a".repeat(MAX_ATTR_NAME_LEN + 1);
        assert!(matches!(
            set_attribute(&mut d, app, &long_name, "v"),
            Err(DomError::TooLarge("attribute name"))
        ));
        assert!(matches!(
            remove_attribute(&mut d, app, &long_name),
            Err(DomError::TooLarge("attribute name"))
        ));
        // Tag length cap (same DoS family).
        assert!(matches!(
            create_element(&mut d, &"a".repeat(MAX_TAG_LEN + 1)),
            Err(DomError::TooLarge("tag name"))
        ));
        // Count cap: fill a fresh element to the cap, next NEW attr
        // errors, updating an existing one still works, and removing
        // one frees a slot. (Unbounded, this was O(n^2): 50k = 27.2s.)
        let el = create_element(&mut d, "div").unwrap();
        for i in 0..MAX_ATTRS_PER_ELEMENT {
            set_attribute(&mut d, el, &format!("data-a{i}"), "v").unwrap();
        }
        assert!(matches!(
            set_attribute(&mut d, el, "data-one-too-many", "v"),
            Err(DomError::TooLarge("attribute count"))
        ));
        set_attribute(&mut d, el, "data-a0", "updated").unwrap();
        assert_eq!(get_attribute(&d, el, "data-a0").as_deref(), Some("updated"));
        assert!(remove_attribute(&mut d, el, "data-a0").unwrap());
        set_attribute(&mut d, el, "data-one-too-many", "v").unwrap();
    }

    #[test]
    fn template_inner_html_parsed_and_set_agree() {
        let mut d = parse_html(
            "<body><div id=\"host\"><template id=\"t\"><tr><td>cell</td></tr></template></div></body>",
        );
        let t = get_element_by_id(&d, "t").unwrap();
        // Parsed contents live in the contents fragment; getter reads it.
        assert_eq!(inner_html(&d, t).as_deref(), Some("<tr><td>cell</td></tr>"));
        assert_eq!(text_content(&d, t).as_deref(), Some("")); // browser-correct
        // Parent serialization inlines template contents too.
        let host = get_element_by_id(&d, "host").unwrap();
        assert_eq!(
            inner_html(&d, host).as_deref(),
            Some("<template id=\"t\"><tr><td>cell</td></tr></template>")
        );
        // Setter writes the same fragment the getter reads.
        set_inner_html(&mut d, t, "<p>hi</p>").unwrap();
        assert_eq!(inner_html(&d, t).as_deref(), Some("<p>hi</p>"));
        set_inner_html(&mut d, t, "<tr><td>x</td></tr>").unwrap();
        assert_eq!(inner_html(&d, t).as_deref(), Some("<tr><td>x</td></tr>"));
        // Script-created template (no contents node yet) behaves the same.
        let t2 = create_element(&mut d, "template").unwrap();
        assert_eq!(inner_html(&d, t2).as_deref(), Some(""));
        set_inner_html(&mut d, t2, "<li>one</li>").unwrap();
        assert_eq!(inner_html(&d, t2).as_deref(), Some("<li>one</li>"));
        assert_eq!(
            outer_html(&d, t2).as_deref(),
            Some("<template><li>one</li></template>")
        );
    }

    #[test]
    fn svg_viewbox_case_preserved() {
        let mut d = parse_html(
            "<body><svg id=\"s\" viewBox=\"0 0 1 1\" preserveAspectRatio=\"none\">\
             <circle r=\"1\"></circle></svg><div id=\"h\"></div></body>",
        );
        let s = get_element_by_id(&d, "s").unwrap();
        assert_eq!(get_attribute(&d, s, "viewBox").as_deref(), Some("0 0 1 1"));
        assert_eq!(get_attribute(&d, s, "preserveAspectRatio").as_deref(), Some("none"));
        // Exact case on foreign elements, like the browser.
        assert_eq!(get_attribute(&d, s, "viewbox"), None);
        // Setting viewBox updates the one attribute, never duplicates it
        // as a second lowercase `viewbox` (V1 FAIL).
        set_attribute(&mut d, s, "viewBox", "0 0 2 2").unwrap();
        let out = outer_html(&d, s).unwrap();
        assert_eq!(out.matches("viewBox=").count(), 1, "{out}");
        assert!(!out.contains("viewbox="), "{out}");
        assert!(out.contains("viewBox=\"0 0 2 2\""), "{out}");
        assert_eq!(query_selector_all(&d, "[viewBox=\"0 0 2 2\"]").unwrap().len(), 1);
        assert!(remove_attribute(&mut d, s, "viewBox").unwrap());
        assert_eq!(get_attribute(&d, s, "viewBox"), None);
        // HTML elements still lowercase attribute names.
        let h = get_element_by_id(&d, "h").unwrap();
        set_attribute(&mut d, h, "DATA-X", "1").unwrap();
        assert_eq!(get_attribute(&d, h, "data-x").as_deref(), Some("1"));
        assert!(outer_html(&d, h).unwrap().contains("data-x=\"1\""));
    }

    #[test]
    fn outer_html_element_void_template_and_bad_ids() {
        let d = parse_html(
            "<body><div id=\"x\" title=\"a&quot;b\">1 &lt; 2<br><img src=\"i.png\"></div>\
             <script>if (a<b) { go(); }</script></body>",
        );
        let x = get_element_by_id(&d, "x").unwrap();
        assert_eq!(
            outer_html(&d, x).as_deref(),
            Some("<div id=\"x\" title=\"a&quot;b\">1 &lt; 2<br><img src=\"i.png\"></div>")
        );
        let img = get_elements_by_tag_name(&d, "img")[0];
        assert_eq!(outer_html(&d, img).as_deref(), Some("<img src=\"i.png\">"));
        let script = get_elements_by_tag_name(&d, "script")[0];
        assert_eq!(
            outer_html(&d, script).as_deref(),
            Some("<script>if (a<b) { go(); }</script>")
        );
        assert_eq!(inner_html(&d, script).as_deref(), Some("if (a<b) { go(); }"));
        // Non-elements and bad ids: None, never panic.
        let text = d.nodes[x].children[0];
        assert_eq!(outer_html(&d, text), None);
        assert_eq!(outer_html(&d, d.root), None);
        assert_eq!(outer_html(&d, usize::MAX), None);
    }

    #[test]
    fn set_title_over_cap_leaves_no_empty_title() {
        let mut d = parse_html("<html><head></head><body>x</body></html>");
        let huge = "x".repeat(MAX_TEXT_LEN + 1);
        assert!(matches!(set_title(&mut d, &huge), Err(DomError::TooLarge(_))));
        assert_eq!(get_elements_by_tag_name(&d, "title").len(), 0);
    }

    #[test]
    fn caps_and_bad_ids_never_panic() {
        let mut d = doc();
        for bad in [usize::MAX, 999_999] {
            assert_eq!(text_content(&d, bad), None);
            assert_eq!(tag_name(&d, bad), None);
            assert_eq!(node_type(&d, bad), None);
            assert_eq!(get_attribute(&d, bad, "id"), None);
            assert!(detach(&mut d, bad).is_err());
            assert!(remove_attribute(&mut d, bad, "id").is_err());
            assert!(set_inner_html(&mut d, bad, "x").is_err());
        }
        // node cap: fill a fresh doc to the cap via create_text on a clone
        // with a pre-grown arena (cheap: extend nodes vec directly).
        let filler = d.nodes[d.root].clone();
        d.nodes.resize(MAX_NODES, filler);
        assert_eq!(create_element(&mut d, "div"), Err(DomError::NodeCap));
        assert_eq!(create_text(&mut d, "x"), Err(DomError::NodeCap));
    }

    #[test]
    fn selector_complexity_cap_and_error_echo_cap() {
        let d = doc();
        // 65 descendant compounds: under the 1 KiB length cap, over the
        // complexity cap -> InvalidSelector, not an O(n*depth*65) match.
        let chain = vec!["div"; MAX_SELECTOR_COMPOUNDS + 1].join(" ");
        assert!(chain.len() <= MAX_SELECTOR_LEN);
        assert!(matches!(
            query_selector_all(&d, &chain),
            Err(DomError::InvalidSelector(_))
        ));
        // At the cap it still parses and matches (no false rejection).
        let at_cap = vec!["div"; MAX_SELECTOR_COMPOUNDS].join(" ");
        assert!(query_selector_all(&d, &at_cap).is_ok());
        // 17 comma groups and a 33-part compound are likewise rejected.
        let groups = vec!["p"; MAX_SELECTOR_GROUPS + 1].join(",");
        assert!(matches!(
            query_selector_all(&d, &groups),
            Err(DomError::InvalidSelector(_))
        ));
        let parts = format!("p{}", ".a".repeat(MAX_SELECTOR_PARTS_PER_COMPOUND + 1));
        assert!(matches!(
            query_selector_all(&d, &parts),
            Err(DomError::InvalidSelector(_))
        ));
        // Error echo is capped: a long page-controlled selector cannot
        // smuggle its full text into a host log via the error message.
        let secret = format!("#{}!", "s".repeat(500));
        match query_selector_all(&d, &secret) {
            Err(DomError::InvalidSelector(msg)) => {
                assert!(msg.len() < 100, "echo too long: {}", msg.len());
                assert!(!msg.contains(&"s".repeat(100)));
            }
            other => panic!("expected InvalidSelector, got {other:?}"),
        }
    }
}
