//! HostNavik index-arena HTML5 DOM (`html5ever`), CSS cascade, DOM mutations,
//! and LLM-ready Markdown extraction.

pub mod a11y;
use std::borrow::Cow;
use std::cell::RefCell;

use html5ever::interface::tree_builder::{ElementFlags, NodeOrText, QuirksMode, TreeSink};
use html5ever::tendril::{StrTendril, TendrilSink};
use html5ever::{parse_document, Attribute, LocalName, Namespace, QualName};
use serde_json::{json, Value};

pub mod css;
pub mod dom_mut;
pub mod markdown;

#[derive(Debug, Clone)]
pub enum NodeKind {
    Document,
    Doctype {
        name: String,
    },
    Element {
        name: QualName,
        attrs: Vec<(String, String)>,
        template_contents: Option<usize>,
    },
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
        match &self.nodes.get(id)?.kind {
            NodeKind::Element { name, .. } => Some(&name.local),
            _ => None,
        }
    }

    pub fn attr(&self, id: usize, key: &str) -> Option<&str> {
        match &self.nodes.get(id)?.kind {
            NodeKind::Element { attrs, .. } => {
                attrs.iter().find(|(k, _)| k.eq_ignore_ascii_case(key)).map(|(_, v)| v.as_str())
            }
            _ => None,
        }
    }

    /// Iterative pre-order walk so arbitrarily deep DOM trees never overflow the Rust stack.
    pub fn walk_iterative(&self, start: usize) -> Vec<usize> {
        let mut out = Vec::new();
        if start >= self.nodes.len() {
            return out;
        }
        let mut stack = vec![start];
        while let Some(id) = stack.pop() {
            out.push(id);
            for &c in self.nodes[id].children.iter().rev() {
                if c < self.nodes.len() {
                    stack.push(c);
                }
            }
        }
        out
    }

    pub fn all(&self) -> Vec<usize> {
        self.walk_iterative(self.root)
    }

    pub fn max_depth(&self) -> usize {
        let mut max_d = 0usize;
        let mut stack = vec![(self.root, 0usize)];
        while let Some((id, d)) = stack.pop() {
            if d > max_d {
                max_d = d;
            }
            for &c in &self.nodes[id].children {
                if c < self.nodes.len() {
                    stack.push((c, d + 1));
                }
            }
        }
        max_d
    }

    pub fn find_tag(&self, tag: &str) -> Option<usize> {
        self.all()
            .into_iter()
            .find(|&id| self.tag(id).map(|t| t.eq_ignore_ascii_case(tag)).unwrap_or(false))
    }

    pub fn text_of(&self, id: usize) -> String {
        let mut parts = Vec::new();
        let mut stack = vec![id];
        while let Some(cur) = stack.pop() {
            if cur >= self.nodes.len() {
                continue;
            }
            match &self.nodes[cur].kind {
                NodeKind::Element { name, .. }
                    if matches!(&*name.local, "script" | "style" | "noscript") =>
                {
                    continue;
                }
                NodeKind::Text(t) => {
                    let t = t.trim();
                    if !t.is_empty() {
                        parts.push(t.to_string());
                    }
                }
                _ => {
                    for &c in self.nodes[cur].children.iter().rev() {
                        stack.push(c);
                    }
                }
            }
        }
        parts.join(" ")
    }

    pub fn title(&self) -> String {
        self.find_tag("title")
            .map(|id| self.text_of(id))
            .unwrap_or_default()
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

    pub fn inline_styles(&self) -> Vec<String> {
        let mut styles = Vec::new();
        for id in self.all() {
            if self.tag(id) == Some("style") {
                let mut css_text = String::new();
                for &c in &self.nodes[id].children {
                    if let NodeKind::Text(t) = &self.nodes[c].kind {
                        css_text.push_str(t);
                    }
                }
                if !css_text.trim().is_empty() {
                    styles.push(css_text);
                }
            }
        }
        styles
    }

    pub fn scripts(&self) -> Vec<(Option<String>, String)> {
        let mut out = Vec::new();
        for id in self.all() {
            if self.tag(id) == Some("script") {
                let script_type = self.attr(id, "type").unwrap_or("").trim().to_ascii_lowercase();
                if !script_type.is_empty()
                    && !matches!(
                        script_type.as_str(),
                        "text/javascript" | "application/javascript" | "module" | "text/ecmascript"
                    )
                {
                    continue;
                }
                let src = self.attr(id, "src").map(str::to_string);
                let mut body = String::new();
                for &c in &self.nodes[id].children {
                    if let NodeKind::Text(t) = &self.nodes[c].kind {
                        body.push_str(t);
                    }
                }
                out.push((src, body));
            }
        }
        out
    }

    pub fn iframes(&self) -> Vec<(usize, Option<String>, Option<String>)> {
        let mut out = Vec::new();
        for id in self.all() {
            if self.tag(id) == Some("iframe") {
                let src = self.attr(id, "src").map(str::to_string);
                let srcdoc = self.attr(id, "srcdoc").map(str::to_string);
                out.push((id, src, srcdoc));
            }
        }
        out
    }

    pub fn element_count(&self) -> usize {
        self.all().iter().filter(|&&id| self.tag(id).is_some()).count()
    }

    pub fn to_markdown(&self) -> String {
        markdown::document_to_markdown(self)
    }

    pub fn to_cdp_json(&self, id: usize, depth: usize) -> Value {
        let children: Vec<Value> = if depth > 64 {
            vec![]
        } else {
            self.nodes[id]
                .children
                .iter()
                .map(|&c| self.to_cdp_json(c, depth + 1))
                .collect()
        };
        match &self.nodes[id].kind {
            NodeKind::Document => json!({
                "nodeId": id, "nodeType": 9, "nodeName": "#document", "children": children
            }),
            NodeKind::Doctype { name } => json!({
                "nodeId": id, "nodeType": 10, "nodeName": name, "children": children
            }),
            NodeKind::Element { name, attrs, .. } => json!({
                "nodeId": id,
                "nodeType": 1,
                "nodeName": name.local.to_uppercase(),
                "localName": &*name.local,
                "attributes": attrs.iter().flat_map(|(k, v)| [k.clone(), v.clone()]).collect::<Vec<_>>(),
                "children": children
            }),
            NodeKind::Text(t) => json!({
                "nodeId": id, "nodeType": 3, "nodeName": "#text", "nodeValue": t, "children": children
            }),
            NodeKind::Comment(t) => json!({
                "nodeId": id, "nodeType": 8, "nodeName": "#comment", "nodeValue": t, "children": children
            }),
        }
    }
}

struct Sink {
    nodes: RefCell<Vec<Node>>,
    quirks: RefCell<String>,
}

impl Sink {
    fn new() -> Self {
        Sink {
            nodes: RefCell::new(vec![Node {
                kind: NodeKind::Document,
                parent: None,
                children: vec![],
            }]),
            quirks: RefCell::new("no-quirks".into()),
        }
    }
    fn push(&self, kind: NodeKind) -> usize {
        let mut n = self.nodes.borrow_mut();
        n.push(Node {
            kind,
            parent: None,
            children: vec![],
        });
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
    fn ns(&self) -> &Namespace {
        &self.ns
    }
    fn local_name(&self) -> &LocalName {
        &self.local
    }
}

impl TreeSink for Sink {
    type Handle = usize;
    type Output = Document;
    type ElemName<'a> = NameRef;

    fn finish(self) -> Document {
        Document {
            nodes: self.nodes.into_inner(),
            root: 0,
            quirks: self.quirks.into_inner(),
        }
    }
    fn parse_error(&self, _msg: Cow<'static, str>) {}
    fn get_document(&self) -> usize {
        0
    }
    fn elem_name<'a>(&'a self, target: &'a usize) -> NameRef {
        match &self.nodes.borrow()[*target].kind {
            NodeKind::Element { name, .. } => NameRef {
                ns: name.ns.clone(),
                local: name.local.clone(),
            },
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
        self.push(NodeKind::Element {
            name,
            attrs,
            template_contents,
        })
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
        let id = self.push(NodeKind::Doctype {
            name: name.to_string(),
        });
        self.append_node(0, id);
    }
    fn get_template_contents(&self, target: &usize) -> usize {
        match &self.nodes.borrow()[*target].kind {
            NodeKind::Element {
                template_contents: Some(c),
                ..
            } => *c,
            _ => panic!("not a template"),
        }
    }
    fn same_node(&self, x: &usize, y: &usize) -> bool {
        x == y
    }
    fn set_quirks_mode(&self, mode: QuirksMode) {
        *self.quirks.borrow_mut() = format!("{mode:?}");
    }
    fn append_before_sibling(&self, sibling: &usize, new_node: NodeOrText<usize>) {
        let parent = self.nodes.borrow()[*sibling].parent.unwrap_or(0);
        let child = match new_node {
            NodeOrText::AppendNode(id) => {
                self.detach(id);
                id
            }
            NodeOrText::AppendText(t) => self.push(NodeKind::Text(t.to_string())),
        };
        let mut n = self.nodes.borrow_mut();
        n[child].parent = Some(parent);
        let pos = n[parent]
            .children
            .iter()
            .position(|&c| c == *sibling)
            .unwrap_or(n[parent].children.len());
        n[parent].children.insert(pos, child);
    }
    fn add_attrs_if_missing(&self, target: &usize, attrs: Vec<Attribute>) {
        if let NodeKind::Element {
            attrs: existing, ..
        } = &mut self.nodes.borrow_mut()[*target].kind
        {
            for a in attrs {
                let k = a.name.local.to_string();
                if !existing.iter().any(|(ek, _)| ek == &k) {
                    existing.push((k, a.value.to_string()));
                }
            }
        }
    }
    fn remove_from_parent(&self, target: &usize) {
        self.detach(*target);
    }
    fn reparent_children(&self, node: &usize, new_parent: &usize) {
        let kids: Vec<usize> = self.nodes.borrow_mut()[*node].children.drain(..).collect();
        for c in kids {
            self.append_node(*new_parent, c);
        }
    }
}

pub fn parse_html(html: &str) -> Document {
    parse_document(Sink::new(), Default::default()).one(html)
}
