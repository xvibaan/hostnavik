//! Clean LLM-ready DOM-to-Markdown conversion (pure Rust).

use crate::{Document, NodeKind};

pub fn document_to_markdown(doc: &Document) -> String {
    let mut out = String::new();
    let start = doc.find_tag("body").unwrap_or(doc.root);
    render_node(doc, start, &mut out, 0);
    // Collapse excess blank lines cleanly
    let mut cleaned = Vec::new();
    let mut blanks = 0usize;
    for line in out.lines() {
        let trimmed = line.trim_end();
        if trimmed.is_empty() {
            blanks += 1;
            if blanks <= 1 && !cleaned.is_empty() {
                cleaned.push(String::new());
            }
        } else {
            blanks = 0;
            cleaned.push(trimmed.to_string());
        }
    }
    cleaned.join("\n").trim().to_string()
}

fn render_node(doc: &Document, id: usize, out: &mut String, depth: usize) {
    if depth > 64 || id >= doc.nodes.len() {
        return;
    }
    match &doc.nodes[id].kind {
        NodeKind::Element { name, .. } => {
            let tag = &*name.local;
            if matches!(tag, "script" | "style" | "noscript" | "head" | "meta" | "link") {
                return;
            }
            if doc.attr(id, "hidden").is_some() {
                return;
            }
            match tag {
                "h1" => {
                    out.push_str("\n# ");
                    render_children(doc, id, out, depth + 1);
                    out.push_str("\n\n");
                }
                "h2" => {
                    out.push_str("\n## ");
                    render_children(doc, id, out, depth + 1);
                    out.push_str("\n\n");
                }
                "h3" => {
                    out.push_str("\n### ");
                    render_children(doc, id, out, depth + 1);
                    out.push_str("\n\n");
                }
                "p" | "div" | "section" | "article" | "main" => {
                    out.push('\n');
                    render_children(doc, id, out, depth + 1);
                    out.push('\n');
                }
                "li" => {
                    out.push_str("\n- ");
                    render_children(doc, id, out, depth + 1);
                }
                "a" => {
                    let text = doc.text_of(id);
                    if let Some(href) = doc.attr(id, "href") {
                        if !text.is_empty() {
                            out.push_str(&format!("[{text}]({href})"));
                        }
                    } else {
                        out.push_str(&text);
                    }
                }
                "code" => {
                    let text = doc.text_of(id);
                    out.push_str(&format!("`{text}`"));
                }
                "pre" => {
                    let text = doc.text_of(id);
                    out.push_str(&format!("\n```\n{text}\n```\n"));
                }
                "strong" | "b" => {
                    let text = doc.text_of(id);
                    if !text.is_empty() {
                        out.push_str(&format!("**{text}**"));
                    }
                }
                "br" => out.push('\n'),
                _ => render_children(doc, id, out, depth + 1),
            }
        }
        NodeKind::Text(t) => {
            let collapsed: String = t.split_whitespace().collect::<Vec<_>>().join(" ");
            if !collapsed.is_empty() {
                if !out.is_empty() && !out.ends_with(['\n', ' ', '(', '[']) {
                    out.push(' ');
                }
                out.push_str(&collapsed);
            }
        }
        _ => render_children(doc, id, out, depth + 1),
    }
}

fn render_children(doc: &Document, id: usize, out: &mut String, depth: usize) {
    for &c in &doc.nodes[id].children {
        render_node(doc, c, out, depth);
    }
}
