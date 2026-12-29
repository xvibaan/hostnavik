//! Pure-Rust Accessibility (a11y) tree & audit foundation for HostNavik.
//!
//! Walks a parsed `hostnavik_dom::Document` iteratively (zero recursion risk on
//! deeply nested pages) and extracts semantic ARIA roles, accessible names,
//! landmarks, and concrete accessibility issues (missing `<html lang>`, missing
//! `<img alt>`, unlabeled `<button>`/`<input>`, empty links, heading skips).

use crate::Document;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct A11yNode {
    pub node_id: usize,
    pub role: String,
    pub name: String,
    pub interactive: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct A11yIssue {
    pub code: String,
    pub node_id: usize,
    pub message: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct A11yReport {
    pub has_html_lang: bool,
    pub node_count: usize,
    pub landmark_count: usize,
    pub nodes: Vec<A11yNode>,
    pub issues: Vec<A11yIssue>,
}

fn tag_to_role(tag: &str, explicit_role: Option<&str>) -> Option<&'static str> {
    if let Some(r) = explicit_role {
        let low = r.trim().to_ascii_lowercase();
        match low.as_str() {
            "button" => return Some("button"),
            "link" => return Some("link"),
            "navigation" => return Some("navigation"),
            "main" => return Some("main"),
            "banner" => return Some("banner"),
            "contentinfo" => return Some("contentinfo"),
            "dialog" => return Some("dialog"),
            "textbox" => return Some("textbox"),
            "img" => return Some("img"),
            "heading" => return Some("heading"),
            _ => {}
        }
    }
    match tag {
        "main" => Some("main"),
        "nav" => Some("navigation"),
        "header" => Some("banner"),
        "footer" => Some("contentinfo"),
        "aside" => Some("complementary"),
        "a" => Some("link"),
        "button" => Some("button"),
        "input" | "textarea" => Some("textbox"),
        "select" => Some("combobox"),
        "img" => Some("img"),
        "h1" | "h2" | "h3" | "h4" | "h5" | "h6" => Some("heading"),
        _ => None,
    }
}

/// Extract a bounded accessibility tree and audit report from `doc`.
pub fn build_a11y_report(doc: &Document, max_nodes: usize) -> A11yReport {
    let cap = max_nodes.max(1);
    let mut nodes = Vec::new();
    let mut issues = Vec::new();
    let mut landmark_count = 0usize;
    let mut has_html_lang = false;
    let mut last_heading_level: u8 = 0;

    for id in doc.all() {
        let Some(tag) = doc.tag(id) else { continue };
        let tag_low = tag.to_ascii_lowercase();

        if tag_low == "html" {
            if let Some(lang) = doc.attr(id, "lang") {
                if !lang.trim().is_empty() {
                    has_html_lang = true;
                }
            }
        }

        let explicit_role = doc.attr(id, "role");
        let Some(role) = tag_to_role(&tag_low, explicit_role) else {
            continue;
        };

        if matches!(
            role,
            "main" | "navigation" | "banner" | "contentinfo" | "complementary"
        ) {
            landmark_count += 1;
        }

        let aria_label = doc.attr(id, "aria-label").unwrap_or("").trim();
        let name = if !aria_label.is_empty() {
            aria_label.to_string()
        } else if tag_low == "img" {
            doc.attr(id, "alt").unwrap_or("").trim().to_string()
        } else if tag_low == "input" {
            doc.attr(id, "placeholder")
                .or_else(|| doc.attr(id, "title"))
                .unwrap_or("")
                .trim()
                .to_string()
        } else {
            doc.text_of(id).trim().to_string()
        };

        // Concrete a11y checks
        if tag_low == "img" && doc.attr(id, "alt").is_none() && aria_label.is_empty() {
            issues.push(A11yIssue {
                code: "img-missing-alt".into(),
                node_id: id,
                message: "<img> element missing alt attribute".into(),
            });
        }
        if role == "button" && name.is_empty() {
            issues.push(A11yIssue {
                code: "button-unlabeled".into(),
                node_id: id,
                message: "button missing accessible label".into(),
            });
        }
        if role == "link" && name.is_empty() {
            issues.push(A11yIssue {
                code: "link-empty".into(),
                node_id: id,
                message: "<a> link missing text or aria-label".into(),
            });
        }
        if tag_low.len() == 2 && tag_low.starts_with('h') {
            if let Ok(lvl) = tag_low[1..].parse::<u8>() {
                if (1..=6).contains(&lvl) {
                    if last_heading_level > 0 && lvl > last_heading_level + 1 {
                        issues.push(A11yIssue {
                            code: "heading-skip".into(),
                            node_id: id,
                            message: format!(
                                "heading level skipped from h{last_heading_level} to h{lvl}"
                            ),
                        });
                    }
                    last_heading_level = lvl;
                }
            }
        }

        let interactive = matches!(role, "link" | "button" | "textbox" | "combobox");
        if nodes.len() < cap {
            nodes.push(A11yNode {
                node_id: id,
                role: role.to_string(),
                name: name.chars().take(128).collect(),
                interactive,
            });
        }
    }

    if !has_html_lang {
        issues.push(A11yIssue {
            code: "html-missing-lang".into(),
            node_id: 0,
            message: "<html> element missing lang attribute".into(),
        });
    }

    A11yReport {
        has_html_lang,
        node_count: nodes.len(),
        landmark_count,
        nodes,
        issues,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::parse_html;

    #[test]
    fn a11y_extracts_landmarks_roles_and_flags_issues() {
        let html = r#"<!doctype html><html lang="en"><body>
            <main>
              <h1>Title</h1>
              <h3>Skipped</h3>
              <img src="x.png">
              <button>Save</button>
              <button></button>
              <a href="https://example.com"></a>
            </main>
        </body></html>"#;
        let doc = parse_html(html);
        let rep = build_a11y_report(&doc, 64);
        assert!(rep.has_html_lang);
        assert_eq!(rep.landmark_count, 1);
        assert!(rep.nodes.iter().any(|n| n.role == "button" && n.name == "Save"));
        let codes: Vec<&str> = rep.issues.iter().map(|i| i.code.as_str()).collect();
        assert!(codes.contains(&"img-missing-alt"));
        assert!(codes.contains(&"button-unlabeled"));
        assert!(codes.contains(&"link-empty"));
        assert!(codes.contains(&"heading-skip"));
    }
}
