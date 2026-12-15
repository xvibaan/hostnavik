//! Pure-Rust CSS parser, specificity cascade, and computed style resolver
//! powered by `cssparser` for HostNavik's layout and painting pipeline.

use crate::{Document, NodeKind};
use cssparser::{Parser, ParserInput, Token};
use std::collections::HashMap;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Display {
    Block,
    Inline,
    Flex,
    Grid,
    None,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FlexDir {
    Row,
    Column,
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Rgba {
    pub r: u8,
    pub g: u8,
    pub b: u8,
    pub a: u8,
}

#[derive(Debug, Clone)]
pub struct ComputedStyle {
    pub display: Display,
    pub flex_direction: FlexDir,
    pub width: Option<f32>,
    pub height: Option<f32>,
    pub margin: [f32; 4],  // top, right, bottom, left
    pub padding: [f32; 4], // top, right, bottom, left
    pub gap: f32,
    pub font_size: f32,
    pub font_weight_bold: bool,
    pub color: Rgba,
    pub background_color: Option<Rgba>,
    pub opacity: f32,
    pub visibility_hidden: bool,
}

impl Default for ComputedStyle {
    fn default() -> Self {
        Self {
            display: Display::Block,
            flex_direction: FlexDir::Row,
            width: None,
            height: None,
            margin: [0.0; 4],
            padding: [0.0; 4],
            gap: 0.0,
            font_size: 16.0,
            font_weight_bold: false,
            color: Rgba {
                r: 20,
                g: 24,
                b: 31,
                a: 255,
            },
            background_color: None,
            opacity: 1.0,
            visibility_hidden: false,
        }
    }
}

#[derive(Debug, Clone)]
pub struct CssRule {
    pub selector: String,
    pub specificity: (u32, u32, u32),
    pub declarations: Vec<(String, String)>,
}

/// Parse a stylesheet into rules using `cssparser` tokenization.
pub fn parse_stylesheet(css: &str) -> Vec<CssRule> {
    let mut rules = Vec::new();
    let mut input = ParserInput::new(css);
    let mut parser = Parser::new(&mut input);

    while !parser.is_exhausted() {
        let mut selector_parts = Vec::new();
        let mut found_block = false;
        let mut declarations = Vec::new();

        while let Ok(tok) = parser.next_including_whitespace() {
            match tok {
                Token::CurlyBracketBlock => {
                    found_block = true;
                    let decl_str = parser
                        .parse_nested_block(|nested| {
                            let mut raw = String::new();
                            while let Ok(t) = nested.next_including_whitespace() {
                                if let Token::Function(f) = t {
                                    raw.push_str(&format!("{f}("));
                                    let inner = nested
                                        .parse_nested_block(|fn_p| {
                                            let mut s = String::new();
                                            while let Ok(ft) = fn_p.next_including_whitespace() {
                                                s.push_str(&token_to_str(ft));
                                            }
                                            Ok::<String, cssparser::ParseError<'_, ()>>(s)
                                        })
                                        .unwrap_or_default();
                                    raw.push_str(&inner);
                                    raw.push(')');
                                } else {
                                    raw.push_str(&token_to_str(t));
                                }
                            }
                            Ok::<String, cssparser::ParseError<'_, ()>>(raw)
                        })
                        .unwrap_or_default();
                    declarations = parse_declarations(&decl_str);
                    break;
                }
                Token::AtKeyword(_) => {
                    // Skip @media/@keyframes block safely
                    while let Ok(t) = parser.next() {
                        if matches!(t, Token::CurlyBracketBlock | Token::Semicolon) {
                            break;
                        }
                    }
                    selector_parts.clear();
                    break;
                }
                other => selector_parts.push(token_to_str(other)),
            }
        }

        if found_block {
            let full_sel = selector_parts.concat();
            for sel in full_sel.split(',') {
                let sel = sel.trim();
                if !sel.is_empty() && !declarations.is_empty() {
                    rules.push(CssRule {
                        selector: sel.to_string(),
                        specificity: compute_specificity(sel),
                        declarations: declarations.clone(),
                    });
                }
            }
        }
    }
    rules
}

fn token_to_str(t: &Token<'_>) -> String {
    match t {
        Token::Ident(s) => s.to_string(),
        Token::IDHash(s) | Token::Hash(s) => format!("#{s}"),
        Token::Delim(c) => c.to_string(),
        Token::Colon => ":".into(),
        Token::Semicolon => ";".into(),
        Token::Comma => ",".into(),
        Token::WhiteSpace(_) => " ".into(),
        Token::Number { value, .. } => format!("{value}"),
        Token::Dimension { value, unit, .. } => format!("{value}{unit}"),
        Token::Percentage { unit_value, .. } => format!("{}%", unit_value * 100.0),
        Token::QuotedString(s) => format!("\"{s}\""),
        Token::Function(f) => format!("{f}("),
        Token::CloseParenthesis => ")".into(),
        _ => String::new(),
    }
}

pub fn parse_declarations(raw: &str) -> Vec<(String, String)> {
    let mut out = Vec::new();
    for part in raw.split(';') {
        if let Some((k, v)) = part.split_once(':') {
            let k = k.trim().to_ascii_lowercase();
            let v = v.trim().trim_end_matches("!important").trim().to_string();
            if !k.is_empty() && !v.is_empty() {
                out.push((k, v));
            }
        }
    }
    out
}

fn compute_specificity(sel: &str) -> (u32, u32, u32) {
    let mut ids = 0;
    let mut classes = 0;
    let mut tags = 0;
    for part in sel.split_whitespace() {
        for seg in part.split('>') {
            let seg = seg.trim();
            if seg.is_empty() || seg == "*" {
                continue;
            }
            if seg.starts_with('#') {
                ids += 1;
            } else if seg.starts_with('.') {
                classes += 1;
            } else {
                tags += 1;
                classes += seg.matches('.').count() as u32;
                ids += seg.matches('#').count() as u32;
            }
        }
    }
    (ids, classes, tags)
}

fn matches_simple(doc: &Document, node_id: usize, simple: &str) -> bool {
    let simple = simple.trim();
    if simple == "*" {
        return doc.tag(node_id).is_some();
    }
    let Some(tag_name) = doc.tag(node_id) else {
        return false;
    };
    let mut want_tag: Option<&str> = None;
    let mut want_id: Option<&str> = None;
    let mut want_classes: Vec<&str> = Vec::new();

    let mut i = 0;
    let bytes = simple.as_bytes();
    while i < bytes.len() {
        let start = i;
        if bytes[i] == b'#' {
            i += 1;
            let s = i;
            while i < bytes.len() && bytes[i] != b'.' && bytes[i] != b'#' {
                i += 1;
            }
            want_id = Some(&simple[s..i]);
        } else if bytes[i] == b'.' {
            i += 1;
            let s = i;
            while i < bytes.len() && bytes[i] != b'.' && bytes[i] != b'#' {
                i += 1;
            }
            want_classes.push(&simple[s..i]);
        } else {
            while i < bytes.len() && bytes[i] != b'.' && bytes[i] != b'#' {
                i += 1;
            }
            want_tag = Some(&simple[start..i]);
        }
    }

    if let Some(t) = want_tag {
        if !tag_name.eq_ignore_ascii_case(t) {
            return false;
        }
    }
    if let Some(id) = want_id {
        if doc.attr(node_id, "id") != Some(id) {
            return false;
        }
    }
    if !want_classes.is_empty() {
        let cls = doc.attr(node_id, "class").unwrap_or("");
        let node_classes: Vec<&str> = cls.split_whitespace().collect();
        for c in want_classes {
            if !node_classes.contains(&c) {
                return false;
            }
        }
    }
    true
}

pub fn matches_selector(doc: &Document, node_id: usize, selector: &str) -> bool {
    let parts: Vec<&str> = selector.split_whitespace().collect();
    if parts.is_empty() {
        return false;
    }
    if !matches_simple(doc, node_id, parts[parts.len() - 1]) {
        return false;
    }
    let mut cur = node_id;
    for &part in parts[..parts.len() - 1].iter().rev() {
        if part == ">" {
            continue;
        }
        let mut found = false;
        while let Some(p) = doc.nodes[cur].parent {
            cur = p;
            if matches_simple(doc, cur, part) {
                found = true;
                break;
            }
        }
        if !found {
            return false;
        }
    }
    true
}

fn parse_px(v: &str) -> Option<f32> {
    let s = v.trim().to_ascii_lowercase();
    if let Some(n) = s.strip_suffix("px") {
        n.trim().parse::<f32>().ok()
    } else if let Some(n) = s.strip_suffix("rem") {
        n.trim().parse::<f32>().ok().map(|x| x * 16.0)
    } else if let Some(n) = s.strip_suffix("em") {
        n.trim().parse::<f32>().ok().map(|x| x * 16.0)
    } else if s == "0" {
        Some(0.0)
    } else {
        s.parse::<f32>().ok()
    }
}

pub fn parse_color(v: &str) -> Option<Rgba> {
    let s = v.trim().to_ascii_lowercase();
    if let Some(hex) = s.strip_prefix('#') {
        if hex.len() == 6 {
            let r = u8::from_str_radix(&hex[0..2], 16).ok()?;
            let g = u8::from_str_radix(&hex[2..4], 16).ok()?;
            let b = u8::from_str_radix(&hex[4..6], 16).ok()?;
            return Some(Rgba { r, g, b, a: 255 });
        } else if hex.len() == 3 {
            let r = u8::from_str_radix(&hex[0..1], 16).ok()? * 17;
            let g = u8::from_str_radix(&hex[1..2], 16).ok()? * 17;
            let b = u8::from_str_radix(&hex[2..3], 16).ok()? * 17;
            return Some(Rgba { r, g, b, a: 255 });
        }
    }
    if let Some(inner) = s.strip_prefix("rgb(").and_then(|x| x.strip_suffix(')')) {
        let parts: Vec<&str> = inner.split(',').collect();
        if parts.len() == 3 {
            let r = parts[0].trim().parse::<u8>().ok()?;
            let g = parts[1].trim().parse::<u8>().ok()?;
            let b = parts[2].trim().parse::<u8>().ok()?;
            return Some(Rgba { r, g, b, a: 255 });
        }
    }
    if let Some(inner) = s.strip_prefix("rgba(").and_then(|x| x.strip_suffix(')')) {
        let parts: Vec<&str> = inner.split(',').collect();
        if parts.len() == 4 {
            let r = parts[0].trim().parse::<u8>().ok()?;
            let g = parts[1].trim().parse::<u8>().ok()?;
            let b = parts[2].trim().parse::<u8>().ok()?;
            let a_f = parts[3].trim().parse::<f32>().ok()?.clamp(0.0, 1.0);
            return Some(Rgba { r, g, b, a: (a_f * 255.0).round() as u8 });
        }
    }
    match s.as_str() {
        "white" => Some(Rgba { r: 255, g: 255, b: 255, a: 255 }),
        "black" => Some(Rgba { r: 0, g: 0, b: 0, a: 255 }),
        "red" => Some(Rgba { r: 220, g: 38, b: 38, a: 255 }),
        "blue" => Some(Rgba { r: 37, g: 99, b: 235, a: 255 }),
        "green" => Some(Rgba { r: 22, g: 163, b: 74, a: 255 }),
        "gray" | "grey" => Some(Rgba { r: 107, g: 114, b: 128, a: 255 }),
        "transparent" => Some(Rgba { r: 0, g: 0, b: 0, a: 0 }),
        _ => None,
    }
}

fn apply_declaration(style: &mut ComputedStyle, prop: &str, val: &str) {
    match prop {
        "display" => match val.to_ascii_lowercase().as_str() {
            "none" => style.display = Display::None,
            "flex" => style.display = Display::Flex,
            "grid" => style.display = Display::Grid,
            "inline" | "inline-block" => style.display = Display::Inline,
            _ => style.display = Display::Block,
        },
        "flex-direction" => {
            style.flex_direction = if val.eq_ignore_ascii_case("column") {
                FlexDir::Column
            } else {
                FlexDir::Row
            };
        }
        "width" => style.width = parse_px(val),
        "height" => style.height = parse_px(val),
        "gap" => {
            if let Some(g) = parse_px(val) {
                style.gap = g;
            }
        }
        "margin" => {
            if let Some(m) = parse_px(val) {
                style.margin = [m; 4];
            }
        }
        "padding" => {
            if let Some(p) = parse_px(val) {
                style.padding = [p; 4];
            }
        }
        "font-size" => {
            if let Some(fs) = parse_px(val) {
                style.font_size = fs.clamp(6.0, 128.0);
            }
        }
        "font-weight" => {
            style.font_weight_bold = val.eq_ignore_ascii_case("bold")
                || val.parse::<u32>().map(|w| w >= 600).unwrap_or(false);
        }
        "color" => {
            if let Some(c) = parse_color(val) {
                style.color = c;
            }
        }
        "background" | "background-color" => {
            if let Some(c) = parse_color(val) {
                style.background_color = Some(c);
            }
        }
        "opacity" => {
            if let Ok(o) = val.parse::<f32>() {
                style.opacity = o.clamp(0.0, 1.0);
            }
        }
        "visibility" => {
            style.visibility_hidden = val.eq_ignore_ascii_case("hidden");
        }
        _ => {}
    }
}

/// Compute cascaded styles for all nodes in a `Document`.
pub fn compute_styles(doc: &Document) -> HashMap<usize, ComputedStyle> {
    compute_styles_with_sheets(doc, &[])
}

pub fn compute_styles_with_sheets(doc: &Document, extra_sheets: &[String]) -> HashMap<usize, ComputedStyle> {
    let mut rules = Vec::new();
    for sheet in extra_sheets {
        rules.extend(parse_stylesheet(sheet));
    }
    for sheet in doc.inline_styles() {
        rules.extend(parse_stylesheet(&sheet));
    }
    let mut styles: HashMap<usize, ComputedStyle> = HashMap::new();

    for id in doc.all() {
        let mut style = ComputedStyle::default();
        if let NodeKind::Element { name, .. } = &doc.nodes[id].kind {
            match &*name.local {
                "head" | "script" | "style" | "meta" | "link" | "title" | "noscript" => {
                    style.display = Display::None;
                }
                "h1" => {
                    style.font_size = 28.0;
                    style.font_weight_bold = true;
                    style.margin = [12.0, 0.0, 10.0, 0.0];
                }
                "h2" => {
                    style.font_size = 22.0;
                    style.font_weight_bold = true;
                    style.margin = [10.0, 0.0, 8.0, 0.0];
                }
                "h3" => {
                    style.font_size = 18.0;
                    style.font_weight_bold = true;
                    style.margin = [8.0, 0.0, 6.0, 0.0];
                }
                "p" => {
                    style.margin = [6.0, 0.0, 6.0, 0.0];
                }
                "span" | "a" | "strong" | "em" | "code" => {
                    style.display = Display::Inline;
                }
                _ => {}
            }
            if doc.attr(id, "hidden").is_some() {
                style.display = Display::None;
            }
        }

        // Apply matching stylesheet rules ordered by specificity then source order
        let mut matched: Vec<((u32, u32, u32), usize, &CssRule)> = rules
            .iter()
            .enumerate()
            .filter(|(_, r)| matches_selector(doc, id, &r.selector))
            .map(|(idx, r)| (r.specificity, idx, r))
            .collect();
        matched.sort_by_key(|(spec, idx, _)| (*spec, *idx));
        for (_, _, rule) in matched {
            for (k, v) in &rule.declarations {
                apply_declaration(&mut style, k, v);
            }
        }

        // Apply inline style="" attribute (highest specificity)
        if let Some(inline) = doc.attr(id, "style") {
            for (k, v) in parse_declarations(inline) {
                apply_declaration(&mut style, &k, &v);
            }
        }

        styles.insert(id, style);
    }
    styles
}
