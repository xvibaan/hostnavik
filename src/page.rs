//! HostNavik page parser (fix5 Team4, 2026-12-13 IST) — original,
//! staging. Fetch hue HTML se (1) seed DOM ped aur (2) inline script
//! nikaalta hai, taaki JS runner khaali DOM ki jagah asal page par
//! chale. Ye poora HTML5 parser NAHI hai: chhota bounded tokenizer
//! hai, seema neeche saaf hai. Galat/malformed HTML par tolerant hai
//! (unclosed tag EOF par band, stray close ignore), par har cap
//! sakht hai — cap cross ho to kata hua hissa gin kar bataya jata
//! hai, chup-chaap aadha page "poora" nahi banta.
//!
//! Suraksha seema (aage ka asar soch kar):
//! - External `<script src>` kabhi fetch/execute nahi hota (subresource
//!   SSRF surface khulta hi nahi); gin kar skipped bataya jata hai.
//! - `type=module` aur gair-JS type skip (module semantics alag hai).
//! - Seed me `on*` attr aur `javascript:` href/src nahi jaate.
//! - Script size/ginti cap cross = woh script skip (kata hua script
//!   chalana semantics badal deta, isliye truncate-execute kabhi nahi).
//! - Order seema: seed poora DOM pehle, phir script document order
//!   me. Browser me head script baad ke DOM ko nahi dekh sakta; yahan
//!   dekh lega — ye jaan-bujh kar likhi seema hai, parity daava nahi.

pub const MAX_HTML_BYTES: usize = 2 * 1024 * 1024;
pub const MAX_SEED_NODES: usize = 497; // runner MAX_NODES 500 - html/head/body
pub const MAX_SEED_DEPTH: usize = 128;
pub const MAX_ATTRS: usize = 32;
pub const MAX_ATTR_VALUE_CHARS: usize = 4096;
pub const MAX_TEXT_CHARS: usize = 4096;
pub const MAX_TITLE_CHARS: usize = 256;
pub const MAX_SCRIPTS: usize = 32;
pub const MAX_SCRIPT_BYTES: usize = 256 * 1024;
pub const MAX_SCRIPTS_TOTAL_BYTES: usize = 512 * 1024;

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PageStats {
    pub seed_nodes: usize,
    pub seed_skipped_nodes: usize,
    pub seed_truncated: bool,
    pub attrs_stripped: usize,
    pub scripts_inline: usize,
    pub scripts_external_skipped: usize,
    pub scripts_type_skipped: usize,
    pub scripts_oversize_skipped: usize,
    pub scripts_total_bytes: usize,
}

#[derive(Clone)]
pub struct ParsedPage {
    pub title: String,
    /// Seed ped ka JSON (runner payload ke `seed` field ke liye).
    pub seed_json: String,
    pub scripts: Vec<String>,
    pub stats: PageStats,
}

#[derive(Clone)]
enum Node {
    Element {
        tag: String,
        attrs: Vec<(String, String)>,
        children: Vec<Node>,
    },
    Text(String),
}

const VOID: &[&str] = &[
    "area", "base", "br", "col", "embed", "hr", "img", "input", "link", "meta", "param",
    "source", "track", "wbr",
];
/// Ye element seed me nahi jaate (head/meta/style aadi). Script alag
/// raaste se nikalta hai; title alag.
const DROP_SEED: &[&str] = &[
    "html", "head", "meta", "link", "base", "style", "title", "script", "noscript",
    "template", "iframe", "object", "embed", "frame", "frameset",
];

fn is_void(tag: &str) -> bool {
    VOID.contains(&tag)
}

/// Entity decode: named amp/lt/gt/quot/apos/nbsp + numeric decimal/hex.
/// Ajnabee entity jaisa hai waisa rehta hai. Output cap chars tak.
fn decode_entities(s: &str, cap_chars: usize) -> (String, bool) {
    let mut out = String::new();
    let mut chars = 0usize;
    let mut truncated = false;
    let mut rest = s;
    let push = |out: &mut String, chars: &mut usize, truncated: &mut bool, c: char| {
        if *chars >= cap_chars {
            *truncated = true;
        } else {
            out.push(c);
            *chars += 1;
        }
    };
    while let Some(idx) = rest.find('&') {
        for c in rest[..idx].chars() {
            push(&mut out, &mut chars, &mut truncated, c);
        }
        let after = &rest[idx + 1..];
        let semi = after.find(';').filter(|&i| i <= 10);
        let decoded: Option<(char, usize)> = semi.and_then(|i| {
            let body = &after[..i];
            let c = match body {
                "amp" => Some('&'),
                "lt" => Some('<'),
                "gt" => Some('>'),
                "quot" => Some('"'),
                "apos" => Some('\''),
                "nbsp" => Some('\u{00a0}'),
                _ => {
                    let num = if let Some(hex) =
                        body.strip_prefix("#x").or_else(|| body.strip_prefix("#X"))
                    {
                        u32::from_str_radix(hex, 16).ok()
                    } else if let Some(dec) = body.strip_prefix('#') {
                        dec.parse::<u32>().ok()
                    } else {
                        None
                    };
                    num.and_then(char::from_u32).filter(|c| *c != '\0')
                }
            };
            c.map(|c| (c, i + 2)) // '&' + body + ';'
        });
        match decoded {
            Some((c, consumed)) => {
                push(&mut out, &mut chars, &mut truncated, c);
                rest = &rest[idx + consumed..];
            }
            None => {
                push(&mut out, &mut chars, &mut truncated, '&');
                rest = after;
            }
        }
        if truncated && out.len() > cap_chars * 4 {
            break;
        }
    }
    for c in rest.chars() {
        push(&mut out, &mut chars, &mut truncated, c);
    }
    (out, truncated)
}

/// JSON string escape (serde nahi joda — supply-chain/RAM seema).
pub fn json_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

fn node_json(node: &Node, out: &mut String) {
    match node {
        Node::Text(t) => {
            out.push_str("{\"text\":");
            out.push_str(&json_escape(t));
            out.push('}');
        }
        Node::Element { tag, attrs, children } => {
            out.push_str("{\"tag\":");
            out.push_str(&json_escape(tag));
            out.push_str(",\"attrs\":[");
            for (i, (k, v)) in attrs.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                out.push('[');
                out.push_str(&json_escape(k));
                out.push(',');
                out.push_str(&json_escape(v));
                out.push(']');
            }
            out.push_str("],\"children\":[");
            for (i, c) in children.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                node_json(c, out);
            }
            out.push_str("]}");
        }
    }
}

struct Frame {
    tag: String,
    attrs: Vec<(String, String)>,
    children: Vec<Node>,
    /// Seed me jayega ya sirf structure gin-ti ke liye hai (drop/depth/cap).
    seeded: bool,
}

pub fn parse_html(html: &str) -> ParsedPage {
    let mut stats = PageStats::default();
    let mut title = String::new();
    let mut scripts: Vec<String> = Vec::new();
    let mut root: Vec<Node> = Vec::new();
    let mut stack: Vec<Frame> = Vec::new();
    let bytes = html.as_bytes();
    let lower = html.to_ascii_lowercase();
    let mut i = 0usize;

    let attach = |root: &mut Vec<Node>, stack: &mut Vec<Frame>, node: Node| {
        if let Some(top) = stack.last_mut() {
            if top.seeded {
                top.children.push(node);
            }
        } else {
            root.push(node);
        }
    };

    while i < bytes.len() {
        if bytes[i] != b'<' {
            // Text run agle '<' tak.
            let start = i;
            while i < bytes.len() && bytes[i] != b'<' {
                i += 1;
            }
            let raw = &html[start..i];
            if raw.trim().is_empty() {
                continue; // whitespace-only text seed nahi (node cap bacha)
            }
            // Text tabhi phenko jab sabse upar wala band-frame drop
            // wala ho (head/style aadi). <html> poore document khula
            // rehta hai, isliye poori stack dekhna galat tha — body
            // ke andar ka text bhi kat jata tha (test se pakda).
            let mut in_dropped = false;
            for f in stack.iter().rev() {
                if f.seeded {
                    break;
                }
                if DROP_SEED.contains(&f.tag.as_str()) {
                    in_dropped = true;
                    break;
                }
            }
            if in_dropped {
                continue;
            }
            if stats.seed_nodes >= MAX_SEED_NODES {
                stats.seed_skipped_nodes += 1;
                stats.seed_truncated = true;
                continue;
            }
            let (text, trunc) = decode_entities(raw, MAX_TEXT_CHARS);
            if trunc {
                stats.seed_truncated = true;
            }
            stats.seed_nodes += 1;
            attach(&mut root, &mut stack, Node::Text(text));
            continue;
        }
        // '<' se shuru: comment / doctype / bogus / end / start.
        if lower[i..].starts_with("<!--") {
            match lower[i + 4..].find("-->") {
                Some(end) => i += 4 + end + 3,
                None => break,
            }
            continue;
        }
        if i + 1 >= bytes.len() {
            break;
        }
        let next = bytes[i + 1];
        if next == b'!' || next == b'?' {
            match html[i..].find('>') {
                Some(end) => i += end + 1,
                None => break,
            }
            continue;
        }
        if next == b'/' {
            // End tag.
            let gt = match html[i..].find('>') {
                Some(e) => i + e,
                None => break,
            };
            let name: String = html[i + 2..gt]
                .trim()
                .chars()
                .take_while(|c| c.is_ascii_alphanumeric() || *c == '-')
                .collect::<String>()
                .to_ascii_lowercase();
            i = gt + 1;
            if name.is_empty() || is_void(&name) {
                continue;
            }
            // Stack me woh frame mile to use aur upar walo ko band karo.
            if let Some(pos) = stack.iter().rposition(|f| f.tag == name) {
                while stack.len() > pos {
                    let frame = stack.pop().unwrap();
                    if frame.seeded && frame.tag != "body" {
                        attach(
                            &mut root,
                            &mut stack,
                            Node::Element {
                                tag: frame.tag,
                                attrs: frame.attrs,
                                children: frame.children,
                            },
                        );
                    } else if frame.tag == "body" {
                        // Body ke children hi root hain.
                        root.extend(frame.children);
                    }
                }
            }
            continue;
        }
        if !next.is_ascii_alphabetic() {
            // '<' akela text hai.
            i += 1;
            continue;
        }
        // Start tag: naam + attr, '>' tak (quote ke andar '>' nahi gin-te).
        let tag_start = i + 1;
        let mut j = tag_start;
        while j < bytes.len()
            && (bytes[j].is_ascii_alphanumeric() || bytes[j] == b'-')
        {
            j += 1;
        }
        let tag = lower[tag_start..j].to_string();
        let mut attrs: Vec<(String, String)> = Vec::new();
        let mut self_closing = false;
        let mut closed = false;
        while j < bytes.len() {
            while j < bytes.len() && bytes[j].is_ascii_whitespace() {
                j += 1;
            }
            if j >= bytes.len() {
                break;
            }
            if bytes[j] == b'>' {
                j += 1;
                closed = true;
                break;
            }
            if bytes[j] == b'/' {
                if j + 1 < bytes.len() && bytes[j + 1] == b'>' {
                    self_closing = true;
                    j += 2;
                    closed = true;
                    break;
                }
                j += 1;
                continue;
            }
            // Attr naam.
            let astart = j;
            while j < bytes.len()
                && !bytes[j].is_ascii_whitespace()
                && bytes[j] != b'='
                && bytes[j] != b'>'
                && bytes[j] != b'/'
            {
                j += 1;
            }
            if j == astart {
                j += 1;
                continue;
            }
            let aname = lower[astart..j].to_string();
            while j < bytes.len() && bytes[j].is_ascii_whitespace() {
                j += 1;
            }
            let mut avalue = String::new();
            if j < bytes.len() && bytes[j] == b'=' {
                j += 1;
                while j < bytes.len() && bytes[j].is_ascii_whitespace() {
                    j += 1;
                }
                if j < bytes.len() && (bytes[j] == b'"' || bytes[j] == b'\'') {
                    let quote = bytes[j];
                    j += 1;
                    let vstart = j;
                    while j < bytes.len() && bytes[j] != quote {
                        j += 1;
                    }
                    avalue = html[vstart..j].to_string();
                    if j < bytes.len() {
                        j += 1;
                    }
                } else {
                    let vstart = j;
                    while j < bytes.len()
                        && !bytes[j].is_ascii_whitespace()
                        && bytes[j] != b'>'
                    {
                        j += 1;
                    }
                    avalue = html[vstart..j].to_string();
                }
            }
            if attrs.iter().any(|(k, _)| *k == aname) {
                continue; // duplicate attr: pehla jeeta (browser niyam)
            }
            let (decoded, trunc) = decode_entities(&avalue, MAX_ATTR_VALUE_CHARS);
            if trunc {
                stats.seed_truncated = true;
            }
            attrs.push((aname, decoded));
        }
        if !closed {
            break; // adhoora tag EOF par: phenk do
        }
        i = j;

        // Raw-text element: script/style/textarea/title ka content
        // tag-tokenize nahi hota, seedha </tag tak.
        if matches!(tag.as_str(), "script" | "style" | "textarea" | "title")
            && !self_closing
        {
            let close_pat = format!("</{tag}");
            let (content, after) = match lower[i..].find(&close_pat) {
                Some(pos) => {
                    let content = &html[i..i + pos];
                    let gt = html[i + pos..].find('>').map(|e| i + pos + e + 1);
                    (content, gt.unwrap_or(bytes.len()))
                }
                None => (&html[i..], bytes.len()),
            };
            match tag.as_str() {
                "title" => {
                    if title.is_empty() {
                        let (t, _) = decode_entities(content.trim(), MAX_TITLE_CHARS);
                        title = t;
                    }
                }
                "script" => {
                    let has_src = attrs.iter().any(|(k, _)| k == "src");
                    let type_val = attrs
                        .iter()
                        .find(|(k, _)| k == "type")
                        .map(|(_, v)| v.trim().to_ascii_lowercase());
                    let js_type = match type_val.as_deref() {
                        None | Some("") | Some("text/javascript")
                        | Some("application/javascript") | Some("text/ecmascript")
                        | Some("application/ecmascript") => true,
                        _ => false,
                    };
                    if has_src {
                        stats.scripts_external_skipped += 1;
                    } else if !js_type {
                        stats.scripts_type_skipped += 1;
                    } else if content.len() > MAX_SCRIPT_BYTES
                        || scripts.len() >= MAX_SCRIPTS
                        || stats.scripts_total_bytes + content.len()
                            > MAX_SCRIPTS_TOTAL_BYTES
                    {
                        stats.scripts_oversize_skipped += 1;
                    } else {
                        stats.scripts_total_bytes += content.len();
                        scripts.push(content.to_string());
                    }
                }
                "textarea" => {
                    if stats.seed_nodes + 2 <= MAX_SEED_NODES {
                        let (text, _) = decode_entities(content, MAX_TEXT_CHARS);
                        let clean = clean_attrs(attrs, &mut stats);
                        stats.seed_nodes += 2;
                        attach(
                            &mut root,
                            &mut stack,
                            Node::Element {
                                tag,
                                attrs: clean,
                                children: vec![Node::Text(text)],
                            },
                        );
                    } else {
                        stats.seed_skipped_nodes += 1;
                        stats.seed_truncated = true;
                    }
                }
                _ => {} // style: phenk do
            }
            i = after;
            continue;
        }

        if DROP_SEED.contains(&tag.as_str()) {
            if !self_closing && !is_void(&tag) {
                stack.push(Frame { tag, attrs: Vec::new(), children: Vec::new(), seeded: false });
            }
            continue;
        }
        // Implied close (chhota subset): li/p/option/tr/td apne jaisa
        // khula ho to pehle band.
        if matches!(tag.as_str(), "li" | "p" | "option" | "tr" | "td" | "th") {
            if let Some(top) = stack.last() {
                if top.tag == tag {
                    let frame = stack.pop().unwrap();
                    if frame.seeded {
                        attach(
                            &mut root,
                            &mut stack,
                            Node::Element {
                                tag: frame.tag,
                                attrs: frame.attrs,
                                children: frame.children,
                            },
                        );
                    }
                }
            }
        }
        let depth = stack.iter().filter(|f| f.seeded).count();
        let seeded = depth < MAX_SEED_DEPTH && stats.seed_nodes < MAX_SEED_NODES;
        if !seeded {
            stats.seed_skipped_nodes += 1;
            stats.seed_truncated = true;
        } else {
            stats.seed_nodes += 1;
        }
        let clean = clean_attrs(attrs, &mut stats);
        if is_void(&tag) || self_closing {
            if seeded {
                attach(
                    &mut root,
                    &mut stack,
                    Node::Element { tag, attrs: clean, children: Vec::new() },
                );
            }
        } else if tag == "body" {
            // Body seed node nahi banta (runner ke paas pehle se hai);
            // uske children root me jayenge. Node gin-ti wapas.
            if seeded {
                stats.seed_nodes -= 1;
            }
            stack.push(Frame { tag, attrs: Vec::new(), children: Vec::new(), seeded: true });
        } else {
            stack.push(Frame { tag, attrs: clean, children: Vec::new(), seeded });
        }
    }
    // EOF: khule frame band karo.
    while let Some(frame) = stack.pop() {
        if frame.tag == "body" {
            root.extend(frame.children);
        } else if frame.seeded {
            attach(
                &mut root,
                &mut stack,
                Node::Element {
                    tag: frame.tag,
                    attrs: frame.attrs,
                    children: frame.children,
                },
            );
        }
    }
    stats.scripts_inline = scripts.len();
    let mut seed_json = String::from("{\"title\":");
    seed_json.push_str(&json_escape(&title));
    seed_json.push_str(",\"children\":[");
    for (idx, node) in root.iter().enumerate() {
        if idx > 0 {
            seed_json.push(',');
        }
        node_json(node, &mut seed_json);
    }
    seed_json.push_str("]}");
    ParsedPage { title, seed_json, scripts, stats }
}

/// Seed attr safai: on* aur javascript: URL hatao, ginti cap.
fn clean_attrs(
    attrs: Vec<(String, String)>,
    stats: &mut PageStats,
) -> Vec<(String, String)> {
    let mut out = Vec::new();
    for (k, v) in attrs {
        if k.len() > 2 && k.starts_with("on") {
            stats.attrs_stripped += 1;
            continue;
        }
        if (k == "href" || k == "src")
            && v.trim_start().to_ascii_lowercase().starts_with("javascript:")
        {
            stats.attrs_stripped += 1;
            continue;
        }
        if out.len() >= MAX_ATTRS {
            stats.attrs_stripped += 1;
            stats.seed_truncated = true;
            continue;
        }
        out.push((k, v));
    }
    out
}

/// Debug bhi log raasta hai (fix8 na-echo niyam): title/script/seed
/// page content hai, Debug me kabhi nahi — sirf ginti.
impl std::fmt::Debug for ParsedPage {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ParsedPage")
            .field("title_chars", &self.title.chars().count())
            .field("scripts", &self.scripts.len())
            .field("seed_bytes", &self.seed_json.len())
            .field("stats", &self.stats)
            .finish()
    }
}
