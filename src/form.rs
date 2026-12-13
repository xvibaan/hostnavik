//! HostNavik HN-P24 — static HTML form submission + dummy login flow.
//!
//! Freeze shart: "Dummy form submit pass; asal login owner/STOP raaste
//! se hi". Isi liye ye parat jaan-bujh kar aisi bandhi hai:
//! - Password field wala form SIRF loopback dummy par, SIRF
//!   HOSTNAVIK_TESTING_LOCALHOST=1 me, SIRF same-origin POST se jayega.
//!   Asal site par login is CLI se ho hi nahi sakta (STOP barkarar).
//!   Fix6: shuru ka action hi nahi, har redirect hop bhi jaancha jata
//!   hai — password body `credential_body` nishan se jata hai aur
//!   307/308 cross-origin redirect par fetch parat BLOCK karti hai,
//!   isliye credential dusre origin ko dobara nahi jata.
//! - Field value stdin se aati hai, argv se nahi (ps/history leak nahi),
//!   aur value kabhi metadata/log/error me nahi chhapti — sirf naam.
//! - Hidden field override refuse (CSRF token jaisa page ne diya waisa),
//!   file input / multipart refuse (local file kabhi nahi padha jata),
//!   GET form me password refuse (credential URL/log me nahi).
//! - Fetch ka wahi ek raasta hai jo combined crate deta hai
//!   (SSRF policy, cookie jar, redirect, body cap) — naya socket
//!   raasta yahan nahi bana.
//!
//! Seema: static HTML form hai, JS-rendered form / JS submit handler
//! nahi chalta (engine alag row hai). Charset hamesha UTF-8.

// Fix7 merge SEAM (2026-12-13 IST): ye module fix6 Team1 ke form
// crate se aaya hai aur ab combined crate ke andar hai
// (`crate::form`). Public API jaan-bujh kar String-URL par hai
// (Submission.url: String, build_submission page_url: &str,
// redacted_url(&str)) taaki crate-private net::Url bahar leak na ho
// aur ek-fetch-raasta guard (net pub(crate)) barkarar rahe.
// Echo-patch (Team1 alag se kar raha hai) ki jagah yahi module +
// src/bin/hostnavik-form-submit.rs + fetch::display_url hai;
// baaki module chhune ki zaroorat nahi — takraav wahi seemit rahega.
use crate::net::url::{Host, Url};

pub const MAX_FORMS: usize = 100;
pub const MAX_CONTROLS: usize = 1000;
pub const MAX_FIELD_NAME_BYTES: usize = 256;
pub const MAX_FIELD_VALUE_BYTES: usize = 64 * 1024;
pub const MAX_ENCODED_BYTES: usize = 1024 * 1024;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Kind {
    TextLike, // text/search/email/url/tel/number/date/.../unknown type
    Hidden,
    Password,
    Checkbox,
    Radio,
    Select,
    Textarea,
    Submit,
    File,
    Excluded, // button/reset/image — submit data me kabhi nahi
}

#[derive(Clone)]
pub struct OptionItem {
    pub value: String,
    pub selected: bool,
    pub disabled: bool,
}

#[derive(Clone)]
pub struct Control {
    pub name: Option<String>,
    pub kind: Kind,
    pub input_type: String,
    pub value: String,
    pub checked: bool,
    pub disabled: bool,
    pub required: bool,
    pub multiple: bool,
    pub options: Vec<OptionItem>,
    /// Chosen submit button ke formaction/formmethod/formenctype.
    pub form_action: Option<String>,
    pub form_method: Option<String>,
    pub form_enctype: Option<String>,
}

#[derive(Clone)]
pub struct Form {
    pub id: Option<String>,
    pub action: Option<String>,
    pub method: Option<String>,
    pub enctype: Option<String>,
    pub controls: Vec<Control>,
}

#[derive(Clone)]
pub struct ParsedPage {
    pub forms: Vec<Form>,
    pub base_href: Option<String>,
}

#[derive(Clone)]
pub struct Submission {
    pub method: String, // GET ya POST
    /// Canonical submit URL (String seam, net::Url bahar nahi).
    pub url: String,
    pub body: Option<Vec<u8>>,
    pub content_type: Option<String>,
    /// Bheje gaye field ke naam (value kabhi nahi), document order me.
    pub field_names: Vec<String>,
    pub has_password: bool,
    pub form_index: usize,
}

// ------------------------------------------------------------ entity

fn named_entity(name: &str) -> Option<&'static str> {
    Some(match name {
        "amp" => "&",
        "lt" => "<",
        "gt" => ">",
        "quot" => "\"",
        "apos" => "'",
        "nbsp" => "\u{00a0}",
        "copy" => "\u{00a9}",
        "reg" => "\u{00ae}",
        "trade" => "\u{2122}",
        "hellip" => "\u{2026}",
        "mdash" => "\u{2014}",
        "ndash" => "\u{2013}",
        "lsquo" => "\u{2018}",
        "rsquo" => "\u{2019}",
        "ldquo" => "\u{201c}",
        "rdquo" => "\u{201d}",
        "laquo" => "\u{00ab}",
        "raquo" => "\u{00bb}",
        "times" => "\u{00d7}",
        "divide" => "\u{00f7}",
        "plusmn" => "\u{00b1}",
        "deg" => "\u{00b0}",
        "micro" => "\u{00b5}",
        "para" => "\u{00b6}",
        "middot" => "\u{00b7}",
        "bull" => "\u{2022}",
        "euro" => "\u{20ac}",
        "pound" => "\u{00a3}",
        "yen" => "\u{00a5}",
        "cent" => "\u{00a2}",
        "curren" => "\u{00a4}",
        "sect" => "\u{00a7}",
        "uml" => "\u{00a8}",
        "ordf" => "\u{00aa}",
        "ordm" => "\u{00ba}",
        "iexcl" => "\u{00a1}",
        "iquest" => "\u{00bf}",
        "szlig" => "\u{00df}",
        "agrave" => "\u{00e0}",
        "aacute" => "\u{00e1}",
        "eacute" => "\u{00e9}",
        "ccedil" => "\u{00e7}",
        "ntilde" => "\u{00f1}",
        "ouml" => "\u{00f6}",
        "uuml" => "\u{00fc}",
        _ => return None,
    })
}

/// HTML entity decode: named (upar wali list) + decimal/hex numeric.
/// Ajnabi/adhura entity jaisa hai waisa rehta hai, panic kabhi nahi.
pub fn decode_entities(s: &str) -> String {
    if !s.contains('&') {
        return s.to_string();
    }
    let mut out = String::with_capacity(s.len());
    let mut rest = s;
    while let Some(pos) = rest.find('&') {
        out.push_str(&rest[..pos]);
        let tail = &rest[pos..];
        let Some(semi) = tail.find(';').filter(|&i| i <= 12) else {
            out.push('&');
            rest = &tail[1..];
            continue;
        };
        let body = &tail[1..semi];
        let decoded: Option<String> = if let Some(num) = body.strip_prefix('#') {
            let cp = if let Some(hex) = num.strip_prefix(['x', 'X']) {
                u32::from_str_radix(hex, 16).ok()
            } else {
                num.parse::<u32>().ok()
            };
            cp.and_then(|c| if c == 0 { Some('\u{fffd}') } else { char::from_u32(c) })
                .map(|c| c.to_string())
        } else {
            named_entity(body).map(str::to_string)
        };
        match decoded {
            Some(d) => {
                out.push_str(&d);
                rest = &tail[semi + 1..];
            }
            None => {
                out.push('&');
                rest = &tail[1..];
            }
        }
    }
    out.push_str(rest);
    out
}

// ------------------------------------------------------------ scanner

#[derive(Clone)]
struct Tag {
    name: String, // lower-case
    attrs: Vec<(String, String)>, // naam lower-case, value entity-decoded
    end: usize,   // '>' ke baad ka index
    closing: bool,
}

impl Tag {
    fn attr(&self, name: &str) -> Option<&str> {
        // Duplicate attribute: pehla jeet-ta hai (HTML niyam).
        self.attrs.iter().find(|(n, _)| n == name).map(|(_, v)| v.as_str())
    }
    fn has(&self, name: &str) -> bool {
        self.attrs.iter().any(|(n, _)| n == name)
    }
}

/// `<` par khade hokar ek tag padho. Tag na bane to None.
fn parse_tag(html: &str, lt: usize) -> Option<Tag> {
    let b = html.as_bytes();
    let mut i = lt + 1;
    let closing = if i < b.len() && b[i] == b'/' {
        i += 1;
        true
    } else {
        false
    };
    let name_start = i;
    while i < b.len() && (b[i].is_ascii_alphanumeric() || b[i] == b'-') {
        i += 1;
    }
    if i == name_start || !b[name_start].is_ascii_alphabetic() {
        return None;
    }
    let name = html[name_start..i].to_ascii_lowercase();
    let mut attrs: Vec<(String, String)> = Vec::new();
    loop {
        while i < b.len() && (b[i] as char).is_whitespace() {
            i += 1;
        }
        if i >= b.len() {
            return None; // adhura tag, page khatam
        }
        if b[i] == b'>' {
            return Some(Tag { name, attrs, end: i + 1, closing });
        }
        if b[i] == b'/' {
            i += 1;
            continue;
        }
        let a_start = i;
        while i < b.len()
            && !(b[i] as char).is_whitespace()
            && b[i] != b'='
            && b[i] != b'>'
            && b[i] != b'/'
        {
            i += 1;
        }
        if i == a_start {
            i += 1;
            continue;
        }
        let a_name = html[a_start..i].to_ascii_lowercase();
        while i < b.len() && (b[i] as char).is_whitespace() {
            i += 1;
        }
        let mut a_value = String::new();
        if i < b.len() && b[i] == b'=' {
            i += 1;
            while i < b.len() && (b[i] as char).is_whitespace() {
                i += 1;
            }
            if i < b.len() && (b[i] == b'"' || b[i] == b'\'') {
                let quote = b[i];
                i += 1;
                let v_start = i;
                while i < b.len() && b[i] != quote {
                    i += 1;
                }
                a_value = html[v_start..i].to_string();
                if i < b.len() {
                    i += 1;
                }
            } else {
                let v_start = i;
                while i < b.len() && !(b[i] as char).is_whitespace() && b[i] != b'>' {
                    i += 1;
                }
                a_value = html[v_start..i].to_string();
            }
        }
        if attrs.len() < 64 {
            attrs.push((a_name, decode_entities(&a_value)));
        }
    }
}

/// `</name` ka agla occurrence (case-insensitive), `from` se aage.
/// Byte-scan hai, page copy nahi hota (bade page par quadratic nahi).
fn find_close(html: &str, from: usize, name: &str) -> Option<usize> {
    let b = html.as_bytes();
    let name_b = name.as_bytes();
    let mut i = from;
    while i + 2 + name_b.len() <= b.len() {
        if b[i] == b'<'
            && b[i + 1] == b'/'
            && b[i + 2..i + 2 + name_b.len()].eq_ignore_ascii_case(name_b)
        {
            // </scriptx> jaisa naam match nahi hona chahiye.
            match b.get(i + 2 + name_b.len()) {
                Some(c) if c.is_ascii_alphanumeric() || *c == b'-' => {}
                _ => return Some(i),
            }
        }
        i += 1;
    }
    None
}

/// `<name` ke occurrence gin-o (case-insensitive), copy bina.
fn count_open(html: &str, name: &str) -> usize {
    let b = html.as_bytes();
    let name_b = name.as_bytes();
    let mut count = 0;
    let mut i = 0;
    while i + 1 + name_b.len() <= b.len() {
        if b[i] == b'<' && b[i + 1..i + 1 + name_b.len()].eq_ignore_ascii_case(name_b) {
            count += 1;
            i += 1 + name_b.len();
        } else {
            i += 1;
        }
    }
    count
}

enum Owner {
    Form(usize),
    FormId(String),
    None,
}

fn control_from_input(tag: &Tag, fieldset_disabled: bool) -> Control {
    let input_type = tag
        .attr("type")
        .map(|t| t.trim().to_ascii_lowercase())
        .filter(|t| !t.is_empty())
        .unwrap_or_else(|| "text".to_string());
    let kind = match input_type.as_str() {
        "hidden" => Kind::Hidden,
        "password" => Kind::Password,
        "checkbox" => Kind::Checkbox,
        "radio" => Kind::Radio,
        "submit" => Kind::Submit,
        "file" => Kind::File,
        "button" | "reset" | "image" => Kind::Excluded,
        _ => Kind::TextLike, // ajnabi type = text (HTML niyam)
    };
    let value = match tag.attr("value") {
        Some(v) => v.to_string(),
        None if matches!(kind, Kind::Checkbox | Kind::Radio) => "on".to_string(),
        None => String::new(),
    };
    Control {
        name: tag.attr("name").filter(|n| !n.is_empty()).map(str::to_string),
        kind,
        input_type,
        value,
        checked: tag.has("checked"),
        disabled: tag.has("disabled") || fieldset_disabled,
        required: tag.has("required"),
        multiple: false,
        options: Vec::new(),
        form_action: tag.attr("formaction").map(str::to_string),
        form_method: tag.attr("formmethod").map(str::to_string),
        form_enctype: tag.attr("formenctype").map(str::to_string),
    }
}

/// <select> ke andar ke option padho; `from` select tag ke baad hai.
/// Lautata hai (options, </select> ke baad ka index).
fn parse_options(html: &str, from: usize) -> (Vec<OptionItem>, usize) {
    let close = find_close(html, from, "select").unwrap_or(html.len());
    let mut options: Vec<OptionItem> = Vec::new();
    let mut optgroup_disabled: Vec<bool> = Vec::new();
    let mut i = from;
    while i < close {
        let Some(lt_rel) = html[i..close].find('<') else { break };
        let lt = i + lt_rel;
        if html[lt..].starts_with("<!--") {
            match html[lt..close].find("-->") {
                Some(e) => {
                    i = lt + e + 3;
                    continue;
                }
                None => break,
            }
        }
        let Some(tag) = parse_tag(html, lt) else {
            i = lt + 1;
            continue;
        };
        match (tag.name.as_str(), tag.closing) {
            ("optgroup", false) => optgroup_disabled.push(tag.has("disabled")),
            ("optgroup", true) => {
                optgroup_disabled.pop();
            }
            ("option", false) => {
                // Option ka text agle '<' tak.
                let text_end = html[tag.end..close]
                    .find('<')
                    .map(|p| tag.end + p)
                    .unwrap_or(close);
                let text = decode_entities(&html[tag.end..text_end]);
                let text_norm = text.split_whitespace().collect::<Vec<_>>().join(" ");
                let value = tag
                    .attr("value")
                    .map(str::to_string)
                    .unwrap_or(text_norm);
                if options.len() < MAX_CONTROLS {
                    options.push(OptionItem {
                        value,
                        selected: tag.has("selected"),
                        disabled: tag.has("disabled")
                            || optgroup_disabled.iter().any(|d| *d),
                    });
                }
                i = text_end;
                continue;
            }
            _ => {}
        }
        i = tag.end;
    }
    let after = if close < html.len() {
        parse_tag(html, close).map(|t| t.end).unwrap_or(html.len())
    } else {
        html.len()
    };
    (options, after)
}

/// Page se saare form + unke control nikalo. Script/style/template ke
/// andar ka nakli form/control nahi gina jata. Noscript ka form static
/// fallback hai, isliye gina jata hai (seema report me saaf hai).
pub fn parse_page(html: &str) -> Result<ParsedPage, String> {
    let mut forms: Vec<Form> = Vec::new();
    let mut pending: Vec<(Owner, Control)> = Vec::new();
    let mut base_href: Option<String> = None;
    let mut current_form: Option<usize> = None;
    let mut fieldset_stack: Vec<bool> = Vec::new();
    let mut i = 0usize;
    while i < html.len() {
        let Some(lt_rel) = html[i..].find('<') else { break };
        let lt = i + lt_rel;
        if html[lt..].starts_with("<!--") {
            match html[lt..].find("-->") {
                Some(e) => {
                    i = lt + e + 3;
                    continue;
                }
                None => break,
            }
        }
        if html[lt..].starts_with("<!") || html[lt..].starts_with("<?") {
            match html[lt..].find('>') {
                Some(e) => {
                    i = lt + e + 1;
                    continue;
                }
                None => break,
            }
        }
        let Some(tag) = parse_tag(html, lt) else {
            i = lt + 1;
            continue;
        };
        i = tag.end;
        let fieldset_disabled = fieldset_stack.iter().any(|d| *d);
        match (tag.name.as_str(), tag.closing) {
            ("script" | "style" | "template", false) => {
                // Raw-text / template content: andar ka form asal nahi.
                // Nested template ke liye depth gin-te hain.
                let mut depth = 1usize;
                let mut pos = tag.end;
                while depth > 0 {
                    let Some(close) = find_close(html, pos, &tag.name) else {
                        pos = html.len();
                        break;
                    };
                    if tag.name == "template" {
                        depth += count_open(&html[pos..close], "template");
                        depth -= 1;
                    } else {
                        depth = 0;
                    }
                    pos = parse_tag(html, close).map(|t| t.end).unwrap_or(html.len());
                }
                i = pos;
            }
            ("base", false) => {
                if base_href.is_none() {
                    if let Some(h) = tag.attr("href").filter(|h| !h.trim().is_empty()) {
                        base_href = Some(h.trim().to_string());
                    }
                }
            }
            ("form", false) => {
                // Nested <form> HTML niyam se ignore hota hai.
                if current_form.is_none() {
                    if forms.len() >= MAX_FORMS {
                        return Err(format!("form cap {MAX_FORMS} paar"));
                    }
                    forms.push(Form {
                        id: tag.attr("id").filter(|s| !s.is_empty()).map(str::to_string),
                        action: tag.attr("action").map(str::to_string),
                        method: tag.attr("method").map(str::to_string),
                        enctype: tag.attr("enctype").map(str::to_string),
                        controls: Vec::new(),
                    });
                    current_form = Some(forms.len() - 1);
                }
            }
            ("form", true) => current_form = None,
            ("fieldset", false) => fieldset_stack.push(tag.has("disabled")),
            ("fieldset", true) => {
                fieldset_stack.pop();
            }
            ("input", false) => {
                if pending.len() >= MAX_CONTROLS {
                    return Err(format!("control cap {MAX_CONTROLS} paar"));
                }
                let owner = owner_of(&tag, current_form);
                pending.push((owner, control_from_input(&tag, fieldset_disabled)));
            }
            ("button", false) => {
                let btype = tag
                    .attr("type")
                    .map(|t| t.trim().to_ascii_lowercase())
                    .filter(|t| !t.is_empty())
                    .unwrap_or_else(|| "submit".to_string());
                let kind = if btype == "submit" { Kind::Submit } else { Kind::Excluded };
                if pending.len() >= MAX_CONTROLS {
                    return Err(format!("control cap {MAX_CONTROLS} paar"));
                }
                let owner = owner_of(&tag, current_form);
                pending.push((
                    owner,
                    Control {
                        name: tag.attr("name").filter(|n| !n.is_empty()).map(str::to_string),
                        kind,
                        input_type: format!("button-{btype}"),
                        value: tag.attr("value").unwrap_or("").to_string(),
                        checked: false,
                        disabled: tag.has("disabled") || fieldset_disabled,
                        required: false,
                        multiple: false,
                        options: Vec::new(),
                        form_action: tag.attr("formaction").map(str::to_string),
                        form_method: tag.attr("formmethod").map(str::to_string),
                        form_enctype: tag.attr("formenctype").map(str::to_string),
                    },
                ));
                // Button ke andar ka markup control nahi banta.
                if let Some(close) = find_close(html, tag.end, "button") {
                    i = parse_tag(html, close).map(|t| t.end).unwrap_or(html.len());
                }
            }
            ("select", false) => {
                if pending.len() >= MAX_CONTROLS {
                    return Err(format!("control cap {MAX_CONTROLS} paar"));
                }
                let owner = owner_of(&tag, current_form);
                let (options, after) = parse_options(html, tag.end);
                i = after;
                pending.push((
                    owner,
                    Control {
                        name: tag.attr("name").filter(|n| !n.is_empty()).map(str::to_string),
                        kind: Kind::Select,
                        input_type: "select".to_string(),
                        value: String::new(),
                        checked: false,
                        disabled: tag.has("disabled") || fieldset_disabled,
                        required: tag.has("required"),
                        multiple: tag.has("multiple"),
                        options,
                        form_action: None,
                        form_method: None,
                        form_enctype: None,
                    },
                ));
            }
            ("textarea", false) => {
                if pending.len() >= MAX_CONTROLS {
                    return Err(format!("control cap {MAX_CONTROLS} paar"));
                }
                let owner = owner_of(&tag, current_form);
                let close = find_close(html, tag.end, "textarea").unwrap_or(html.len());
                let raw = &html[tag.end..close];
                // Pehla newline textarea value ka hissa nahi (HTML niyam).
                let raw = raw
                    .strip_prefix("\r\n")
                    .or_else(|| raw.strip_prefix('\n'))
                    .or_else(|| raw.strip_prefix('\r'))
                    .unwrap_or(raw);
                let value = decode_entities(raw);
                i = if close < html.len() {
                    parse_tag(html, close).map(|t| t.end).unwrap_or(html.len())
                } else {
                    html.len()
                };
                pending.push((
                    owner,
                    Control {
                        name: tag.attr("name").filter(|n| !n.is_empty()).map(str::to_string),
                        kind: Kind::Textarea,
                        input_type: "textarea".to_string(),
                        value,
                        checked: false,
                        disabled: tag.has("disabled") || fieldset_disabled,
                        required: tag.has("required"),
                        multiple: false,
                        options: Vec::new(),
                        form_action: None,
                        form_method: None,
                        form_enctype: None,
                    },
                ));
            }
            _ => {}
        }
    }
    for (owner, control) in pending {
        let idx = match owner {
            Owner::Form(idx) => Some(idx),
            Owner::FormId(id) => forms.iter().position(|f| f.id.as_deref() == Some(id.as_str())),
            Owner::None => None,
        };
        if let Some(idx) = idx {
            forms[idx].controls.push(control);
        }
    }
    Ok(ParsedPage { forms, base_href })
}

fn owner_of(tag: &Tag, current_form: Option<usize>) -> Owner {
    if let Some(fid) = tag.attr("form").filter(|s| !s.is_empty()) {
        return Owner::FormId(fid.to_string());
    }
    match current_form {
        Some(idx) => Owner::Form(idx),
        None => Owner::None,
    }
}

// ------------------------------------------------------------ encoding

/// application/x-www-form-urlencoded serializer (WHATWG): space '+',
/// alnum aur * - . _ jyon ke tyon, baaki %XX. '~' bhi %7E banta hai.
pub fn urlencode_component(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for &byte in s.as_bytes() {
        match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'*' | b'-' | b'.' | b'_' => {
                out.push(byte as char)
            }
            b' ' => out.push('+'),
            _ => out.push_str(&format!("%{byte:02X}")),
        }
    }
    out
}

fn encode_pairs(pairs: &[(String, String)]) -> String {
    pairs
        .iter()
        .map(|(n, v)| format!("{}={}", urlencode_component(n), urlencode_component(v)))
        .collect::<Vec<_>>()
        .join("&")
}

fn normalize_crlf(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut chars = s.chars().peekable();
    while let Some(c) = chars.next() {
        match c {
            '\r' => {
                if chars.peek() == Some(&'\n') {
                    chars.next();
                }
                out.push_str("\r\n");
            }
            '\n' => out.push_str("\r\n"),
            _ => out.push(c),
        }
    }
    out
}

fn strip_newlines(s: &str) -> String {
    s.chars().filter(|c| *c != '\r' && *c != '\n').collect()
}

// ------------------------------------------------------------ submission

fn is_loopback(url: &Url) -> bool {
    match &url.host {
        Host::Ip(ip) => ip.is_loopback(),
        Host::Name(name) => name.trim_end_matches('.').eq_ignore_ascii_case("localhost"),
    }
}

/// Action string ki pehle jaanch: control/backslash/ajnabi scheme
/// fail-closed refuse. javascript:/data:/file: kabhi resolve nahi hote.
fn check_action_raw(raw: &str) -> Result<(), String> {
    if raw.chars().any(|c| c.is_control()) {
        return Err("form action me control char hai, refuse".to_string());
    }
    if raw.contains('\\') {
        return Err("form action me backslash hai, refuse (fail-closed)".to_string());
    }
    if let Some(colon) = raw.find(':') {
        let scheme = &raw[..colon];
        let scheme_like = !scheme.is_empty()
            && scheme.chars().next().is_some_and(|c| c.is_ascii_alphabetic())
            && scheme
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '-' | '.'));
        // Relative path me colon baad me aa sakta hai (a/b:c); scheme
        // tabhi hai jab colon pehle '/' '?' '#' se pehle aaye.
        let first_sep = raw.find(['/', '?', '#']).unwrap_or(raw.len());
        if scheme_like && colon < first_sep {
            let lower = scheme.to_ascii_lowercase();
            if lower != "http" && lower != "https" {
                return Err("form action scheme allowed nahi (value chhapi nahi)".to_string());
            }
            if !raw[colon..].starts_with("://") {
                return Err("form action http/https roop galat hai".to_string());
            }
        }
    }
    Ok(())
}

fn resolve_action(
    page_url: &Url,
    base_href: Option<&str>,
    action_raw: Option<&str>,
) -> Result<Url, String> {
    let raw = action_raw.map(str::trim).filter(|s| !s.is_empty());
    let Some(raw) = raw else {
        // Action gayab/khaali: wahi page (document URL).
        return Ok(page_url.clone());
    };
    check_action_raw(raw)?;
    // Base href: pehla base, page se resolve; galat/ajnabi base ignore.
    let base = base_href
        .and_then(|b| {
            let b = b.trim();
            check_action_raw(b).ok()?;
            if b.contains("://") {
                Url::parse(b).ok()
            } else {
                page_url.resolve_redirect(b).ok()
            }
        })
        .unwrap_or_else(|| page_url.clone());
    if raw.contains("://") {
        Url::parse(raw).map_err(|e| format!("form action URL galat: {e}"))
    } else {
        base.resolve_redirect(raw)
            .map_err(|e| format!("form action resolve fail: {e}"))
    }
}

/// Chune hue form ka submission banao. Overrides (name, value) stdin se
/// aaye hain; error me value kabhi nahi aati, sirf field naam.
#[allow(clippy::too_many_arguments)]
pub fn build_submission(
    page_url_raw: &str,
    parsed: &ParsedPage,
    form_index: usize,
    overrides: &[(String, String)],
    submit_name: Option<&str>,
    testing_localhost: bool,
) -> Result<Submission, String> {
    let page_url_owned = Url::parse(page_url_raw)
        .map_err(|e| format!("page URL galat: {e}"))?;
    let page_url = &page_url_owned;
    let form = parsed
        .forms
        .get(form_index)
        .ok_or_else(|| format!("form index {form_index} nahi hai (kul {} form)", parsed.forms.len()))?;
    let mut controls: Vec<Control> = form.controls.clone();

    // File input: local file kabhi nahi padhenge, saaf refuse.
    if controls
        .iter()
        .any(|c| c.kind == Kind::File && !c.disabled && c.name.is_some())
    {
        return Err("form me file input hai, refuse (upload is parat me nahi)".to_string());
    }

    // Override jaanch + lagana.
    for (name, _) in overrides {
        if name.len() > MAX_FIELD_NAME_BYTES {
            return Err("field naam cap se bada hai".to_string());
        }
    }
    let mut override_names: Vec<&str> = Vec::new();
    for (name, _) in overrides {
        if !override_names.contains(&name.as_str()) {
            override_names.push(name.as_str());
        }
    }
    for name in &override_names {
        let values: Vec<&str> = overrides
            .iter()
            .filter(|(n, _)| n == name)
            .map(|(_, v)| v.as_str())
            .collect();
        for v in &values {
            if v.len() > MAX_FIELD_VALUE_BYTES {
                // Naam abhi page se jaancha nahi gaya; stdin se aaya
                // naam echo nahi (fix6: usme secret ho sakta hai).
                return Err("di gayi field value cap se badi hai".to_string());
            }
        }
        let matching: Vec<usize> = controls
            .iter()
            .enumerate()
            .filter(|(_, c)| c.name.as_deref() == Some(name))
            .map(|(i, _)| i)
            .collect();
        if matching.is_empty() {
            // Ajnabi naam stdin se aaya hai, echo nahi (fix6); page ke
            // asli field naam wale error neeche barkarar hain.
            return Err("di gayi field is form me hai hi nahi, submit nahi hoga".to_string());
        }
        let kinds: Vec<&Kind> = matching.iter().map(|&i| &controls[i].kind).collect();
        if kinds.iter().all(|k| **k == Kind::Hidden) {
            return Err("field hidden hai, override refuse (token jaisa page ne diya waisa jayega; naam chhapa nahi)".to_string());
        }
        if kinds.iter().all(|k| **k == Kind::Submit || **k == Kind::Excluded) {
            return Err("field button hai, --submit se chuno (naam chhapa nahi)".to_string());
        }
        if matching.iter().all(|&i| controls[i].disabled) {
            return Err("field disabled hai, submit nahi hoga (naam chhapa nahi)".to_string());
        }
        let first_kind = controls[matching[0]].kind.clone();
        match first_kind {
            Kind::TextLike | Kind::Password | Kind::Textarea => {
                if values.len() > 1 {
                    return Err("field ke liye ek se zyada value di gayi (naam chhapa nahi)".to_string());
                }
                // Ek naam ke kai text control hon to pehla badalta hai,
                // baaki apni default value par rehte hain (seema saaf).
                let idx = *matching
                    .iter()
                    .find(|&&i| !controls[i].disabled)
                    .expect("upar disabled jaanch ho chuki");
                controls[idx].value = values[0].to_string();
            }
            Kind::Radio => {
                if values.len() > 1 {
                    return Err("field ke liye ek se zyada value di gayi (naam chhapa nahi)".to_string());
                }
                let want = values[0];
                if !matching
                    .iter()
                    .any(|&i| !controls[i].disabled && controls[i].value == want)
                {
                    return Err("field ke liye di gayi value kisi radio option se nahi milti (naam chhapa nahi)".to_string());
                }
                for &i in &matching {
                    controls[i].checked = !controls[i].disabled && controls[i].value == want;
                }
            }
            Kind::Checkbox => {
                let truthy_single = values.len() == 1
                    && matches!(values[0], "true" | "on" | "checked" | "yes");
                let falsy_single = values.len() == 1
                    && matches!(values[0], "" | "false" | "off" | "no");
                if falsy_single {
                    for &i in &matching {
                        controls[i].checked = false;
                    }
                } else if truthy_single && matching.len() == 1 {
                    controls[matching[0]].checked = true;
                } else {
                    for v in &values {
                        if !matching
                            .iter()
                            .any(|&i| !controls[i].disabled && controls[i].value == *v)
                        {
                            return Err("field ke liye di gayi value kisi checkbox se nahi milti (naam chhapa nahi)".to_string());
                        }
                    }
                    for &i in &matching {
                        controls[i].checked =
                            !controls[i].disabled && values.contains(&controls[i].value.as_str());
                    }
                }
            }
            Kind::Select => {
                let idx = *matching
                    .iter()
                    .find(|&&i| !controls[i].disabled)
                    .expect("upar disabled jaanch ho chuki");
                if !controls[idx].multiple && values.len() > 1 {
                    return Err("field single-select hai, ek hi value do (naam chhapa nahi)".to_string());
                }
                for v in &values {
                    if !controls[idx]
                        .options
                        .iter()
                        .any(|o| !o.disabled && &o.value == v)
                    {
                        return Err("field ke liye di gayi value kisi option se nahi milti (naam chhapa nahi)".to_string());
                    }
                }
                for opt in controls[idx].options.iter_mut() {
                    opt.selected = !opt.disabled && values.contains(&opt.value.as_str());
                }
            }
            _ => {
                return Err("field override ke layak nahi hai (naam chhapa nahi)".to_string());
            }
        }
    }

    // Submit button chuno: naam diya to wahi, warna pehla enabled
    // submit (implicit submission / default button jaisa).
    let chosen_submit: Option<usize> = match submit_name {
        Some(want) => {
            let found = controls.iter().position(|c| {
                c.kind == Kind::Submit && !c.disabled && c.name.as_deref() == Some(want)
            });
            match found {
                Some(i) => Some(i),
                None => {
                    // Diya gaya naam argv se aaya hai, echo nahi (fix6).
                    return Err(
                        "diya gaya submit button is form me nahi mila (value chhapi nahi)"
                            .to_string(),
                    );
                }
            }
        }
        None => controls
            .iter()
            .position(|c| c.kind == Kind::Submit && !c.disabled),
    };
    let submit_control = chosen_submit.map(|i| &controls[i]);

    // Effective method/enctype/action (button ke form* attr jeet-te hain).
    let method_raw = submit_control
        .and_then(|c| c.form_method.clone())
        .or_else(|| form.method.clone())
        .unwrap_or_default();
    let method = match method_raw.trim().to_ascii_lowercase().as_str() {
        "post" => "POST",
        "dialog" => return Err("form method=dialog submit nahi hota, refuse".to_string()),
        _ => "GET", // gayab/ajnabi method = GET (HTML niyam)
    };
    let enctype_raw = submit_control
        .and_then(|c| c.form_enctype.clone())
        .or_else(|| form.enctype.clone())
        .unwrap_or_default();
    let enctype = match enctype_raw.trim().to_ascii_lowercase().as_str() {
        "multipart/form-data" => {
            return Err("multipart/form-data is parat me nahi, refuse".to_string())
        }
        "text/plain" => "text/plain",
        _ => "application/x-www-form-urlencoded",
    };
    let action_raw = submit_control
        .and_then(|c| c.form_action.clone())
        .or_else(|| form.action.clone());
    let action_url = resolve_action(page_url, parsed.base_href.as_deref(), action_raw.as_deref())?;

    // Password guard: asal login is CLI se kabhi nahi (STOP raasta).
    let has_password = controls
        .iter()
        .any(|c| c.kind == Kind::Password && !c.disabled && c.name.is_some());
    if has_password {
        if method != "POST" {
            return Err("password field GET form me hai, refuse (credential URL me nahi jayega)".to_string());
        }
        if action_url.origin() != page_url.origin() {
            return Err("password form ka action dusre origin par hai, refuse".to_string());
        }
        if !testing_localhost || !is_loopback(&action_url) || !is_loopback(page_url) {
            return Err(
                "password form sirf loopback dummy par testing mode me chalega; asal login owner/STOP raaste se hi hoga"
                    .to_string(),
            );
        }
    }

    // Required jaanch (browser jaisa: khaali required par submit nahi).
    for c in &controls {
        if c.disabled || !c.required || c.name.is_none() {
            continue;
        }
        // Naam error me nahi chhapta (fix8 identifier faisla).
        match c.kind {
            Kind::TextLike | Kind::Password | Kind::Textarea => {
                if c.value.is_empty() {
                    return Err("required field khaali hai, submit nahi hoga (naam chhapa nahi)".to_string());
                }
            }
            Kind::Checkbox => {
                if !c.checked {
                    return Err("required checkbox checked nahi hai (naam chhapa nahi)".to_string());
                }
            }
            Kind::Select => {
                let chosen = selected_values(c);
                if chosen.iter().all(|v| v.is_empty()) {
                    return Err("required select khaali hai (naam chhapa nahi)".to_string());
                }
            }
            Kind::Radio => {
                let any_checked = controls
                    .iter()
                    .any(|o| o.kind == Kind::Radio && o.name == c.name && o.checked && !o.disabled);
                if !any_checked {
                    return Err("required radio me kuch chuna nahi gaya (naam chhapa nahi)".to_string());
                }
            }
            _ => {}
        }
    }

    // Submit data, document order me.
    let mut pairs: Vec<(String, String)> = Vec::new();
    for (i, c) in controls.iter().enumerate() {
        if c.disabled {
            continue;
        }
        let Some(name) = c.name.clone() else { continue };
        if name.len() > MAX_FIELD_NAME_BYTES {
            return Err("form field naam cap se bada hai".to_string());
        }
        match c.kind {
            Kind::Hidden => pairs.push((name, c.value.clone())),
            Kind::TextLike | Kind::Password => {
                pairs.push((name, strip_newlines(&c.value)))
            }
            Kind::Textarea => pairs.push((name, normalize_crlf(&c.value))),
            Kind::Checkbox | Kind::Radio => {
                if c.checked {
                    pairs.push((name, c.value.clone()));
                }
            }
            Kind::Select => {
                for v in selected_values(c) {
                    pairs.push((name.clone(), v));
                }
            }
            Kind::Submit => {
                if Some(i) == chosen_submit {
                    pairs.push((name, c.value.clone()));
                }
            }
            Kind::File | Kind::Excluded => {}
        }
    }
    if pairs.len() > MAX_CONTROLS {
        return Err("submit field ginti cap paar".to_string());
    }
    let field_names: Vec<String> = pairs.iter().map(|(n, _)| n.clone()).collect();

    if method == "GET" {
        let encoded = encode_pairs(&pairs);
        if encoded.len() > MAX_ENCODED_BYTES {
            return Err("GET query cap se badi hai".to_string());
        }
        let mut url = action_url;
        // GET form action ki purani query hata kar apni query lagata hai.
        url.query = Some(encoded);
        Ok(Submission {
            method: method.to_string(),
            url: url.to_string_canonical(),
            body: None,
            content_type: None,
            field_names,
            has_password,
            form_index,
        })
    } else {
        let body: Vec<u8> = if enctype == "text/plain" {
            pairs
                .iter()
                .map(|(n, v)| format!("{n}={v}\r\n"))
                .collect::<String>()
                .into_bytes()
        } else {
            encode_pairs(&pairs).into_bytes()
        };
        if body.len() > MAX_ENCODED_BYTES {
            return Err("POST body cap se badi hai".to_string());
        }
        Ok(Submission {
            method: method.to_string(),
            url: action_url.to_string_canonical(),
            body: Some(body),
            content_type: Some(enctype.to_string()),
            field_names,
            has_password,
            form_index,
        })
    }
}

fn selected_values(c: &Control) -> Vec<String> {
    if c.multiple {
        return c
            .options
            .iter()
            .filter(|o| o.selected && !o.disabled)
            .map(|o| o.value.clone())
            .collect();
    }
    // Single-select: aakhri selected jeet-ta hai; koi selected na ho
    // to pehla enabled option (browser default).
    if let Some(o) = c.options.iter().rev().find(|o| o.selected && !o.disabled) {
        return vec![o.value.clone()];
    }
    match c.options.iter().find(|o| !o.disabled) {
        Some(o) => vec![o.value.clone()],
        None => Vec::new(),
    }
}

/// Metadata ke liye URL ka surakshit roop: sirf origin
/// `scheme://host[:port]` (fix8 na-echo niyam — path/query/userinfo/
/// hostname-label kabhi nahi). Asal niyam `crate::redact` me hai;
/// ye sirf usi ek raaste ka form-taraf naam hai, dusri copy nahi.
pub fn redacted_url(raw: &str) -> String {
    crate::redact::safe_url_str(raw)
}

// Debug bhi log raasta hai (fix8 na-echo niyam): field value, hidden
// value, action path/query, identifier naam kabhi nahi — sirf
// ginti/kind/origin. Naam sirf explicit list-forms output me hai.
impl std::fmt::Debug for OptionItem {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OptionItem")
            .field("value", &"<redacted>")
            .field("selected", &self.selected)
            .field("disabled", &self.disabled)
            .finish()
    }
}
impl std::fmt::Debug for Control {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Control")
            .field("name", &self.name.as_ref().map(|_| "<redacted>"))
            .field("kind", &self.kind)
            .field("value", &"<redacted>")
            .field("options", &self.options.len())
            .finish()
    }
}
impl std::fmt::Debug for Form {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Form")
            .field("id", &self.id.as_ref().map(|_| "<redacted>"))
            .field(
                "action_origin",
                &self.action.as_deref().map(crate::redact::safe_url_str),
            )
            .field("controls", &self.controls.len())
            .finish()
    }
}
impl std::fmt::Debug for ParsedPage {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ParsedPage")
            .field("forms", &self.forms.len())
            .field(
                "base_origin",
                &self.base_href.as_deref().map(crate::redact::safe_url_str),
            )
            .finish()
    }
}
impl std::fmt::Debug for Submission {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Submission")
            .field("method", &self.method)
            .field("url_origin", &redacted_url(&self.url))
            .field("body_bytes", &self.body.as_ref().map(|b| b.len()))
            .field("field_count", &self.field_names.len())
            .finish()
    }
}
