// Fix7 merge (2026-12-13 IST): ye module fix6 Team2 ke dump lib se
// aaya hai (HN-P13 EDGE: toota <base> fallback, base fragment,
// nbsp barkarar) — pehle team4 combined me purani team3 copy thi
// jisme effective_base hi nahi tha. Fetch raasta yahan nahi hai;
// dump sirf extract hai, fetch ek hi crate::fetch par hai.
//! HostNavik HN-P13: CLI fetch dump modes.
//!
//! Freeze shart (PARITY_FREEZE_45.md): "HostNavik CLI ke sab dump
//! mode asal command se chalein". Freeze list me mode ke naam nahi
//! likhe; freeze probe (agent6 harness, HN-P13) me chaar mode tay
//! the: `html`, `links`, `text`, `title` ("harness extract, CLI
//! nahi" — wahi kami yahan asal CLI se bhari hai). Agent1 map me
//! hn-extract ke dump `markdown/text/links` bhi likhe hain, isliye
//! paanchwa mode `markdown` bhi diya hai. Isse zyada mode freeze/
//! probe/map me kahin tay nahi — verifier aur mode maange to ye
//! seema report me saaf likhi hai.
//!
//! Ye raw-HTML extract hai, JS-rendered DOM nahi (woh HN-P12 ki
//! shart hai, is row ki nahi). Script se badla title/text yahan
//! nahi dikhega — daava bhi nahi hai.
//!
//! Extract original code hai: chhota tolerant HTML scanner
//! (uppercase tag, single/double/unquoted attribute, comment,
//! entity decode, script/style/noscript/template hata kar text).
//! Malformed HTML par panic nahi, jo mila wahi dump.
//!
//! Fix5 EDGE sudhaar (fix4 team5-verifier ke 6 fail): script/style
//! raw-text aur title/textarea RCDATA (script-string se nakli
//! title/link nahi), `<base href>` effective base, trailing slash
//! bacha, naam-wale entity decode. Gzip kinara main.rs me direct
//! client se (decode cap ke saath).

/// Dump mode. Naam freeze probe + agent1 map se.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DumpMode {
    Html,
    Text,
    Links,
    Title,
    Markdown,
}

impl DumpMode {
    pub fn parse(raw: &str) -> Option<DumpMode> {
        match raw {
            "html" => Some(DumpMode::Html),
            "text" => Some(DumpMode::Text),
            "links" => Some(DumpMode::Links),
            "title" => Some(DumpMode::Title),
            "markdown" => Some(DumpMode::Markdown),
            _ => None,
        }
    }

    pub fn name(self) -> &'static str {
        match self {
            DumpMode::Html => "html",
            DumpMode::Text => "text",
            DumpMode::Links => "links",
            DumpMode::Title => "title",
            DumpMode::Markdown => "markdown",
        }
    }

    pub const ALL: [DumpMode; 5] = [
        DumpMode::Html,
        DumpMode::Text,
        DumpMode::Links,
        DumpMode::Title,
        DumpMode::Markdown,
    ];
}

/// Naam-wale entity ki aam table (HTML standard ke aam naam; poori
/// 2231-wali HTML5 table jaan-bujh kar nahi — binary chhota rahe.
/// Table se bahar ka naam jyon ka tyon rehta hai, data khoya nahi;
/// numeric entity hamesha chalta hai, isliye koi bhi akshar
/// `&#N;` roop me hamesha decode hoga.)
fn named_entity(name: &str) -> Option<char> {
    Some(match name {
        "amp" | "AMP" => '&', "lt" | "LT" => '<', "gt" | "GT" => '>',
        "quot" | "QUOT" => '"', "apos" => '\'', "nbsp" => '\u{a0}',
        "iexcl" => '\u{a1}', "cent" => '\u{a2}', "pound" => '\u{a3}',
        "curren" => '\u{a4}', "yen" => '\u{a5}', "brvbar" => '\u{a6}',
        "sect" => '\u{a7}', "uml" => '\u{a8}', "copy" | "COPY" => '\u{a9}',
        "ordf" => '\u{aa}', "laquo" => '\u{ab}', "not" => '\u{ac}',
        "shy" => '\u{ad}', "reg" | "REG" => '\u{ae}', "macr" => '\u{af}',
        "deg" => '\u{b0}', "plusmn" => '\u{b1}', "sup2" => '\u{b2}',
        "sup3" => '\u{b3}', "acute" => '\u{b4}', "micro" => '\u{b5}',
        "para" => '\u{b6}', "middot" => '\u{b7}', "cedil" => '\u{b8}',
        "sup1" => '\u{b9}', "ordm" => '\u{ba}', "raquo" => '\u{bb}',
        "frac14" => '\u{bc}', "frac12" => '\u{bd}', "frac34" => '\u{be}',
        "iquest" => '\u{bf}',
        "Agrave" => '\u{c0}', "Aacute" => '\u{c1}', "Acirc" => '\u{c2}',
        "Atilde" => '\u{c3}', "Auml" => '\u{c4}', "Aring" => '\u{c5}',
        "AElig" => '\u{c6}', "Ccedil" => '\u{c7}', "Egrave" => '\u{c8}',
        "Eacute" => '\u{c9}', "Ecirc" => '\u{ca}', "Euml" => '\u{cb}',
        "Igrave" => '\u{cc}', "Iacute" => '\u{cd}', "Icirc" => '\u{ce}',
        "Iuml" => '\u{cf}', "ETH" => '\u{d0}', "Ntilde" => '\u{d1}',
        "Ograve" => '\u{d2}', "Oacute" => '\u{d3}', "Ocirc" => '\u{d4}',
        "Otilde" => '\u{d5}', "Ouml" => '\u{d6}', "times" => '\u{d7}',
        "Oslash" => '\u{d8}', "Ugrave" => '\u{d9}', "Uacute" => '\u{da}',
        "Ucirc" => '\u{db}', "Uuml" => '\u{dc}', "Yacute" => '\u{dd}',
        "THORN" => '\u{de}', "szlig" => '\u{df}',
        "agrave" => '\u{e0}', "aacute" => '\u{e1}', "acirc" => '\u{e2}',
        "atilde" => '\u{e3}', "auml" => '\u{e4}', "aring" => '\u{e5}',
        "aelig" => '\u{e6}', "ccedil" => '\u{e7}', "egrave" => '\u{e8}',
        "eacute" => '\u{e9}', "ecirc" => '\u{ea}', "euml" => '\u{eb}',
        "igrave" => '\u{ec}', "iacute" => '\u{ed}', "icirc" => '\u{ee}',
        "iuml" => '\u{ef}', "eth" => '\u{f0}', "ntilde" => '\u{f1}',
        "ograve" => '\u{f2}', "oacute" => '\u{f3}', "ocirc" => '\u{f4}',
        "otilde" => '\u{f5}', "ouml" => '\u{f6}', "divide" => '\u{f7}',
        "oslash" => '\u{f8}', "ugrave" => '\u{f9}', "uacute" => '\u{fa}',
        "ucirc" => '\u{fb}', "uuml" => '\u{fc}', "yacute" => '\u{fd}',
        "thorn" => '\u{fe}', "yuml" => '\u{ff}',
        "OElig" => '\u{152}', "oelig" => '\u{153}', "Scaron" => '\u{160}',
        "scaron" => '\u{161}', "Yuml" => '\u{178}', "fnof" => '\u{192}',
        "circ" => '\u{2c6}', "tilde" => '\u{2dc}',
        "Alpha" => '\u{391}', "Beta" => '\u{392}', "Gamma" => '\u{393}',
        "Delta" => '\u{394}', "Epsilon" => '\u{395}', "Zeta" => '\u{396}',
        "Eta" => '\u{397}', "Theta" => '\u{398}', "Iota" => '\u{399}',
        "Kappa" => '\u{39a}', "Lambda" => '\u{39b}', "Mu" => '\u{39c}',
        "Nu" => '\u{39d}', "Xi" => '\u{39e}', "Omicron" => '\u{39f}',
        "Pi" => '\u{3a0}', "Rho" => '\u{3a1}', "Sigma" => '\u{3a3}',
        "Tau" => '\u{3a4}', "Upsilon" => '\u{3a5}', "Phi" => '\u{3a6}',
        "Chi" => '\u{3a7}', "Psi" => '\u{3a8}', "Omega" => '\u{3a9}',
        "alpha" => '\u{3b1}', "beta" => '\u{3b2}', "gamma" => '\u{3b3}',
        "delta" => '\u{3b4}', "epsilon" => '\u{3b5}', "zeta" => '\u{3b6}',
        "eta" => '\u{3b7}', "theta" => '\u{3b8}', "iota" => '\u{3b9}',
        "kappa" => '\u{3ba}', "lambda" => '\u{3bb}', "mu" => '\u{3bc}',
        "nu" => '\u{3bd}', "xi" => '\u{3be}', "omicron" => '\u{3bf}',
        "pi" => '\u{3c0}', "rho" => '\u{3c1}', "sigmaf" => '\u{3c2}',
        "sigma" => '\u{3c3}', "tau" => '\u{3c4}', "upsilon" => '\u{3c5}',
        "phi" => '\u{3c6}', "chi" => '\u{3c7}', "psi" => '\u{3c8}',
        "omega" => '\u{3c9}', "thetasym" => '\u{3d1}', "upsih" => '\u{3d2}',
        "piv" => '\u{3d6}',
        "ensp" => '\u{2002}', "emsp" => '\u{2003}', "thinsp" => '\u{2009}',
        "zwnj" => '\u{200c}', "zwj" => '\u{200d}', "lrm" => '\u{200e}',
        "rlm" => '\u{200f}', "ndash" => '\u{2013}', "mdash" => '\u{2014}',
        "lsquo" => '\u{2018}', "rsquo" => '\u{2019}', "sbquo" => '\u{201a}',
        "ldquo" => '\u{201c}', "rdquo" => '\u{201d}', "bdquo" => '\u{201e}',
        "dagger" => '\u{2020}', "Dagger" => '\u{2021}', "bull" => '\u{2022}',
        "hellip" => '\u{2026}', "permil" => '\u{2030}', "prime" => '\u{2032}',
        "Prime" => '\u{2033}', "lsaquo" => '\u{2039}', "rsaquo" => '\u{203a}',
        "oline" => '\u{203e}', "frasl" => '\u{2044}', "euro" => '\u{20ac}',
        "image" => '\u{2111}', "weierp" => '\u{2118}', "real" => '\u{211c}',
        "trade" => '\u{2122}', "alefsym" => '\u{2135}',
        "larr" => '\u{2190}', "uarr" => '\u{2191}', "rarr" => '\u{2192}',
        "darr" => '\u{2193}', "harr" => '\u{2194}', "crarr" => '\u{21b5}',
        "lArr" => '\u{21d0}', "uArr" => '\u{21d1}', "rArr" => '\u{21d2}',
        "dArr" => '\u{21d3}', "hArr" => '\u{21d4}',
        "forall" => '\u{2200}', "part" => '\u{2202}', "exist" => '\u{2203}',
        "empty" => '\u{2205}', "nabla" => '\u{2207}', "isin" => '\u{2208}',
        "notin" => '\u{2209}', "ni" => '\u{220b}', "prod" => '\u{220f}',
        "sum" => '\u{2211}', "minus" => '\u{2212}', "lowast" => '\u{2217}',
        "radic" => '\u{221a}', "prop" => '\u{221d}', "infin" => '\u{221e}',
        "ang" => '\u{2220}', "and" => '\u{2227}', "or" => '\u{2228}',
        "cap" => '\u{2229}', "cup" => '\u{222a}', "int" => '\u{222b}',
        "there4" => '\u{2234}', "sim" => '\u{223c}', "cong" => '\u{2245}',
        "asymp" => '\u{2248}', "ne" => '\u{2260}', "equiv" => '\u{2261}',
        "le" => '\u{2264}', "ge" => '\u{2265}', "sub" => '\u{2282}',
        "sup" => '\u{2283}', "nsub" => '\u{2284}', "sube" => '\u{2286}',
        "supe" => '\u{2287}', "oplus" => '\u{2295}', "otimes" => '\u{2297}',
        "perp" => '\u{22a5}', "sdot" => '\u{22c5}',
        "lceil" => '\u{2308}', "rceil" => '\u{2309}', "lfloor" => '\u{230a}',
        "rfloor" => '\u{230b}', "lang" => '\u{27e8}', "rang" => '\u{27e9}',
        "loz" => '\u{25ca}', "spades" => '\u{2660}', "clubs" => '\u{2663}',
        "hearts" => '\u{2665}', "diams" => '\u{2666}',
        "check" => '\u{2713}', "cross" => '\u{2717}', "starf" => '\u{2605}',
        "star" => '\u{2606}', "phone" => '\u{260e}', "female" => '\u{2640}',
        "male" => '\u{2642}', "Tab" => '\t', "NewLine" => '\n',
        _ => return None,
    })
}

/// Semicolon-bina chalne wale purane (legacy) naam — HTML niyam:
/// text me `&copy` bina `;` ke bhi decode hota hai. Attribute me
/// peeche `=` ya akshar/ank ho to nahi (query `?a=1&copy=2` surakshit).
fn legacy_entity(name: &str) -> Option<char> {
    match name {
        "amp" | "AMP" | "lt" | "LT" | "gt" | "GT" | "quot" | "QUOT"
        | "copy" | "COPY" | "reg" | "REG" | "nbsp" | "not" => named_entity(name),
        _ => None,
    }
}

/// Numeric entity ka code point -> akshar. HTML niyam: 0, surrogate
/// aur hadd-paar par U+FFFD; C1 range (0x80..0x9F) windows-1252 map.
fn numeric_char(n: u32) -> char {
    let mapped = match n {
        0x80 => 0x20ac, 0x82 => 0x201a, 0x83 => 0x0192, 0x84 => 0x201e,
        0x85 => 0x2026, 0x86 => 0x2020, 0x87 => 0x2021, 0x88 => 0x02c6,
        0x89 => 0x2030, 0x8a => 0x0160, 0x8b => 0x2039, 0x8c => 0x0152,
        0x8e => 0x017d, 0x91 => 0x2018, 0x92 => 0x2019, 0x93 => 0x201c,
        0x94 => 0x201d, 0x95 => 0x2022, 0x96 => 0x2013, 0x97 => 0x2014,
        0x98 => 0x02dc, 0x99 => 0x2122, 0x9a => 0x0161, 0x9b => 0x203a,
        0x9c => 0x0153, 0x9e => 0x017e, 0x9f => 0x0178,
        _ => n,
    };
    if mapped == 0 {
        return '\u{fffd}';
    }
    char::from_u32(mapped).unwrap_or('\u{fffd}')
}

/// HTML entity decode: naam wale aam entity + decimal/hex numeric,
/// semicolon-wala aur legacy bina-semicolon roop dono.
/// Na samjhe to jaisa hai waisa chhod do (data khoya nahi).
pub fn decode_entities(s: &str) -> String {
    decode_entities_ctx(s, false)
}

/// Attribute value ke andar decode: bina-semicolon entity ke peeche
/// `=`/akshar ho to literal (HTML attribute niyam, URL query bache).
fn decode_entities_in_attr(s: &str) -> String {
    decode_entities_ctx(s, true)
}

fn decode_entities_ctx(s: &str, in_attr: bool) -> String {
    let bytes = s.as_bytes();
    let mut out = String::with_capacity(s.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'&' && i + 1 < bytes.len() {
            if let Some((c, used)) = parse_entity(&s[i + 1..], in_attr) {
                out.push(c);
                i += 1 + used;
                continue;
            }
        }
        let ch_len = s[i..].chars().next().map(|c| c.len_utf8()).unwrap_or(1);
        out.push_str(&s[i..i + ch_len]);
        i += ch_len;
    }
    out
}

/// `&` ke baad ka hissa: (akshar, kitne byte khaye) ya None.
fn parse_entity(rest: &str, in_attr: bool) -> Option<(char, usize)> {
    let bytes = rest.as_bytes();
    // Numeric: &#123; / &#x1f600; (semicolon na ho to bhi, niyam se)
    if bytes.first() == Some(&b'#') {
        let (digits, radix, start) = if matches!(bytes.get(1), Some(b'x') | Some(b'X')) {
            (bytes[2..].iter().take_while(|b| b.is_ascii_hexdigit()).count(), 16, 2)
        } else {
            (bytes[1..].iter().take_while(|b| b.is_ascii_digit()).count(), 10, 1)
        };
        if digits == 0 {
            return None;
        }
        let text = &rest[start..start + digits];
        let value = u32::from_str_radix(text, radix).unwrap_or(u32::MAX);
        let after = start + digits;
        if bytes.get(after) == Some(&b';') {
            return Some((numeric_char(value), after + 1));
        }
        // Bina semicolon: attribute me peeche =/akshar ho to literal.
        if in_attr {
            if let Some(&next) = bytes.get(after) {
                if next == b'=' || next.is_ascii_alphanumeric() {
                    return None;
                }
            }
        }
        return Some((numeric_char(value), after));
    }
    // Naam wala: sabse lamba mel pehle (semicolon-wala poora naam,
    // phir legacy bina-semicolon prefix, masalan &notit; -> \u{ac}it;)
    let name_len = bytes.iter().take_while(|b| b.is_ascii_alphanumeric()).count();
    if name_len == 0 {
        return None;
    }
    if bytes.get(name_len) == Some(&b';') {
        if let Some(c) = named_entity(&rest[..name_len]) {
            return Some((c, name_len + 1));
        }
    }
    // Legacy prefix: lamba-se-chhota kram.
    for len in (2..=name_len.min(4)).rev() {
        if let Some(c) = legacy_entity(&rest[..len]) {
            if in_attr {
                if let Some(&next) = bytes.get(len) {
                    if next == b'=' || next.is_ascii_alphanumeric() {
                        return None;
                    }
                }
            }
            return Some((c, len));
        }
    }
    None
}

fn collapse_ws(s: &str) -> String {
    // Sirf HTML ASCII whitespace (space/tab/LF/FF/CR) collapse hota
    // hai. Rust ka split_whitespace Unicode whitespace bhi kha jata
    // tha, isliye &nbsp; (U+00A0) saada space ban jata tha — browser
    // title/text me NBSP barkarar rakhta hai, yahan bhi rahega.
    s.split(|c: char| matches!(c, ' ' | '\t' | '\n' | '\u{c}' | '\r'))
        .filter(|w| !w.is_empty())
        .collect::<Vec<_>>()
        .join(" ")
}

/// Ek tag: naam (lowercase), attribute (lowercase naam -> value,
/// entity-decoded), band-tag hai ya nahi, aur tag ke baad ka index.
struct Tag {
    name: String,
    attrs: Vec<(String, String)>,
    closing: bool,
    end: usize,
}

/// `html[start]` '<' hai; tag parse karo. Comment/doctype par None
/// ke saath skip-index alag se sambhala jata hai.
fn parse_tag(html: &str, start: usize) -> Option<Tag> {
    let rest = &html[start + 1..];
    let mut chars = rest.char_indices();
    let mut closing = false;
    let mut name_start = 0;
    if let Some((_, '/')) = chars.next() {
        closing = true;
        name_start = 1;
    }
    let name: String = rest[name_start..]
        .chars()
        .take_while(|c| c.is_ascii_alphanumeric() || *c == '-')
        .collect();
    if name.is_empty() {
        return None;
    }
    let mut i = start + 1 + name_start + name.len();
    let bytes = html.as_bytes();
    let mut attrs = Vec::new();
    while i < bytes.len() {
        while i < bytes.len() && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        if i >= bytes.len() {
            break;
        }
        if bytes[i] == b'>' {
            return Some(Tag {
                name: name.to_ascii_lowercase(),
                attrs,
                closing,
                end: i + 1,
            });
        }
        if bytes[i] == b'/' {
            i += 1;
            continue;
        }
        // Attribute naam.
        let astart = i;
        while i < bytes.len()
            && !bytes[i].is_ascii_whitespace()
            && bytes[i] != b'='
            && bytes[i] != b'>'
            && bytes[i] != b'/'
        {
            i += 1;
        }
        let aname = html[astart..i].to_ascii_lowercase();
        while i < bytes.len() && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        let mut avalue = String::new();
        if i < bytes.len() && bytes[i] == b'=' {
            i += 1;
            while i < bytes.len() && bytes[i].is_ascii_whitespace() {
                i += 1;
            }
            if i < bytes.len() && (bytes[i] == b'"' || bytes[i] == b'\'') {
                let quote = bytes[i];
                i += 1;
                let vstart = i;
                while i < bytes.len() && bytes[i] != quote {
                    i += 1;
                }
                avalue = html[vstart..i].to_string();
                if i < bytes.len() {
                    i += 1;
                }
            } else {
                let vstart = i;
                while i < bytes.len() && !bytes[i].is_ascii_whitespace() && bytes[i] != b'>' {
                    i += 1;
                }
                avalue = html[vstart..i].to_string();
            }
        }
        if !aname.is_empty() {
            attrs.push((aname, decode_entities_in_attr(&avalue)));
        }
    }
    // Tag band hi nahi hua: jo mila wahi, end = file ka ant.
    Some(Tag {
        name: name.to_ascii_lowercase(),
        attrs,
        closing,
        end: bytes.len(),
    })
}

fn attr<'a>(tag: &'a Tag, name: &str) -> Option<&'a str> {
    tag.attrs
        .iter()
        .find(|(n, _)| n == name)
        .map(|(_, v)| v.as_str())
}

/// Scanner event: ya text tukda, ya tag.
enum Event {
    Text(String),
    Tag(Tag),
}

/// Raw-text tag: andar ka hissa tag nahi banta, chahe string me
/// `<title>`/`<a href>` hi kyun na likha ho (HN-P13 EDGE fix).
/// RCDATA (title/textarea) me bhi tag nahi banta, par entity
/// decode hoti hai. Band tag wahi maana jata hai jo HTML niyam se
/// "appropriate end tag" hai: `</naam` ke baad space, `/`, `>` ya
/// file ka ant — `</scriptx>` script band nahi karta, aur JS string
/// ke andar ka asal `</script>` browser ki tarah yahan bhi band
/// karta hai (seema report me saaf).
fn raw_text_kind(name: &str) -> Option<bool> {
    // Some(true) = RCDATA (entity decode), Some(false) = raw.
    match name {
        "script" | "style" => Some(false),
        "title" | "textarea" => Some(true),
        _ => None,
    }
}

/// `from` se `</name` (appropriate end tag) ki jagah dhoondo.
fn find_raw_end(html: &str, from: usize, name: &str) -> Option<usize> {
    let bytes = html.as_bytes();
    let mut i = from;
    while i + 2 + name.len() <= bytes.len() {
        if bytes[i] == b'<' && bytes[i + 1] == b'/'
            && html[i + 2..i + 2 + name.len()].eq_ignore_ascii_case(name)
        {
            match bytes.get(i + 2 + name.len()) {
                None => return Some(i),
                Some(b) if b.is_ascii_whitespace() || *b == b'/' || *b == b'>' => {
                    return Some(i)
                }
                _ => {}
            }
        }
        i += 1;
    }
    None
}

fn scan(html: &str) -> Vec<Event> {
    let mut events = Vec::new();
    let bytes = html.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'<' {
            if html[i..].starts_with("<!--") {
                match html[i + 4..].find("-->") {
                    Some(p) => i += 4 + p + 3,
                    None => break,
                }
                continue;
            }
            if html[i..].starts_with("<!") || html[i..].starts_with("<?") {
                match html[i..].find('>') {
                    Some(p) => i += p + 1,
                    None => break,
                }
                continue;
            }
            match parse_tag(html, i) {
                Some(tag) => {
                    let raw = if tag.closing { None } else { raw_text_kind(&tag.name) };
                    i = tag.end;
                    let tag_name = tag.name.clone();
                    events.push(Event::Tag(tag));
                    if let Some(rcdata) = raw {
                        // Andar ka saara hissa ek text tukda; nakli
                        // tag yahan ban hi nahi sakta.
                        let content_end = find_raw_end(html, i, &tag_name)
                            .unwrap_or(bytes.len());
                        if content_end > i {
                            let content = &html[i..content_end];
                            events.push(Event::Text(if rcdata {
                                decode_entities(content)
                            } else {
                                content.to_string()
                            }));
                        }
                        i = content_end;
                    }
                    continue;
                }
                None => {
                    events.push(Event::Text("<".to_string()));
                    i += 1;
                    continue;
                }
            }
        }
        let next = html[i..].find('<').map(|p| i + p).unwrap_or(bytes.len());
        events.push(Event::Text(decode_entities(&html[i..next])));
        i = next;
    }
    events
}

/// Jin tag ke andar ka text visible nahi hota.
const HIDDEN: [&str; 5] = ["script", "style", "noscript", "template", "head"];

/// Block tag: text/markdown me line todte hain.
fn is_block(name: &str) -> bool {
    matches!(
        name,
        "p" | "div" | "section" | "article" | "header" | "footer" | "main" | "nav" | "ul"
            | "ol" | "li" | "table" | "tr" | "blockquote" | "pre" | "h1" | "h2" | "h3" | "h4"
            | "h5" | "h6" | "br" | "hr" | "form" | "fieldset"
    )
}

/// Title: pehla <title>...</title>, entity-decoded, whitespace
/// collapse. Na mile to khaali string.
pub fn extract_title(html: &str) -> String {
    let events = scan(html);
    let mut in_title = false;
    let mut template_depth = 0usize;
    let mut parts = Vec::new();
    for ev in &events {
        match ev {
            Event::Tag(t) if t.name == "template" => {
                if t.closing {
                    template_depth = template_depth.saturating_sub(1);
                } else {
                    template_depth += 1;
                }
            }
            Event::Tag(t) if t.name == "title" && !t.closing && template_depth == 0 => {
                in_title = true
            }
            Event::Tag(t) if t.name == "title" && t.closing && in_title => break,
            Event::Text(s) if in_title => parts.push(s.as_str()),
            _ => {}
        }
    }
    collapse_ws(&parts.join(" "))
}

/// Visible text: hidden tag (script/style/...) ka andar wala hissa
/// bahar, block tag par line, khaali line collapse.
pub fn extract_text(html: &str) -> String {
    let events = scan(html);
    let mut hidden_depth = 0usize;
    let mut lines: Vec<String> = Vec::new();
    let mut cur = String::new();
    for ev in &events {
        match ev {
            Event::Tag(t) => {
                if HIDDEN.contains(&t.name.as_str()) {
                    if t.closing {
                        hidden_depth = hidden_depth.saturating_sub(1);
                    } else {
                        hidden_depth += 1;
                    }
                    continue;
                }
                if hidden_depth == 0 && is_block(&t.name) {
                    let line = collapse_ws(&cur);
                    if !line.is_empty() {
                        lines.push(line);
                    }
                    cur.clear();
                }
            }
            Event::Text(s) => {
                if hidden_depth == 0 {
                    cur.push_str(s);
                    cur.push(' ');
                }
            }
        }
    }
    let line = collapse_ws(&cur);
    if !line.is_empty() {
        lines.push(line);
    }
    lines.join("\n")
}

/// Path ke dot-segment saaf karo (RFC 3986 remove_dot_segments):
/// `.`/`..` ghul jate hain, par aakhir ka slash bacha rehta hai
/// (`trail/` -> `trail/`, `a/.` -> `a/`, `a/..` -> `/`) aur beech
/// ke khaali segment (`a//b`) bhi jyon ke tyon — browser yahi karta
/// hai. HN-P13 EDGE: pehle trailing slash gir jata tha.
fn remove_dot_segments(path: &str) -> String {
    let mut out: Vec<&str> = Vec::new();
    let mut trailing_slash = false;
    let segments: Vec<&str> = path.split('/').collect();
    for (idx, seg) in segments.iter().enumerate() {
        let last = idx + 1 == segments.len();
        match *seg {
            "." => {
                if last {
                    trailing_slash = true;
                }
            }
            ".." => {
                out.pop();
                if last {
                    trailing_slash = true;
                }
            }
            "" => {
                // Shuru ka khaali = leading slash; aakhir ka khaali =
                // trailing slash; beech ka khaali segment asal hai.
                if last && idx > 0 {
                    trailing_slash = true;
                } else if idx > 0 {
                    out.push("");
                }
            }
            s => out.push(s),
        }
    }
    if out.is_empty() {
        return "/".to_string();
    }
    let mut result = format!("/{}", out.join("/"));
    if trailing_slash {
        result.push('/');
    }
    result
}

/// Path + suffix (?query/#fragment) alag karke path normalize karo.
fn normalize_path_suffix(path_and_suffix: &str) -> String {
    let (path, suffix) = match path_and_suffix.find(['?', '#']) {
        Some(p) => (&path_and_suffix[..p], &path_and_suffix[p..]),
        None => (path_and_suffix, ""),
    };
    format!("{}{suffix}", remove_dot_segments(path))
}

/// Relative href ko base (final_url ya `<base href>` se bana
/// effective base) se resolve karo. Absolute (scheme wala,
/// mailto/tel samet) jaisa hai waisa. Protocol-relative
/// (//host/path) par base ka scheme. Fragment/query-only base par.
/// Trailing slash aur dot-segment browser niyam se (upar dekho).
pub fn resolve_href(base: &str, href: &str) -> String {
    let href = href.trim();
    if href.is_empty() {
        // Empty reference = base khud, par fragment nahi leta
        // (browser: <base href="/qb/?x=1#frag"> + href="" ->
        // /qb/?x=1). Query barkarar rehti hai.
        return base.split('#').next().unwrap_or(base).to_string();
    }
    // Scheme hai? [a-z][a-z0-9+.-]*:
    let mut chars = href.chars();
    if let Some(first) = chars.next() {
        if first.is_ascii_alphabetic() {
            let scheme_len = 1 + chars
                .take_while(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '-' | '.'))
                .count();
            if href[scheme_len..].starts_with(':') {
                return href.to_string();
            }
        }
    }
    let (scheme, rest) = match base.split_once("://") {
        Some((s, r)) => (s, r),
        None => return href.to_string(),
    };
    if let Some(after) = href.strip_prefix("//") {
        // //authority/path — path dot-segment normalize, authority waisa.
        let (authority, path) = match after.find('/') {
            Some(p) => (&after[..p], &after[p..]),
            None => (after, "/"),
        };
        return format!("{scheme}://{authority}{}", normalize_path_suffix(path));
    }
    let authority = rest.split(['/', '?', '#']).next().unwrap_or(rest);
    if href.starts_with('/') {
        return format!(
            "{scheme}://{authority}{}",
            normalize_path_suffix(href)
        );
    }
    if href.starts_with('#') || href.starts_with('?') {
        let base_clean = base.split(['#']).next().unwrap_or(base);
        let base_clean = if href.starts_with('?') {
            base_clean.split('?').next().unwrap_or(base_clean)
        } else {
            base_clean
        };
        return format!("{base_clean}{href}");
    }
    // Relative path: base ke directory se jodo.
    let base_path = &rest[authority.len()..];
    let base_path = base_path.split(['?', '#']).next().unwrap_or(base_path);
    let dir = match base_path.rfind('/') {
        Some(p) => &base_path[..=p],
        None => "/",
    };
    let joined = format!("{dir}{href}");
    format!(
        "{scheme}://{authority}{}",
        normalize_path_suffix(&joined)
    )
}

/// Effective base: page ka pehla `<base href>` (template/script/
/// comment ke andar wala nahi — scan unhe tag banata hi nahi),
/// final_url se resolved. Niyam (browser jaisa, seema saaf):
/// - href wala pehla base hi jeet-ta hai, baaki ignore.
/// - Khaali href = final_url hi base (dusra base phir bhi ignore).
/// - Sirf http/https base maana jata hai; `javascript:`/`data:`/
///   `file:` jaisa base ignore karke final_url rehta hai, taaki
///   relative link ajnabee scheme me na badle.
pub fn effective_base(html: &str, final_url: &str) -> String {
    let mut template_depth = 0usize;
    for ev in scan(html) {
        if let Event::Tag(t) = ev {
            if t.name == "template" {
                if t.closing {
                    template_depth = template_depth.saturating_sub(1);
                } else {
                    template_depth += 1;
                }
                continue;
            }
            if t.name == "base" && !t.closing && template_depth == 0 {
                if let Some(href) = attr(&t, "href") {
                    let resolved = resolve_href(final_url, href);
                    if valid_http_base(&resolved) {
                        return resolved;
                    }
                    // Toota/anjaan-scheme base maana nahi jata:
                    // browser ki tarah document base = final_url.
                    // (Pehla href-wala base phir bhi jeet-ta hai,
                    // doosra base nahi dekha jata.)
                    return final_url.to_string();
                }
            }
        }
    }
    final_url.to_string()
}


/// `<base href>` se bana resolved URL asal me valid http/https hai?
/// Sirf scheme dekhna kaafi nahi tha: `http://[::1`,
/// `https://exa mple.com/sub/`, `http://:80/sub/`, `//[::1/sub/`
/// jaise toote base maane ja rahe the aur malformed link nikalte
/// the. Authority ki poori jaanch: host khaali na ho, space/control
/// na ho, userinfo (@) na ho, IPv6 bracket band + parse ho, port
/// ho to numeric 1..=65535. Path me space benign maana gaya hai
/// (browser percent-encode karta hai; yahan purana bartav barkarar,
/// overblock nahi).
fn valid_http_base(url: &str) -> bool {
    let lower = url.to_ascii_lowercase();
    let rest = if let Some(r) = lower.strip_prefix("http://") {
        &url[url.len() - r.len()..]
    } else if let Some(r) = lower.strip_prefix("https://") {
        &url[url.len() - r.len()..]
    } else {
        return false;
    };
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    if authority.is_empty()
        || authority.contains('@')
        || authority
            .chars()
            .any(|c| c.is_control() || c == ' ' || matches!(c, '<' | '>' | '"' | '`' | '^' | '|' | '{' | '}' | '\\'))
    {
        return false;
    }
    let valid_port = |p: &str| {
        !p.is_empty()
            && p.chars().all(|c| c.is_ascii_digit())
            && p.parse::<u32>().is_ok_and(|n| (1..=65535).contains(&n))
    };
    if let Some(after_bracket) = authority.strip_prefix('[') {
        // IPv6 literal: ] band ho, andar asal IPv6 parse ho,
        // baad me sirf khaali ya :port.
        let Some(end) = after_bracket.find(']') else {
            return false;
        };
        if after_bracket[..end].parse::<std::net::Ipv6Addr>().is_err() {
            return false;
        }
        let tail = &after_bracket[end + 1..];
        return tail.is_empty() || tail.strip_prefix(':').is_some_and(valid_port);
    }
    if authority.contains(['[', ']']) {
        return false;
    }
    let (host, port) = match authority.rsplit_once(':') {
        Some((h, p)) => (h, Some(p)),
        None => (authority, None),
    };
    if host.is_empty() || host.contains(':') {
        return false;
    }
    // Host char: ASCII alnum, '-', '.', '_' (underscore wale asal
    // host overblock na hon), '~', aur non-ASCII (IDN naam) chalega;
    // '%' wala percent-host toota maana jayega.
    if !host
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '.' | '_' | '~') || !c.is_ascii())
    {
        return false;
    }
    port.is_none_or(valid_port)
}

/// Links: har <a href> document order me, effective base
/// (`<base href>` ho to woh, warna final_url) se resolved.
/// Duplicate hataye nahi (document jaisa hai waisa). href bina
/// wala <a> chhoda. Template ke andar ka link inert hai, chhoda;
/// script/style/comment ke andar ka nakli link scan me banta hi nahi.
pub fn extract_links(html: &str, base: &str) -> Vec<String> {
    let eff = effective_base(html, base);
    let mut links = Vec::new();
    let mut template_depth = 0usize;
    for ev in scan(html) {
        if let Event::Tag(t) = ev {
            if t.name == "template" {
                if t.closing {
                    template_depth = template_depth.saturating_sub(1);
                } else {
                    template_depth += 1;
                }
                continue;
            }
            if t.name == "a" && !t.closing && template_depth == 0 {
                if let Some(href) = attr(&t, "href") {
                    links.push(resolve_href(&eff, href));
                }
            }
        }
    }
    links
}

/// Markdown: heading (#..######), link [text](href resolved),
/// list item "- ", paragraph alag line. Hidden tag bahar.
/// Inline zor (bold/italic/code) jaan-bujh kar nahi — seema.
pub fn extract_markdown(html: &str, base: &str) -> String {
    let eff_base = effective_base(html, base);
    let events = scan(html);
    let mut hidden_depth = 0usize;
    let mut lines: Vec<String> = Vec::new();
    let mut cur = String::new();
    let mut link_stack: Vec<Option<String>> = Vec::new();
    let flush = |cur: &mut String, lines: &mut Vec<String>| {
        let line = collapse_ws(cur);
        if !line.is_empty() {
            lines.push(line);
        }
        cur.clear();
    };
    for ev in &events {
        match ev {
            Event::Tag(t) => {
                if HIDDEN.contains(&t.name.as_str()) {
                    if t.closing {
                        hidden_depth = hidden_depth.saturating_sub(1);
                    } else {
                        hidden_depth += 1;
                    }
                    continue;
                }
                if hidden_depth > 0 {
                    continue;
                }
                match t.name.as_str() {
                    "h1" | "h2" | "h3" | "h4" | "h5" | "h6" if !t.closing => {
                        flush(&mut cur, &mut lines);
                        let level = t.name[1..].parse::<usize>().unwrap_or(1);
                        cur.push_str(&"#".repeat(level));
                        cur.push(' ');
                    }
                    "li" if !t.closing => {
                        flush(&mut cur, &mut lines);
                        cur.push_str("- ");
                    }
                    "a" if !t.closing => {
                        link_stack.push(attr(t, "href").map(|h| resolve_href(&eff_base, h)));
                        if link_stack.last().map(|o| o.is_some()).unwrap_or(false) {
                            cur.push('[');
                        }
                    }
                    "a" if t.closing => {
                        if let Some(Some(href)) = link_stack.pop() {
                            while cur.ends_with(' ') {
                                cur.pop();
                            }
                            cur.push_str(&format!("]({href}) "));
                        }
                    }
                    name if is_block(name) => flush(&mut cur, &mut lines),
                    _ => {}
                }
            }
            Event::Text(s) => {
                if hidden_depth == 0 {
                    cur.push_str(s);
                    cur.push(' ');
                }
            }
        }
    }
    flush(&mut cur, &mut lines);
    lines.join("\n")
}

/// Mode ke hisaab se dump text banao. Html mode raw body hai
/// (caller bytes seedha likhta hai), yahan bhi wahi lautta hai.
pub fn dump(mode: DumpMode, html: &str, final_url: &str) -> String {
    match mode {
        DumpMode::Html => html.to_string(),
        DumpMode::Text => extract_text(html),
        DumpMode::Links => extract_links(html, final_url).join("\n"),
        DumpMode::Title => extract_title(html),
        DumpMode::Markdown => extract_markdown(html, final_url),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const PAGE: &str = "<!doctype html><html><head><title>HostNavik Dummy Page</title>\
        <style>.x{color:red}</style></head><body><h1 id=\"main\">Dummy Heading</h1>\
        <p class=\"txt\">namaste dummy duniya &amp; dost</p>\
        <a href=\"/dusra\">Dusra page</a> <a href=\"https://example.com/\">Public link</a>\
        <script>document.title='JS chala';</script></body></html>";

    #[test]
    fn mode_parse_sab_paanch() {
        for m in DumpMode::ALL {
            assert_eq!(DumpMode::parse(m.name()), Some(m));
        }
        assert_eq!(DumpMode::parse("json"), None);
        assert_eq!(DumpMode::parse(""), None);
        assert_eq!(DumpMode::parse("HTML"), None);
    }

    #[test]
    fn title_sahi_script_wala_nahi() {
        assert_eq!(extract_title(PAGE), "HostNavik Dummy Page");
        assert_eq!(extract_title("<p>no title</p>"), "");
        assert_eq!(
            extract_title("<TITLE>  Fish &amp; Chips &#39;best&#39; </TITLE>"),
            "Fish & Chips 'best'"
        );
    }

    #[test]
    fn text_visible_hi_script_style_bahar() {
        let text = extract_text(PAGE);
        assert!(text.contains("namaste dummy duniya & dost"), "{text}");
        assert!(text.contains("Dummy Heading"), "{text}");
        assert!(!text.contains("JS chala"), "{text}");
        assert!(!text.contains("color:red"), "{text}");
        assert!(!text.contains("HostNavik Dummy Page"), "head bahar: {text}");
    }

    #[test]
    fn links_resolved_order_me() {
        let links = extract_links(PAGE, "http://127.0.0.1:9999/index");
        assert_eq!(
            links,
            vec![
                "http://127.0.0.1:9999/dusra".to_string(),
                "https://example.com/".to_string()
            ]
        );
    }

    #[test]
    fn links_attribute_roop_sab() {
        let html = "<A HREF='/ek'>1</A><a href=/do>2</a><a  href = \"/teen?x=1&amp;y=2\" >3</a>\
                    <a>href nahi</a><a href=\"mailto:host@example.com\">mail</a>";
        let links = extract_links(html, "http://127.0.0.1:9999/a/b");
        assert_eq!(
            links,
            vec![
                "http://127.0.0.1:9999/ek".to_string(),
                "http://127.0.0.1:9999/do".to_string(),
                "http://127.0.0.1:9999/teen?x=1&y=2".to_string(),
                "mailto:host@example.com".to_string()
            ]
        );
    }

    #[test]
    fn resolve_relative_ke_kone() {
        let base = "http://127.0.0.1:9999/a/b/page?old=1#frag";
        assert_eq!(resolve_href(base, "c"), "http://127.0.0.1:9999/a/b/c");
        assert_eq!(resolve_href(base, "../c"), "http://127.0.0.1:9999/a/c");
        assert_eq!(resolve_href(base, "./c"), "http://127.0.0.1:9999/a/b/c");
        assert_eq!(resolve_href(base, "//example.com/x"), "http://example.com/x");
        assert_eq!(
            resolve_href(base, "#naya"),
            "http://127.0.0.1:9999/a/b/page?old=1#naya"
        );
        assert_eq!(
            resolve_href(base, "?naya=2"),
            "http://127.0.0.1:9999/a/b/page?naya=2"
        );
    }

    #[test]
    fn markdown_heading_link_list() {
        let md = extract_markdown(PAGE, "http://127.0.0.1:9999/");
        assert!(md.contains("# Dummy Heading"), "{md}");
        assert!(md.contains("[Dusra page](http://127.0.0.1:9999/dusra)"), "{md}");
        assert!(!md.contains("JS chala"), "{md}");
        let md2 = extract_markdown("<ul><li>ek</li><li>do</li></ul>", "http://x/");
        assert_eq!(md2, "- ek\n- do");
    }

    #[test]
    fn malformed_html_panic_nahi() {
        for html in ["", "<", "<a href=", "<a href=\"x", "</p>text<", "<!-- band nahi", "a < b & c"] {
            let _ = dump(DumpMode::Text, html, "http://x/");
            let _ = dump(DumpMode::Links, html, "http://x/");
            let _ = dump(DumpMode::Markdown, html, "http://x/");
            let _ = dump(DumpMode::Title, html, "http://x/");
        }
        assert_eq!(extract_text("a < b"), "a < b");
    }

    #[test]
    fn entity_decode_kone() {
        assert_eq!(decode_entities("&lt;tag&gt; &quot;x&quot; &#x41;&#66;"), "<tag> \"x\" AB");
        // Ajnabee naam jyon ka tyon; legacy &amp bina semicolon ke
        // HTML niyam se decode hota hai (purani expectation badli).
        assert_eq!(decode_entities("&unknown; &amp bina semi"), "&unknown; & bina semi");
    }

    #[test]
    fn script_string_nakli_title_link_nahi() {
        // HN-P13 EDGE 1+2: script-string ke nakli tag asal nahi.
        let html = "<html><head><script>var t=\"<title>Fake Script Title</title>\";</script>\
            <title>Real Title</title></head><body>\
            <script>var s=\"<a href='/script-fake'>x</a>\";</script>\
            <a href=\"/asal\">asal</a></body></html>";
        assert_eq!(extract_title(html), "Real Title");
        assert_eq!(
            extract_links(html, "http://127.0.0.1:9999/"),
            vec!["http://127.0.0.1:9999/asal".to_string()]
        );
        // Style-string, comment, template, attribute-string bhi nahi.
        let html2 = "<style>.x{content:\"<a href='/style-fake'>\"}</style>\
            <!-- <a href=\"/comment-fake\"> -->\
            <template><a href=\"/template-fake\">t</a><title>Tpl</title></template>\
            <div data-x=\"<a href='/attr-fake'>\"></div>\
            <title>Asal</title><a href=\"/theek\">theek</a>";
        assert_eq!(extract_title(html2), "Asal");
        assert_eq!(
            extract_links(html2, "http://h/"),
            vec!["http://h/theek".to_string()]
        );
        // </scriptx> script band nahi karta; asal </script> karta hai.
        let html3 = "<script>var a=\"</scriptx><a href='/fake'>\";</script>\
            <a href=\"/baad\">b</a>";
        assert_eq!(
            extract_links(html3, "http://h/"),
            vec!["http://h/baad".to_string()]
        );
        // Band na hua script: baaki sab script ke andar (browser jaisa),
        // panic nahi, pehle ka title/link barkarar.
        let html4 = "<title>Pehle</title><a href=\"/pehle\">p</a><script>var x=1;";
        assert_eq!(extract_title(html4), "Pehle");
        assert_eq!(
            extract_links(html4, "http://h/"),
            vec!["http://h/pehle".to_string()]
        );
        // Text/markdown me script-string ka nakli text nahi aata.
        let text = extract_text(html);
        assert!(!text.contains("Fake"), "{text}");
        assert!(!text.contains("script-fake"), "{text}");
    }

    #[test]
    fn benign_script_style_textarea_na_toote() {
        // Asal script me < tulna, style me > — text/link na toote.
        let html = "<title>T</title><p>pehla</p>\
            <script>if (a<b && c>d) { go(); }</script>\
            <style>.a > .b { color: red; }</style>\
            <textarea><b>nakli tag</b> &amp; text</textarea>\
            <p>dusra</p><a href=\"/x\">x</a>";
        let text = extract_text(html);
        assert!(text.contains("pehla"), "{text}");
        assert!(text.contains("dusra"), "{text}");
        assert!(text.contains("<b>nakli tag</b> & text"), "textarea RCDATA: {text}");
        assert!(!text.contains("go()"), "{text}");
        assert_eq!(
            extract_links(html, "http://h/"),
            vec!["http://h/x".to_string()]
        );
    }

    #[test]
    fn base_href_sahi_resolve() {
        // HN-P13 EDGE 3: pehla base jeet-ta hai.
        let html = "<head><base href=\"/sub/dir/\"><base href=\"/dusra/\"></head>\
            <a href=\"rel\">r</a><a href=\"../up\">u</a><a href=\"/abs\">a</a>\
            <a href=\"\">e</a><a href=\"#frag\">f</a>";
        assert_eq!(
            extract_links(html, "http://127.0.0.1:9999/a/b/page"),
            vec![
                "http://127.0.0.1:9999/sub/dir/rel".to_string(),
                "http://127.0.0.1:9999/sub/up".to_string(),
                "http://127.0.0.1:9999/abs".to_string(),
                "http://127.0.0.1:9999/sub/dir/".to_string(),
                "http://127.0.0.1:9999/sub/dir/#frag".to_string(),
            ]
        );
        // Relative base final_url se; markdown bhi wahi base.
        let html2 = "<base href=\"../cdn/\"><a href=\"x\">x</a>";
        assert_eq!(
            extract_links(html2, "http://h/a/b/page"),
            vec!["http://h/a/cdn/x".to_string()]
        );
        assert!(extract_markdown(html2, "http://h/a/b/page")
            .contains("[x](http://h/a/cdn/x)"));
        // Protocol-relative aur dusre host wala base chalta hai.
        let html3 = "<base href=\"https://cdn.example.com/s/\"><a href=\"y\">y</a>";
        assert_eq!(
            extract_links(html3, "http://h/page"),
            vec!["https://cdn.example.com/s/y".to_string()]
        );
        // Ajnabee scheme base ignore; script-string wala base nahi.
        for bad in ["javascript:alert(1)", "data:text/html,x", "file:///etc/"] {
            let h = format!("<base href=\"{bad}\"><a href=\"rel\">r</a>");
            assert_eq!(
                extract_links(&h, "http://h/a/page"),
                vec!["http://h/a/rel".to_string()],
                "base {bad}"
            );
        }
        let h = "<script>var b=\"<base href='/nakli/'>\";</script><a href=\"rel\">r</a>";
        assert_eq!(
            extract_links(h, "http://h/a/page"),
            vec!["http://h/a/rel".to_string()]
        );
        // Bina base: purana bartav barkarar (benign overblock nahi).
        assert_eq!(
            extract_links("<a href=\"rel\">r</a>", "http://h/a/b/page"),
            vec!["http://h/a/b/rel".to_string()]
        );
    }

    #[test]
    fn trailing_slash_bacha() {
        // HN-P13 EDGE 4.
        let base = "http://127.0.0.1:9999/a/b/page";
        assert_eq!(resolve_href(base, "trail/"), "http://127.0.0.1:9999/a/b/trail/");
        assert_eq!(resolve_href(base, "trail/?q=1"), "http://127.0.0.1:9999/a/b/trail/?q=1");
        assert_eq!(resolve_href(base, "trail/#f"), "http://127.0.0.1:9999/a/b/trail/#f");
        assert_eq!(resolve_href(base, "./"), "http://127.0.0.1:9999/a/b/");
        assert_eq!(resolve_href(base, "../"), "http://127.0.0.1:9999/a/");
        assert_eq!(resolve_href(base, "."), "http://127.0.0.1:9999/a/b/");
        assert_eq!(resolve_href(base, ".."), "http://127.0.0.1:9999/a/");
        assert_eq!(resolve_href(base, "x/."), "http://127.0.0.1:9999/a/b/x/");
        assert_eq!(resolve_href(base, "x/.."), "http://127.0.0.1:9999/a/b/");
        assert_eq!(resolve_href(base, "/abs/"), "http://127.0.0.1:9999/abs/");
        assert_eq!(resolve_href(base, "/a/../b/"), "http://127.0.0.1:9999/b/");
        assert_eq!(resolve_href(base, "a//b"), "http://127.0.0.1:9999/a/b/a//b");
        assert_eq!(resolve_href(base, "a//"), "http://127.0.0.1:9999/a/b/a//");
        // Bina slash wala purana roop barkarar.
        assert_eq!(resolve_href(base, "trail"), "http://127.0.0.1:9999/a/b/trail");
    }

    #[test]
    fn named_entity_decode() {
        // HN-P13 EDGE 5.
        assert_eq!(decode_entities("&copy; &reg; &trade;"), "\u{a9} \u{ae} \u{2122}");
        assert_eq!(decode_entities("&hellip;&mdash;&ndash;"), "\u{2026}\u{2014}\u{2013}");
        assert_eq!(decode_entities("&eacute;&Alpha;&omega;&rarr;&check;"),
                   "\u{e9}\u{391}\u{3c9}\u{2192}\u{2713}");
        assert_eq!(decode_entities("&COPY; &AMP;"), "\u{a9} &");
        // Legacy bina semicolon (text me), aur &notit; wala kinara.
        assert_eq!(decode_entities("&copy 2024"), "\u{a9} 2024");
        assert_eq!(decode_entities("&notit;"), "\u{ac}it;");
        assert_eq!(decode_entities("&notin;"), "\u{2209}");
        // Numeric kinare: 0/surrogate/hadd-paar -> U+FFFD, C1 map.
        assert_eq!(decode_entities("&#0;&#xD800;&#x110000;"), "\u{fffd}\u{fffd}\u{fffd}");
        assert_eq!(decode_entities("&#128;&#150;"), "\u{20ac}\u{2013}");
        // Attribute me query surakshit: &copy= aur &ampx literal.
        let html = "<a href=\"/x?a=1&copy=2&b=3\">q</a><a href=\"/y?a=1&amp;b=2\">r</a>";
        assert_eq!(
            extract_links(html, "http://h/"),
            vec![
                "http://h/x?a=1&copy=2&b=3".to_string(),
                "http://h/y?a=1&b=2".to_string(),
            ]
        );
        // Title/text me named entity.
        assert_eq!(extract_title("<title>Fish &copy; Chips</title>"), "Fish \u{a9} Chips");
        assert!(extract_text("<p>&copy; 2024 &hellip;</p>").contains("\u{a9} 2024 \u{2026}"));
    }

    #[test]
    fn fix6_toota_base_fallback() {
        let fin = "http://127.0.0.1:9999/page/dir/";
        for bad in [
            "http://[::1",
            "https://exa mple.com/sub/",
            "http://:80/sub/",
            "//[::1/sub/",
            "http://[::1]x/sub/",
            "http://[not-ip]/sub/",
            "http://example.com:99999/sub/",
            "http://example.com:abc/sub/",
            "http://example.com:/sub/",
            "http://user@example.com/sub/",
            "http:///sub/",
            "javascript:alert(1)",
        ] {
            let h = format!("<base href=\"{bad}\"><a href=\"rel\">r</a>");
            assert_eq!(
                extract_links(&h, fin),
                vec!["http://127.0.0.1:9999/page/dir/rel".to_string()],
                "base {bad}"
            );
        }
        // Benign base overblock nahi: port, IPv6, underscore host,
        // protocol-relative, relative, query/fragment wala base.
        for (base_href, want) in [
            ("https://cdn.example.com:8443/s/", "https://cdn.example.com:8443/s/rel"),
            ("http://[::1]:8080/s/", "http://[::1]:8080/s/rel"),
            ("http://my_host.example/s/", "http://my_host.example/s/rel"),
            ("//cdn.example.com/s/", "http://cdn.example.com/s/rel"),
            ("/sub/dir/", "http://127.0.0.1:9999/sub/dir/rel"),
            ("../cdn/", "http://127.0.0.1:9999/page/cdn/rel"),
        ] {
            let h = format!("<base href=\"{base_href}\"><a href=\"rel\">r</a>");
            assert_eq!(extract_links(&h, fin), vec![want.to_string()], "base {base_href}");
        }
    }

    #[test]
    fn fix6_base_fragment_empty_href() {
        let fin = "http://127.0.0.1:9999/start";
        let h = "<base href=\"/qb/?x=1#frag\"><a href=\"\">e</a><a href=\"#naya\">n</a><a href=\"rel\">r</a>";
        assert_eq!(
            extract_links(h, fin),
            vec![
                "http://127.0.0.1:9999/qb/?x=1".to_string(),
                "http://127.0.0.1:9999/qb/?x=1#naya".to_string(),
                "http://127.0.0.1:9999/qb/rel".to_string(),
            ]
        );
        // Bina base bhi empty href fragment nahi leta, query rehti hai.
        assert_eq!(
            resolve_href("http://h/p?x=1#frag", ""),
            "http://h/p?x=1"
        );
    }

    #[test]
    fn fix6_nbsp_barkarar() {
        assert_eq!(extract_title("<title>A&nbsp;B</title>"), "A\u{a0}B");
        assert_eq!(extract_title("<title>A  \n\t B&nbsp; C</title>"), "A B\u{a0} C");
        let text = extract_text("<p>a&nbsp;b c</p>");
        assert!(text.contains("a\u{a0}b c"), "text: {text:?}");
        // Numeric NBSP bhi.
        assert_eq!(extract_title("<title>x&#160;y</title>"), "x\u{a0}y");
    }
}
