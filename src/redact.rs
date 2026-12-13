//! HostNavik general na-echo / redaction niyam (fix7 HN-P24, fix8 merged crate).
//!
//! Ek hi niyam, har error/log/metadata raaste par — naya error raasta
//! bane to bhi secret na chhape. Ye module merged crate ka ekmatra
//! redact sach hai; dusri copy kahin nahi (fix8 niyam: har naya fix
//! seedha merged crate me, alag tree band).
//!
//! 1. Bahar se aayi string (argv, env, stdin, page HTML, server header,
//!    redirect `Location`, URL ka koi hissa) error/log/metadata me
//!    **verbatim kabhi nahi** chhapti. Galti ka sandesh generic hota
//!    hai; value ki jagah "(value chhapi nahi)" jaisa tay shabd aata hai.
//! 2. URL render karna ho to sirf [`safe_url_str`] /
//!    [`safe_resolved_url_str`] se (crate ke andar `safe_url`): roop
//!    sirf `scheme://host[:port]` (origin) hai. Scheme sirf http/https
//!    (allowlist), port number hai, IP host parse hua canonical hai —
//!    lekin hostname label me bhi token ho sakta hai
//!    (`<token>.example.com`), isliye naam wala host `host-<hash>`
//!    roop me aata hai: do origin alag dikhenge, label nahi chhapega.
//!    Userinfo, path, query, fragment kabhi render nahi hote. Parse
//!    na ho to tay `<url-redacted>`, asal string kabhi nahi.
//! 3. Error/Debug me sirf allowlist cheezein aa sakti hain: tay error
//!    kind/code, number (status/port/byte-ginti), parse hua IP/host
//!    pehchan (hash). Identifier-naam (form id, field naam, cookie
//!    naam) error/Debug me **nahi** aata — woh sirf explicit
//!    data-plane output me hai jahan user ne maanga ho (list-forms
//!    id/fields, submit result fields, cookie naam-ginti), kyunki
//!    bina naam form chuna/bhara hi nahi ja sakta. Value kabhi nahi.
//!    Seema saaf: page ne naam me hi token rakha ho aur user
//!    list-forms chalaye to naam chhapega — ye jaan-bujh allowlist
//!    hai, error-echo nahi (fix8 likha faisla, REPORT.md).
//! 4. `Debug` bhi log raasta hai: body/header-value/field-value/
//!    cookie-value/URL-path-query wale type ka `Debug` haath se
//!    redacted likha hai, derive nahi.
//! 5. Data-plane alag hai: `FetchResponse::final_url` jaisi API field
//!    me poora URL rehta hai kyunki relative action resolve karne ke
//!    liye chahiye — lekin use **chhaapna** ho to hamesha
//!    [`safe_url_str`] se guzaaro. Body/title/DOM snapshot stdout par
//!    tabhi jata hai jab caller ne saaf manga ho (dump/page/form
//!    jawab, `--show-body` dummy).
//!
//! Bartav (fetch/submit/redirect) is niyam se nahi badalta — sirf
//! chhapne wala roop band hota hai, isliye benign overblock nahi.
//!
//! Fix9 (HN-P24 bache 3 leak class, fix8 verifier FAIL):
//! 6. Non-UTF8 argv: `std::env::args()` panic karke poora argv
//!    verbatim chhaapta tha. Har bin [`install_panic_hook`] +
//!    [`cli_args`]/[`all_args`] (`args_os`) use karta hai; galat
//!    UTF-8 = generic usage error, value kabhi nahi. Panic hook bhi
//!    generic hai — kisi bhi panic ka payload/location/backtrace
//!    bahar ki string leke nahi chhapta.
//! 7. JS logs/scriptErrors/error/raw_json log-raasta hain (ghoshit
//!    data-plane nahi): page script `console.log(location.href)`
//!    kare to final-URL ke path/query/fragment/userinfo/host-label
//!    hisse [`scrub_url_secrets`] se `<redacted>` hote hain, origin
//!    barkarar. Fix11: dom snapshot ke andar ke error array
//!    (timer/listener, mixed-type/object/nested/ajnabi-naam roop
//!    samet), callbackErrors, snapshotError, seed aur title bhi
//!    yahi scrub khaate hain — roop par nirbhar jaanch nahi, poori
//!    string par ek niyam, isliye shape-bypass band hai. 4+ akshar
//!    token-jaisa hissa (ank+akshar/mixed-case/ajnabi kram) bare
//!    har case aur percent/double-percent/JSON-escape/entity roop
//!    me katega; aam shabd (search/home/hindi/delhi) bare vaakya
//!    me barkarar, sirf URL-context (`/search`, `?search`, `#home`)
//!    me katega — benign overblock band, chhota token bhi band.
//!    3 akshar tak ka hissa akele scrub nahi hota. Script
//!    jaan-bujh kar token ko base64/reverse jaisi nayi encoding me
//!    badal de to woh is scrub ke daira me nahi (seema saaf,
//!    REPORT me likha hai).
//! 8. Header-naam bhi bahar ki string hai: Debug me verbatim nahi,
//!    [`safe_header_name`] hash-pehchan (`header-<hash>`) aati hai —
//!    ginti aur alag-pehchan barkarar, naam nahi.
//! 9. Fix12 (fix11 verifier FAIL ki jad): separator suchi nahi hai.
//!    Token-jaisa hissa akshar-akshar ya tukdo me koi-bhi-ek aur
//!    lagatar non-alphanumeric separator se toda ho — colon, pipe,
//!    plus, emoji, encoded separator (`%3A`, `\u003a`, `&#58;`)
//!    samet — to bhi wahi token hai. Piece ke andar ka separator
//!    bhi separator hi hai: log me dusra separator aaye ya bilkul
//!    na aaye (joda roop), band hai. Escape roop (JSON/JS/HTML)
//!    case-insensitive hai: escape bada akshar ka ho ya chhota,
//!    hex ank bade hon ya chhote, wahi akshar hai. Named entity
//!    separator naam-suchi se nahi band hota (koi bhi `&naam;`
//!    token kram ke beech separator unit hai) aur dohari parat
//!    (`&amp;#58;`, `\\u003a`, `%26%2358%3B`) bhi wahi separator/
//!    akshar hai. Aam shabd par
//!    separator-toda niyam nahi lagta (vaakya ke shabd jud kar
//!    galti se na katein), aur benign pair (`lang=hindi`,
//!    `search=home`, `year=2026`) bare barkarar hai — struct
//!    piece tabhi strong hai jab uska koi tukda token-jaisa ho.
//! 10. Fix13 (fix12 verifier FAIL ki jad): any-entity niyam
//!    decoder ke andar hai, separator suchi me nahi — isliye
//!    dohari/triple parat par suchi-bahar named entity
//!    (`&amp;fjlig;`, `&#38;fjlig;`, `%26fjlig%3B`) bhi band
//!    hai, lambe naam/zero-kadi/brace cap fail-closed hai,
//!    octal/numeric prefix arth (`\723` = `\72`+`3`) band
//!    hai, aur body akshar encoded hon to bhi wahi canonical
//!    parse hai. Ajnabi entity placeholder arth rakhti hai:
//!    token kram ke beech koi bhi entity/escape unit separator
//!    hai. Benign `city:delhi`/`city;delhi`/`user@delhi` aam
//!    log format hai, URL-context nahi — barkarar rehta hai;
//!    asal URL-context (`/delhi`, `?delhi`, `delhi.example`,
//!    `user:delhi@host`) ab bhi band hai.
//! 11. Fix13 (fix12 verifier class 2 + benign colon class): struct
//!    separator (`: = @ & / ? #`) apne aap me piece ko kamzor nahi
//!    karta. URL piece-wise parse hota hai (scheme/userinfo/host/
//!    path/query/fragment), har piece ke andar separator/escape
//!    canonical hota hai, aur tukdo ka joda akshar-kram token-jaisa
//!    ho to strong hai — tukde akele chhote hon tab bhi, aur token
//!    structural seema paar karke kata ho tab bhi (lagatar tukdo ka
//!    canonical kram alag piece hai). Ulta, saare tukde aam shabd/
//!    ank hon to composite benign hai, separator chahe jo ho. Log
//!    me akela `:`/`;`/`@`/`&` URL-context nahi hai (`nagar:jaipur`
//!    jaisa key:value log aam format hai); URL-context ke liye
//!    asal URL nishan (`/ ? #`, host-dot, userinfo-`@` aadi) chahiye.

use crate::net::url::{Host, Url};

/// URL ka surakshit chhapne-wala roop: sirf origin
/// `scheme://host[:port]`. Path/query/fragment/userinfo kabhi nahi.
/// `Url` crate-private hai, isliye ye bhi crate ke andar hi hai;
/// bahar ke caller [`safe_url_str`] use karein.
pub(crate) fn safe_url(url: &Url) -> String {
    let port_part = if url.explicit_port && url.port != url.scheme.default_port() {
        format!(":{}", url.port)
    } else {
        String::new()
    };
    let host_part = match &url.host {
        Host::Ip(_) => url.host.display(),
        Host::Name(name) => safe_host_name(name),
    };
    format!("{}://{}{}", url.scheme.as_str(), host_part, port_part)
}

/// Hostname ka surakshit roop: label kabhi nahi, sirf sthir chhota
/// hash taaki do alag host log me alag pehchane jaayein.
fn fnv1a_lower(name: &str) -> u32 {
    // FNV-1a 32-bit: pehchan ke liye hai, suraksha-hash nahi.
    let mut hash: u32 = 0x811c_9dc5;
    for b in name.to_ascii_lowercase().bytes() {
        hash ^= u32::from(b);
        hash = hash.wrapping_mul(0x0100_0193);
    }
    hash
}

pub fn safe_host_name(name: &str) -> String {
    format!("host-{:08x}", fnv1a_lower(name))
}

/// Header-naam ka surakshit Debug roop (fix9): server/caller diya
/// naam verbatim kabhi nahi — sthir hash-pehchan, case-insensitive
/// (``Content-Type`` aur ``content-type`` ek hi pehchan).
pub fn safe_header_name(name: &str) -> String {
    format!("header-{:08x}", fnv1a_lower(name))
}

/// Har bin ki pehli line: panic sandesh generic. Default panic
/// payload/location/backtrace chhaapta hai — payload me bahar ki
/// string (argv/env/page) ho sakti hai, isliye kuch bhi verbatim
/// nahi; sirf tay shabd. Exit code panic wala hi rehta hai (101).
pub fn install_panic_hook() {
    std::panic::set_hook(Box::new(|_| {
        eprintln!("hostnavik: internal error (detail chhapi nahi)");
    }));
}

/// `args_os` se argv (program naam samet). Koi bhi arg non-UTF8 ho
/// to `Err(())` — caller generic usage error de, value kabhi na
/// chhaape. `std::env::args()` yahan jaan-bujh kar nahi hai: woh
/// non-UTF8 par panic karke poora argv echo karta tha (fix9).
pub fn all_args() -> Result<Vec<String>, ()> {
    std::env::args_os()
        .map(|a| a.into_string().map_err(|_| ()))
        .collect()
}

/// Program naam chhod kar baaki argv; niyam [`all_args`] wala hi.
pub fn cli_args() -> Result<Vec<String>, ()> {
    let mut args = all_args()?;
    if !args.is_empty() {
        args.remove(0);
    }
    Ok(args)
}

/// Raw URL string ka surakshit roop. Parse fail ho to tay
/// `<url-redacted>` — asal string (scheme/userinfo/query samet)
/// kabhi wapas nahi aati.
pub fn safe_url_str(raw: &str) -> String {
    match Url::parse(raw) {
        Ok(url) => safe_url(&url),
        Err(_) => "<url-redacted>".to_string(),
    }
}

/// Form action jaisi raw string ka surakshit roop: absolute ho to
/// usi ka origin, relative ho to page URL se resolve karke origin,
/// na bane (userinfo/ajnabi scheme samet) to `<action-redacted>`.
/// Asal action string kabhi wapas nahi aati.
pub fn safe_resolved_url_str(page_url: &str, raw: &str) -> String {
    if let Ok(url) = Url::parse(raw) {
        return safe_url(&url);
    }
    match Url::parse(page_url).and_then(|base| base.resolve_redirect(raw)) {
        Ok(url) => safe_url(&url),
        Err(_) => "<action-redacted>".to_string(),
    }
}

fn percent_decode(s: &str) -> Option<String> {
    let b = s.as_bytes();
    let mut out: Vec<u8> = Vec::with_capacity(b.len());
    let mut i = 0;
    let mut changed = false;
    while i < b.len() {
        if b[i] == b'%' && i + 2 < b.len() {
            let hex = std::str::from_utf8(&b[i + 1..i + 3]).ok()?;
            if let Ok(v) = u8::from_str_radix(hex, 16) {
                out.push(v);
                i += 3;
                changed = true;
                continue;
            }
        }
        // Query me '+' aksar space hota hai (form encoding).
        out.push(if b[i] == b'+' { b' ' } else { b[i] });
        if b[i] == b'+' {
            changed = true;
        }
        i += 1;
    }
    if changed {
        String::from_utf8(out).ok()
    } else {
        None
    }
}

/// Aam shabd jinhe bare log me kaatna overblock hai (fix11): segment/
/// key/label/fragment me ye shabd ho to sirf URL-context roop
/// (`/search`, `?search`, `#home`, `delhi.example`) scrub hota hai,
/// bare shabd (`search results`, `SEARCH`, `Delhi`) barkarar rehta
/// hai. Token-jaisa hissa (ank+akshar, mixed-case, bina-vowel
/// ajnabi akshar-kram) bare bhi scrub hota hai, har case me.
const AAM_SHABD: &[&str] = &[
    "about", "account", "active", "address", "admin", "agency", "agent", "album", "alert",
    "android", "answer", "article", "artist", "audio", "author", "avatar", "banner", "bharat",
    "billing", "blog", "booking", "browser", "business", "button", "camera", "cancel",
    "career", "cart", "category", "channel", "checkout", "city", "comment", "company",
    "contact", "content", "cookie", "course", "create", "credit", "customer", "dashboard",
    "delhi", "design", "detail", "details", "device", "digital", "discover", "download",
    "editor", "email", "english", "error", "event", "events", "example", "explore",
    "facebook", "family", "fashion", "feature", "features", "feedback", "filter", "finance",
    "folder", "footer", "forgot", "friend", "gallery", "general", "google", "group",
    "header", "health", "hello", "help", "hindi", "history", "home", "host", "hotel",
    "image", "india", "index", "info", "input", "instagram", "invite", "issue", "items",
    "language", "latest", "learn", "legal", "library", "listing", "location", "login",
    "logout", "market", "media", "member", "message", "mobile", "movie", "movies", "mumbai",
    "music", "namaste", "news", "notice", "notification", "office", "online", "order",
    "orders", "output", "page", "pages", "password", "payment", "people", "phone", "photo",
    "photos", "policy", "popular", "post", "posts", "price", "pricing", "privacy", "product",
    "products", "profile", "project", "public", "recent", "register", "registration",
    "report", "reset", "result", "results", "review", "school", "search", "security",
    "select", "service", "services", "settings", "share", "shop", "shopping", "signup",
    "social", "software", "sports", "status", "store", "story", "student", "submit",
    "support", "system", "table", "teacher", "terms", "test", "text", "theme", "ticket",
    "title", "today", "token", "topic", "travel", "update", "upload", "user", "users",
    "video", "videos", "view", "wallet", "watch", "weather", "website", "welcome",
    "whatsapp", "wishlist", "world", "youtube", "python", "mysql", "html",
    "rhythm", "strength", "strengths", "length", "months", "church", "bridge",
    "knowledge", "javascript", "github", "bangalore", "hyderabad", "chennai",
    "kolkata", "jaipur", "lucknow", "shukriya", "dhanyavaad",
    "birthday", "everything", "something", "christmas", "breakfast",
    "http", "https", "ftp", "websocket", "csrf", "grpc", "smtp", "dhcp",
    "ipv4", "ipv6", "http2", "utf8", "utf16",
];

/// Chhote aam shabd/sankshep (fix13): bina-vowel wale bhi hain
/// (`my`, `www`, `tv`, `css`), isliye bolne-jaisa jaanch inhe
/// nahi pakadti. Composite piece ke tukde ke roop me ye benign
/// hain; akele ye scrub nahi hote (3 akshar tak ki seema).
const CHHOTA_SHABD: &[&str] = &[
    "my", "by", "www", "tv", "css", "js", "py", "db", "os", "ui", "ux", "ai", "ml", "io",
    "co", "uk", "vs", "mr", "ms", "dr", "st", "ok", "id", "do", "it", "now", "the", "and",
    "for", "new", "top", "hot", "big", "day", "way", "how", "why", "can", "get", "set",
    "app", "web", "api", "url", "sky", "gym", "try", "shy", "dry", "cry", "fly", "cat",
    "dog", "com", "net", "org", "en", "hi", "in", "on", "of", "to", "go", "am", "pm",
];

#[derive(Clone)]
struct Piece {
    chars: Vec<char>,
    /// true = bare bhi scrub (token-jaisa); false = sirf URL-context
    /// me scrub (aam shabd), bare benign barkarar.
    strong: bool,
}

/// Shabd bolne-jaisa hai kya: vowel hai, anupaat sahi, lambi
/// consonant-kadi nahi. `search`/`hindi`/`delhi`/`home` haan;
/// `xkqvbn`/`qwerty`/`bcdfgh` nahi — woh token-jaisa mana jayega.
fn bolne_jaisa(lower: &str) -> bool {
    let n = lower.chars().count();
    if n == 0 || n > 16 {
        return false;
    }
    let mut vowels = 0usize;
    let mut run = 0usize;
    let mut max_run = 0usize;
    for c in lower.chars() {
        if matches!(c, 'a' | 'e' | 'i' | 'o' | 'u') {
            vowels += 1;
            run = 0;
        } else if c.is_ascii_alphabetic() {
            run += 1;
            max_run = max_run.max(run);
        } else {
            return false;
        }
    }
    // Lamba shabd ek chaar-consonant kadi jhel sakta hai
    // (`birthday`, `everything`, joda slug `searchhome`); chhota
    // kram nahi — wahan kadi hi token ki pehchan hai.
    // Vowel-zyada shabd bhi shabd hai (`area`, `aaya`, `oauth`,
    // `queue`); sirf shudh vowel-kadi token-jaisi hai.
    vowels > 0
        && vowels < n
        && vowels * 5 >= n
        && (max_run <= 3 || (n >= 8 && vowels >= 2 && max_run <= 4))
}

/// Ek tukda benign hai kya (fix13): shudh ank, aam/chhota shabd,
/// bolne-jaisa akshar-kram, ya akela akshar (query key `q`,
/// segment `p`). Ank+akshar mila tukda (`m8`, `k3`) benign nahi
/// hai — wahi chhote tukdo me kata token hai.
fn tukda_benign(t: &str) -> bool {
    if t.is_empty() {
        return false;
    }
    if t.chars().all(|c| c.is_ascii_digit()) {
        return true;
    }
    if t.chars().all(|c| c.is_ascii_alphabetic()) {
        let lower = t.to_ascii_lowercase();
        return t.chars().count() == 1
            || AAM_SHABD.contains(&lower.as_str())
            || CHHOTA_SHABD.contains(&lower.as_str())
            || bolne_jaisa(&lower);
    }
    // Gair-ASCII akshar-kram (Devanagari aadi) shabd-jaisa mana
    // jata hai; ank mila ho to upar wala niyam hi lagega.
    t.chars().all(|c| c.is_alphabetic())
}

/// Tukda shabd-pehchan wala hai kya: aam/chhota shabd, ya 4+
/// akshar bolne-jaisa. Benign composite ke liye kam se kam ek
/// aisa tukda chahiye — sirf akela-akshar/ank wali kadi
/// (`m:8:k:3`) benign nahi, woh kata token ho sakta hai.
fn tukda_shabd(t: &str) -> bool {
    if t.chars().all(|c| c.is_ascii_alphabetic()) && !t.is_empty() {
        let lower = t.to_ascii_lowercase();
        return AAM_SHABD.contains(&lower.as_str())
            || CHHOTA_SHABD.contains(&lower.as_str())
            || (t.chars().count() >= 4 && bolne_jaisa(&lower));
    }
    t.chars().count() >= 3 && t.chars().all(|c| c.is_alphabetic() && !c.is_ascii())
}

/// Saare tukde benign aur kam se kam ek shabd-tukda: composite
/// benign hai (`lang=hindi`, `search/home`, `nagar:jaipur`,
/// `page=2`, `www.jaipur.example`), separator chahe jo ho.
fn benign_composite(tukde: &[&str]) -> bool {
    !tukde.is_empty()
        && tukde.iter().all(|t| tukda_benign(t))
        && tukde.iter().any(|t| tukda_shabd(t))
}


/// Tukdo ka kram strong hai kya (fix13 ek niyam): benign
/// composite nahi, aur aam shabd ke saath kam se kam do
/// token-tukde hon tabhi poora kram strong hai — ek akela
/// version/token tukda (`v2/api/users`, `products/ab12cd`)
/// aam shabdo ko saath nahi kaatta, woh tukda akele band hai.
/// Bina aam shabd ke joda kram token-jaisa ho to strong hai,
/// tukde akele chhote hon tab bhi (`m8:k3:x7`).
fn tukde_kram_strong(tukde: &[&str]) -> bool {
    if benign_composite(tukde) {
        return false;
    }
    let non_benign = tukde.iter().filter(|t| !tukda_benign(t)).count();
    let has_word4 = tukde
        .iter()
        .any(|t| t.chars().count() >= 4 && tukda_shabd(t));
    if has_word4 && non_benign < 2 {
        // Chhoot: bada-akshar shabd + strong tukda token-kram hai
        // (`DUMMY TOK9` percent-space wala token), aam chhota
        // shabd + version tukda (`css3/html`) benign hai.
        let bada_shabd = tukde.iter().any(|t| {
            t.chars().count() >= 4
                && t.chars().all(|c| c.is_ascii_uppercase())
        });
        return bada_shabd && tukde.iter().any(|t| classify(t) == Some(true));
    }
    let joda: String = tukde.concat();
    tukde.iter().any(|t| classify(t) == Some(true)) || classify(&joda) == Some(true)
}

/// Ek hisse ka varg: `Some(true)` token-jaisa (bare scrub),
/// `Some(false)` aam shabd/composite (sirf URL-context), `None`
/// itna chhota ki scrub hi nahi (joda akshar-kram 4 se kam;
/// seema REPORT me saaf hai).
///
/// Fix13 jad: separator ki kism (`-` ho ya struct `: = @ & /`)
/// varg nahi badalti. Tukdo me kata hissa tab strong hai jab
/// tukdo ka joda kram token-jaisa ho ya koi tukda token-jaisa
/// ho — tukde akele chhote hon tab bhi (`m8:k3:x7`). Saare
/// tukde benign shabd/ank hon to composite benign hai
/// (`lang=hindi`, `year=2026`, `nagar:jaipur`), chahe separator
/// struct hi kyun na ho.
fn classify(s: &str) -> Option<bool> {
    let n = s.chars().count();
    if n < 4 || n > 256 {
        return None;
    }
    let tukde: Vec<&str> = s
        .split(|c: char| !c.is_alphanumeric())
        .filter(|t| !t.is_empty())
        .collect();
    let joda_len: usize = tukde.iter().map(|t| t.chars().count()).sum();
    if joda_len < 4 {
        return None;
    }
    // Kinare ka separator (`/search`, `hello-`) varg nahi badalta:
    // ek hi tukda ho to varg usi tukde ka hai.
    let s = if tukde.len() == 1 { tukde[0] } else { s };
    let n = s.chars().count();
    if tukde.len() > 1 {
        // Benign composite ya shabd-jaisa joda kram (`ka:lo:mi`)
        // context-only hai; token-kram strong hai.
        return Some(tukde_kram_strong(&tukde));
    }
    let has_digit = s.chars().any(|c| c.is_ascii_digit());
    let has_alpha = s.chars().any(|c| c.is_alphabetic());
    if has_digit && has_alpha {
        // 4+ akshar ank+akshar (`ab12cd`, `a1b2c`, `AB12C`): yahi
        // fix10 verifier wala 6/5-akshar token hai. Bare, har case.
        return Some(true);
    }
    if has_digit && !has_alpha {
        // Sirf ank: 5+ bare scrub, 4 ank sirf URL-context me
        // (saal/port jaisa benign bare na kate).
        let digits_only = s.chars().all(|c| c.is_ascii_digit());
        return if digits_only && n >= 5 {
            Some(true)
        } else {
            Some(false)
        };
    }
    // Case-badal ginati: `aBcDeF` token, `myPage`/`Search` aam.
    let mut transitions = 0usize;
    let mut prev_upper: Option<bool> = None;
    for c in s.chars().filter(|c| c.is_alphabetic()) {
        let up = c.is_uppercase();
        if let Some(p) = prev_upper {
            if p != up {
                transitions += 1;
            }
        }
        prev_upper = Some(up);
    }
    if transitions >= 2 {
        return Some(true);
    }
    let lower = s.to_ascii_lowercase();
    let alpha_only = s.chars().all(|c| c.is_ascii_alphabetic());
    if alpha_only {
        if AAM_SHABD.contains(&lower.as_str())
            || CHHOTA_SHABD.contains(&lower.as_str())
            || bolne_jaisa(&lower)
        {
            return Some(false);
        }
        return Some(true);
    }
    // Gair-ASCII akshar-kram shabd-jaisa; baaki token-jaisa.
    if s.chars().all(|c| c.is_alphabetic()) {
        return Some(false);
    }
    Some(true)
}


/// `naam;` ya `naam%3B` ka ant-sthan, naam ke pehle akshar se.
/// Naam ki lambai par cap nahi hai (lamba ajnabi naam bhi
/// separator hi hai); seema sirf crafted kadi rokne ke liye hai.
fn naam_semi_end(text: &str, pos: usize) -> Option<usize> {
    let b = text.as_bytes();
    if pos >= b.len() || !b[pos].is_ascii_alphabetic() {
        return None;
    }
    let mut end = pos;
    while end < b.len() && end - pos < 128 && b[end].is_ascii_alphanumeric() {
        end += 1;
    }
    if end < b.len() && b[end] == b';' {
        return Some(end + 1);
    }
    if end + 2 < b.len()
        && b[end] == b'%'
        && b[end + 1] == b'3'
        && matches!(b[end + 2], b'B' | b'b')
    {
        return Some(end + 3);
    }
    None
}

/// Bina-semicolon legacy entity (`&amp`, `&copy`) ka ant-sthan.
/// Naam ke turant baad akshar/ank ho to entity nahi hai.
fn legacy_entity_end(text: &str, pos: usize) -> Option<usize> {
    legacy_naam_end(text, pos + 1)
}

/// Legacy naam ka ant-sthan, naam ke pehle akshar se.
fn legacy_naam_end(text: &str, pos: usize) -> Option<usize> {
    let b = text.as_bytes();
    let rest = text.get(pos..)?.to_ascii_lowercase();
    for naam in [
        "amp", "lt", "gt", "quot", "copy", "reg", "nbsp", "deg", "plusmn", "times",
        "divide", "cent", "pound", "yen", "sect", "para", "middot", "laquo", "raquo",
        "iexcl", "iquest", "shy", "macr", "acute", "cedil", "uml", "ordf", "ordm",
        "curren", "brvbar", "not",
    ] {
        if rest.starts_with(naam) {
            let end = pos + naam.len();
            if end >= b.len() || !b[end].is_ascii_alphanumeric() {
                return Some(end);
            }
        }
    }
    None
}

/// Canonical scanner ke khaas escape roop jo aam decoder ki cap
/// se bahar hain: lambi zero-kadi (`\u{0000003a}`,
/// `&#00000000000058;`) aur JS legacy octal (`\72` + agla ank,
/// pehla ank 4-7 ho to kul 2 ank). URL piece ke andar ye bhi
/// wahi separator/akshar hai.
fn canonical_escape_special(text: &str, pos: usize) -> Option<(char, usize)> {
    let b = text.as_bytes();
    if b[pos] == b'\\' && pos + 2 < b.len() && matches!(b[pos + 1], b'u' | b'U') && b[pos + 2] == b'{' {
        let close = text[pos + 3..].find('}')? + pos + 3;
        let body = &text[pos + 3..close];
        if !body.is_empty() && body.chars().all(|c| c.is_ascii_hexdigit()) {
            let trimmed = body.trim_start_matches('0');
            let code = if trimmed.is_empty() {
                0
            } else {
                u32::from_str_radix(trimmed, 16).ok()?
            };
            return char::from_u32(code).map(|c| (c, close + 1));
        }
        return None;
    }
    if b[pos] == b'&' && pos + 2 < b.len() && b[pos + 1] == b'#' {
        let (hex, body_start) = if matches!(b[pos + 2], b'x' | b'X') {
            (true, pos + 3)
        } else {
            (false, pos + 2)
        };
        let mut end = body_start;
        while end < b.len()
            && if hex {
                b[end].is_ascii_hexdigit()
            } else {
                b[end].is_ascii_digit()
            }
        {
            end += 1;
        }
        // Sirf lambi kadi yahan hai; chhoti aam decoder sambhalta
        // hai. Semicolon lazmi hai taaki agle token-ank body me
        // na ghus jaayein.
        if end - body_start > 12 && end < b.len() && b[end] == b';' {
            let body = &text[body_start..end];
            let trimmed = body.trim_start_matches('0');
            let code = if trimmed.is_empty() {
                0
            } else if hex {
                u32::from_str_radix(trimmed, 16).ok()?
            } else {
                trimmed.parse::<u32>().ok()?
            };
            return char::from_u32(code).map(|c| (c, end + 1));
        }
        return None;
    }
    if b[pos] == b'\\' && pos + 1 < b.len() && (b'0'..=b'7').contains(&b[pos + 1]) {
        let max_digits = if (b'4'..=b'7').contains(&b[pos + 1]) { 2 } else { 3 };
        let mut value: u32 = 0;
        let mut digits = 0usize;
        while digits < max_digits
            && pos + 1 + digits < b.len()
            && (b'0'..=b'7').contains(&b[pos + 1 + digits])
        {
            value = value * 8 + u32::from(b[pos + 1 + digits] - b'0');
            digits += 1;
        }
        return char::from_u32(value).map(|c| (c, pos + 1 + digits));
    }
    None
}

/// URL piece ka canonical roop (fix13): har separator/escape
/// ek hi `:` separator ban jata hai, alphanumeric akshar decoded
/// roop me rehta hai. Percent parat, JSON/JS escape, HTML entity
/// (koi bhi `&naam;`, lamba naam, dohari parat me ajnabi naam
/// bhi), octal — sab ek niyam se khulta hai, isliye piece ke
/// andar struct separator ho ya encoded separator, tukde wahi
/// nikalte hain. Ye sirf URL taraf ka canonical hai; log taraf
/// matcher pehle se har roop pehchanta hai.
fn canonical_piece(raw: &str) -> String {
    let b = raw.as_bytes();
    let mut out = String::with_capacity(raw.len());
    let mut i = 0usize;
    while i < b.len() {
        // Dohari parat ajnabi named entity pehle: decoded `&`
        // (`&amp;`, `&#38;`, `%26`) ke baad `naam;`/legacy naam
        // ho to poora ek separator hai. Ye jaanch any-named se
        // pehle hai, warna `&amp;` akela separator ban kar andar
        if matches!(b[i], b'%' | b'\\' | b'&') {
            let dohari = escape_decoded(raw, i)
                .into_iter()
                .filter(|(c, end)| *c == '&' && *end > i)
                .filter_map(|(_, end)| {
                    naam_semi_end(raw, end).or_else(|| legacy_naam_end(raw, end))
                })
                .max();
            if let Some(end) = dohari {
                out.push(':');
                i = end;
                continue;
            }
        }
        if b[i] == b'&' {
            if let Some(end) = naam_semi_end(raw, i + 1) {
                out.push(':');
                i = end;
                continue;
            }
            if let Some(end) = legacy_entity_end(raw, i) {
                out.push(':');
                i = end;
                continue;
            }
        }
        if let Some((c, end)) = canonical_escape_special(raw, i) {
            let c = fold_fullwidth(c);
            out.push(if c.is_alphanumeric() { c } else { ':' });
            i = end;
            continue;
        }
        if matches!(b[i], b'%' | b'\\' | b'&') {
            let best = escape_decoded(raw, i)
                .into_iter()
                .filter(|(_, end)| *end > i)
                .max_by_key(|(c, end)| (*end, c.is_alphanumeric()));
            if let Some((c, end)) = best {
                // Dohari parat me ajnabi named entity: decoded
                // `&` ke baad `naam;` ho to poora separator hai
                // (`&amp;verbar;`, `%26verbar%3B`).
                if c == '&' {
                    if let Some(named_end) =
                        naam_semi_end(raw, end).or_else(|| legacy_naam_end(raw, end))
                    {
                        out.push(':');
                        i = named_end;
                        continue;
                    }
                }
                let c = fold_fullwidth(c);
                out.push(if c.is_alphanumeric() { c } else { ':' });
                i = end;
                continue;
            }
        }
        let c = fold_fullwidth(raw[i..].chars().next().unwrap());
        out.push(if c.is_alphanumeric() { c } else { ':' });
        i += raw[i..].chars().next().unwrap().len_utf8();
    }
    out
}

/// Lagatar tukdo ke canonical joda-kram strong piece banao
/// (fix13): token structural seema paar karke kata ho
/// (`?x=m8&k3&x7`, `/p/m8/k3/x7`, host label, userinfo) to
/// beech wala kram alag piece hai, isliye log me joda/dusra-
/// separator roop band hai. Benign kram nahi banta: saare tukde
/// benign hon, ya beech me 4+ akshar ka aam shabd ho
/// (`products/ab12cd` me token tukda akele hi band hai, aam
/// shabd ko saath kaatna overblock hota), to kram chhod diya
/// jata hai; aam shabd ke saath kam se kam do token-tukde hon
/// tabhi poora kram banta hai (`search/r7/t2`), ek akela
/// version-jaisa tukda (`v2/api/users`) benign kram nahi kaatta.
/// Kaam seemit hai: tukda-khidki aur kul piece cap.
fn add_canonical_subsequences(groups: &[&str], pieces: &mut Vec<Piece>) {
    let mut tukde: Vec<String> = Vec::new();
    for g in groups {
        for t in canonical_piece(g).split(':') {
            if !t.is_empty() {
                tukde.push(t.to_string());
            }
        }
    }
    if tukde.len() < 2 {
        return;
    }
    let mut budget = 2048usize;
    for start in 0..tukde.len() {
        let mut joda = String::new();
        let mut frag_refs: Vec<&str> = Vec::new();
        let mut non_benign = 0usize;
        let mut all_single = true;
        let mut has_word4 = false;
        let mut bada_shabd = false;
        let mut strong_tukda = false;
        for end in start..tukde.len().min(start + 24) {
            let t = &tukde[end];
            joda.push_str(t);
            frag_refs.push(t.as_str());
            if !tukda_benign(t) {
                non_benign += 1;
            }
            if t.chars().count() > 1 {
                all_single = false;
            }
            let joda_len = joda.chars().count();
            if joda_len > 96 {
                break;
            }
            if t.chars().count() >= 4 && tukda_shabd(t) {
                has_word4 = true;
            }
            if t.chars().count() >= 4 && t.chars().all(|c| c.is_ascii_uppercase()) {
                bada_shabd = true;
            }
            if classify(t) == Some(true) {
                strong_tukda = true;
            }
            if end == start || joda_len < 4 {
                continue;
            }
            if benign_composite(&frag_refs) {
                continue;
            }
            // Aam shabd wala kram tabhi, jab saath me kam se kam
            // do token-tukde hon; warna token tukda akele band
            // hai aur aam shabd kaatna overblock hota.
            if has_word4 && non_benign < 2 && !(bada_shabd && strong_tukda) {
                continue;
            }
            if non_benign < 2 && joda_len < 6 && !all_single {
                continue;
            }
            if classify(&joda) == Some(true) {
                pieces.push(Piece {
                    chars: joda.chars().collect(),
                    strong: true,
                });
                budget -= 1;
                if budget == 0 {
                    return;
                }
            }
        }
    }
}

fn add_piece(raw: &str, pieces: &mut Vec<Piece>) {
    // Canonical roop: raw + percent-decode ki har parat (5 tak) +
    // separator/escape canonical roop. URL me `%61b12cd`,
    // `m8%3Ak3`, `m8&colon;k3` ho ya log me decoded/joda aaye,
    // dono ek piece se milte hain; matcher encoded roop bhi
    // pehchanta hai.
    let mut variants: Vec<String> = vec![raw.to_string()];
    let mut cur = raw.to_string();
    for _ in 0..5 {
        match percent_decode(&cur) {
            Some(dec) if dec != cur => {
                variants.push(dec.clone());
                cur = dec;
            }
            _ => break,
        }
    }
    let canon = canonical_piece(raw);
    if !variants.contains(&canon) {
        variants.push(canon);
    }
    for v in &variants {
        if let Some(strong) = classify(v) {
            pieces.push(Piece {
                chars: v.chars().collect(),
                strong,
            });
        }
        // Tukdo ka joda canonical kram strong ho to alag piece:
        // piece ke andar ka separator akshar nahi hai, isliye
        // joda/dusra-separator log bhi wahi token hai. Benign
        // composite (`lang=hindi`) ka joda piece nahi banta.
        let canon_v = canonical_piece(v);
        let tukde: Vec<&str> = canon_v.split(':').filter(|t| !t.is_empty()).collect();
        if tukde.len() > 1 && tukde_kram_strong(&tukde) {
            let joda = tukde.concat();
            {
                pieces.push(Piece {
                    chars: joda.chars().collect(),
                    strong: true,
                });
            }
        }
        // Tukde: `x-ab12cd-y`, `ab12cd.html`, `timerErrors` ke
        // andar ka token/aam tukda alag se bhi band ho.
        for tukda in v.split(|c: char| !c.is_alphanumeric()) {
            if tukda.chars().count() >= 4 && tukda != v {
                if let Some(strong) = classify(tukda) {
                    pieces.push(Piece {
                        chars: tukda.chars().collect(),
                        strong,
                    });
                }
            }
        }
        // CamelCase tukde (`timerErrors` -> timer/Errors).
        let ch: Vec<char> = v.chars().collect();
        let mut start = 0usize;
        for i in 1..ch.len() {
            if ch[i].is_uppercase() && ch[i - 1].is_lowercase() {
                let tukda: String = ch[start..i].iter().collect();
                if tukda.chars().count() >= 4 {
                    if let Some(strong) = classify(&tukda) {
                        pieces.push(Piece {
                            chars: tukda.chars().collect(),
                            strong,
                        });
                    }
                }
                start = i;
            }
        }
    }
}

fn hex_byte(b: &[u8], i: usize) -> Option<u8> {
    if i + 1 >= b.len() {
        return None;
    }
    let s = std::str::from_utf8(&b[i..i + 2]).ok()?;
    u8::from_str_radix(s, 16).ok()
}

/// Do akshar ek hi hain kya, case chhod kar. Escape matcher ki
/// jad yahi hai (fix12): pehle decoded akshar exact milaya jata
/// tha, isliye bade akshar ka escape (`\u004D`, `\x4D`, `&#77;`)
/// chhote-akshar token se nahi milta tha aur baaki token plain
/// bach jata tha. Ab har decoded roop isi se milta hai.
fn char_eq_ci(a: char, b: char) -> bool {
    a == b || a.to_lowercase().eq(b.to_lowercase())
}

fn fold_fullwidth(c: char) -> char {
    match c {
        '\u{ff21}'..='\u{ff3a}' => char::from_u32(c as u32 - 0xff21 + 0x41).unwrap_or(c),
        '\u{ff41}'..='\u{ff5a}' => char::from_u32(c as u32 - 0xff41 + 0x61).unwrap_or(c),
        '\u{ff10}'..='\u{ff19}' => char::from_u32(c as u32 - 0xff10 + 0x30).unwrap_or(c),
        _ => c,
    }
}

/// Ek sthan par encoding roop se bane akshar: percent-encoded
/// (`%61`, double/triple `%2561`/`%252561`, purana `%u0061`),
/// JSON/JS escape (`\u0061`, `\U0041`, `\U00000041`, `\u{61}`,
/// `\x61`, `\X41`, octal `\141`, simple `\/`/`\:`/`\A`), HTML
/// entity (`&#97;`, `&#x61;`, `&#X41;`, bina-semicolon `&#97`
/// bhi, koi bhi `&naam;`). Har roop ka decoded akshar aur
/// ant-sthan. Yahi ek decoder token-akshar milan aur separator
/// pehchan dono chalata hai, isliye dono me case ya roop ki
/// bhool alag-alag nahi ho sakti.
///
/// Fix13 jad (fix12 verifier FAIL): any-entity niyam ab decoder
/// ke andar hai, separator wali alag suchi me nahi. Isliye
/// introducer khud encoded ho (`&amp;verbar;`, `&#38;verbar;`,
/// `%26verbar%3B`, `\u0026verbar;`, `&amp;amp`) to agli parat
/// bhi wahi any-entity niyam kholta hai — dohari/triple parat
/// par suchi-bahar naam bhi band hai. Naam/zero-kadi/brace par
/// lambai cap fail-open nahi hai: naam kitna bhi lamba ho,
/// zero-kadi kitni bhi lambi ho, poora parse hota hai (kaam
/// seemit rakhne ki cap bahut upar hai aur wahan bhi
/// fail-closed placeholder aata hai). Ajnabi entity ka decoded
/// roop tay placeholder (`\u{fffd}`, non-alphanumeric) hai —
/// token akshar se nahi milta, par separator unit hai, isliye
/// token kram ke beech koi bhi entity ho to scrub hota hai.
/// Body ke akshar khud encoded hon (`&amp;%76erbar;`,
/// `&verbar%3B`, `\%75003a`) to bhi wahi canonical parse hai:
/// body ka har akshar ek "unit" hai, plain ya encoded.
/// Octal/hex/entity ank-kram ke saare prefix arth bhi aate
/// hain (`\723` = `\72`+`3` bhi, `&#585` = `&#58`+`5` bhi),
/// matcher peeche-hat kar sahi wala chunta hai — lalchi parse
/// kinara band hai. Parat gehrai seema 8 hai.
fn escape_decoded(text: &str, pos: usize) -> Vec<(char, usize)> {
    escape_decoded_depth(text, pos, 0)
}

/// Parat gehrai seema: isse gehri encoding ghoshit seema hai
/// (fix12 me 5 thi, fix13 me 8 — dohari/triple aaram se andar).
const MAX_PARAT: usize = 8;

/// Ajnabi entity/escape ka canonical placeholder: separator
/// hai, token akshar nahi. Fail-closed arth yahi hai.
const PLACEHOLDER: char = '\u{fffd}';

fn push_out(out: &mut Vec<(char, usize)>, c: char, end: usize) {
    if !out.contains(&(c, end)) {
        out.push((c, end));
    }
}

/// Codepoint ka akshar; galat/zero/surrogate/aseemit bada ho
/// to placeholder (HTML bhi yahi karta hai, aur separator
/// arth me fail-closed hai).
fn codepoint_char(value: u32) -> char {
    if value == 0 || value > 0x10ffff {
        return PLACEHOLDER;
    }
    char::from_u32(value).unwrap_or(PLACEHOLDER)
}

/// Naam wali entity ka jaana-pehchana decoded akshar. Suchi
/// bandish nahi hai: naam suchi me na ho to bhi placeholder
/// arth aata hai (neeche named parse me), isliye suchi-bahar
/// naam leak nahi hota. Naam chhote-akshar me milta hai.
fn named_entity_char(naam: &str) -> Option<char> {
    Some(match naam {
        "amp" => '&',
        "lt" => '<',
        "gt" => '>',
        "quot" => '"',
        "apos" => '\'',
        "nbsp" => '\u{00a0}',
        "colon" => ':',
        "sol" => '/',
        "bsol" => '\\',
        "period" => '.',
        "comma" => ',',
        "semi" => ';',
        "excl" => '!',
        "quest" => '?',
        "commat" => '@',
        "num" => '#',
        "dollar" => '$',
        "percnt" => '%',
        "ast" => '*',
        "plus" => '+',
        "equals" => '=',
        "hyphen" | "dash" => '\u{2010}',
        "lowbar" => '_',
        "vert" | "verbar" | "verticalbar" => '|',
        "doubleverticalbar" => '\u{2016}',
        "lpar" => '(',
        "rpar" => ')',
        "lsqb" => '[',
        "rsqb" => ']',
        "lcub" => '{',
        "rcub" => '}',
        "grave" => '`',
        "hat" => '^',
        "tilde" => '\u{02dc}',
        "tab" => '\t',
        "newline" => '\n',
        "ensp" => '\u{2002}',
        "emsp" => '\u{2003}',
        "thinsp" => '\u{2009}',
        "zwnj" => '\u{200c}',
        "zwj" => '\u{200d}',
        "lrm" => '\u{200e}',
        "rlm" => '\u{200f}',
        "ndash" => '\u{2013}',
        "mdash" => '\u{2014}',
        "hellip" => '\u{2026}',
        "middot" => '\u{00b7}',
        "bull" => '\u{2022}',
        "dagger" => '\u{2020}',
        "permil" => '\u{2030}',
        "prime" => '\u{2032}',
        "lsaquo" => '\u{2039}',
        "rsaquo" => '\u{203a}',
        "laquo" => '\u{00ab}',
        "raquo" => '\u{00bb}',
        "iexcl" => '\u{00a1}',
        "iquest" => '\u{00bf}',
        "cent" => '\u{00a2}',
        "pound" => '\u{00a3}',
        "curren" => '\u{00a4}',
        "yen" => '\u{00a5}',
        "brvbar" => '\u{00a6}',
        "sect" => '\u{00a7}',
        "uml" => '\u{00a8}',
        "copy" => '\u{00a9}',
        "not" => '\u{00ac}',
        "shy" => '\u{00ad}',
        "reg" => '\u{00ae}',
        "macr" => '\u{00af}',
        "deg" => '\u{00b0}',
        "plusmn" => '\u{00b1}',
        "acute" => '\u{00b4}',
        "para" => '\u{00b6}',
        "cedil" => '\u{00b8}',
        "times" => '\u{00d7}',
        "divide" => '\u{00f7}',
        "check" => '\u{2713}',
        "cross" => '\u{2717}',
        "hearts" => '\u{2665}',
        "alpha" => '\u{03b1}',
        "beta" => '\u{03b2}',
        "gamma" => '\u{03b3}',
        "omega" => '\u{03c9}',
        "pi" => '\u{03c0}',
        "infin" => '\u{221e}',
        "minus" => '\u{2212}',
        "ne" => '\u{2260}',
        "le" => '\u{2264}',
        "ge" => '\u{2265}',
        _ => return None,
    })
}

/// Bina-semicolon legacy naam (HTML niyam): `&amp`, `&copy`,
/// `&lt` aadi semicolon bina bhi entity hain. `&colon8` jaisa
/// roop entity nahi hai — naam agle ank se jud jata hai, ye
/// ghoshit seema hai.
fn legacy_entity_char(naam: &str) -> Option<char> {
    Some(match naam {
        "amp" => '&',
        "lt" => '<',
        "gt" => '>',
        "quot" => '"',
        "copy" => '\u{00a9}',
        "reg" => '\u{00ae}',
        "nbsp" => '\u{00a0}',
        "deg" => '\u{00b0}',
        "plusmn" => '\u{00b1}',
        "times" => '\u{00d7}',
        "divide" => '\u{00f7}',
        "cent" => '\u{00a2}',
        "pound" => '\u{00a3}',
        "yen" => '\u{00a5}',
        "sect" => '\u{00a7}',
        "para" => '\u{00b6}',
        "middot" => '\u{00b7}',
        "laquo" => '\u{00ab}',
        "raquo" => '\u{00bb}',
        "iexcl" => '\u{00a1}',
        "iquest" => '\u{00bf}',
        "shy" => '\u{00ad}',
        "macr" => '\u{00af}',
        "acute" => '\u{00b4}',
        "cedil" => '\u{00b8}',
        "uml" => '\u{00a8}',
        "ordf" => '\u{00aa}',
        "ordm" => '\u{00ba}',
        "curren" => '\u{00a4}',
        "brvbar" => '\u{00a6}',
        "not" => '\u{00ac}',
        _ => return None,
    })
}

/// Body ka ek akshar "unit": plain akshar (fullwidth roop
/// canonical ho kar), ya encoded roop (`%76`, `&#118;`,
/// `\u0076`) jiska decoded akshar. Yahi unit entity/escape/
/// percent teeno body parse chalata hai, isliye body ke andar
/// encoding har jagah ek hi niyam se khulti hai.
fn unit_outs(text: &str, pos: usize, depth: usize) -> Vec<(char, usize)> {
    if pos >= text.len() {
        return Vec::new();
    }
    let c = text[pos..].chars().next().unwrap();
    let folded = match c {
        '\u{ff06}' => '&',
        '\u{ff3c}' => '\\',
        '\u{ff05}' => '%',
        '\u{ff1b}' => ';',
        '\u{ff03}' => '#',
        '\u{ff5b}' => '{',
        '\u{ff5d}' => '}',
        _ => fold_fullwidth(c),
    };
    if matches!(c, '%' | '\\' | '&') || (folded != c && matches!(folded, '%' | '\\' | '&')) {
        return escape_decoded_depth(text, pos, depth + 1);
    }
    vec![(folded, pos + c.len_utf8())]
}

/// Ank-kram ke saare pahunchne wale haal: (ant-sthan, value,
/// ank-ginti). Value aseemit bada ho to cap par rukta hai
/// (placeholder arth), par ank-kram poora padha jata hai —
/// lambi zero-kadi cap fail-open nahi hai. Har ank plain ya
/// encoded unit ho sakta hai.
fn digit_states(
    text: &str,
    pos: usize,
    depth: usize,
    base: u32,
) -> Vec<(usize, u32, usize)> {
    let mut states: Vec<(usize, u32, usize)> = vec![(pos, 0, 0)];
    let mut seen: std::collections::HashSet<(usize, u32, usize)> = Default::default();
    seen.insert((pos, 0, 0));
    let mut i = 0usize;
    while i < states.len() {
        let (p, value, digits) = states[i];
        i += 1;
        if digits >= 16384 || states.len() > 20000 {
            continue;
        }
        for (c, end) in unit_outs(text, p, depth) {
            if let Some(d) = c.to_digit(base) {
                let nv = value
                    .saturating_mul(base)
                    .saturating_add(d)
                    .min(0x110000);
                let ns = (end, nv, digits + 1);
                if seen.insert(ns) {
                    states.push(ns);
                }
            }
        }
    }
    states.retain(|s| s.2 > 0);
    states
}

/// Ank-kram ke arth: kam-se-kam `min_digits` wale saare
/// prefix arth (lalchi parse kinara band: `\723` ka `\72`
/// arth bhi, `&#585` ka `&#58` arth bhi) aur poora kram.
/// Lambi zero-kadi me beech ke prefix ginati seemit hai
/// (pehle 12 + aakhri 8 lambai), poora kram hamesha hai.
fn digit_run_outs(
    text: &str,
    pos: usize,
    depth: usize,
    base: u32,
    min_digits: usize,
) -> Vec<(char, usize)> {
    let states = digit_states(text, pos, depth, base);
    let max_digits = states.iter().map(|s| s.2).max().unwrap_or(0);
    let mut out: Vec<(char, usize)> = Vec::new();
    for (end, value, digits) in states {
        if digits >= min_digits && (digits <= 12 || digits + 8 > max_digits) {
            push_out(&mut out, codepoint_char(value), end);
        }
    }
    out
}

/// Numeric entity body (`#` ke baad): decimal ya hex, ank
/// kitne bhi (zero-kadi samet), semicolon ho ya na ho.
/// Har arth ke saath placeholder arth bhi hai: entity token
/// kram ke beech ho to separator unit hai, chahe decoded
/// akshar alphanumeric hi kyon na ho (fail-closed).
fn numeric_entity_outs(
    text: &str,
    pos: usize,
    depth: usize,
    hex: bool,
) -> Vec<(char, usize)> {
    let states = digit_states(text, pos, depth, if hex { 16 } else { 10 });
    let max_digits = states.iter().map(|s| s.2).max().unwrap_or(0);
    let mut out: Vec<(char, usize)> = Vec::new();
    for (end, value, digits) in states {
        if digits > 12 && digits + 8 <= max_digits {
            continue;
        }
        let ch = codepoint_char(value);
        // Semicolon wala arth pehle: `&#55;` ka poora arth
        // bare prefix `&#55` se pehle aaye, warna aakhri token
        // akshar par `;` bacha reh jata hai (aadha kata).
        for (c, semi_end) in unit_outs(text, end, depth) {
            if c == ';' {
                push_out(&mut out, ch, semi_end);
                push_out(&mut out, PLACEHOLDER, semi_end);
            }
        }
        push_out(&mut out, ch, end);
        push_out(&mut out, PLACEHOLDER, end);
    }
    out
}

/// Named entity body ka baaki hissa: pehla akshar mil chuka
/// hai, ab naam ke akshar (plain/encoded unit) aur ant me
/// `;` unit, ya beech me legacy naam ka arth. Naam kitna bhi
/// lamba ho — cap sirf kaam seemit rakhne ke liye bahut upar
/// hai aur wahan bhi `;` tak placeholder arth aata hai
/// (fail-closed, leak nahi).
fn named_entity_outs(
    text: &str,
    start_pos: usize,
    first: char,
    depth: usize,
    out: &mut Vec<(char, usize)>,
) {
    // Haal: (sthan, chhota-naam ya lambai-sentinel, akshar-ginti)
    let mut states: Vec<(usize, String, usize)> =
        vec![(start_pos, first.to_ascii_lowercase().to_string(), 1)];
    let mut seen: std::collections::HashSet<(usize, String, usize)> = Default::default();
    seen.insert(states[0].clone());
    let mut i = 0usize;
    while i < states.len() {
        let (p, naam, ginti) = states[i].clone();
        i += 1;
        if let Some(ch) = legacy_entity_char(&naam) {
            push_out(out, ch, p);
            push_out(out, PLACEHOLDER, p);
        }
        if ginti >= 8192 {
            // Aseemit lamba naam: aage `;` ho aur beech me sirf
            // naam-akshar hon to wahan tak placeholder arth —
            // cap par fail-closed, aadha naam leak nahi.
            let khoj_end = (p + 65536).min(text.len());
            let khoj_end = (p..=khoj_end)
                .rev()
                .find(|&j| text.is_char_boundary(j))
                .unwrap_or(p);
            if let Some(rel) = text[p..khoj_end].find(';') {
                if text[p..p + rel].chars().all(|c| c.is_ascii_alphanumeric()) {
                    push_out(out, PLACEHOLDER, p + rel + 1);
                }
            }
            continue;
        }
        if states.len() > 20000 {
            continue;
        }
        for (c, end) in unit_outs(text, p, depth) {
            if c == ';' {
                if let Some(ch) = named_entity_char(&naam) {
                    push_out(out, ch, end);
                }
                // Koi bhi `&naam;` placeholder arth rakhta hai:
                // suchi-bahar naam bhi separator unit hai.
                push_out(out, PLACEHOLDER, end);
            } else if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                let nayi = if naam == "\0lamba" || naam.len() >= 16 {
                    "\0lamba".to_string()
                } else {
                    let mut s = naam.clone();
                    s.push(c.to_ascii_lowercase());
                    s
                };
                let ns = (end, nayi, ginti + 1);
                if seen.insert(ns.clone()) {
                    states.push(ns);
                }
            }
        }
    }
}

/// Entity body (`&` ke baad ka hissa, asal text me hi):
/// `#` se numeric, akshar se named. Introducer encoded ho
/// tab bhi body yahin se padhi jati hai, isliye dohari parat
/// par bhi wahi any-entity niyam hai — synthetic copy aur
/// uski lambai cap hi jad thi, woh hat gayi.
fn parse_entity_body(text: &str, pos: usize, depth: usize) -> Vec<(char, usize)> {
    let mut out: Vec<(char, usize)> = Vec::new();
    for (c, end) in unit_outs(text, pos, depth) {
        if c == '#' {
            for (ch, e) in numeric_entity_outs(text, end, depth, false) {
                push_out(&mut out, ch, e);
            }
            for (xc, xend) in unit_outs(text, end, depth) {
                if xc == 'x' || xc == 'X' {
                    for (ch, e) in numeric_entity_outs(text, xend, depth, true) {
                        push_out(&mut out, ch, e);
                    }
                }
            }
        } else if c.is_ascii_alphabetic() {
            named_entity_outs(text, end, c, depth, &mut out);
        }
    }
    out
}

/// Backslash escape body (`\` ke baad ka hissa, asal text
/// me): `\uXXXX`/`\U...` (zero-kadi prefix arth samet),
/// `\u{...}` (brace me zero kitne bhi), `\xXX`, octal
/// (saare prefix arth: `\723` ka `\72` bhi), simple `\/`.
/// Body akshar encoded unit bhi ho sakta hai (`\%75003a`).
fn parse_escape_body(text: &str, pos: usize, depth: usize) -> Vec<(char, usize)> {
    let mut out: Vec<(char, usize)> = Vec::new();
    for (c, end) in unit_outs(text, pos, depth) {
        match c {
            'u' | 'U' => {
                // Brace roop: `\u{0000004D}` zero kitne bhi.
                for (bc, bend) in unit_outs(text, end, depth) {
                    if bc == '{' {
                        for (hend, value, _digits) in digit_states(text, bend, depth, 16) {
                            for (rc, rend) in unit_outs(text, hend, depth) {
                                if rc == '}' {
                                    push_out(&mut out, codepoint_char(value), rend);
                                    push_out(&mut out, PLACEHOLDER, rend);
                                }
                            }
                        }
                    }
                }
                // Chaar-ank aur usse lambi zero-kadi prefix arth.
                for (ch, e) in digit_run_outs(text, end, depth, 16, 4) {
                    push_out(&mut out, ch, e);
                }
                // Surrogate jodi plain roop me (`\uD83D\uDE00`):
                // ek akshar arth bhi, taaki emoji token/separator
                // aadha na kate. (Placeholder arth upar se hai hi.)
                let b = text.as_bytes();
                if end + 4 <= b.len()
                    && b[end..end + 4].iter().all(|x| x.is_ascii_hexdigit())
                {
                    if let Ok(high) = u32::from_str_radix(&text[end..end + 4], 16) {
                        if (0xd800..0xdc00).contains(&high)
                            && end + 10 <= b.len()
                            && b[end + 4] == b'\\'
                            && matches!(b[end + 5], b'u' | b'U')
                            && b[end + 6..end + 10]
                                .iter()
                                .all(|x| x.is_ascii_hexdigit())
                        {
                            if let Ok(low) =
                                u32::from_str_radix(&text[end + 6..end + 10], 16)
                            {
                                if (0xdc00..0xe000).contains(&low) {
                                    let cp =
                                        0x10000 + ((high - 0xd800) << 10) + (low - 0xdc00);
                                    push_out(&mut out, codepoint_char(cp), end + 10);
                                }
                            }
                        }
                    }
                }
            }
            'x' | 'X' => {
                for (ch, e) in digit_run_outs(text, end, depth, 16, 2) {
                    push_out(&mut out, ch, e);
                }
            }
            '0'..='7' => {
                // Octal: saare prefix arth (`\7`, `\72`, `\723`)
                // — JS legacy niyam (`\72`+`3`) aur 3-ank arth
                // dono, matcher sahi wala chunta hai.
                for (ch, e) in digit_run_outs(text, pos, depth, 8, 1) {
                    push_out(&mut out, ch, e);
                }
                // Literal ank arth: `\1` me ank khud agla token
                // akshar ho sakta hai (backslash separator hai).
                if text[pos..].starts_with(c) {
                    push_out(&mut out, c, pos + 1);
                }
            }
            _ => {
                let decoded = match c {
                    'n' => '\n',
                    'r' => '\r',
                    't' => '\t',
                    'b' => '\u{0008}',
                    'f' => '\u{000c}',
                    'v' => '\u{000b}',
                    _ => c,
                };
                push_out(&mut out, decoded, end);
            }
        }
    }
    out
}

/// Percent body (`%` ke baad ka hissa, asal text me):
/// `%XX` byte (UTF-8 kram samet), purana `%uXXXX`. Hex ank
/// encoded unit bhi ho sakte hain (`%%33%41` = `%3A`).
fn parse_percent_body(text: &str, pos: usize, depth: usize) -> Vec<(char, usize)> {
    let mut out: Vec<(char, usize)> = Vec::new();
    for (c, end) in unit_outs(text, pos, depth) {
        if c == 'u' || c == 'U' {
            for (ch, e) in digit_run_outs(text, end, depth, 16, 4) {
                push_out(&mut out, ch, e);
            }
        }
    }
    for (end, value, digits) in digit_states(text, pos, depth, 16) {
        if digits != 2 {
            continue;
        }
        let byte = value as u8;
        if byte < 0x80 {
            push_out(&mut out, byte as char, end);
        } else {
            // Multi-byte UTF-8: aage ke percent byte jod kar
            // akshar; na bane to placeholder (har byte alag
            // separator unit hai, run poora kram kaatega).
            push_out(&mut out, PLACEHOLDER, end);
            let mut bytes: Vec<u8> = vec![byte];
            let mut p = end;
            while bytes.len() < 4 {
                let mut agla: Option<(u8, usize)> = None;
                for (c, cend) in unit_outs(text, p, depth) {
                    if c == '%' {
                        for (hend, hvalue, hdigits) in digit_states(text, cend, depth, 16) {
                            if hdigits == 2 {
                                agla = Some((hvalue as u8, hend));
                            }
                        }
                    }
                }
                match agla {
                    Some((nb, nend)) => {
                        bytes.push(nb);
                        p = nend;
                        if let Ok(s) = std::str::from_utf8(&bytes) {
                            if let Some(ch) = s.chars().next() {
                                if s.chars().count() == 1 {
                                    push_out(&mut out, ch, p);
                                }
                            }
                        }
                    }
                    None => break,
                }
            }
        }
    }
    out
}

fn escape_decoded_depth(text: &str, pos: usize, depth: usize) -> Vec<(char, usize)> {
    let mut out: Vec<(char, usize)> = Vec::new();
    if pos >= text.len() || depth > MAX_PARAT {
        return out;
    }
    let c = text[pos..].chars().next().unwrap();
    let body_pos = pos + c.len_utf8();
    match c {
        '%' | '\u{ff05}' => {
            for (ch, e) in parse_percent_body(text, body_pos, depth) {
                push_out(&mut out, ch, e);
            }
        }
        '\\' | '\u{ff3c}' => {
            for (ch, e) in parse_escape_body(text, body_pos, depth) {
                push_out(&mut out, ch, e);
            }
        }
        '&' | '\u{ff06}' => {
            for (ch, e) in parse_entity_body(text, body_pos, depth) {
                push_out(&mut out, ch, e);
            }
        }
        _ => return out,
    }
    // Dohari/triple parat: decoded akshar khud introducer
    // (`&`, `\`, `%`) ho to uske baad ka hissa asal text me
    // hi ek aur escape/entity/percent body hai — wahi parser
    // dobara, koi synthetic copy ya lambai cap nahi. Isliye
    // `&amp;verbar;`, `\\u003a`, `%26%2358%3B`, `&#92;u003a`,
    // `&percnt;3A` sab ek hi niyam se khulte hain, aur har
    // parat par any-entity niyam lagta hai.
    let mut queue: Vec<(char, usize, usize)> =
        out.iter().map(|&(ch, e)| (ch, e, depth)).collect();
    let mut seen: std::collections::HashSet<(char, usize)> = out.iter().copied().collect();
    let mut qi = 0usize;
    while qi < queue.len() {
        let (ch, end, d) = queue[qi];
        qi += 1;
        if d >= MAX_PARAT {
            continue;
        }
        let naye = match ch {
            '&' => parse_entity_body(text, end, d + 1),
            '\\' => parse_escape_body(text, end, d + 1),
            '%' => parse_percent_body(text, end, d + 1),
            _ => continue,
        };
        for (nch, nend) in naye {
            if seen.insert((nch, nend)) {
                out.push((nch, nend));
                queue.push((nch, nend, d + 1));
            }
        }
    }
    // Percent-parat suraksha jaal: introducer ke baad ka poora
    // hissa percent-encoded ho (`%26%76erbar%3B`,
    // `%25C3%25A9`) to ek parat khol kar wahi decoder chalao;
    // har khule akshar ka asal ant-sthan yaad rakho. Upar wala
    // body parser zyadaatar roop pehle hi kholta hai, ye jaal
    // double-encoded UTF-8 jaise kinaro ke liye hai.
    if c == '%' && depth < MAX_PARAT {
        let b = text.as_bytes();
        let mut khula = String::new();
        let mut ant_map: Vec<usize> = Vec::new();
        let mut p = pos;
        while khula.len() < 256 && p < b.len() {
            if b[p] == b'%' {
                match hex_byte(b, p + 1) {
                    Some(v) if v < 0x80 => {
                        khula.push(v as char);
                        ant_map.push(p + 3);
                        p += 3;
                    }
                    _ => break,
                }
            } else if b[p] < 0x80 {
                khula.push(b[p] as char);
                ant_map.push(p + 1);
                p += 1;
            } else {
                break;
            }
        }
        if khula.len() > 1 {
            for (ch, e) in escape_decoded_depth(&khula, 0, depth + 1) {
                if e >= 1 && e <= ant_map.len() {
                    push_out(&mut out, ch, ant_map[e - 1]);
                }
            }
        }
    }
    // Lambe ant-sthan pehle: ek hi akshar ke do arth hon
    // (`&#55;` poora vs `&#55` prefix, `&amp;` vs `&amp`) to
    // poora arth pehle aazmaya jaye, warna aakhri akshar par
    // `;` jaisa tukda bacha reh jata hai. Chhota arth
    // peeche-hatne ke liye barkarar hai.
    out.sort_by(|a, b| b.1.cmp(&a.1));
    out
}

/// Ek akshar text me kitne roop se aa sakta hai: seedha (case
/// badla, fullwidth bhi), query `+` (space ke liye), aur har
/// encoding roop case-insensitive. Har roop ka ant-sthan wapas;
/// matcher peeche-hat kar sab aazmata hai.
fn match_char_ends(text: &str, pos: usize, want: char) -> Vec<usize> {
    let b = text.as_bytes();
    let mut ends: Vec<usize> = Vec::new();
    if pos >= b.len() {
        return ends;
    }
    if let Some(c) = text[pos..].chars().next() {
        if char_eq_ci(fold_fullwidth(c), want) {
            ends.push(pos + c.len_utf8());
        }
    }
    if want == ' ' && b[pos] == b'+' {
        ends.push(pos + 1);
    }
    for (decoded, end) in escape_decoded(text, pos) {
        if char_eq_ci(decoded, want) && !ends.contains(&end) {
            ends.push(end);
        }
    }
    // Percent byte-milan: multi-byte akshar double/triple-encoded
    // ho to byte-dar-byte wahi roop hai (ASCII par case-insensitive
    // upar wale decoder se pehle hi band hai).
    if b[pos] == b'%' {
        let mut buf = [0u8; 4];
        let want_bytes = want.encode_utf8(&mut buf).as_bytes().to_vec();
        for parat in 0..=5usize {
            let mut p = pos;
            let mut ok = true;
            for &wb in &want_bytes {
                let hex_at = p + 1 + 2 * parat;
                let parat_ok = p < b.len()
                    && b[p] == b'%'
                    && (0..parat).all(|k| {
                        p + 1 + 2 * k + 1 < b.len()
                            && &b[p + 1 + 2 * k..p + 3 + 2 * k] == b"25"
                    });
                if parat_ok
                    && hex_at + 1 < b.len()
                    && hex_byte(b, hex_at).is_some_and(|d| {
                        d == wb || (d.is_ascii_alphabetic() && d.eq_ignore_ascii_case(&wb))
                    })
                {
                    p = hex_at + 2;
                } else {
                    ok = false;
                    break;
                }
            }
            if ok && !ends.contains(&p) {
                ends.push(p);
            }
        }
    }
    ends
}

/// Ek separator unit ke ant-sthan: koi bhi ek non-alphanumeric
/// akshar seedha, ya encoded roop jiska decoded akshar
/// non-alphanumeric ho (`%3A`, `\u003a`, `&#58;`, `\:`). Suchi
/// nahi hai — alphanumeric nahi hai to separator hai. Encoded
/// akshar alphanumeric ho to woh separator nahi, agla token
/// akshar hai; matcher use alag se aazmata hai.
fn separator_unit_ends(text: &str, pos: usize) -> Vec<usize> {
    let mut ends: Vec<usize> = Vec::new();
    if pos >= text.len() {
        return ends;
    }
    if let Some(c) = text[pos..].chars().next() {
        if !c.is_alphanumeric() {
            ends.push(pos + c.len_utf8());
        }
    }
    // Encoded unit token aksharo ke beech separator unit hai,
    // chahe decoded akshar alphanumeric hi kyon na ho: koi bhi
    // entity/escape/percent roop (`&verbar;`, `&amp;verbar;`,
    // `&#945;`, `%61`, `\u0061`) beech me ghusaya gaya hai to
    // woh obfuscation hai, fail-closed scrub sahi hai. Agar
    // woh asal me agla token akshar hai to matcher peeche-hat
    // kar use akshar arth me bhi aazmata hai. Any-entity
    // niyam decoder ke andar hai (fix13), yahan alag suchi
    // nahi hai — isliye dohari parat par bhi wahi niyam hai.
    // Ye sirf strong piece ke andar lagta hai, aam log
    // (`fish &amp; chips`) nahi katta.
    for (_decoded, end) in escape_decoded(text, pos) {
        if !ends.contains(&end) {
            ends.push(end);
        }
    }
    ends
}

/// Lagatar separator run ke saare sambhav ant-sthan (kam se kam
/// ek unit), chhote se bade kram me. Har unit aage badhta hai
/// aur sthan dobara nahi aata, isliye lambi crafted punctuation
/// kadi par bhi kaam run ki lambai ke anupaat me hai.
fn separator_run_ends(text: &str, pos: usize) -> Vec<usize> {
    let mut seen: std::collections::HashSet<usize> = Default::default();
    let mut stack: Vec<usize> = separator_unit_ends(text, pos);
    let mut out: Vec<usize> = Vec::new();
    while let Some(p) = stack.pop() {
        if !seen.insert(p) {
            continue;
        }
        out.push(p);
        for e in separator_unit_ends(text, p) {
            if !seen.contains(&e) {
                stack.push(e);
            }
        }
    }
    out.sort_unstable();
    out
}

fn match_piece_at(text: &str, pos: usize, chars: &[char], strong: bool) -> Option<usize> {
    // Memo: separator/encoding shakhaein ek hi (sthan, akshar)
    // jodi dobara na aazmayein — crafted lambi string par
    // exponential khoj band hai.
    let mut failed: std::collections::HashSet<(usize, usize)> = Default::default();
    match_piece_rec(text, pos, chars, 0, strong, &mut failed)
}

fn match_piece_rec(
    text: &str,
    pos: usize,
    chars: &[char],
    idx: usize,
    strong: bool,
    failed: &mut std::collections::HashSet<(usize, usize)>,
) -> Option<usize> {
    if idx >= chars.len() {
        return None;
    }
    if failed.contains(&(pos, idx)) {
        return None;
    }
    let mut result = None;
    // Piece ke andar ka separator (token-jaisa hissa): woh akshar
    // nahi, separator hai. Log me uski jagah koi bhi separator
    // run aaye, ya bilkul na aaye (joda roop), dono wahi token
    // hai — `m8-k3-x7` segment ka `m8:k3:x7`/`m8k3x7` log band.
    if strong && !chars[idx].is_alphanumeric() {
        let run_ends = separator_run_ends(text, pos);
        if idx + 1 == chars.len() {
            // Antim separator: poora run kaato, na ho to joda roop.
            result = Some(run_ends.last().copied().unwrap_or(pos));
        } else {
            // Lamba run pehle: chhota run encoded separator ke
            // beech me ruk kar uske hex ank ko token akshar
            // samajh sakta hai (`%7C` ke baad token akshar `7`
            // ho to aadha match, baaki `C7` leak). Lamba run
            // fail ho to chhote par peeche hatna barkarar hai.
            for end in run_ends.iter().rev() {
                if let Some(done) = match_piece_rec(text, *end, chars, idx + 1, strong, failed)
                {
                    result = Some(done);
                    break;
                }
            }
            if result.is_none() {
                result = match_piece_rec(text, pos, chars, idx + 1, strong, failed);
            }
        }
    }
    if result.is_none() {
        for end in match_char_ends(text, pos, chars[idx]) {
            if idx + 1 == chars.len() {
                result = Some(end);
                break;
            }
            if let Some(done) = match_piece_rec(text, end, chars, idx + 1, strong, failed) {
                result = Some(done);
                break;
            }
            // Token-jaisa hissa akshar-akshar tod kar log ho to
            // bhi wahi token hai: beech me koi-bhi-ek aur lagatar
            // non-alphanumeric separator run chalega. Aam shabd
            // par ye nahi lagta — vaakya ke shabd jud kar galti
            // se na katein. Agla piece-akshar separator ho to
            // upar wala niyam use sambhalta hai.
            if strong && chars[idx + 1].is_alphanumeric() {
                // Lamba run pehle, wajah upar piece-separator
                // wale niyam me likhi hai (encoded separator ke
                // hex ank se aadha match na bane).
                for sep_end in separator_run_ends(text, end).into_iter().rev() {
                    if let Some(done) =
                        match_piece_rec(text, sep_end, chars, idx + 1, strong, failed)
                    {
                        result = Some(done);
                        break;
                    }
                }
                if result.is_some() {
                    break;
                }
            }
        }
    }
    if result.is_none() {
        failed.insert((pos, idx));
    }
    result
}

/// Aam shabd sirf tab katega jab aas-paas asal URL-context ho:
/// `/search`, `?search`, `#home`, `delhi.example`, `www.delhi`,
/// `search/results`, userinfo roop `user:hindi@example.com`.
/// Bare vaakya (`search results`, `Delhi gaya`, `home.`) aur
/// aam log format (`nagar:jaipur`, `nagar;jaipur`,
/// `user@jaipur`, `nagar&jaipur`, `nagar=jaipur`) barkarar hai —
/// akela `:`/`;`/`@`/`&`/`=` URL ka saboot nahi hai (fix13:
/// pehle yahi benign overblock ki jad thi). Strong token par ye
/// niyam lagta hi nahi, woh bare bhi katega.
fn url_context(text: &str, start: usize, end: usize) -> bool {
    let b = text.as_bytes();
    let prev = if start > 0 {
        text[..start].chars().next_back()
    } else {
        None
    };
    let next = text[end..].chars().next();
    // Isi bina-space token ka pehle/baad wala hissa: URL nishan
    // wahi token me ho tabhi context hai.
    let token_start = text[..start]
        .rfind(|c: char| c.is_whitespace() || matches!(c, '"' | '\'' | '<' | '>' | '(' | '[' | '{'))
        .map(|i| i + text[i..].chars().next().unwrap().len_utf8())
        .unwrap_or(0);
    let before_token = &text[token_start..start];
    let token_end = text[end..]
        .find(|c: char| c.is_whitespace() || matches!(c, '"' | '\'' | '<' | '>' | ')' | ']' | '}'))
        .map(|i| end + i)
        .unwrap_or(text.len());
    let after_token = &text[end..token_end];

    if matches!(prev, Some('/' | '?' | '#')) {
        return true;
    }
    // Query/fragment/path ke andar ka `&`/`;`: pehle asal URL
    // nishan (`?a=1&search`, `#a&search`, `/p;search`) ho tabhi.
    if matches!(prev, Some('&' | ';'))
        && before_token.chars().any(|c| matches!(c, '?' | '#' | '/'))
    {
        return true;
    }
    if prev == Some('.') && start >= 2 && b[start - 2].is_ascii_alphanumeric() {
        return true;
    }
    // Userinfo colon: `user:hindi@example.com` — baad me `@`
    // aaye tabhi; `nagar:jaipur` me nahi. Query/path ke andar ka
    // `=`/`:` bhi context hai (`?x=jaipur`, `/nagar:jaipur`),
    // bare pair me nahi.
    if prev == Some(':') && after_token.contains('@') {
        return true;
    }
    if matches!(prev, Some('=' | ':'))
        && before_token.chars().any(|c| matches!(c, '?' | '#' | '/'))
    {
        return true;
    }
    // Host `@` ke baad: `user@delhi.example`, `user@delhi/p`,
    // `user@delhi:8123` — bare `user@jaipur` nahi.
    if prev == Some('@') {
        if matches!(next, Some('/')) {
            return true;
        }
        if next == Some(':') {
            let rest = &text[end + 1..token_end];
            let digits: usize = rest.chars().take_while(|c| c.is_ascii_digit()).count();
            if digits > 0 && (digits == rest.len() || rest[digits..].starts_with('/')) {
                return true;
            }
        }
    }
    if matches!(next, Some('/' | '?' | '#')) {
        return true;
    }
    if next == Some('.')
        && text[end + 1..]
            .chars()
            .next()
            .is_some_and(|c| c.is_ascii_alphanumeric())
    {
        return true;
    }
    if next == Some(':') && text[end + 1..].starts_with('/') {
        return true;
    }
    // Userinfo naam `@` se pehle: `hindi@example.com`,
    // `hindi@host/p` — bare `meet@jaipur` roop me pehla shabd
    // nahi katega kyunki baad me dot/slash nahi hai.
    if next == Some('@')
        && after_token[1..].chars().any(|c| matches!(c, '.' | '/'))
    {
        return true;
    }
    false
}

/// Log-raaste ki string (JS logs/scriptErrors/callbackErrors/dom
/// snapshot/error/raw_json/title) se final-URL ke gupt hisse scrub
/// karo (fix9 jad, fix11 sakht): poora URL origin se badalta hai;
/// path segment/query key+value/fragment/host-label/userinfo ka
/// har hissa — 4+ akshar token-jaisa ho to bare har case/encoding
/// me, aam shabd ho to sirf URL-context me — `<redacted>` hota
/// hai. Percent/double-percent/JSON-escape/HTML-entity roop bhi
/// wahi token hai, isliye matcher roop-pehchan kar kaatta hai.
/// Dom ke andar error array kis bhi roop me ho (mixed-type,
/// array-of-objects, object-field, nested, ajnabi field-naam),
/// poori dom string par yahi scrub chalta hai — roop par nirbhar
/// nahi, isliye shape-bypass band hai. Benign log (origin, aam
/// shabd bare vaakya me, chhota pair) barkarar rehta hai. Script
/// token ko base64/reverse jaisi nayi encoding me badal de to woh
/// is scrub ke daira me nahi (seema saaf, REPORT me likha hai).
pub fn scrub_url_secrets(text: &str, final_url: &str) -> String {
    if text.is_empty() || final_url.is_empty() {
        return text.to_string();
    }
    let text = text.replace(final_url, &safe_url_str(final_url));
    let text = text.as_str();

    // URL ke hisse haath se (Url type path/query rakhta hai par
    // fragment/userinfo raw roop yahin chahiye; parse fail ho tab
    // bhi hisse scrub hon, isliye raw todna surakshit hai).
    let (before_frag, fragment) = match final_url.split_once('#') {
        Some((a, f)) => (a, Some(f)),
        None => (final_url, None),
    };
    let (before_query, query) = match before_frag.split_once('?') {
        Some((a, q)) => (a, Some(q)),
        None => (before_frag, None),
    };
    let (scheme, after_scheme) = match before_query.split_once("://") {
        Some((sch, rest)) => (Some(sch), rest),
        None => (None, before_query),
    };
    let (authority, path) = match after_scheme.find('/') {
        Some(i) => (&after_scheme[..i], Some(&after_scheme[i..])),
        None => (after_scheme, None),
    };
    let (userinfo, hostport) = match authority.rsplit_once('@') {
        Some((u, h)) => (Some(u), h),
        None => (None, authority),
    };
    let host = if let Some(rest) = hostport.strip_prefix('[') {
        rest.split(']').next().unwrap_or(rest)
    } else {
        hostport.split(':').next().unwrap_or(hostport)
    };

    let mut pieces: Vec<Piece> = Vec::new();
    // Scheme aam ho (`http`) to piece nahi hai — origin log me
    // barkarar rehna chahiye. Token-jaisa scheme ho tabhi band.
    if let Some(sch) = scheme {
        if classify(sch) == Some(true) {
            add_piece(sch, &mut pieces);
        }
    }
    if let Some(q) = query {
        add_piece(q, &mut pieces);
        for pair in q.split(|c| matches!(c, '&' | ';')) {
            add_piece(pair, &mut pieces);
            if let Some((k, v)) = pair.split_once('=') {
                add_piece(k, &mut pieces);
                add_piece(v, &mut pieces);
            } else {
                add_piece(pair, &mut pieces);
            }
        }
    }
    if let Some(f) = fragment {
        add_piece(f, &mut pieces);
        for part in f.split(|c| matches!(c, '&' | '=' | '/' | '?' | ';' | ',')) {
            add_piece(part, &mut pieces);
        }
    }
    if let Some(p) = path {
        if p != "/" {
            add_piece(p, &mut pieces);
            add_piece(p.trim_start_matches('/'), &mut pieces);
            for seg in p.split('/') {
                add_piece(seg, &mut pieces);
            }
        }
    }
    if let Some(u) = userinfo {
        add_piece(u, &mut pieces);
        for part in u.split(':') {
            add_piece(part, &mut pieces);
        }
    }
    // Naam wala host: poora naam + har label. IP origin me jaata
    // hai, scrub nahi (benign href log me origin barkarar).
    let host_is_ip = host.parse::<std::net::IpAddr>().is_ok();
    if !host_is_ip && !host.is_empty() {
        add_piece(host, &mut pieces);
        add_piece(hostport, &mut pieces);
        for label in host.split('.') {
            add_piece(label, &mut pieces);
        }
    }
    // Piece-wise canonical kram (fix13): scheme/userinfo/host/
    // path/query/fragment ke tukde URL kram me ek saath — token
    // structural seema paar karke kata ho to beech wala lagatar
    // kram strong piece hai. Ek hi niyam har log raaste par hai
    // kyunki sab raaste yahi scrub khaate hain.
    let mut groups: Vec<&str> = Vec::new();
    if let Some(sch) = scheme {
        groups.push(sch);
    }
    if let Some(u) = userinfo {
        groups.push(u);
    }
    if !host_is_ip && !hostport.is_empty() {
        groups.push(hostport);
    }
    if let Some(p) = path {
        groups.push(p);
    }
    if let Some(q) = query {
        groups.push(q);
    }
    if let Some(f) = fragment {
        groups.push(f);
    }
    add_canonical_subsequences(&groups, &mut pieces);
    if pieces.is_empty() {
        return text.to_string();
    }
    // Ek hi roop do baar ho to strong wala jeete; phir lambe
    // pehle taaki poora token tukdo se pehle kate.
    let mut seen: std::collections::HashMap<String, usize> = Default::default();
    let mut deduped: Vec<Piece> = Vec::with_capacity(pieces.len());
    for piece in pieces {
        let key: String = piece
            .chars
            .iter()
            .collect::<String>()
            .to_ascii_lowercase();
        match seen.get(&key) {
            Some(&idx) => {
                if piece.strong && !deduped[idx].strong {
                    deduped[idx].strong = true;
                }
            }
            None => {
                seen.insert(key, deduped.len());
                deduped.push(piece);
            }
        }
    }
    let mut pieces = deduped;
    pieces.sort_by(|a, b| {
        b.chars
            .len()
            .cmp(&a.chars.len())
            .then_with(|| b.strong.cmp(&a.strong))
    });

    let mut out = String::with_capacity(text.len());
    let mut i = 0usize;
    while i < text.len() {
        let mut matched: Option<usize> = None;
        for piece in &pieces {
            // Sasta pehla-akshar filter: seedha akshar mile ya
            // encoded roop ka nishan (`%`, `\`, `&`, `+`) ho.
            // Strong piece separator se shuru ho (`-m8-k3`, path
            // roop) to joda log pehle alphanumeric akshar se
            // shuru hoga, isliye woh akshar bhi filter pass kare.
            let first = piece.chars[0];
            let tb = text.as_bytes()[i];
            let seedha = text[i..].chars().next().is_some_and(|c| {
                char_eq_ci(fold_fullwidth(c), first)
                    || (piece.strong
                        && !first.is_alphanumeric()
                        && piece
                            .chars
                            .iter()
                            .find(|p| p.is_alphanumeric())
                            .is_some_and(|p| char_eq_ci(fold_fullwidth(c), *p)))
            });
            if !seedha && tb < 0x80 && !matches!(tb, b'%' | b'\\' | b'&' | b'+') {
                continue;
            }
            if let Some(end) = match_piece_at(text, i, &piece.chars, piece.strong) {
                if piece.strong || url_context(text, i, end) {
                    matched = Some(end);
                    break;
                }
            }
        }
        match matched {
            Some(end) => {
                out.push_str("<redacted>");
                i = end;
            }
            None => {
                let c = text[i..].chars().next().unwrap();
                out.push(c);
                i += c.len_utf8();
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn safe_url_sirf_origin() {
        let u = Url::parse("http://127.0.0.1:8123/collect/TOK?x=TOK#TOK").unwrap();
        assert_eq!(safe_url(&u), "http://127.0.0.1:8123");
        // Naam wala host label nahi chhapta, hash pehchan aati hai.
        let u = Url::parse("https://TOK.example.com/a/b?token=TOK").unwrap();
        let shown = safe_url(&u);
        assert!(shown.starts_with("https://host-"), "{shown}");
        assert!(!shown.contains("TOK") && !shown.contains("example"));
    }

    #[test]
    fn safe_url_str_galat_par_redacted() {
        // Scheme/userinfo me marker ho to bhi wapas nahi aata.
        assert_eq!(safe_url_str("TOK://127.0.0.1/x"), "<url-redacted>");
        assert_eq!(safe_url_str("http://user:TOK@127.0.0.1/x"), "<url-redacted>");
        assert_eq!(safe_url_str("not a url TOK"), "<url-redacted>");
    }

    #[test]
    fn safe_resolved_action_origin_ya_redacted() {
        let page = "http://127.0.0.1:8123/login?next=TOK";
        assert_eq!(safe_resolved_url_str(page, "/collect/TOK?x=TOK"), "http://127.0.0.1:8123");
        assert_eq!(safe_resolved_url_str(page, "rel/TOK"), "http://127.0.0.1:8123");
        assert_eq!(
            safe_resolved_url_str(page, "http://user:TOK@127.0.0.1:8123/x"),
            "<action-redacted>"
        );
        assert_eq!(safe_resolved_url_str(page, "TOK://127.0.0.1/x"), "<action-redacted>");
    }

    #[test]
    fn safe_header_name_hash_pehchan() {
        let a = safe_header_name("X-DUMMYMARKER9");
        assert!(a.starts_with("header-") && !a.to_ascii_lowercase().contains("dummymarker9"));
        // Case-insensitive pehchan, alag naam alag pehchan.
        assert_eq!(safe_header_name("Content-Type"), safe_header_name("content-type"));
        assert_ne!(safe_header_name("content-type"), safe_header_name("set-cookie"));
    }

    #[test]
    fn scrub_logs_query_path_fragment_token() {
        let url = "http://127.0.0.1:8123/collect/DUMMYSEG9?token=DUMMYTOK9&ok=1#DUMMYFRAG9";
        // Poora href: sirf origin bachta hai.
        assert_eq!(
            scrub_url_secrets(&format!("href:{url}"), url),
            "href:http://127.0.0.1:8123"
        );
        // Token akela, query pair, path segment, fragment — sab band.
        for log in [
            "t=DUMMYTOK9",
            "token=DUMMYTOK9",
            "seg DUMMYSEG9 end",
            "frag DUMMYFRAG9",
            "lower dummytok9",
            "path /collect/DUMMYSEG9",
        ] {
            let shown = scrub_url_secrets(log, url);
            assert!(
                !shown.to_ascii_lowercase().contains("dummy"),
                "log scrub nahi hua: {shown}"
            );
        }
        // Benign log barkarar: origin, aam shabd, chhota value.
        assert_eq!(
            scrub_url_secrets("href:http://127.0.0.1:8123 timer-chala ok=1", url),
            "href:http://127.0.0.1:8123 timer-chala ok=1"
        );
        // Percent-encoded token decoded roop me log ho to bhi band.
        let url2 = "http://127.0.0.1:8123/?token=DUMMY%20TOK9";
        assert!(!scrub_url_secrets("t=DUMMY TOK9", url2).contains("DUMMY"));
        // Hostname label akela log ho to band, origin hash roop me.
        let url3 = "https://DUMMYLABEL9.example.com/?x=1";
        let shown = scrub_url_secrets(&format!("href:{url3} host DUMMYLABEL9"), url3);
        assert!(!shown.to_ascii_lowercase().contains("dummy"), "{shown}");
        assert!(shown.contains("https://host-"), "{shown}");
    }
}
