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
//! 12. Fix14/15 (fix13 verifier FAIL ki jad): canonical roop sirf
//!    literal text par tha, decoded akshar par nahi — isliye
//!    encoded fullwidth/small-form introducer (`&#xff06;naam;`,
//!    `&#xfe60;naam&#xfe54;`, `&#xff05;3A`) agli parat me
//!    introducer nahi mana jata tha aur leak tha. Ab har
//!    decoded akshar canonical hota hai (fullwidth/small-form
//!    `&`/`%`/`\`/`;`/`#`/`:`/`.` aadi ASCII roop me), chahe
//!    woh kisi bhi parat se aaya ho. Bina-semicolon ajnabi
//!    naam (`&qwzxplk` agle token akshar se juda) bhi separator
//!    unit hai: naam ke har prefix par placeholder arth hai,
//!    matcher peeche-hat kar sahi ant chunta hai. Naam-parser
//!    bindu/colon par nahi rukta: `&...;` body me whitespace/
//!    `&`/`;` chhod kar koi bhi akshar (bindu, colon, slash,
//!    `%`, `#` aadi) ho to bhi placeholder arth hai — jad
//!    niyam hai, naam-suchi nahi.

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
    // Version/product tukda (`css3`, `html5`, `iphone15`) benign
    // hai: akele bare nahi katega, aur shabd ke saath composite
    // bhi nahi. Token kram me chuna ja sakta hai (skip wala
    // raasta use fragment ki tarah chunta hai), isliye token ke
    // beech version tukda ho to joda phir bhi band hai.
    if version_tukda(t) {
        return true;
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
    if version_tukda(t) {
        // `html5`/`css3`/`iphone15` ka akshar-hissa shabd hai,
        // `v10` ka nahi — composite benign pehchan ke liye.
        let alpha_len = t.chars().take_while(|c| c.is_ascii_alphabetic()).count();
        let alpha = t[..alpha_len].to_ascii_lowercase();
        return AAM_SHABD.contains(&alpha.as_str())
            || CHHOTA_SHABD.contains(&alpha.as_str())
            || (alpha_len >= 4 && bolne_jaisa(&alpha));
    }
    if t.chars().all(|c| c.is_ascii_alphabetic()) && !t.is_empty() {
        let lower = t.to_ascii_lowercase();
        return AAM_SHABD.contains(&lower.as_str())
            || CHHOTA_SHABD.contains(&lower.as_str())
            || (t.chars().count() >= 4 && bolne_jaisa(&lower));
    }
    t.chars().count() >= 3 && t.chars().all(|c| c.is_alphabetic() && !c.is_ascii())
}

/// Version tukda hai kya: `v10`, `css3`, `api2` — akshar-hissa
/// `v` ya aam/chhota shabd, peeche 1-2 ank. Aisa tukda akele
/// token-tukda ho sakta hai (chuninda jod me chuna jaata
/// rahega), par shabd ke saath composite me benign hai:
/// `api/v10/docs` ka `apiv10` joda token nahi hai.
fn version_tukda(t: &str) -> bool {
    let alpha_len = t.chars().take_while(|c| c.is_ascii_alphabetic()).count();
    if alpha_len == 0 || alpha_len == t.chars().count() {
        return false;
    }
    let (alpha, ank) = t.split_at(alpha_len);
    ank.chars().count() <= 2
        && ank.chars().all(|c| c.is_ascii_digit())
        && (alpha.eq_ignore_ascii_case("v")
            || AAM_SHABD.contains(&alpha.to_ascii_lowercase().as_str())
            || CHHOTA_SHABD.contains(&alpha.to_ascii_lowercase().as_str())
            // Product/model shabd + chhota ank (`iphone15`,
            // `galaxy24`, `pixel9`): lamba bolne-jaisa akshar-
            // hissa hi pehchan hai, `ab12`/`abcd12` isme nahi.
            || (alpha_len >= 5
                && alpha.chars().any(|c| c.is_ascii_lowercase())
                && bolne_jaisa(&alpha.to_ascii_lowercase())))
}

/// Saare tukde benign (ya version tukda) aur kam se kam ek
/// shabd-tukda: composite
/// benign hai (`lang=hindi`, `search/home`, `nagar:jaipur`,
/// `page=2`, `www.jaipur.example`), separator chahe jo ho.
fn benign_composite(tukde: &[&str]) -> bool {
    !tukde.is_empty()
        && tukde.iter().all(|t| tukda_benign(t) || version_tukda(t))
        && (tukde.iter().any(|t| tukda_shabd(t))
            // Sirf version tukdo ka joda (`v10`+`v11`,
            // `html5`+`css3`) token nahi hai.
            || tukde.iter().all(|t| version_tukda(t))
            // Tareekh aakaar (`2027/01/05`, `05/01/2027`,
            // `2027`+`01`) benign hai; ank-matra token kram
            // (`73`+`19`+`42`, `12:34:56`) is aakaar ka nahi
            // hai, woh band rahega.
            || date_tukde_pattern(tukde))
}

/// Tareekh aakaar ke ank-tukde: saal (1900-2199) ke saath
/// mahina/din, kisi bhi kram me jo aam tareekh me aata hai.
fn date_tukde_pattern(tukde: &[&str]) -> bool {
    let ank: Option<Vec<u32>> = tukde
        .iter()
        .map(|t| {
            if !t.is_empty() && t.chars().all(|c| c.is_ascii_digit()) {
                t.parse::<u32>().ok()
            } else {
                None
            }
        })
        .collect();
    let Some(ank) = ank else { return false };
    let saal = |v: u32| (1900..=2199).contains(&v);
    let mahina = |v: u32| (1..=12).contains(&v);
    let din = |v: u32| (1..=31).contains(&v);
    match ank.as_slice() {
        [a, b] => {
            (tukde[0].len() == 4 && saal(*a) && mahina(*b))
                || (tukde[1].len() == 4 && mahina(*a) && saal(*b))
        }
        [a, b, c] => {
            (tukde[0].len() == 4 && saal(*a) && mahina(*b) && din(*c))
                || (tukde[2].len() == 4
                    && saal(*c)
                    && ((din(*a) && mahina(*b)) || (mahina(*a) && din(*b))))
        }
        _ => false,
    }
}

/// Samay aakaar ke ank-tukde (`09:45:12`). Aakaar akela
/// benign saboot nahi hai (`12:34:56` kata token bhi ho
/// sakta hai) — ye sirf date/time key ke context me benign
/// mana jata hai, neeche generation me.
fn time_tukde_pattern(tukde: &[&str]) -> bool {
    tukde.len() == 3
        && tukde.iter().all(|t| t.len() == 2 && t.chars().all(|c| c.is_ascii_digit()))
        && tukde[0].parse::<u32>().is_ok_and(|h| h <= 23)
        && tukde[1].parse::<u32>().is_ok_and(|m| m <= 59)
        && tukde[2].parse::<u32>().is_ok_and(|sec| sec <= 59)
}

/// Date/time key shabd hai kya (`date=`, `time=`, `year=`).
fn date_time_shabd(t: &str) -> bool {
    matches!(
        t.to_ascii_lowercase().as_str(),
        "date" | "time" | "year" | "month" | "day" | "hour" | "minute" | "second"
            | "saal" | "mahina" | "din" | "samay" | "tareekh" | "datetime"
    )
}

/// Shudh akshar wala bada shabd tukda (`search`, `OrderDetails`).
/// Version tukda (`css3`) isme nahi hai: woh token kram ke
/// beech ho to poora kram band rahega, aam shabd ke saath
/// ek token tukda wala niyam use nahi rokega.
fn tukda_word4(t: &str) -> bool {
    t.chars().count() >= 4
        && t.chars().all(|c| c.is_ascii_alphabetic())
        && tukda_shabd(t)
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
    let has_word4 = tukde.iter().any(|t| tukda_word4(t));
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
        // Aam shabd + chhota ank-suffix version tukda hai
        // (`css3`, `html5`, `api2`, `page2`): sirf URL-context
        // me katega, bare log barkarar. Token tukda (`k7m4`,
        // `ab12cd`) is aakaar ka nahi hota — ank beech me ya
        // akshar-hissa aam shabd nahi hota.
        let alpha_len = s.chars().take_while(|c| c.is_ascii_alphabetic()).count();
        let (alpha_hissa, ank_hissa) = s.split_at(alpha_len);
        if alpha_len >= 2
            && !ank_hissa.is_empty()
            && ank_hissa.chars().count() <= 2
            && ank_hissa.chars().all(|c| c.is_ascii_digit())
            && (AAM_SHABD.contains(&alpha_hissa.to_ascii_lowercase().as_str())
                || CHHOTA_SHABD.contains(&alpha_hissa.to_ascii_lowercase().as_str())
                || (alpha_len >= 5
                    && alpha_hissa.chars().any(|c| c.is_ascii_lowercase())
                    && bolne_jaisa(&alpha_hissa.to_ascii_lowercase())))
        {
            return Some(false);
        }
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
    let lower = s.to_ascii_lowercase();
    // PascalCase/camelCase shabd-joda (`OrderDetails`,
    // `UserSettings`, `PaymentHistory`): har camel tukda
    // shabd-jaisa ho to ye aam naam hai, case-badal ginati
    // (3) use token nahi banati. `aBcDeF` ke tukde ek-akshar
    // hain, woh token hi rahega.
    if s.chars().all(|c| c.is_ascii_alphabetic()) && transitions >= 2 {
        let ch: Vec<char> = s.chars().collect();
        let mut tukde: Vec<String> = Vec::new();
        let mut start = 0usize;
        for i in 1..ch.len() {
            if ch[i].is_uppercase() && ch[i - 1].is_lowercase() {
                tukde.push(ch[start..i].iter().collect());
                start = i;
            }
        }
        tukde.push(ch[start..].iter().collect());
        if tukde.len() >= 2
            && tukde.iter().all(|t| {
                t.chars().count() >= 3
                    && (AAM_SHABD.contains(&t.to_ascii_lowercase().as_str())
                        || CHHOTA_SHABD.contains(&t.to_ascii_lowercase().as_str())
                        || bolne_jaisa(&t.to_ascii_lowercase()))
            })
        {
            return Some(false);
        }
    }
    if transitions >= 3
        || (transitions == 2
            && !(s.chars().all(|c| c.is_ascii_alphabetic()) && bolne_jaisa(&lower)))
    {
        return Some(true);
    }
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

/// Dohari-parat entity ka decoded akshar: decoded `&` ke baad
/// numeric entity (`#58;`, `#x3a;`, lambi zero-kadi) ho to woh
/// akshar, naam entity ho to separator (ajnabi naam bhi), aur
/// `amp;` ke baad ek aur entity ho to usi niyam se andar wala
/// akshar (tehari parat bhi wahi jad hai, alag suchi nahi).
/// Fix14: pehle sirf naam-entity band tha, numeric dohari
/// (`&amp;#58;`) me `58` tukda ban kar joda leak hota tha.
fn dohari_entity_char(text: &str, pos: usize, depth: usize) -> Option<(char, usize)> {
    if depth > 5 || pos >= text.len() {
        return None;
    }
    let b = text.as_bytes();
    if b[pos] == b'#' {
        let (hex, body_start) = if pos + 1 < b.len() && matches!(b[pos + 1], b'x' | b'X') {
            (true, pos + 2)
        } else {
            (false, pos + 1)
        };
        let mut end = body_start;
        while end < b.len()
            && end - body_start < 64
            && if hex { b[end].is_ascii_hexdigit() } else { b[end].is_ascii_digit() }
        {
            end += 1;
        }
        if end == body_start {
            return None;
        }
        let body = &text[body_start..end];
        let trimmed = body.trim_start_matches('0');
        let code = if trimmed.is_empty() {
            0
        } else if hex {
            u32::from_str_radix(trimmed, 16).ok()?
        } else {
            trimmed.parse::<u32>().ok()?
        };
        let end = if end < b.len() && b[end] == b';' { end + 1 } else { end };
        return char::from_u32(code).map(|c| (c, end));
    }
    // `amp;`/`amp` ke baad andar wali entity: ek parat aur kholo.
    let rest = text.get(pos..)?.to_ascii_lowercase();
    for amp in ["amp;", "amp"] {
        if rest.starts_with(amp) {
            let after = pos + amp.len();
            if amp == "amp" && after < b.len() && b[after].is_ascii_alphanumeric() {
                continue;
            }
            if let Some(found) = dohari_entity_char(text, after, depth + 1) {
                return Some(found);
            }
        }
    }
    if let Some(end) = naam_semi_end(text, pos).or_else(|| legacy_naam_end(text, pos)) {
        return Some((':', end));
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

fn fold_fullwidth(c: char) -> char {
    match c {
        '\u{ff21}'..='\u{ff3a}' => char::from_u32(c as u32 - 0xff21 + 0x41).unwrap_or(c),
        '\u{ff41}'..='\u{ff5a}' => char::from_u32(c as u32 - 0xff41 + 0x61).unwrap_or(c),
        '\u{ff10}'..='\u{ff19}' => char::from_u32(c as u32 - 0xff10 + 0x30).unwrap_or(c),
        _ => c,
    }
}

fn canonical_piece(raw: &str) -> String {
    let mut cache = DecodeCache::default();
    let b = raw.as_bytes();
    let mut out = String::with_capacity(raw.len());
    let mut i = 0usize;
    while i < b.len() {
        // Dohari parat ajnabi named entity pehle: decoded `&`
        // (`&amp;`, `&#38;`, `%26`) ke baad `naam;`/legacy naam
        // ho to poora ek separator hai. Ye jaanch any-named se
        // pehle hai, warna `&amp;` akela separator ban kar andar
        if matches!(b[i], b'%' | b'\\' | b'&') {
            let dohari = escape_decoded(raw, i, &mut cache)
                .iter()
                .copied()
                .filter(|(c, end, _)| *c == '&' && *end > i)
                .filter_map(|(_, end, _)| dohari_entity_char(raw, end, 0))
                .max_by_key(|(_, end)| *end);
            if let Some((c, end)) = dohari {
                let c = fold_fullwidth(c);
                out.push(if c.is_alphanumeric() { c } else { ':' });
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
            // Numeric entity (`&#58;`, `&#58` bina-semicolon)
            // neeche decoder se khulega; uske alawa `&` yahan
            // structural separator hai (`?x=r7&t2&p9`,
            // `?a=zq3&b=w8n`) — agla tukda entity-naam samajh
            // kar nigalna hi akhiri-tukda leak ki jad thi:
            // decoder ka bina-semicolon placeholder arth
            // `&b=w8n` poora kha jata tha aur `w8n` tukda
            // stream se gayab ho jata tha.
            let numeric = i + 1 < b.len() && b[i + 1] == b'#';
            if !numeric {
                out.push(':');
                i += 1;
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
            // Placeholder arth sabse lamba ho sakta hai kyunki
            // woh agle tukde ko bina-semicolon entity-naam
            // samajh kar nigal leta hai (`%26b=w8n`); asal
            // decoded akshar wala arth hi sahi ant hai.
            // Placeholder tabhi jab koi asal arth na ho.
            let arth = escape_decoded(raw, i, &mut cache);
            let best = arth
                .iter()
                .copied()
                .filter(|(c, end, _)| *end > i && *c != PLACEHOLDER)
                .max_by_key(|(c, end, _)| (*end, c.is_alphanumeric()))
                .or_else(|| {
                    arth.iter()
                        .copied()
                        .filter(|(_, end, _)| *end > i)
                        .max_by_key(|(c, end, _)| (*end, c.is_alphanumeric()))
                });
            if let Some((c, end, _)) = best {
                // Dohari parat me ajnabi named entity: decoded
                // `&` ke baad `naam;` ho to poora separator hai
                // (`&amp;verbar;`, `%26verbar%3B`).
                if c == '&' {
                    if let Some((dc, named_end)) = dohari_entity_char(raw, end, 0) {
                        let dc = fold_fullwidth(dc);
                        out.push(if dc.is_alphanumeric() { dc } else { ':' });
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

/// Raw hisse ke canonical tukde: separator/escape canonical
/// karke `:` par todo. Har stream (poora URL, sirf value, sirf
/// key) yahi tukde khaata hai, isliye encoding roop stream ke
/// hisab se alag nahi ho sakta.
fn tukde_of(raw: &str) -> Vec<String> {
    canonical_piece(raw)
        .split(':')
        .filter(|t| !t.is_empty())
        .map(|t| t.to_string())
        .collect()
}

/// Chune hue tukdo ka joda strong piece bane kya — ek hi
/// benign kasauti har stream par (fix13 niyam, fix14 me stream
/// badhe hain niyam nahi): benign composite nahi, aam shabd ke
/// saath kam se kam do token-tukde, chhota joda tabhi jab
/// tukde akela-akshar hon ya do token-tukde hon.
fn joda_piece_bane(tukde: &[&str]) -> Option<String> {
    if tukde.len() < 2 || benign_composite(tukde) {
        return None;
    }
    let joda: String = tukde.concat();
    let joda_len = joda.chars().count();
    if !(4..=96).contains(&joda_len) {
        return None;
    }
    let non_benign = tukde.iter().filter(|t| !tukda_benign(t)).count();
    let all_single = tukde.iter().all(|t| t.chars().count() == 1);
    let has_word4 = tukde.iter().any(|t| tukda_word4(t));
    let bada_shabd = tukde.iter().any(|t| {
        t.chars().count() >= 4 && t.chars().all(|c| c.is_ascii_uppercase())
    });
    let strong_tukda = tukde.iter().any(|t| classify(t) == Some(true));
    if has_word4 && non_benign < 2 && !(bada_shabd && strong_tukda) {
        return None;
    }
    // Chhota joda tabhi rukega jab koi token-tukda hi na ho
    // (`12`+`34`); ek token-tukda ke saath ank/version tail
    // (`k7`+`73`, `v2`+`k7`) kata token hai, band rahega.
    if non_benign == 0 && joda_len < 6 && !all_single {
        return None;
    }
    if classify(&joda) == Some(true) {
        Some(joda)
    } else {
        None
    }
}

fn joda_piece_dalo(tukde: &[&str], pieces: &mut Vec<Piece>, budget: &mut usize) -> bool {
    if *budget == 0 {
        return false;
    }
    if let Some(joda) = joda_piece_bane(tukde) {
        pieces.push(Piece {
            chars: joda.chars().collect(),
            strong: true,
        });
        *budget -= 1;
    }
    *budget > 0
}

/// Fragment-jaisa benign tukda jo token ka hissa ho sakta
/// hai: ank-matra (`731`, `73`), akela akshar (`g`, `n`),
/// version (`css3`, `v10`). Separator-inside piece kata ho
/// (`zq-3`, `w8-n`, `p5-k`) ya akhiri tukda ank-matra ho
/// (`?a=731`) to yahi tukda chuna jana chahiye, warna aadha
/// match akhiri tukda khula chhod deta hai. Aam shabd filler
/// isme nahi hai — woh chhoda hi jayega.
fn fragment_tukda(t: &str) -> bool {
    t.chars().count() == 1
        || (!t.is_empty() && t.chars().all(|c| c.is_ascii_digit()))
        || version_tukda(t)
}

/// Samay aakaar ka joda date/time key ke thik baad ho to
/// benign hai (`?time=09-45-12`); bina us context ke wahi
/// aakaar kata token hai (`/12:34:56`), band rahega.
fn time_context_benign(stream: &[String], start: usize, tukde: &[&str]) -> bool {
    start > 0
        && date_time_shabd(&stream[start - 1])
        && time_tukde_pattern(tukde)
}

fn add_tukde_windows(tukde: &[String], pieces: &mut Vec<Piece>, budget: &mut usize) {
    if tukde.len() < 2 {
        return;
    }
    for start in 0..tukde.len() {
        let mut joda_len = 0usize;
        for end in start..tukde.len().min(start + 24) {
            joda_len += tukde[end].chars().count();
            if joda_len > 96 {
                break;
            }
            if end == start || joda_len < 4 {
                continue;
            }
            let frag_refs: Vec<&str> =
                tukde[start..=end].iter().map(|t| t.as_str()).collect();
            if time_context_benign(tukde, start, &frag_refs) {
                continue;
            }
            if !joda_piece_dalo(&frag_refs, pieces, budget) {
                return;
            }
        }
    }
}

/// Beech wala filler/key chhod kar token-tukdo ka chuninda jod
/// (fix14): `/q4/nagar/w8/z3`, `?a=q4&nagar=jaipur&b=w8&c=z3`,
/// path ke baad query ka pehla tukda (`/q4/w8?z3=x9` me `z3`
/// ke baad ka `x9` token ka hissa nahi hai). Chune hue tukde
/// token-jaise hote hain, ya fragment-jaisa benign tukda
/// (ank-matra/akela-akshar/version — separator-inside kata
/// hissa aur akhiri ank tail yahi hai); aam shabd filler
/// chuna nahi jata. Beech me chhode tukde seemit hain (ek
/// gap 24 tak, kul 40 tak, chune 12 tak, span 64 tak) aur
/// khoj node-budget se bandhi hai taaki crafted lamba URL
/// kaam na phula de — cap filler ginati par nahi, kul kaam
/// par hai, isliye lamba benign filler token jod nahi
/// rokta. Chuna joda bhi wahi benign kasauti
/// (`joda_piece_bane`) paar karta hai.
fn add_skip_subsequences(tukde: &[String], pieces: &mut Vec<Piece>, budget: &mut usize) {
    fn dfs(
        tukde: &[String],
        pos: usize,
        start: usize,
        chune: &mut Vec<usize>,
        gap: usize,
        kul_chhode: usize,
        joda_len: usize,
        pieces: &mut Vec<Piece>,
        budget: &mut usize,
        node_budget: &mut usize,
    ) {
        if *node_budget == 0 || *budget == 0 {
            return;
        }
        *node_budget -= 1;
        if chune.len() >= 2 && joda_len >= 4 {
            let refs: Vec<&str> = chune.iter().map(|&i| tukde[i].as_str()).collect();
            if !time_context_benign(tukde, chune[0], &refs)
                && !joda_piece_dalo(&refs, pieces, budget)
            {
                return;
            }
        }
        if pos >= tukde.len() || pos - start >= 64 || chune.len() >= 12 {
            return;
        }
        // Pehle chuno (lagatar kram pehle mile), phir chhodo.
        if !tukda_benign(&tukde[pos]) || fragment_tukda(&tukde[pos]) {
            let naya_len = joda_len + tukde[pos].chars().count();
            if naya_len <= 96 {
                chune.push(pos);
                dfs(
                    tukde,
                    pos + 1,
                    start,
                    chune,
                    0,
                    kul_chhode,
                    naya_len,
                    pieces,
                    budget,
                    node_budget,
                );
                chune.pop();
            }
        }
        if !chune.is_empty() && gap < 24 && kul_chhode < 40 {
            dfs(
                tukde,
                pos + 1,
                start,
                chune,
                gap + 1,
                kul_chhode + 1,
                joda_len,
                pieces,
                budget,
                node_budget,
            );
        }
    }
    let mut node_budget = 20000usize;
    // Pehle token-tukda start, phir fragment start (ank/
    // akela-akshar/version head ke baad filler aur token
    // ho to bhi joda bane) — node-budget pehle asal token
    // kram ko mile, crafted kadi me fragment start kaam na
    // phulayein.
    for pass in 0..2 {
        for start in 0..tukde.len() {
            let token_start = !tukda_benign(&tukde[start]);
            if (pass == 0) != token_start {
                continue;
            }
            if pass == 1 && !fragment_tukda(&tukde[start]) {
                continue;
            }
            let mut chune: Vec<usize> = Vec::new();
            dfs(
                tukde,
                start,
                start,
                &mut chune,
                0,
                0,
                0,
                pieces,
                budget,
                &mut node_budget,
            );
            if node_budget == 0 || *budget == 0 {
                return;
            }
        }
    }
}

fn add_piece(raw: &str, pieces: &mut Vec<Piece>) {
    add_piece_weak(raw, pieces, false);
}

/// `force_weak`: date/time key ke value jaisa hissa bare
/// nahi katega, sirf URL-context me — aakaar token-jaisa
/// ho tab bhi (`time=09-45-12` ka value).
fn add_piece_weak(raw: &str, pieces: &mut Vec<Piece>, force_weak: bool) {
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
                strong: strong && !force_weak,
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
                    strong: !force_weak,
                });
            }
        }
        // Tukde: `x-ab12cd-y`, `ab12cd.html`, `timerErrors` ke
        // andar ka token/aam tukda alag se bhi band ho.
        // Tareekh ke andar ka saal-tukda alag piece nahi hai:
        // `date=05/01/2027` ka `2027` bare tareekh log me
        // `/` context se kat jata tha, woh overblock hai.
        let v_tukde: Vec<&str> = canon_v.split(':').filter(|t| !t.is_empty()).collect();
        let v_me_tareekh = (2..=3).any(|len| {
            v_tukde
                .windows(len)
                .any(|w| date_tukde_pattern(w))
        });
        for tukda in v.split(|c: char| !c.is_alphanumeric()) {
            if v_me_tareekh
                && tukda.chars().all(|c| c.is_ascii_digit())
            {
                continue;
            }
            if tukda.chars().count() >= 4 && tukda != v {
                if let Some(strong) = classify(tukda) {
                    pieces.push(Piece {
                        chars: tukda.chars().collect(),
                        strong: strong && !force_weak,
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
                            strong: strong && !force_weak,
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

/// Canonical akshar roop (fix14 jad): fullwidth ASCII
/// (U+FF01–U+FF5E, `＆`/`％`/`＼`/`；`/`：`/`．`/`ｑ` samet),
/// small-form (U+FE50–U+FE6B, `﹠`/`﹪`/`﹨`/`﹔`/`﹕`/`﹟`
/// samet) aur ideographic space — sab apne ASCII roop me.
/// Ye niyam literal text par bhi lagta hai aur har decoded
/// akshar par bhi (neeche `escape_decoded_depth` ant me),
/// isliye encoded fullwidth/small-form introducer agli parat
/// me wahi introducer hai jo literal wala hai. Sirf literal
/// par canonical karna hi fix13 verifier wala leak tha.
fn canonical_char(c: char) -> char {
    match c {
        '\u{ff01}'..='\u{ff5e}' => char::from_u32(c as u32 - 0xff01 + 0x21).unwrap_or(c),
        '\u{3000}' => ' ',
        '\u{fe50}' | '\u{fe51}' => ',',
        '\u{fe52}' => '.',
        '\u{fe54}' => ';',
        '\u{fe55}' => ':',
        '\u{fe56}' => '?',
        '\u{fe57}' => '!',
        '\u{fe58}' => '\u{2014}',
        '\u{fe59}' => '(',
        '\u{fe5a}' => ')',
        '\u{fe5b}' => '{',
        '\u{fe5c}' => '}',
        '\u{fe5f}' => '#',
        '\u{fe60}' => '&',
        '\u{fe61}' => '*',
        '\u{fe62}' => '+',
        '\u{fe63}' => '-',
        '\u{fe64}' => '<',
        '\u{fe65}' => '>',
        '\u{fe66}' => '=',
        '\u{fe68}' => '\\',
        '\u{fe69}' => '$',
        '\u{fe6a}' => '%',
        '\u{fe6b}' => '@',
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
/// Ek decoded arth: (akshar, ant-sthan, poora-unit-ant hai kya).
/// `poora=false` sirf bina-semicolon naam ka prefix placeholder
/// hai: separator unit arth hai, par naam-body ke beech me
/// akshar-badal nahi hai. Ye farak jad hai (fix14 crafted naap):
/// prefix placeholder se naam aage badhne par `&qwzxplk&qwzxplk…`
/// kadi me har entity agli entity ke andar ghus kar parse
/// combinatorial phul jata tha (crafted test atka). Poori unit
/// ka placeholder (`&a&amp;b;`, `&a%FFb;`) naam ke beech akshar
/// hai, woh aage badhta hai — arth wahi, kaam seemit.
type Arth = (char, usize, bool);

/// Decoder cache (fix14 finisher): ek scrub call ke andar
/// (sthan, gehrai) ka decoded/body/digit/unit arth ek hi
/// baar banta hai. Bina cache ke double-percent fullwidth
/// (`%25EF%25BC%2586naam%25EF%25BC%259B`) par har `%` sthan
/// se poora parse dobara banta tha — 45 sekand naapa gaya
/// (crafted dheemapan = rok). Arth wahi hai, kaam seemit.
#[derive(Default)]
struct DecodeCache {
    escape: std::collections::HashMap<(usize, usize), std::rc::Rc<Vec<Arth>>>,
    body: std::collections::HashMap<(u8, usize, usize), std::rc::Rc<Vec<Arth>>>,
    digit: std::collections::HashMap<(usize, usize, u32), std::rc::Rc<Vec<(usize, u32, usize)>>>,
    unit: std::collections::HashMap<(usize, usize), std::rc::Rc<Vec<Arth>>>,
}

fn escape_decoded(text: &str, pos: usize, cache: &mut DecodeCache) -> std::rc::Rc<Vec<Arth>> {
    std::rc::Rc::new(escape_decoded_depth(text, pos, 0, cache))
}

/// Parat gehrai seema: isse gehri encoding ghoshit seema hai
/// (fix12 me 5 thi, fix13 me 8 — dohari/triple aaram se andar).
const MAX_PARAT: usize = 8;

/// Ajnabi entity/escape ka canonical placeholder: separator
/// hai, token akshar nahi. Fail-closed arth yahi hai.
const PLACEHOLDER: char = '\u{fffd}';

fn push_out(out: &mut Vec<Arth>, c: char, end: usize, poora: bool) {
    if let Some(maujood) = out.iter_mut().find(|a| a.0 == c && a.1 == end) {
        maujood.2 |= poora;
    } else {
        out.push((c, end, poora));
    }
}

/// Dedup set ke saath arth jodo; ek hi (akshar, ant) par poora
/// arth prefix arth ko hara deta hai. Naya arth aaya ho to
/// `true` (queue me daalne ke liye).
fn arth_jodo(
    out: &mut Vec<Arth>,
    seen: &mut std::collections::HashMap<(char, usize), bool>,
    c: char,
    end: usize,
    poora: bool,
) -> bool {
    match seen.get_mut(&(c, end)) {
        None => {
            seen.insert((c, end), poora);
            out.push((c, end, poora));
            true
        }
        Some(maujood) => {
            if poora && !*maujood {
                *maujood = true;
                if let Some(a) = out.iter_mut().find(|a| a.0 == c && a.1 == end) {
                    a.2 = true;
                }
            }
            false
        }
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
/// `&lt` aadi semicolon bina bhi apna decoded akshar rakhte
/// hain (introducer arth ke liye zaroori: `&amp;amp` jaisi
/// parat). Separator arth ke liye ye suchi bandish nahi hai:
/// fix14 se koi bhi bina-semicolon naam placeholder arth
/// rakhta hai (`named_entity_outs`), legacy ho ya ajnabi.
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

/// Body ka ek akshar "unit": plain akshar (fullwidth/small-form
/// roop canonical ho kar), ya encoded roop (`%76`, `&#118;`,
/// `\u0076`) jiska decoded akshar — woh bhi canonical
/// (`escape_decoded_depth` ant me har decoded akshar canonical
/// karta hai). Yahi unit entity/escape/percent teeno body
/// parse chalata hai, isliye body ke andar encoding har jagah
/// ek hi niyam se khulti hai.
fn unit_outs(text: &str, pos: usize, depth: usize, cache: &mut DecodeCache) -> Vec<Arth> {
    if pos >= text.len() {
        return Vec::new();
    }
    if let Some(hit) = cache.unit.get(&(pos, depth)) {
        return (**hit).clone();
    }
    let c = text[pos..].chars().next().unwrap();
    let folded = canonical_char(c);
    let out = if matches!(folded, '%' | '\\' | '&') {
        escape_decoded_depth(text, pos, depth + 1, cache)
    } else {
        vec![(folded, pos + c.len_utf8(), true)]
    };
    cache.unit.insert((pos, depth), std::rc::Rc::new(out.clone()));
    out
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
    cache: &mut DecodeCache,
) -> Vec<(usize, u32, usize)> {
    if let Some(hit) = cache.digit.get(&(pos, depth, base)) {
        return (**hit).clone();
    }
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
        for (c, end, _) in unit_outs(text, p, depth, cache) {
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
    cache
        .digit
        .insert((pos, depth, base), std::rc::Rc::new(states.clone()));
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
    cache: &mut DecodeCache,
) -> Vec<Arth> {
    let states = digit_states(text, pos, depth, base, cache);
    let max_digits = states.iter().map(|s| s.2).max().unwrap_or(0);
    let mut out: Vec<Arth> = Vec::new();
    for (end, value, digits) in states {
        if digits >= min_digits && (digits <= 12 || digits + 8 > max_digits) {
            push_out(&mut out, codepoint_char(value), end, true);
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
    cache: &mut DecodeCache,
) -> Vec<Arth> {
    let states = digit_states(text, pos, depth, if hex { 16 } else { 10 }, cache);
    let max_digits = states.iter().map(|s| s.2).max().unwrap_or(0);
    let mut out: Vec<Arth> = Vec::new();
    for (end, value, digits) in states {
        if digits > 12 && digits + 8 <= max_digits {
            continue;
        }
        let ch = codepoint_char(value);
        // Semicolon wala arth pehle: `&#55;` ka poora arth
        // bare prefix `&#55` se pehle aaye, warna aakhri token
        // akshar par `;` bacha reh jata hai (aadha kata).
        for (c, semi_end, _) in unit_outs(text, end, depth, cache) {
            if c == ';' {
                push_out(&mut out, ch, semi_end, true);
                push_out(&mut out, PLACEHOLDER, semi_end, true);
            }
        }
        push_out(&mut out, ch, end, true);
        push_out(&mut out, PLACEHOLDER, end, true);
    }
    out
}

/// Naam-body ka akshar chalega kya (fix14 jad): whitespace,
/// `&` (agli entity ki shuruaat) aur `;` (ant) chhod kar
/// koi bhi akshar — bindu, colon, slash, `+`, `=`, `@`, `#`,
/// `%`, ank, akshar sab. `&...;` roop me token saaf padha
/// jata hai, isliye body-akshar ki suchi banana hi leak ki
/// jad thi; niyam fail-closed hai, suchi nahi.
fn naam_akshar(c: char) -> bool {
    !c.is_whitespace() && c != '&' && c != ';'
}

/// Placeholder arth se naam aage badhega kya: sirf tab jab
/// woh poori unit ka ant ho (`Arth.2`, bina-semicolon prefix
/// nahi) aur uske thik baad naam-akshar ya `;` ho
/// (`&a&amp;b;`, `&a&#xfffd;b;`, `&a%FFb;` — encoded akshar
/// naam ke beech me hai). Aage `&`/whitespace/ant ho to naam
/// wahi rukta hai aur separator run agli unit alag se
/// sambhalta hai (`&a&b;` do unit hai). Prefix placeholder
/// se naam aage badhne par `&qwzxplk&qwzxplk…` kadi me har
/// entity agli ke andar ghus kar parse combinatorial phul
/// jata tha (crafted test atka, fix14 me naapa gaya) —
/// separator arth prefix par barkarar hai, naam-jump nahi.
fn placeholder_aage_chalega(text: &str, end: usize) -> bool {
    text[end..]
        .chars()
        .next()
        .is_some_and(|c| {
            let canon = canonical_char(c);
            naam_akshar(canon) || canon == ';'
        })
}

/// Named entity body ka baaki hissa: pehla akshar mil chuka
/// hai, ab naam ke akshar (plain/encoded unit, bindu/colon
/// samet koi bhi `naam_akshar`) aur ant me `;` unit, ya
/// beech me legacy naam ka arth. Fix14: bina-semicolon
/// ajnabi naam bhi separator unit hai — naam ke har prefix
/// par placeholder arth aata hai, isliye `&qwzxplk` agle
/// token akshar se juda ho to bhi matcher peeche-hat kar
/// sahi ant (naam ke thik baad) chun leta hai; lamba prefix
/// token akshar kha jaye to woh arth fail ho kar chhota
/// arth aazmaya jata hai. Naam kitna bhi lamba ho — cap
/// sirf kaam seemit rakhne ke liye bahut upar hai aur wahan
/// bhi aage ke naam-run ke har ant par placeholder arth
/// aata hai (fail-closed, leak nahi).
fn named_entity_outs(
    text: &str,
    start_pos: usize,
    first: char,
    depth: usize,
    out: &mut Vec<Arth>,
    cache: &mut DecodeCache,
) {
    // Haal: (sthan, chhota-naam ya lambai-sentinel, akshar-ginti).
    // Naam Rc hai: lambi naam-kadi par har haal String clone
    // nahi karta, sentinel ek hi saajha hai.
    let mut states: Vec<(usize, std::rc::Rc<str>, usize)> = vec![(
        start_pos,
        std::rc::Rc::from(first.to_ascii_lowercase().to_string().as_str()),
        1,
    )];
    // Ek hi (sthan, naam) par chhoti ginti wala haal bade ko
    // hara deta hai (cap der se aata hai, bhavishya wahi hai)
    // — encoded body ki shakhaein state na phulayein.
    let mut seen: std::collections::HashMap<(usize, std::rc::Rc<str>), usize> =
        Default::default();
    seen.insert((start_pos, states[0].1.clone()), 1);
    // Bina-semicolon placeholder arth ke ant-sthan: dedup yahin
    // hai taaki lambi naam-kadi par `push_out` ki linear khoj
    // O(n^2) na bane.
    let mut placeholder_ends: std::collections::HashSet<usize> = Default::default();
    let mut i = 0usize;
    while i < states.len() {
        let (p, naam, ginti) = states[i].clone();
        i += 1;
        // Bina-semicolon arth: yahan tak ka naam hi separator
        // unit hai, chahe naam suchi me ho ya na ho.
        if placeholder_ends.insert(p) {
            out.push((PLACEHOLDER, p, false));
        }
        if let Some(ch) = legacy_entity_char(&naam) {
            push_out(out, ch, p, true);
        }
        if ginti >= 8192 {
            // Aseemit lamba naam: aage ka plain naam-run (bindu/
            // colon samet, whitespace/`&` par ruk kar) har ant
            // par placeholder arth rakhta hai, aur `;` (ASCII/
            // fullwidth/small-form) aaye to uske baad bhi —
            // cap par fail-closed, aadha naam leak nahi. Khoj
            // seema 65536 byte hai (ghoshit seema, REPORT me).
            let khoj_end = (p + 65536).min(text.len());
            let khoj_end = (p..=khoj_end)
                .rev()
                .find(|&j| text.is_char_boundary(j))
                .unwrap_or(p);
            for (rel, c) in text[p..khoj_end].char_indices() {
                let canon = canonical_char(c);
                let end = p + rel + c.len_utf8();
                if canon == ';' {
                    if placeholder_ends.insert(end) {
                        out.push((PLACEHOLDER, end, true));
                    }
                    break;
                }
                if !naam_akshar(canon) {
                    break;
                }
                if placeholder_ends.insert(end) {
                    out.push((PLACEHOLDER, end, false));
                }
            }
            continue;
        }
        if states.len() > 20000 {
            continue;
        }
        // Agla naam-akshar: encoded unit arth, aur literal
        // `%`/`\` arth bhi (`&a%zz;` me `%` percent-escape
        // nahi banta, phir bhi naam ka hissa hai — warna
        // naam wahan ruk kar baaki hissa leak hota).
        let mut agle: Vec<Arth> = unit_outs(text, p, depth, cache);
        if p < text.len() {
            let lit_c = text[p..].chars().next().unwrap();
            let lit = canonical_char(lit_c);
            if matches!(lit, '%' | '\\') {
                agle.push((lit, p + lit_c.len_utf8(), true));
            }
        }
        for (c, end, poora) in agle {
            if c == ';' {
                if let Some(ch) = named_entity_char(&naam) {
                    push_out(out, ch, end, true);
                }
                // Koi bhi `&naam;` placeholder arth rakhta hai:
                // suchi-bahar naam bhi separator unit hai.
                push_out(out, PLACEHOLDER, end, true);
            } else if naam_akshar(c)
                && (c != PLACEHOLDER || (poora && placeholder_aage_chalega(text, end)))
            {
                let nayi: std::rc::Rc<str> = if &*naam == "\0lamba" {
                    naam.clone()
                } else if naam.len() >= 16 {
                    std::rc::Rc::from("\0lamba")
                } else {
                    let mut s = naam.to_string();
                    s.push(c.to_ascii_lowercase());
                    std::rc::Rc::from(s.as_str())
                };
                let key = (end, nayi.clone());
                if seen.get(&key).is_none_or(|&purani| ginti + 1 < purani) {
                    seen.insert(key, ginti + 1);
                    states.push((end, nayi, ginti + 1));
                }
            }
        }
    }
}

/// Entity body (`&` ke baad ka hissa, asal text me hi):
/// `#` se numeric, aur uske saath-saath koi bhi naam-body
/// (akshar, ank, bindu, colon — `naam_akshar` wala koi bhi
/// akshar) named arth me. Introducer encoded ho (fullwidth/
/// small-form samet, canonical ho kar) tab bhi body yahin se
/// padhi jati hai, isliye dohari parat par bhi wahi
/// any-entity niyam hai — synthetic copy aur uski lambai
/// cap hi jad thi, woh hat gayi. `&#abc;`/`&#xzz;` jaisa
/// galat numeric roop bhi naam-body arth se placeholder hai,
/// aur `&%zz;` me literal `%` naam ka pehla akshar hai.
fn parse_entity_body(text: &str, pos: usize, depth: usize, cache: &mut DecodeCache) -> Vec<Arth> {
    if let Some(hit) = cache.body.get(&(1, pos, depth)) {
        return (**hit).clone();
    }
    let mut out: Vec<Arth> = Vec::new();
    for (c, end, poora) in unit_outs(text, pos, depth, cache) {
        if c == '#' {
            for (ch, e, poora) in numeric_entity_outs(text, end, depth, false, cache) {
                push_out(&mut out, ch, e, poora);
            }
            for (xc, xend, _) in unit_outs(text, end, depth, cache) {
                if xc == 'x' || xc == 'X' {
                    for (ch, e, poora) in numeric_entity_outs(text, xend, depth, true, cache) {
                        push_out(&mut out, ch, e, poora);
                    }
                }
            }
        }
        if naam_akshar(c) && (c != PLACEHOLDER || (poora && placeholder_aage_chalega(text, end))) {
            named_entity_outs(text, end, c, depth, &mut out, cache);
        }
    }
    // Literal introducer-akshar naam ka pehla akshar: unit
    // arth me woh khud nahi aata (`%` percent-body kholta
    // hai, `\` escape-body; `#` unit arth me aata hai aur
    // upar naam-body ban chuka hai), isliye `&%zz;`/`&\zz;`
    // ke liye literal arth alag se hai.
    if pos < text.len() {
        let lit_c = text[pos..].chars().next().unwrap();
        let lit = canonical_char(lit_c);
        if matches!(lit, '%' | '\\') {
            named_entity_outs(text, pos + lit_c.len_utf8(), lit, depth, &mut out, cache);
        }
    }
    cache.body.insert((1, pos, depth), std::rc::Rc::new(out.clone()));
    out
}

/// Backslash escape body (`\` ke baad ka hissa, asal text
/// me): `\uXXXX`/`\U...` (zero-kadi prefix arth samet),
/// `\u{...}` (brace me zero kitne bhi), `\xXX`, octal
/// (saare prefix arth: `\723` ka `\72` bhi), simple `\/`.
/// Body akshar encoded unit bhi ho sakta hai (`\%75003a`).
fn parse_escape_body(text: &str, pos: usize, depth: usize, cache: &mut DecodeCache) -> Vec<Arth> {
    if let Some(hit) = cache.body.get(&(2, pos, depth)) {
        return (**hit).clone();
    }
    let mut out: Vec<Arth> = Vec::new();
    for (c, end, _) in unit_outs(text, pos, depth, cache) {
        match c {
            'u' | 'U' => {
                // Brace roop: `\u{0000004D}` zero kitne bhi.
                for (bc, bend, _) in unit_outs(text, end, depth, cache) {
                    if bc == '{' {
                        for (hend, value, _digits) in digit_states(text, bend, depth, 16, cache) {
                            for (rc, rend, _) in unit_outs(text, hend, depth, cache) {
                                if rc == '}' {
                                    push_out(&mut out, codepoint_char(value), rend, true);
                                    push_out(&mut out, PLACEHOLDER, rend, true);
                                }
                            }
                        }
                    }
                }
                // Chaar-ank aur usse lambi zero-kadi prefix arth.
                for (ch, e, poora) in digit_run_outs(text, end, depth, 16, 4, cache) {
                    push_out(&mut out, ch, e, poora);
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
                                    push_out(&mut out, codepoint_char(cp), end + 10, true);
                                }
                            }
                        }
                    }
                }
            }
            'x' | 'X' => {
                for (ch, e, poora) in digit_run_outs(text, end, depth, 16, 2, cache) {
                    push_out(&mut out, ch, e, poora);
                }
            }
            '0'..='7' => {
                // Octal: saare prefix arth (`\7`, `\72`, `\723`)
                // — JS legacy niyam (`\72`+`3`) aur 3-ank arth
                // dono, matcher sahi wala chunta hai.
                for (ch, e, poora) in digit_run_outs(text, pos, depth, 8, 1, cache) {
                    push_out(&mut out, ch, e, poora);
                }
                // Literal ank arth: `\1` me ank khud agla token
                // akshar ho sakta hai (backslash separator hai).
                if text[pos..].starts_with(c) {
                    push_out(&mut out, c, pos + 1, true);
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
                push_out(&mut out, decoded, end, true);
            }
        }
    }
    cache.body.insert((2, pos, depth), std::rc::Rc::new(out.clone()));
    out
}

/// Percent body (`%` ke baad ka hissa, asal text me):
/// `%XX` byte (UTF-8 kram samet), purana `%uXXXX`. Hex ank
/// encoded unit bhi ho sakte hain (`%%33%41` = `%3A`).
fn parse_percent_body(text: &str, pos: usize, depth: usize, cache: &mut DecodeCache) -> Vec<Arth> {
    if let Some(hit) = cache.body.get(&(3, pos, depth)) {
        return (**hit).clone();
    }
    let mut out: Vec<Arth> = Vec::new();
    for (c, end, _) in unit_outs(text, pos, depth, cache) {
        if c == 'u' || c == 'U' {
            for (ch, e, poora) in digit_run_outs(text, end, depth, 16, 4, cache) {
                push_out(&mut out, ch, e, poora);
            }
        }
    }
    for (end, value, digits) in digit_states(text, pos, depth, 16, cache) {
        if digits != 2 {
            continue;
        }
        let byte = value as u8;
        if byte < 0x80 {
            push_out(&mut out, byte as char, end, true);
        } else {
            // Multi-byte UTF-8: aage ke percent byte jod kar
            // akshar; na bane to placeholder (har byte alag
            // separator unit hai, run poora kram kaatega).
            push_out(&mut out, PLACEHOLDER, end, true);
            let mut bytes: Vec<u8> = vec![byte];
            let mut p = end;
            while bytes.len() < 4 {
                // Agla percent byte: literal `%` (fullwidth/
                // small-form samet) ya encoded `%` arth ke
                // peeche. Literal wala raasta zaroori hai —
                // unit arth me `%` khud nahi aata, isliye
                // `%EF%BC%86` (fullwidth `＆`) ka UTF-8 akshar
                // banta hi nahi tha aur agli parat leak thi
                // (fix14 me naapa gaya).
                let mut agla: Option<(u8, usize)> = None;
                let mut byte_sthan: Vec<usize> = Vec::new();
                if p < text.len() {
                    let lit_c = text[p..].chars().next().unwrap();
                    if canonical_char(lit_c) == '%' {
                        byte_sthan.push(p + lit_c.len_utf8());
                    }
                }
                for (c, cend, _) in unit_outs(text, p, depth, cache) {
                    if c == '%' {
                        byte_sthan.push(cend);
                    }
                }
                for sthan in byte_sthan {
                    for (hend, hvalue, hdigits) in digit_states(text, sthan, depth, 16, cache) {
                        if hdigits == 2 {
                            agla = Some((hvalue as u8, hend));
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
                                    push_out(&mut out, ch, p, true);
                                }
                            }
                        }
                    }
                    None => break,
                }
            }
        }
    }
    cache.body.insert((3, pos, depth), std::rc::Rc::new(out.clone()));
    out
}

fn escape_decoded_depth(text: &str, pos: usize, depth: usize, cache: &mut DecodeCache) -> Vec<Arth> {
    if let Some(hit) = cache.escape.get(&(pos, depth)) {
        return (**hit).clone();
    }
    let mut out: Vec<Arth> = Vec::new();
    if pos >= text.len() || depth > MAX_PARAT {
        return out;
    }
    let c = text[pos..].chars().next().unwrap();
    let body_pos = pos + c.len_utf8();
    // Literal introducer canonical roop me: `＆`/`﹠` bhi `&`
    // hai, `％`/`﹪` bhi `%`, `＼`/`﹨` bhi `\`.
    let body_outs = match canonical_char(c) {
        '%' => parse_percent_body(text, body_pos, depth, cache),
        '\\' => parse_escape_body(text, body_pos, depth, cache),
        '&' => parse_entity_body(text, body_pos, depth, cache),
        _ => return out,
    };
    // Dedup set se hai, `push_out` ki linear khoj se nahi:
    // lamba bina-semicolon naam hazaro placeholder arth deta
    // hai, linear dedup wahan O(n^2) ban jata tha (fix14
    // crafted naap me mila).
    let mut seen: std::collections::HashMap<(char, usize), bool> = Default::default();
    for (ch, e, poora) in body_outs {
        arth_jodo(&mut out, &mut seen, ch, e, poora);
    }
    // Dohari/triple parat: decoded akshar khud introducer
    // (`&`, `\`, `%`) ho to uske baad ka hissa asal text me
    // hi ek aur escape/entity/percent body hai — wahi parser
    // dobara, koi synthetic copy ya lambai cap nahi. Isliye
    // `&amp;verbar;`, `\\u003a`, `%26%2358%3B`, `&#92;u003a`,
    // `&percnt;3A` sab ek hi niyam se khulte hain, aur har
    // parat par any-entity niyam lagta hai. Fix14 jad:
    // decoded akshar canonical ho kar introducer banta hai —
    // `&#xff06;naam;` ka decoded `＆`, `&#xfe60;naam;` ka
    // `﹠`, `&#xff05;3A` ka `％` bhi agli parat kholta hai.
    // Sirf literal text canonical karna hi leak tha.
    let mut queue: Vec<(char, usize, usize)> =
        out.iter().map(|&(ch, e, _)| (ch, e, depth)).collect();
    let mut qi = 0usize;
    while qi < queue.len() {
        let (ch, end, d) = queue[qi];
        qi += 1;
        if d >= MAX_PARAT {
            continue;
        }
        let naye = match canonical_char(ch) {
            '&' => parse_entity_body(text, end, d + 1, cache),
            '\\' => parse_escape_body(text, end, d + 1, cache),
            '%' => parse_percent_body(text, end, d + 1, cache),
            _ => continue,
        };
        for (nch, nend, poora) in naye {
            if arth_jodo(&mut out, &mut seen, nch, nend, poora) {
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
            for (ch, e, poora) in escape_decoded_depth(&khula, 0, depth + 1, &mut DecodeCache::default()) {
                if e >= 1 && e <= ant_map.len() {
                    arth_jodo(&mut out, &mut seen, ch, ant_map[e - 1], poora);
                }
            }
        }
    }
    // Har decoded akshar canonical (fix14): `&#xff58;` ka
    // `ｘ` token akshar `x` se milta hai, `&#xff1b;` ka `；`
    // semicolon hai, `&#xfe55;` ka `﹕` colon hai — parat
    // koi bhi ho, arth ek hi hai.
    for (ch, _, _) in out.iter_mut() {
        *ch = canonical_char(*ch);
    }
    // Lambe ant-sthan pehle: ek hi akshar ke do arth hon
    // (`&#55;` poora vs `&#55` prefix, `&amp;` vs `&amp`) to
    // poora arth pehle aazmaya jaye, warna aakhri akshar par
    // `;` jaisa tukda bacha reh jata hai. Chhota arth
    // peeche-hatne ke liye barkarar hai.
    out.sort_by(|a, b| {
        b.1.cmp(&a.1)
            .then_with(|| a.0.cmp(&b.0))
            .then_with(|| b.2.cmp(&a.2))
    });
    out.dedup_by(|a, b| a.0 == b.0 && a.1 == b.1);
    cache
        .escape
        .insert((pos, depth), std::rc::Rc::new(out.clone()));
    out
}

/// Matcher cache (fix14): ek scrub call ke andar har sthan ka
/// decoded arth aur separator-unit ant ek hi baar banta hai.
/// Bina-semicolon naam separator unit banne ke baad `&a&a&a…`
/// jaisi benign kadi me har sthan se poora run dobara parse
/// hota tha (crafted dheemapan naapa gaya) — arth wahi hai,
/// kaam sthan ke anupaat me hai. Cache sirf is scrub call ka
/// hai, text ke saath khatm ho jata hai.
struct MatcherCache {
    decode: DecodeCache,
    escape: Vec<Option<std::rc::Rc<Vec<Arth>>>>,
    unit: Vec<Option<std::rc::Rc<Vec<usize>>>>,
    visited: Vec<u32>,
    visit_gen: u32,
    /// (piece pehchan, akshar kram, sthan) -> match ant.
    /// Match shudh function hai, isliye ek scrub call me
    /// dobara aane wala haal dobara nahi banta.
    match_memo: std::collections::HashMap<(usize, usize, usize), Option<usize>>,
}

impl MatcherCache {
    fn new(text_len: usize) -> Self {
        Self {
            decode: DecodeCache::default(),
            escape: vec![None; text_len + 1],
            unit: vec![None; text_len + 1],
            visited: vec![0; text_len + 1],
            visit_gen: 0,
            match_memo: Default::default(),
        }
    }

    fn escape_outs(
        &mut self,
        text: &str,
        pos: usize,
    ) -> std::rc::Rc<Vec<Arth>> {
        if let Some(outs) = &self.escape[pos] {
            return outs.clone();
        }
        let outs = escape_decoded(text, pos, &mut self.decode);
        self.escape[pos] = Some(outs.clone());
        outs
    }

    /// Ek separator unit ke ant-sthan: koi bhi ek
    /// non-alphanumeric akshar seedha, ya koi bhi encoded
    /// unit (`%3A`, `\u003a`, `&#58;`, `&verbar;`,
    /// `&amp;verbar;`, bina-semicolon `&qwzxplk`) — encoded
    /// unit token aksharo ke beech separator hi hai, chahe
    /// decoded akshar alphanumeric hi kyon na ho (obfuscation
    /// hai, fail-closed). Agar woh asal me agla token akshar
    /// hai to matcher peeche-hat kar use akshar arth me bhi
    /// aazmata hai. Suchi nahi hai — alphanumeric nahi hai
    /// to separator hai, aur any-entity niyam decoder ke
    /// andar hai, isliye dohari parat par bhi wahi niyam
    /// hai. Ye sirf strong piece ke andar lagta hai, aam log
    /// (`fish &amp; chips`) nahi katta.
    fn unit_ends(&mut self, text: &str, pos: usize) -> std::rc::Rc<Vec<usize>> {
        if let Some(ends) = &self.unit[pos] {
            return ends.clone();
        }
        let mut ends: Vec<usize> = Vec::new();
        if pos < text.len() {
            if let Some(c) = text[pos..].chars().next() {
                if !c.is_alphanumeric() {
                    ends.push(pos + c.len_utf8());
                }
            }
            // Ant sort+dedup se: lamba bina-semicolon naam
            // hazaro placeholder ant deta hai, har ant par
            // linear `contains` O(n^2) ban jata tha (fix14
            // crafted naap: 9000-naam par sekand).
            for &(_decoded, end, _) in self.escape_outs(text, pos).iter() {
                ends.push(end);
            }
            ends.sort_unstable();
            ends.dedup();
        }
        let ends = std::rc::Rc::new(ends);
        self.unit[pos] = Some(ends.clone());
        ends
    }

    /// Lagatar separator run ke saare sambhav ant-sthan (kam
    /// se kam ek unit), bade se chhote kram me (matcher lamba
    /// run pehle aazmata hai). Har unit aage badhta hai aur
    /// sthan dobara nahi aata; ant damga-tarama se bade kram
    /// me milte hain, sort nahi hota — lambi crafted kadi par
    /// har sthan se sort karna hi dheemapan tha. Unit ant
    /// cache se aate hain.
    fn run_ends(&mut self, text: &str, pos: usize) -> Vec<usize> {
        self.visit_gen += 1;
        if self.visit_gen == u32::MAX {
            self.visited.iter_mut().for_each(|v| *v = 0);
            self.visit_gen = 1;
        }
        let gen = self.visit_gen;
        let mut stack: Vec<usize> = self.unit_ends(text, pos).as_ref().clone();
        let mut max_end = pos;
        while let Some(p) = stack.pop() {
            if self.visited[p] == gen {
                continue;
            }
            self.visited[p] = gen;
            max_end = max_end.max(p);
            for &e in self.unit_ends(text, p).iter() {
                if self.visited[e] != gen {
                    stack.push(e);
                }
            }
        }
        (pos + 1..=max_end)
            .rev()
            .filter(|&p| self.visited[p] == gen)
            .collect()
    }
}

/// Agla piece-akshar is sthan par mil sakta hai kya (sasta
/// filter): seedha canonical akshar, ya introducer
/// (`%`/`\`/`&`, fullwidth/small-form samet) jiske peeche
/// encoded roop ho sakta hai, ya space ke liye `+`. Na mile
/// to recursion bekaar hai — lambi separator kadi par har
/// run-ant par poora matcher chalana hi dheemapan tha.
fn agla_akshar_sambhav(text: &str, pos: usize, want: char) -> bool {
    if pos >= text.len() {
        return false;
    }
    let c = text[pos..].chars().next().unwrap();
    let canon = canonical_char(c);
    char_eq_ci(canon, canonical_char(want))
        || matches!(canon, '%' | '\\' | '&')
        || (want == ' ' && c == '+')
}

/// Ek akshar text me kitne roop se aa sakta hai: seedha (case
/// badla, fullwidth/small-form bhi), query `+` (space ke
/// liye), aur har encoding roop case-insensitive. Har roop
/// ka ant-sthan wapas; matcher peeche-hat kar sab aazmata hai.
fn match_char_ends(
    text: &str,
    pos: usize,
    want: char,
    cache: &mut MatcherCache,
) -> Vec<usize> {
    // Piece akshar bhi canonical: URL me fullwidth akshar ho
    // aur log me ASCII (ya ulta) to wahi akshar hai.
    let want = canonical_char(want);
    let b = text.as_bytes();
    let mut ends: Vec<usize> = Vec::new();
    if pos >= b.len() {
        return ends;
    }
    if let Some(c) = text[pos..].chars().next() {
        if char_eq_ci(canonical_char(c), want) {
            ends.push(pos + c.len_utf8());
        }
    }
    if want == ' ' && b[pos] == b'+' {
        ends.push(pos + 1);
    }
    for &(decoded, end, _) in cache.escape_outs(text, pos).iter() {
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

fn match_piece_at(
    text: &str,
    pos: usize,
    piece_id: usize,
    chars: &[char],
    strong: bool,
    cache: &mut MatcherCache,
) -> Option<usize> {
    // Memo: separator/encoding shakhaein ek hi (sthan, akshar)
    // jodi dobara na aazmayein — crafted lambi string par
    // exponential khoj band hai.
    let mut failed: std::collections::HashSet<(usize, usize)> = Default::default();
    match_piece_rec(text, pos, piece_id, chars, 0, strong, &mut failed, cache)
}

fn match_piece_rec(
    text: &str,
    pos: usize,
    piece_id: usize,
    chars: &[char],
    idx: usize,
    strong: bool,
    failed: &mut std::collections::HashSet<(usize, usize)>,
    cache: &mut MatcherCache,
) -> Option<usize> {
    if idx >= chars.len() {
        return None;
    }
    if let Some(memo) = cache.match_memo.get(&(piece_id, idx, pos)) {
        return *memo;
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
        let run_ends = cache.run_ends(text, pos);
        if idx + 1 == chars.len() {
            // Antim separator: poora run kaato, na ho to joda roop.
            result = Some(run_ends.first().copied().unwrap_or(pos));
        } else {
            // Lamba run pehle: chhota run encoded separator ke
            // beech me ruk kar uske hex ank ko token akshar
            // samajh sakta hai (`%7C` ke baad token akshar `7`
            // ho to aadha match, baaki `C7` leak). Lamba run
            // fail ho to chhote par peeche hatna barkarar hai.
            for end in run_ends.iter() {
                if chars[idx + 1].is_alphanumeric()
                    && !agla_akshar_sambhav(text, *end, chars[idx + 1])
                {
                    continue;
                }
                if let Some(done) =
                    match_piece_rec(text, *end, piece_id, chars, idx + 1, strong, failed, cache)
                {
                    result = Some(done);
                    break;
                }
            }
            if result.is_none() {
                result = match_piece_rec(text, pos, piece_id, chars, idx + 1, strong, failed, cache);
            }
        }
    }
    if result.is_none() {
        for end in match_char_ends(text, pos, chars[idx], cache) {
            if idx + 1 == chars.len() {
                result = Some(end);
                break;
            }
            if let Some(done) =
                match_piece_rec(text, end, piece_id, chars, idx + 1, strong, failed, cache)
            {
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
                for sep_end in cache.run_ends(text, end) {
                    if !agla_akshar_sambhav(text, sep_end, chars[idx + 1]) {
                        continue;
                    }
                    if let Some(done) =
                        match_piece_rec(text, sep_end, piece_id, chars, idx + 1, strong, failed, cache)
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
    cache.match_memo.insert((piece_id, idx, pos), result);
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
    // Aas-paas ke akshar canonical roop me (fix14/15): `／delhi`,
    // `delhi．example`, `﹟home` wahi URL-context hai jo ASCII
    // roop hai; `city：delhi`/`delhi；jaipur`/`user＠delhi`
    // ab bhi aam log format hai, context nahi. Sakht niyam
    // merged crate (fix13 Team2) wale hi hain — canonical sirf
    // akshar-pehchan badalta hai, niyam dheela nahi karta:
    // akela `&`/`;`/`:`/`@`/`=` ab bhi context nahi hai.
    let prev_raw = if start > 0 {
        text[..start].chars().next_back()
    } else {
        None
    };
    let prev = prev_raw.map(canonical_char);
    let next_raw = text[end..].chars().next();
    let next = next_raw.map(canonical_char);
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
    let before_canon = |targets: &[char]| {
        before_token
            .chars()
            .any(|c| targets.contains(&canonical_char(c)))
    };
    let after_canon = |targets: &[char]| {
        after_token
            .chars()
            .any(|c| targets.contains(&canonical_char(c)))
    };

    if matches!(prev, Some('/' | '?' | '#')) {
        return true;
    }
    // Query/fragment/path ke andar ka `&`/`;`: pehle asal URL
    // nishan (`?a=1&search`, `#a&search`, `/p;search`) ho tabhi.
    // Merge union: token-shuru ka `&` query-tukda hai
    // (`&delhi=jaipur` band), par shabd ke baad ka `&`
    // aam jod hai (`nagar&jaipur` benign).
    if prev == Some('&')
        && before_token.chars().count() == 1
    {
        return true;
    }
    if matches!(prev, Some('&' | ';')) && before_canon(&['?', '#', '/']) {
        return true;
    }
    if prev == Some('.') {
        let prev_start = start - prev_raw.unwrap().len_utf8();
        if prev_start > 0
            && text[..prev_start]
                .chars()
                .next_back()
                .is_some_and(|c| canonical_char(c).is_ascii_alphanumeric())
        {
            return true;
        }
    }
    // Userinfo colon: `user:hindi@example.com` — baad me `@`
    // aaye tabhi; `nagar:jaipur` me nahi. Query/path ke andar ka
    // `=`/`:` bhi context hai (`?x=jaipur`, `/nagar:jaipur`),
    // bare pair me nahi.
    if prev == Some(':') && after_canon(&['@']) {
        return true;
    }
    if matches!(prev, Some('=' | ':')) && before_canon(&['?', '#', '/']) {
        return true;
    }
    // Host `@` ke baad: `user@delhi.example`, `user@delhi/p`,
    // `user@delhi:8123` — bare `user@jaipur` nahi.
    if prev == Some('@') {
        if next == Some('/') {
            return true;
        }
        if next == Some(':') {
            let rest_start = end + next_raw.unwrap().len_utf8();
            let rest = &text[rest_start..token_end];
            let digits: usize = rest
                .chars()
                .take_while(|c| canonical_char(*c).is_ascii_digit())
                .map(|c| c.len_utf8())
                .sum();
            if digits > 0
                && (rest_start + digits == token_end
                    || text[rest_start + digits..]
                        .chars()
                        .next()
                        .is_some_and(|c| canonical_char(c) == '/'))
            {
                return true;
            }
        }
    }
    if matches!(next, Some('/' | '?' | '#')) {
        return true;
    }
    if next == Some('.') {
        let after = end + next_raw.unwrap().len_utf8();
        if text[after..]
            .chars()
            .next()
            .is_some_and(|c| canonical_char(c).is_ascii_alphanumeric())
        {
            return true;
        }
    }
    if next == Some(':') {
        let after = end + next_raw.unwrap().len_utf8();
        if text[after..]
            .chars()
            .next()
            .is_some_and(|c| canonical_char(c) == '/')
        {
            return true;
        }
    }
    // Userinfo naam `@` se pehle: `hindi@example.com`,
    // `hindi@host/p` — bare `meet@jaipur` roop me pehla shabd
    // nahi katega kyunki baad me dot/slash nahi hai.
    if next == Some('@') {
        let after = end + next_raw.unwrap().len_utf8();
        if text[after..token_end]
            .chars()
            .any(|c| matches!(canonical_char(c), '.' | '/'))
        {
            return true;
        }
    }
    false
}

/// Ek escape/entity unit ka ant-sthan, agar is sthan par
/// unit shuru hoti hai: dohari entity (`&amp;#58;`,
/// `%26verbar%3B`), named/legacy entity, numeric entity
/// (`&#58;`, bina-semicolon `&#58` bhi), percent/backslash
/// escape. Structural tod (`#`, `?`, `&`, `;`, `=`, `/`)
/// unit ke andar ke akshar par nahi hoga — `&amp;#58w8n`
/// ka `#` fragment nahi hai aur `;` pair-seema nahi hai,
/// wahi tod dohari-entity leak ki jad thi. Saada `&` jo
/// entity nahi hai (`&b=w8n`) unit nahi hai, woh structural
/// separator hi hai.
fn escape_unit_end(text: &str, pos: usize, cache: &mut DecodeCache) -> Option<usize> {
    let b = text.as_bytes();
    if pos >= b.len() || !matches!(b[pos], b'%' | b'\\' | b'&') {
        return None;
    }
    let dohari = escape_decoded(text, pos, cache)
        .iter()
        .copied()
        .filter(|(c, end, _)| *c == '&' && *end > pos)
        .filter_map(|(_, end, _)| dohari_entity_char(text, end, 0))
        .max_by_key(|(_, end)| *end);
    if let Some((_, end)) = dohari {
        return Some(end);
    }
    if b[pos] == b'&' {
        if let Some(end) = naam_semi_end(text, pos + 1) {
            return Some(end);
        }
        if let Some(end) = legacy_entity_end(text, pos) {
            return Some(end);
        }
        if !(pos + 1 < b.len() && b[pos + 1] == b'#') {
            return None;
        }
    }
    if let Some((_, end)) = canonical_escape_special(text, pos) {
        return Some(end);
    }
    let arth = escape_decoded(text, pos, cache);
    arth.iter()
        .copied()
        .filter(|(c, end, _)| *end > pos && *c != PLACEHOLDER)
        .map(|(_, end, _)| end)
        .max()
        .or_else(|| {
            arth.iter()
                .copied()
                .filter(|(_, end, _)| *end > pos)
                .map(|(_, end, _)| end)
                .max()
        })
}

/// Structural tod ke sthan: delimiter jo escape/entity unit
/// ke andar hai woh tod nahi hai.
fn structural_delim_sthan(text: &str, delims: &[char]) -> Vec<usize> {
    let mut cache = DecodeCache::default();
    let mut sthan = Vec::new();
    let mut i = 0usize;
    while i < text.len() {
        if let Some(end) = escape_unit_end(text, i, &mut cache) {
            if end > i {
                i = end;
                continue;
            }
        }
        let c = text[i..].chars().next().unwrap();
        if delims.contains(&c) {
            sthan.push(i);
        }
        i += c.len_utf8();
    }
    sthan
}

fn split_once_structural<'a>(text: &'a str, delim: char) -> Option<(&'a str, &'a str)> {
    let sthan = structural_delim_sthan(text, &[delim]);
    sthan
        .first()
        .map(|&i| (&text[..i], &text[i + delim.len_utf8()..]))
}

fn rsplit_once_structural<'a>(text: &'a str, delim: char) -> Option<(&'a str, &'a str)> {
    let sthan = structural_delim_sthan(text, &[delim]);
    sthan
        .last()
        .map(|&i| (&text[..i], &text[i + delim.len_utf8()..]))
}

fn structural_split<'a>(text: &'a str, delims: &[char]) -> Vec<&'a str> {
    let sthan = structural_delim_sthan(text, delims);
    let mut out = Vec::with_capacity(sthan.len() + 1);
    let mut start = 0usize;
    for i in sthan {
        out.push(&text[start..i]);
        start = i + text[i..].chars().next().unwrap().len_utf8();
    }
    out.push(&text[start..]);
    out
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
    let (before_frag, fragment) = match split_once_structural(final_url, '#') {
        Some((a, f)) => (a, Some(f)),
        None => (final_url, None),
    };
    let (before_query, query) = match split_once_structural(before_frag, '?') {
        Some((a, q)) => (a, Some(q)),
        None => (before_frag, None),
    };
    let (scheme, after_scheme) = match before_query.split_once("://") {
        Some((sch, rest)) => (Some(sch), rest),
        None => (None, before_query),
    };
    let (authority, path) = match structural_delim_sthan(after_scheme, &['/']).first() {
        Some(&i) => (&after_scheme[..i], Some(&after_scheme[i..])),
        None => (after_scheme, None),
    };
    let (userinfo, hostport) = match rsplit_once_structural(authority, '@') {
        Some((u, h)) => (Some(u), h),
        None => (None, authority),
    };
    let host = if let Some(rest) = hostport.strip_prefix('[') {
        rest.split(']').next().unwrap_or(rest)
    } else {
        structural_split(hostport, &[':'])
            .into_iter()
            .next()
            .unwrap_or(hostport)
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
        for pair in structural_split(q, &['&', ';']) {
            add_piece(pair, &mut pieces);
            if let Some((k, v)) = split_once_structural(pair, '=') {
                add_piece(k, &mut pieces);
                if tukde_of(k).iter().any(|t| date_time_shabd(t)) {
                    add_piece_weak(v, &mut pieces, true);
                } else {
                    add_piece(v, &mut pieces);
                }
            } else {
                add_piece(pair, &mut pieces);
            }
        }
    }
    if let Some(f) = fragment {
        add_piece(f, &mut pieces);
        // Date/time pair ka value fragment me bhi bare nahi
        // katega.
        let mut weak_parts: Vec<&str> = Vec::new();
        for pair in structural_split(f, &['&', ';']) {
            if let Some((k, v)) = split_once_structural(pair, '=') {
                if tukde_of(k).iter().any(|t| date_time_shabd(t)) {
                    weak_parts.push(v);
                }
            }
        }
        for part in structural_split(f, &['&', '=', '/', '?', ';', ',']) {
            if weak_parts.contains(&part) {
                add_piece_weak(part, &mut pieces, true);
            } else {
                add_piece(part, &mut pieces);
            }
        }
    }
    if let Some(p) = path {
        if p != "/" {
            add_piece(p, &mut pieces);
            add_piece(p.trim_start_matches('/'), &mut pieces);
            let mut prev_date_time = false;
            for seg in structural_split(p, &['/']) {
                if prev_date_time {
                    add_piece_weak(seg, &mut pieces, true);
                } else {
                    add_piece(seg, &mut pieces);
                }
                prev_date_time = tukde_of(seg).iter().any(|t| date_time_shabd(t));
            }
        }
    }
    if let Some(u) = userinfo {
        add_piece(u, &mut pieces);
        for part in structural_split(u, &[':']) {
            add_piece(part, &mut pieces);
        }
    }
    // Naam wala host: poora naam + har label. IP origin me jaata
    // hai, scrub nahi (benign href log me origin barkarar).
    let host_is_ip = host.parse::<std::net::IpAddr>().is_ok();
    if !host_is_ip && !host.is_empty() {
        add_piece(host, &mut pieces);
        add_piece(hostport, &mut pieces);
        for label in structural_split(host, &['.']) {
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
    // Fix14 canonical stream: poora URL kram + sirf pair-value
    // kram + sirf pair-key kram (query/fragment/matrix), phir
    // poore kram par filler/key chhod kar chuninda jod. Pair
    // ke key beech me hon, benign pair beech me ho, ya token
    // path se query/fragment me jaaye — teeno me joda piece
    // banta hai; benign joda wahi kasauti par rukta hai.
    let mut budget = 2048usize;
    let poora: Vec<String> = groups.iter().flat_map(|g| tukde_of(g)).collect();
    add_tukde_windows(&poora, &mut pieces, &mut budget);
    let mut value_tukde: Vec<String> = Vec::new();
    let mut key_tukde: Vec<String> = Vec::new();
    let mut pair_srot: Vec<&str> = Vec::new();
    if let Some(q) = query {
        pair_srot.push(q);
    }
    if let Some(f) = fragment {
        pair_srot.push(f);
    }
    for srot in &pair_srot {
        for pair in structural_split(srot, &['&', ';']) {
            if let Some((k, v)) = split_once_structural(pair, '=') {
                key_tukde.extend(tukde_of(k));
                // Date/time key ka nishan value stream me bhi
                // rahe taaki samay-aakaar joda wahan bhi
                // benign pehchana jaye.
                if let Some(nishan) =
                    tukde_of(k).into_iter().find(|t| date_time_shabd(t))
                {
                    value_tukde.push(nishan);
                }
                value_tukde.extend(tukde_of(v));
            }
        }
    }
    if let Some(p) = path {
        for seg in structural_split(p, &['/']) {
            for matrix in structural_split(seg, &[';']).into_iter().skip(1) {
                if let Some((k, v)) = split_once_structural(matrix, '=') {
                    key_tukde.extend(tukde_of(k));
                    if let Some(nishan) =
                        tukde_of(k).into_iter().find(|t| date_time_shabd(t))
                    {
                        value_tukde.push(nishan);
                    }
                    value_tukde.extend(tukde_of(v));
                }
            }
        }
    }
    add_tukde_windows(&value_tukde, &mut pieces, &mut budget);
    add_tukde_windows(&key_tukde, &mut pieces, &mut budget);
    // Value/key stream pehle: poora stream me key tukde
    // (`k1`..`k7`) chuninda jod ki shakhaein phula kar
    // budget kha jate the aur asal value-joda banta hi
    // nahi tha (lamba benign filler wala leak). Poora
    // stream uske baad bhi hai — path/fragment/host kram
    // wahi sambhalta hai.
    add_skip_subsequences(&value_tukde, &mut pieces, &mut budget);
    add_skip_subsequences(&key_tukde, &mut pieces, &mut budget);
    add_skip_subsequences(&poora, &mut pieces, &mut budget);
    if pieces.is_empty() {
        return text.to_string();
    }
    // Ek hi roop do baar ho to strong wala jeete; phir
    // alphanumeric ginati me lambe pehle taaki poora token
    // tukdo se pehle kate. Raw lambai se kram dena hi aadha-
    // match leak tha: separator wala piece (`/r3/t8`, raw 6)
    // poore jode (`r3t8y5`, raw 6) se pehle jeet kar akhiri
    // tukda khula chhod deta tha.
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
        let a_alnum = a.chars.iter().filter(|c| c.is_alphanumeric()).count();
        let b_alnum = b.chars.iter().filter(|c| c.is_alphanumeric()).count();
        b_alnum
            .cmp(&a_alnum)
            .then_with(|| b.chars.len().cmp(&a.chars.len()))
            .then_with(|| b.strong.cmp(&a.strong))
    });

    let mut cache = MatcherCache::new(text.len());
    // Separator-se-shuru strong piece ek sthan par fail ho to
    // uske separator run ke har ant-sthan par bhi fail hai
    // (wahan ka run is run ka hissa hai, aur woh sthan khud
    // yahan aazmaya ja chuka hai) — woh sthan dobara nahi
    // aazmaye jate. `&a&a&a…` benign kadi par har sthan se
    // poora run dobara khojna hi dheemapan tha (fix14).
    let mut mare_sthan: Vec<std::collections::HashSet<usize>> =
        pieces.iter().map(|_| Default::default()).collect();
    let mut out = String::with_capacity(text.len());
    let mut i = 0usize;
    while i < text.len() {
        let mut matched: Option<usize> = None;
        for (piece_id, piece) in pieces.iter().enumerate() {
            let separator_shuru = piece.strong && !piece.chars[0].is_alphanumeric();
            if separator_shuru && mare_sthan[piece_id].contains(&i) {
                continue;
            }
            // Sasta pehla-akshar filter: seedha akshar mile ya
            // encoded roop ka nishan (`%`, `\`, `&`, `+`) ho.
            // Strong piece separator se shuru ho (`-m8-k3`, path
            // roop) to joda log pehle alphanumeric akshar se
            // shuru hoga, isliye woh akshar bhi filter pass kare.
            let first = piece.chars[0];
            let tb = text.as_bytes()[i];
            let seedha = text[i..].chars().next().is_some_and(|c| {
                char_eq_ci(canonical_char(c), canonical_char(first))
                    || (piece.strong
                        && !first.is_alphanumeric()
                        && piece
                            .chars
                            .iter()
                            .find(|p| p.is_alphanumeric())
                            .is_some_and(|p| char_eq_ci(canonical_char(c), canonical_char(*p))))
            });
            if !seedha && tb < 0x80 && !matches!(tb, b'%' | b'\\' | b'&' | b'+') {
                continue;
            }
            match match_piece_at(text, i, piece_id, &piece.chars, piece.strong, &mut cache) {
                Some(end) if piece.strong || url_context(text, i, end) => {
                    matched = Some(end);
                    break;
                }
                Some(_) => {}
                None if separator_shuru => {
                    mare_sthan[piece_id].insert(i);
                    for end in cache.run_ends(text, i) {
                        mare_sthan[piece_id].insert(end);
                    }
                }
                None => {}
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
