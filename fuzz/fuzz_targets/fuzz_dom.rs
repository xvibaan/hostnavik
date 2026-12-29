#![no_main]
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Ok(html) = std::str::from_utf8(data) {
        let doc = hostnavik_dom::parse_html(html);
        let _ = hostnavik_dom::doc.to_markdown();
    }
});
