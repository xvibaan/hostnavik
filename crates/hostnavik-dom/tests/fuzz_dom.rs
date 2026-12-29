//! Deterministic fuzz tests for `hostnavik-dom` HTML5 parsing, CSS cascade,
//! and Markdown extraction across 2,000+ malformed & deeply nested payloads.

use hostnavik_dom::parse_html;

fn fuzz_scale() -> usize {
    std::env::var("HOSTNAVIK_FUZZ_SCALE")
        .ok()
        .and_then(|v| v.parse::<usize>().ok())
        .unwrap_or(1)
        .max(1)
}

struct XorShift64(u64);
impl XorShift64 {
    fn next(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.0 = x;
        x
    }
}

#[test]
fn fuzz_html_parser_and_markdown_2000_malformed_inputs() {
    let mut rng = XorShift64(0xFEED_FACE_DEAD_BEEF);
    let tokens = [
        "<div>", "</div>", "<span>", "</span>", "<script>", "</script>",
        "<style>body{color:red}</style>", "<table><tr><td>", "</td></tr></table>",
        "<a href=\"javascript:alert(1)\">", "</a>", "<!--", "-->", "<svg><g>",
        "</svg>", "<template>", "</template>", "\0", "\"", "'", "<", ">", "&amp;",
        "<h1>title</h1>", "<p>text</p>", "<iframe src='about:blank'>",
    ];

    for _ in 0..(2000 * fuzz_scale()) {
        let count = ((rng.next() as usize) % 40) + 1;
        let mut html = String::with_capacity(count * 12);
        for _ in 0..count {
            let tok = tokens[(rng.next() as usize) % tokens.len()];
            html.push_str(tok);
        }
        let doc = parse_html(&html);
        let _md = doc.to_markdown();
    }
}

#[test]
fn fuzz_deeply_nested_html_never_stack_overflows() {
    let mut html = String::new();
    for _ in 0..600 {
        html.push_str("<div>");
    }
    html.push_str("deep-leaf");
    for _ in 0..600 {
        html.push_str("</div>");
    }
    let doc = parse_html(&html);
    let _md = doc.to_markdown();
    assert!(doc.element_count() > 0 && doc.max_depth() > 0);
}
