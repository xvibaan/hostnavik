use hostnavik_stack_spike::*;
use serde_json::json;

const FIXTURE: &str = include_str!("../fixtures/page.html");

#[test]
fn parses_fixture_into_own_dom() {
    let doc = parse_html(FIXTURE);
    assert_eq!(doc.title(), "HostNavik Spike Fixture");
    assert_eq!(
        doc.links(),
        vec!["https://example.org/docs", "/local/page", "https://example.net/x"]
    );
    assert!(doc.body_text().contains("tiny-skia paints them"));
    assert!(doc.element_count() >= 20, "elements={}", doc.element_count());
}

#[test]
fn malformed_html_still_parses() {
    // html5ever error recovery: unclosed tags, stray text
    let doc = parse_html("<title>T</title><body><div><p>one<p>two</div>tail");
    assert_eq!(doc.title(), "T");
    assert!(doc.body_text().contains("one"));
    assert!(doc.body_text().contains("two"));
}

#[test]
fn layout_produces_stacked_boxes() {
    let doc = parse_html(FIXTURE);
    let boxes = layout(&doc, 800.0);
    assert!(boxes.len() >= 10, "boxes={}", boxes.len());
    assert_eq!(boxes[0].tag, "body");
    assert!((boxes[0].w - 800.0).abs() < 1.0, "body w={}", boxes[0].w);
    assert!(boxes.iter().all(|b| b.w > 0.0 && b.h > 0.0));
    // header/main/footer are siblings: y must increase
    let ys: Vec<f32> = ["header", "main", "footer"]
        .iter()
        .map(|t| boxes.iter().find(|b| &b.tag == t).unwrap().y)
        .collect();
    assert!(ys[0] < ys[1] && ys[1] < ys[2], "ys={ys:?}");
}

#[test]
fn paint_produces_valid_png() {
    let doc = parse_html(FIXTURE);
    let boxes = layout(&doc, 800.0);
    let png = paint_png(&boxes, 800, 600).unwrap();
    assert!(png.starts_with(b"\x89PNG\r\n\x1a\n"));
    assert!(png.len() > 500, "png bytes={}", png.len());
    // IHDR width/height
    assert_eq!(u32::from_be_bytes(png[16..20].try_into().unwrap()), 800);
    assert_eq!(u32::from_be_bytes(png[20..24].try_into().unwrap()), 600);
}

#[test]
fn cdp_surface_real_and_stub_labelled() {
    let mut s = Session::default();
    let nav = handle_cdp(&mut s, &json!({"id":1,"method":"Page.navigate","token":"t",
        "params":{"url":"fixture://x","html":FIXTURE}}), Some("t"));
    assert_eq!(nav["result"]["title"], "HostNavik Spike Fixture");

    let dom = handle_cdp(&mut s, &json!({"id":2,"method":"DOM.getDocument","token":"t"}), Some("t"));
    assert_eq!(dom["result"]["root"]["nodeName"], "#document");

    // JS evaluate: honest stub error without the v8 feature (never a
    // faked value); real deno_core/V8 result with `--features v8`.
    let ev = handle_cdp(&mut s, &json!({"id":3,"method":"Runtime.evaluate","token":"t",
        "params":{"expression":"1+1"}}), Some("t"));
    #[cfg(not(feature = "v8"))]
    assert!(ev["error"]["message"].as_str().unwrap().contains("stub"));
    #[cfg(feature = "v8")]
    assert_eq!(ev["result"]["result"]["value"], "2");

    // token guard
    let bad = handle_cdp(&mut s, &json!({"id":4,"method":"DOM.getDocument","token":"nope"}), Some("t"));
    assert_eq!(bad["error"]["code"], -32001);

    // url-only navigate is stub (no network stack)
    let url_only = handle_cdp(&mut s, &json!({"id":5,"method":"Page.navigate","token":"t",
        "params":{"url":"https://example.org"}}), Some("t"));
    assert!(url_only["error"]["message"].as_str().unwrap().contains("stub"));
}

#[test]
fn mcp_tools_and_snapshot() {
    let tools = mcp_tools_list();
    let names: Vec<&str> = tools["tools"].as_array().unwrap()
        .iter().map(|t| t["name"].as_str().unwrap()).collect();
    assert_eq!(names, vec!["navigate", "snapshot", "click", "evaluate"]);
    let mut s = Session::default();
    handle_mcp_call(&mut s, "navigate", &json!({"url":"fixture://x","html":FIXTURE}));
    let snap = handle_mcp_call(&mut s, "snapshot", &json!({}));
    assert!(snap["content"][0]["text"].as_str().unwrap().contains("HostNavik Spike Fixture"));
    let click = handle_mcp_call(&mut s, "click", &json!({"selector":"a"}));
    assert_eq!(click["isError"], true);
}

#[test]
fn parallel_matches_sequential() {
    let pages: Vec<String> = (0..12).map(|i| synthetic_page(i, 20)).collect();
    let seq = process_sequential(&pages);
    let par = process_parallel(&pages, 4);
    assert_eq!(seq.len(), par.len());
    for (a, b) in seq.iter().zip(&par) {
        assert_eq!(a.title, b.title);
        assert_eq!(a.elements, b.elements);
        assert_eq!(a.boxes, b.boxes);
        assert_eq!(a.png_bytes, b.png_bytes);
    }
}
