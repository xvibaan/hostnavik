//! Fix8 HN-P24: merged crate me general na-echo niyam ke unit saboot.
//! Marker nakli hai; asal secret kahin nahi. Marker error/Debug me
//! aaye to test FAIL (marker khud assert sandesh me nahi chhapta).
//! Identifier-naam (form id/field naam) sirf explicit list-forms
//! output me hai — error/Debug me nahi (fix8 likha faisla).

use hostnavik_combined::encoding::EncodingError;
use hostnavik_combined::env::plan_fetch;
use hostnavik_combined::fetch::{FetchResponse, Request};
use hostnavik_combined::form::{build_submission, parse_page, redacted_url};
use hostnavik_combined::js::{JsStage, PipelineOutcome};
use hostnavik_combined::redact::{safe_resolved_url_str, safe_url_str};

const MARKER: &str = "DUMMYMARKER8f2b";

#[test]
fn safe_url_userinfo_path_query_fragment_hostname_kabhi_nahi() {
    // Residual 2/3/4 ka ek hi niyam: sirf origin.
    assert_eq!(
        safe_url_str(&format!("http://127.0.0.1:8123/collect/{MARKER}?x={MARKER}#{MARKER}")),
        "http://127.0.0.1:8123"
    );
    assert_eq!(
        safe_url_str(&format!("http://user:{MARKER}@127.0.0.1:8123/x?y={MARKER}")),
        "<url-redacted>"
    );
    // Residual 1: scheme hi marker ho.
    assert_eq!(safe_url_str(&format!("{MARKER}://127.0.0.1/x")), "<url-redacted>");
    assert_eq!(safe_url_str(&format!("{MARKER}:something")), "<url-redacted>");
    // Hostname label me marker: hash pehchan, label nahi.
    let shown = safe_url_str(&format!("https://{MARKER}.example.com/a?b=c"));
    assert!(shown.starts_with("https://host-"), "{shown}");
    assert!(!shown.contains(MARKER) && !shown.contains("example"));
    // Benign origin pehchan barkarar (overblock nahi).
    assert_eq!(safe_url_str("http://127.0.0.1:8123/a?b=c"), "http://127.0.0.1:8123");
    // form::redacted_url wahi ek raasta hai (path nahi chhapta).
    assert_eq!(
        redacted_url(&format!("http://127.0.0.1:8123/collect/{MARKER}?x={MARKER}")),
        "http://127.0.0.1:8123"
    );
}

#[test]
fn safe_resolved_action_origin_ya_redacted() {
    let page = format!("http://127.0.0.1:8123/login?next={MARKER}");
    assert_eq!(
        safe_resolved_url_str(&page, &format!("/collect/{MARKER}?x={MARKER}")),
        "http://127.0.0.1:8123"
    );
    assert_eq!(safe_resolved_url_str(&page, "rel/path"), "http://127.0.0.1:8123");
    // Residual 3: list-forms userinfo.
    assert_eq!(
        safe_resolved_url_str(&page, &format!("http://user:{MARKER}@127.0.0.1:8123/x")),
        "<action-redacted>"
    );
    assert_eq!(
        safe_resolved_url_str(&page, &format!("{MARKER}://127.0.0.1/x")),
        "<action-redacted>"
    );
}

#[test]
fn form_action_scheme_aur_field_naam_error_echo_nahi() {
    // Residual 1 form raasta: action scheme marker.
    let html = format!(
        "<form method=\"post\" action=\"{MARKER}://127.0.0.1:8123/x\"><input name=\"q\"></form>"
    );
    let page = parse_page(&html).unwrap();
    let err = build_submission("http://127.0.0.1:8123/page", &page, 0, &[], None, true)
        .unwrap_err();
    assert!(!err.contains(MARKER));

    // Identifier faisla: page ke field naam me marker ho to bhi
    // error me naam nahi chhapta (naam sirf list-forms me hai).
    let html = format!(
        "<form method=\"post\" action=\"/collect\">\
         <input name=\"{MARKER}\" required></form>"
    );
    let page = parse_page(&html).unwrap();
    let err = build_submission("http://127.0.0.1:8123/page", &page, 0, &[], None, true)
        .unwrap_err();
    assert!(!err.contains(MARKER), "required error me field naam echo hua");
}

#[test]
fn debug_raaste_marker_echo_nahi() {
    let mut req = Request::post(MARKER.as_bytes().to_vec(), "text/plain");
    req.headers.push(("Authorization".into(), MARKER.into()));
    assert!(!format!("{req:?}").contains(MARKER));

    let resp = FetchResponse {
        status: 200,
        headers: vec![("set-cookie".into(), format!("sid={MARKER}"))],
        body: MARKER.as_bytes().to_vec(),
        wire_bytes: MARKER.len(),
        content_encoding: "identity".into(),
        final_url: format!("http://127.0.0.1:8123/{MARKER}?x={MARKER}"),
        redirect_chain: vec!["http://127.0.0.1:8123".into()],
        cookies_stored: 1,
        cookies_refused: 0,
        cookie_names_sent: vec!["sid".into()],
    };
    assert!(!format!("{resp:?}").contains(MARKER));

    let plan = plan_fetch(&format!("http://127.0.0.1:8123/{MARKER}?x={MARKER}"), true).unwrap();
    assert!(!format!("{plan:?}").contains(MARKER));
    // Data-plane me fetch_url poora rehta hai (bartav nahi badla).
    assert!(plan.fetch_url.contains(MARKER));

    let enc = EncodingError::Unsupported(MARKER.to_string());
    assert!(!format!("{enc:?}").contains(MARKER));
    assert!(!enc.code().contains(MARKER));

    // Form Debug: hidden value/action/field-naam/id kuch nahi.
    let html = format!(
        "<form id=\"{MARKER}\" method=\"post\" action=\"/collect/{MARKER}?x={MARKER}\">\
         <input type=\"hidden\" name=\"tok\" value=\"{MARKER}\">\
         <input name=\"{MARKER}\" value=\"{MARKER}\"></form>"
    );
    let page = parse_page(&html).unwrap();
    assert!(!format!("{page:?}").contains(MARKER));
    assert!(!format!("{:?}", page.forms[0]).contains(MARKER));
    assert!(!format!("{:?}", page.forms[0].controls[0]).contains(MARKER));
    let sub = build_submission(
        "http://127.0.0.1:8123/page",
        &page,
        0,
        &[],
        None,
        true,
    )
    .unwrap();
    assert!(!format!("{sub:?}").contains(MARKER));
    assert_eq!(redacted_url(&sub.url), "http://127.0.0.1:8123");
    // Data-plane: submission URL me path/query barkarar (bartav wahi).
    assert!(sub.url.contains(MARKER));

    // Page/JS Debug: title/script/final-url path nahi.
    let parsed = hostnavik_combined::page::parse_html(&format!(
        "<title>{MARKER}</title><script>var x='{MARKER}';</script><p>{MARKER}</p>"
    ));
    assert!(!format!("{parsed:?}").contains(MARKER));

    let out = PipelineOutcome {
        status: 200,
        final_url: format!("http://127.0.0.1:8123/{MARKER}?x={MARKER}"),
        content_type: Some(format!("text/html; x={MARKER}")),
        body_bytes: 1,
        wire_bytes: 1,
        cookies_stored: 0,
        cookies_refused: 0,
        js: JsStage::Skipped { reason: "content-type-unsupported".into() },
    };
    assert!(!format!("{out:?}").contains(MARKER));
}
