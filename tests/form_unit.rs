use hostnavik_combined::form::{build_submission, decode_entities, parse_page, urlencode_component};

fn page() -> &'static str {
    "http://127.0.0.1:8123/login"
}

fn build(html: &str, overrides: &[(&str, &str)], testing: bool) -> Result<String, String> {
    let parsed = parse_page(html).unwrap();
    let ov: Vec<(String, String)> =
        overrides.iter().map(|(n, v)| (n.to_string(), v.to_string())).collect();
    build_submission(page(), &parsed, 0, &ov, None, testing).map(|s| {
        let body = s
            .body
            .map(|b| String::from_utf8_lossy(&b).into_owned())
            .unwrap_or_default();
        format!("{} {} {}", s.method, s.url, body)
    })
}

#[test]
fn urlencode_spec() {
    assert_eq!(urlencode_component("a b~c*d"), "a+b%7Ec*d");
    assert_eq!(urlencode_component("नमस्ते"), "%E0%A4%A8%E0%A4%AE%E0%A4%B8%E0%A5%8D%E0%A4%A4%E0%A5%87");
    assert_eq!(decode_entities("Fish &amp; Chips &#39;x&#x41; &copy; &ajnabi;"), "Fish & Chips 'xA © &ajnabi;");
}

#[test]
fn login_form_dummy_ok() {
    let html = r#"<form method="post" action="/login">
      <input type="hidden" name="csrf" value="tok123">
      <input name="username" required>
      <input type="password" name="password" required>
      <input type="checkbox" name="remember" value="yes">
      <input type="submit" name="go" value="login"></form>"#;
    let out = build(html, &[("username", "dummy-user"), ("password", "dummy-pass")], true).unwrap();
    assert!(out.starts_with("POST http://127.0.0.1:8123/login "));
    assert!(out.contains("csrf=tok123"));
    assert!(out.contains("username=dummy-user"));
    assert!(out.contains("password=dummy-pass"));
    assert!(!out.contains("remember="), "unchecked checkbox nahi jana chahiye: {out}");
    assert!(out.contains("go=login"));
}

#[test]
fn password_guards() {
    let post = r#"<form method="post" action="/login"><input type="password" name="p"></form>"#;
    // Testing band: asal login guard.
    assert!(build(post, &[("p", "x")], false).is_err());
    // GET password refuse.
    let get = r#"<form method="get" action="/login"><input type="password" name="p"></form>"#;
    assert!(build(get, &[("p", "x")], true).is_err());
    // Cross-origin action refuse.
    let cross = r#"<form method="post" action="http://127.0.0.1:9999/steal"><input type="password" name="p"></form>"#;
    assert!(build(cross, &[("p", "x")], true).is_err());
    let cross2 = r#"<form method="post" action="https://example.com/login"><input type="password" name="p"></form>"#;
    assert!(build(cross2, &[("p", "x")], true).is_err());
    // javascript: action refuse.
    let js = r#"<form method="post" action="javascript:alert(1)"><input name="q"></form>"#;
    assert!(build(js, &[], true).is_err());
}

#[test]
fn override_rules() {
    let html = r#"<form method="post" action="/x">
      <input type="hidden" name="csrf" value="t">
      <input name="q" value="default"></form>"#;
    assert!(build(html, &[("csrf", "badla")], true).is_err(), "hidden override refuse");
    assert!(build(html, &[("ajnabi", "v")], true).is_err(), "unknown field refuse");
    assert!(build(html, &[("q", "a"), ("q", "b")], true).is_err(), "duplicate refuse");
    let out = build(html, &[], true).unwrap();
    assert!(out.contains("q=default"));
}

#[test]
fn controls_defaults() {
    let html = r#"<form method="post" action="/echo">
      <input name="a" value="1">
      <input name="band" value="2" disabled>
      <input type="checkbox" name="c1" checked>
      <input type="checkbox" name="c2" value="haan">
      <input type="radio" name="r" value="ek">
      <input type="radio" name="r" value="do" checked>
      <select name="s"><option value="x">X</option><option value="y" selected>Y</option></select>
      <select name="s2"><option>Pehla</option><option>Dusra</option></select>
      <textarea name="t">
line1
line2</textarea>
      <input type="submit" name="go" value="bhejo">
      <input type="submit" name="dusra" value="nahi"></form>"#;
    let out = build(html, &[], true).unwrap();
    assert!(out.contains("a=1"));
    assert!(!out.contains("band="));
    assert!(out.contains("c1=on"));
    assert!(!out.contains("c2="));
    assert!(out.contains("r=do") && !out.contains("r=ek"));
    assert!(out.contains("s=y"));
    assert!(out.contains("s2=Pehla"));
    assert!(out.contains("t=line1%0D%0Aline2"), "{out}");
    assert!(out.contains("go=bhejo") && !out.contains("dusra="));
    // Override checkbox/radio/select.
    let out2 = build(html, &[("c2", "true"), ("r", "ek"), ("s", "x")], true).unwrap();
    assert!(out2.contains("c2=haan") && out2.contains("r=ek") && out2.contains("s=x"));
    assert!(build(html, &[("s", "ajnabi")], true).is_err());
}

#[test]
fn get_form_query_replace() {
    let html = r#"<form method="get" action="/results?old=1"><input name="q" value="host navik"></form>"#;
    let out = build(html, &[], true).unwrap();
    assert!(out.contains("GET http://127.0.0.1:8123/results?q=host+navik"), "{out}");
    assert!(!out.contains("old=1"));
}

#[test]
fn script_template_nakli_form_nahi() {
    let html = r#"<script>var x="<form action='/fake'><input name='q'></form>";</script>
      <template><form action="/fake2"><input name="q"></form></template>
      <form method="post" action="/asli"><input name="q" value="v"></form>"#;
    let parsed = parse_page(html).unwrap();
    assert_eq!(parsed.forms.len(), 1);
    assert_eq!(parsed.forms[0].action.as_deref(), Some("/asli"));
}

#[test]
fn base_href_aur_external_control() {
    let html = r#"<base href="/sub/dir/">
      <form id="f1" method="post" action="submit"><input name="a" value="1"></form>
      <input name="bahar" value="2" form="f1">"#;
    let out = build(html, &[], true).unwrap();
    assert!(out.contains("http://127.0.0.1:8123/sub/dir/submit"), "{out}");
    assert!(out.contains("a=1") && out.contains("bahar=2"));
}

#[test]
fn file_multipart_required_refuse() {
    let file = r#"<form method="post" action="/up"><input type="file" name="f"></form>"#;
    assert!(build(file, &[], true).is_err());
    let mp = r#"<form method="post" enctype="multipart/form-data" action="/up"><input name="q"></form>"#;
    assert!(build(mp, &[], true).is_err());
    let req = r#"<form method="post" action="/x"><input name="q" required></form>"#;
    assert!(build(req, &[], true).is_err());
    assert!(build(req, &[("q", "v")], true).is_ok());
}

#[test]
fn submit_button_formaction() {
    let html = r#"<form method="get" action="/a"><input name="q" value="v">
      <button name="go" value="1" formmethod="post" formaction="/b">Bhejo</button></form>"#;
    let out = build(html, &[], true).unwrap();
    assert!(out.starts_with("POST http://127.0.0.1:8123/b "), "{out}");
    assert!(out.contains("q=v") && out.contains("go=1"));
}
