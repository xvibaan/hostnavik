//! Global-keys allowlist guard (bootstrap fix round, Team2).
//!
//! Contract under test, on the crate's public API only
//! (`js_v8::V8Isolate::run_page` for page JS, `js::JsIsolate::eval`
//! for bare eval):
//!
//! - Host surface must be `undefined`/closed to page JS and to eval:
//!   `__bootstrap` (deno_core's internal global; `__bootstrap.core.ops`
//!   is the raw op-dispatch table), `Deno` (`Deno.core.ops` likewise),
//!   `SharedArrayBuffer`, `WebAssembly`, and the usual host globals
//!   (`process`, `require`, `fetch`, `Bun`). None of those names may
//!   appear in `Object.getOwnPropertyNames(globalThis)` either, and
//!   indirect eval / the `Function` constructor must not resurrect them.
//! - The allowlisted DOM surface must keep working in page JS:
//!   `document.title` get/set, `textContent` get/set, `querySelector`
//!   (hit and miss), `outerHTML`, `removeChild`, plus `console.log`.
//!
//! Why not an exact snapshot of every global key: the JS builtin set
//! (`Array`, `Promise`, ...) legitimately churns across V8 versions, so
//! an exact snapshot would fail on engine upgrades without catching a
//! host leak. The host-key denylist below is exact, and the DOM
//! allowlist is asserted positively.
//!
//! Feature gate: everything V8-specific is `#[cfg(feature = "v8")]`;
//! the default (stub) build compiles this file with one honesty test
//! and must not break.

#[cfg(not(feature = "v8"))]
#[test]
fn without_v8_feature_guard_compiles_out_and_stub_stays_honest() {
    use hostnavik_stack_spike::js;
    assert!(!js::HAS_REAL_ENGINE);
    let mut isolate = js::new_isolate();
    assert_eq!(isolate.engine_name(), "stub-none");
    // The stub must error, never fake a JS result.
    let err = isolate.eval("1 + 1").unwrap_err();
    assert!(err.contains("stub"), "stub error was: {err}");
}

#[cfg(feature = "v8")]
mod v8_guard {
    use std::collections::HashMap;

    use hostnavik_stack_spike::js::JsIsolate;
    use hostnavik_stack_spike::js_v8::V8Isolate;

    /// Host-surface probe: one `key=value;...` string. Dispatch paths
    /// report `undefined` or `threw` (parent global gone) when closed;
    /// anything else (`object`, `function`) means ops are reachable.
    const HOST_PROBE_JS: &str = r#"(() => {
      const t = (f) => { try { return typeof f(); } catch (_) { return "threw"; } };
      const hostKeys = ["__bootstrap", "__infra", "Deno", "SharedArrayBuffer",
        "WebAssembly", "process", "require", "fetch", "Bun"];
      return [
        "bootstrap=" + typeof globalThis.__bootstrap,
        "infra=" + typeof globalThis.__infra,
        "deno=" + typeof globalThis.Deno,
        "bootstrapOps=" + t(() => globalThis.__bootstrap.core.ops),
        "denoOps=" + t(() => globalThis.Deno.core.ops),
        "bootstrapOpFn=" + t(() => globalThis.__bootstrap.core.ops.op_dom_bootstrap),
        "denoOpFn=" + t(() => globalThis.Deno.core.ops.op_dom_bootstrap),
        "sab=" + typeof globalThis.SharedArrayBuffer,
        "wasm=" + typeof globalThis.WebAssembly,
        "process=" + typeof globalThis.process,
        "require=" + typeof globalThis.require,
        "fetch=" + typeof globalThis.fetch,
        "bun=" + typeof globalThis.Bun,
        "indirectEval=" + (0, eval)("typeof globalThis.__bootstrap + '/' + typeof globalThis.Deno"),
        "functionCtor=" + Function("return typeof globalThis.__bootstrap + '/' + typeof globalThis.Deno")(),
        "hostKeys=" + Object.getOwnPropertyNames(globalThis)
          .filter((k) => hostKeys.includes(k)).join("|"),
      ].join(";");
    })()"#;

    fn parse_pairs(s: &str, sep: char) -> HashMap<String, String> {
        s.split(sep)
            .filter(|part| !part.is_empty())
            .filter_map(|part| part.split_once('='))
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect()
    }

    fn assert_host_surface_closed(probe: &str, surface: &str) {
        let got = parse_pairs(probe, ';');
        for key in [
            "bootstrap", "infra", "deno", "sab", "wasm", "process", "require", "fetch", "bun",
        ] {
            assert_eq!(
                got.get(key).map(String::as_str),
                Some("undefined"),
                "{surface}: globalThis host key for {key} must be undefined; probe={probe}"
            );
        }
        for key in ["bootstrapOps", "denoOps", "bootstrapOpFn", "denoOpFn"] {
            let v = got.get(key).map(String::as_str);
            assert!(
                matches!(v, Some("undefined") | Some("threw")),
                "{surface}: core ops dispatch via {key} must be closed, got {v:?}; probe={probe}"
            );
        }
        for key in ["indirectEval", "functionCtor"] {
            assert_eq!(
                got.get(key).map(String::as_str),
                Some("undefined/undefined"),
                "{surface}: {key} must not resurrect __bootstrap/Deno; probe={probe}"
            );
        }
        assert_eq!(
            got.get("hostKeys").map(String::as_str),
            Some(""),
            "{surface}: no host key may appear in getOwnPropertyNames(globalThis); probe={probe}"
        );
    }

    #[test]
    fn page_js_host_surface_undefined_and_dom_allowlist_works() {
        // Script source deliberately avoids the words asserted absent
        // from body_text below (script text is part of the DOM text).
        let html = format!(
            r##"<!DOCTYPE html><html><head><title>Before</title></head><body>
<h1 id="h">stale</h1>
<ul id="list"><li id="a">one</li><li id="b">gone</li></ul>
<p class="note">keep</p>
<script>
const probe = {HOST_PROBE_JS};
document.title = "After";
const titleRead = document.title;
const h = document.querySelector("#h");
h.textContent = "fresh";
const note = document.querySelector(".note");
const outer = note.outerHTML;
const missing = document.querySelector("#nope");
const list = document.getElementById("list");
const b = document.getElementById("b");
const removed = list.removeChild(b);
console.log("guard-console-ok");
document.title = probe + "||" + [
  "titleRead=" + titleRead,
  "qsTag=" + h.tagName,
  "text=" + h.textContent,
  "outer=" + outer,
  "missingIsNull=" + (missing === null),
  "removedIsChild=" + (removed === b),
  "removedParentNull=" + (b.parentNode === null),
  "listText=" + list.textContent,
].join("||");
</script></body></html>"##
        );

        let mut isolate = V8Isolate::new();
        let outcome = isolate.run_page(&html).expect("run_page must succeed");
        assert!(
            outcome.script_errors.is_empty(),
            "page script errors: {:?}",
            outcome.script_errors
        );

        let (probe, dom) = outcome
            .title
            .split_once("||")
            .unwrap_or_else(|| panic!("title must carry probe + DOM checks: {}", outcome.title));
        assert_host_surface_closed(probe, "page JS");

        let dom = parse_pairs(dom, '|');
        // split_once on "||" leaves single '|' separators; empty parts
        // are filtered by parse_pairs.
        let expect = [
            ("titleRead", "After"),
            ("qsTag", "H1"),
            ("text", "fresh"),
            ("missingIsNull", "true"),
            ("removedIsChild", "true"),
            ("removedParentNull", "true"),
        ];
        for (key, want) in expect {
            assert_eq!(
                dom.get(key).map(String::as_str),
                Some(want),
                "allowlisted DOM check {key}; title={}",
                outcome.title
            );
        }
        let outer = dom.get("outer").map(String::as_str).unwrap_or("");
        assert!(
            outer.starts_with("<p") && outer.contains("keep") && outer.ends_with("</p>"),
            "outerHTML must serialize the element, got: {outer}"
        );
        let list_text = dom.get("listText").map(String::as_str).unwrap_or("");
        assert!(
            list_text.contains("one") && !list_text.contains("gone"),
            "removeChild must detach the node, list text: {list_text}"
        );
        assert!(
            outcome.body_text.contains("fresh")
                && outcome.body_text.contains("keep")
                && !outcome.body_text.contains("stale"),
            "mutated DOM snapshot wrong: {}",
            outcome.body_text
        );
        assert!(
            outcome.console.iter().any(|line| line.contains("guard-console-ok")),
            "console.log must reach the host buffer: {:?}",
            outcome.console
        );
    }

    #[test]
    fn bare_eval_host_surface_undefined() {
        let mut isolate = V8Isolate::new();
        // Engine is alive and computing before we probe the guard.
        assert_eq!(isolate.eval("1 + 1").unwrap(), "2");
        let probe = isolate.eval(HOST_PROBE_JS).expect("probe eval must succeed");
        assert_host_surface_closed(&probe, "bare eval");
    }

    #[test]
    fn eval_after_run_page_stays_guarded_and_dom_readable() {
        // CDP Runtime.evaluate after navigate goes through this path:
        // eval reuses the page runtime, so the guard and the DOM
        // allowlist must both hold there too.
        let html = r#"<!DOCTYPE html><html><head><title>Guarded</title></head>
<body><p id="x">hello</p>
<script>document.getElementById("x").textContent = "world";</script>
</body></html>"#;
        let mut isolate = V8Isolate::new();
        let outcome = isolate.run_page(html).expect("run_page must succeed");
        assert!(outcome.script_errors.is_empty(), "{:?}", outcome.script_errors);
        assert_eq!(outcome.title, "Guarded");

        let probe = isolate.eval(HOST_PROBE_JS).expect("probe eval must succeed");
        assert_host_surface_closed(&probe, "eval after run_page");

        let dom = isolate
            .eval(
                "[document.title, document.querySelector('#x').textContent, \
                 document.querySelector('#x').outerHTML].join('|')",
            )
            .expect("DOM eval must succeed");
        assert_eq!(dom, "Guarded|world|<p id=\"x\">world</p>");
    }
}
