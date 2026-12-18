// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! The classic page's preview panel states only the isolation the host
//! reported: the planned text from the describe answer's `sandbox_plan`
//! (conditional), the applied text from the listing's `preview.isolation`,
//! and nothing once a start fails. The page's own builders run under node
//! against values the host could send; the wiring around them is read from
//! the page source.

use std::process::Command;

const INDEX: &str = include_str!("../src/gateway/ui/index.html");

/// `function <name>(...) { ... }` as the page defines it, closing brace at
/// column 0; the `async` prefix, when there is one, is not part of the cut.
fn page_function(name: &str) -> &'static str {
    let head = format!("function {name}(");
    let Some(start) = INDEX.find(&head) else {
        panic!("index.html defines no function {name}");
    };
    let Some(end) = INDEX[start..].find("\n}\n") else {
        panic!("function {name} has no closing brace at column 0");
    };
    &INDEX[start..start + end + 2]
}

/// Run `body` after the page's own `names` are defined, and return what it
/// printed with `console.log(JSON.stringify(...))`, parsed.
fn run_page_js(names: &[&str], body: &str) -> serde_json::Value {
    let source: String = names.iter().map(|n| page_function(n)).collect();
    let script = format!("{source}\n{body}");
    let output = Command::new("node")
        .args(["--input-type=module", "-e", &script])
        .output()
        .expect("node is required: this test runs the page's own JavaScript");
    assert!(
        output.status.success(),
        "node failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    serde_json::from_slice(&output.stdout).expect("the script prints JSON")
}

fn planned(plan: &str) -> String {
    let shown = run_page_js(
        &["plannedSandboxText"],
        &format!("console.log(JSON.stringify(plannedSandboxText({plan})));"),
    );
    shown.as_str().expect("a string").to_owned()
}

fn applied(isolation: &str) -> String {
    let shown = run_page_js(
        &["appliedSandboxText"],
        &format!("console.log(JSON.stringify(appliedSandboxText({isolation})));"),
    );
    shown.as_str().expect("a string").to_owned()
}

/// PAGE.1: the planned text is conditional and carries the value the host
/// sent, not a sentence of the page's own.
#[test]
fn planned_text_is_conditional_and_carries_the_hosts_value() {
    for run in ["none", "an-unlikely-value"] {
        let text = planned(&format!(
            "{{ status: 'planned', network: {{ run: '{run}' }} }}"
        ));
        assert!(
            text.to_lowercase().contains("if setup succeeds"),
            "not worded as conditional: {text:?}"
        );
        assert!(
            text.contains(run),
            "the host's value {run:?} is not in {text:?}"
        );
    }
}

/// PAGE.1: no plan, a plan that is not `planned`, or one without a usable
/// network member gives no text at all.
#[test]
fn no_usable_plan_gives_no_text() {
    for plan in [
        "null",
        "undefined",
        "{}",
        "{ status: 'refused', network: { run: 'none' } }",
        "{ status: 'planned' }",
        "{ status: 'planned', network: {} }",
        "{ status: 'planned', network: { run: '' } }",
    ] {
        assert_eq!(planned(plan), "", "plan {plan} produced text");
    }
}

/// PAGE.2: the applied text states the members the record carries and
/// nothing else; no record gives no text.
#[test]
fn applied_text_states_only_the_members_reported() {
    let full =
        applied("{ os: 'an-os-name', network: { run: 'a-run-value', fetch: 'a-fetch-value' } }");
    for value in ["an-os-name", "a-run-value", "a-fetch-value"] {
        assert!(full.contains(value), "{value:?} missing from {full:?}");
    }
    let only_os = applied("{ os: 'an-os-name' }");
    assert!(only_os.contains("an-os-name"), "{only_os:?}");
    assert!(
        !only_os.to_lowercase().contains("network"),
        "a member that was not reported is claimed: {only_os:?}"
    );
    for record in ["null", "undefined", "{}", "{ network: {} }"] {
        assert_eq!(applied(record), "", "record {record} produced text");
    }
}

/// PAGE.2: the clear removes every planned paragraph from the panel.
#[test]
fn clearing_removes_the_planned_paragraphs() {
    let shown = run_page_js(
        &["clearSandboxText"],
        r"
const gone = [];
const nodes = ['a', 'b'].map(id => ({ remove: () => gone.push(id) }));
const panel = { querySelectorAll: (sel) => (sel === '.sandbox-text' ? nodes : []) };
globalThis.addPreviewPanel = () => panel;
clearSandboxText();
console.log(JSON.stringify(gone));
",
    );
    assert_eq!(shown, serde_json::json!(["a", "b"]));
}

/// PAGE.1: the describe step shows the planned paragraph only when there is
/// text, through `previewEl` (which sets `textContent`), from the answer's
/// `sandbox_plan`.
#[test]
fn the_describe_step_shows_the_planned_text_as_text() {
    assert!(
        page_function("previewEl").contains("node.textContent = text"),
        "previewEl no longer sets textContent"
    );
    let described = page_function("renderDescribed");
    assert!(
        described.contains("const plan = plannedSandboxText(described.sandbox_plan);"),
        "the builder is not given the answer's sandbox_plan"
    );
    assert!(
        described.contains("if (plan) panel.appendChild(previewEl('p', 'sandbox-text', plan));"),
        "the planned paragraph is not added as text, only when there is some"
    );
}

/// PAGE.2: both failure branches of the start clear the planned text, after
/// their stale-answer checks; a listing replaces the panel before the applied
/// paragraph goes in, from `preview.isolation` only.
#[test]
fn the_start_step_clears_on_failure_and_shows_the_applied_text_after_the_listing() {
    let start = page_function("startServerPreview");
    let (thrown, rest) = start
        .split_once("if (gen !== addPreviewGen) return;")
        .expect("the thrown path ends with a stale-answer check");
    assert!(
        thrown.contains("if (gen === addPreviewGen) { setStartRunning(false); clearSandboxText();"),
        "the thrown path keeps the planned text"
    );
    let (refused, listed) = rest
        .split_once("const listing = answer.body;")
        .expect("the listing follows the refusal branch");
    assert!(
        refused.contains("clearSandboxText();\n    start.remove();"),
        "a refusal keeps the planned text"
    );
    let render = listed
        .find("renderPreviewTools(")
        .expect("the tool list is rendered");
    let show = listed
        .find("appliedSandboxText(listing.preview && listing.preview.isolation)")
        .expect("the applied text is not taken from preview.isolation");
    assert!(
        render < show,
        "the applied text goes in before the panel is replaced"
    );
    assert!(
        listed.contains("previewEl('p', 'sandbox-text', applied)"),
        "the applied paragraph is not added as text"
    );
}

/// PAGE.3: no isolation sentence of the page's own: the words appear only in
/// the planned builder's conditional frame.
#[test]
fn no_hard_coded_isolation_sentence() {
    let mut rest = INDEX.to_lowercase();
    for name in ["plannedSandboxText", "appliedSandboxText"] {
        rest = rest.replace(&page_function(name).to_lowercase(), "");
    }
    for claim in ["isolated", "no network"] {
        assert!(
            !rest.contains(claim),
            "the page states {claim:?} outside the builders"
        );
    }
    let builders = page_function("plannedSandboxText").to_lowercase()
        + &page_function("appliedSandboxText").to_lowercase();
    assert!(
        !builders.contains("no network"),
        "a builder states that there is no network instead of taking the host's value"
    );
}
