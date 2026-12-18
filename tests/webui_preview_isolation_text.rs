// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! The classic page's preview panel states only the isolation the host
//! reported: the planned text from the describe answer's `sandbox_plan`
//! (conditional), the applied text from the listing's `preview.isolation`,
//! and nothing once a start fails. Static page-source checks: the page's own
//! functions are cut out of `index.html` and read, never run.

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

/// The page with the two sandbox-text builders removed: whatever claim about
/// isolation is left in it is a hard-coded one.
fn page_without_builders() -> String {
    let mut rest = INDEX.to_owned();
    for name in ["plannedSandboxText", "appliedSandboxText"] {
        rest = rest.replace(page_function(name), "");
    }
    rest
}

/// PAGE.1: the planned text is built from `described.sandbox_plan` and is
/// empty without a plan.
#[test]
fn planned_text_comes_from_the_describe_answer() {
    let planned = page_function("plannedSandboxText");
    for member in ["plan.status", "plan.network"] {
        assert!(planned.contains(member), "the builder never reads {member}");
    }
    assert!(
        planned.contains("return ''"),
        "no plan must give an empty text"
    );
    let described = page_function("renderDescribed");
    assert!(
        described.contains("plannedSandboxText(described.sandbox_plan)"),
        "renderDescribed does not pass the answer's sandbox_plan to the builder"
    );
}

/// PAGE.1: the planned text says it holds only if setup succeeds.
#[test]
fn planned_text_is_conditional() {
    let planned = page_function("plannedSandboxText").to_lowercase();
    assert!(
        planned.contains("if setup succeeds"),
        "the planned text is not worded as conditional"
    );
}

/// PAGE.1: both texts reach the page through `previewEl`, which sets
/// `textContent`, and neither builder writes markup.
#[test]
fn sandbox_text_is_built_with_text_content() {
    assert!(
        page_function("previewEl").contains("textContent"),
        "previewEl no longer sets textContent"
    );
    for name in [
        "plannedSandboxText",
        "appliedSandboxText",
        "clearSandboxText",
    ] {
        let source = page_function(name);
        for markup in ["innerHTML", "insertAdjacentHTML", "outerHTML"] {
            assert!(!source.contains(markup), "{name} writes markup: {markup}");
        }
    }
    assert!(
        page_function("renderDescribed").contains("previewEl('p', 'sandbox-text'"),
        "the planned paragraph is not built with previewEl"
    );
    assert!(
        page_function("startServerPreview").contains("previewEl('p', 'sandbox-text'"),
        "the applied paragraph is not built with previewEl"
    );
}

/// PAGE.2: after the listing the page shows only what `preview.isolation`
/// carries, and says nothing when there is no record.
#[test]
fn applied_text_comes_from_the_listing_record() {
    let applied = page_function("appliedSandboxText");
    for member in ["isolation.os", "isolation.network"] {
        assert!(applied.contains(member), "the builder never reads {member}");
    }
    assert!(
        applied.contains("return ''"),
        "no record must give an empty text"
    );
    assert!(
        page_function("startServerPreview").contains("appliedSandboxText(listing.preview"),
        "the listing path does not pass preview.isolation to the builder"
    );
}

/// PAGE.2: a failed start clears the planned text, on the thrown path and on
/// a refusal alike.
#[test]
fn a_failed_start_clears_the_planned_text() {
    let clear = page_function("clearSandboxText");
    assert!(
        clear.contains("sandbox-text"),
        "the clear does not find the text"
    );
    let start = page_function("startServerPreview");
    assert!(
        start.matches("clearSandboxText()").count() >= 2,
        "both failure branches of the start must clear the planned text"
    );
}

/// PAGE.3: no isolation sentence is written into the page itself; the texts
/// come from the members the host sent.
#[test]
fn no_hard_coded_isolation_sentence() {
    let rest = page_without_builders().to_lowercase();
    for claim in ["isolated", "no network", "sandbox"] {
        for (at, _) in rest.match_indices(claim) {
            let line = rest[..at].rsplit('\n').next().unwrap_or("");
            // The words may appear in the member names and the class the two
            // paragraphs share; not in a sentence shown to the operator.
            let shown = rest[at..].lines().next().unwrap_or("");
            assert!(
                shown.contains("sandbox_plan")
                    || shown.contains("sandbox-text")
                    || shown.contains("sandboxtext")
                    || line.trim_start().starts_with("//"),
                "a hard-coded claim about isolation: {shown:?}"
            );
        }
    }
}
