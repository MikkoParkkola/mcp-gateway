// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! The shared dry-run format's rows (docs/design/dry-run-flags.md, rows 5, 6, 7 and 13 at the printer).

use std::path::{Path, PathBuf};

use super::{STORE_LINE, footer, header, print_plan};
use crate::cli_support::{Outcome, Skip};
use crate::config_persistence::PlanView;

fn printed(view: &PlanView) -> String {
    let mut out = Vec::new();
    print_plan(&mut out, Path::new("gateway.yaml"), view);
    String::from_utf8(out).expect("utf-8")
}

/// A change: header with `change`, one line per name, the footer.
#[test]
fn a_change_prints_header_lines_and_footer() {
    let view = PlanView {
        changes: true,
        added: vec!["a".into()],
        removed: vec!["b".into()],
        ..PlanView::default()
    };
    assert_eq!(
        printed(&view),
        "Dry run: would change gateway.yaml:\n  add backend 'a'\n  remove backend 'b'\nRerun without --dry-run to change gateway.yaml.\n"
    );
}

/// A new file: header and footer with `create`, and each other path the run would create.
#[test]
fn a_create_prints_create_and_the_other_paths() {
    let view = PlanView {
        creates: true,
        changes: true,
        also_creates: vec![PathBuf::from("capabilities/x.yaml")],
        ..PlanView::default()
    };
    let text = printed(&view);
    assert!(
        text.starts_with("Dry run: would create gateway.yaml:\n"),
        "{text}"
    );
    assert!(text.contains("\n  create capabilities/x.yaml\n"), "{text}");
    assert!(
        text.ends_with("Rerun without --dry-run to create gateway.yaml.\n"),
        "{text}"
    );
}

/// No change: one line, then the skips, and no footer.
#[test]
fn no_change_prints_one_line_and_its_skips_without_a_footer() {
    let view = PlanView {
        skipped: vec![Outcome::Skipped {
            name: "dup".into(),
            reasons: vec![("already_in_config", "backends.dup".into())],
            skip: Skip::ByRule,
        }],
        ..PlanView::default()
    };
    let text = printed(&view);
    assert!(
        text.starts_with("Dry run: gateway.yaml would not change.\n"),
        "{text}"
    );
    assert!(
        text.contains("  skip \"dup\": already_in_config (backends.dup)"),
        "{text}"
    );
    assert!(!text.contains("Rerun without --dry-run"), "{text}");
}

/// Store fields are named and bring the store line once; with none there is no store line.
#[test]
fn the_store_line_follows_stored_fields_only() {
    let stored = PlanView {
        changes: true,
        stored_fields: vec!["backends.a.env.API_KEY".into()],
        ..PlanView::default()
    };
    let text = printed(&stored);
    assert!(
        text.contains("  backends.a.env.API_KEY would go to the secret store\n"),
        "{text}"
    );
    assert_eq!(text.matches(STORE_LINE).count(), 1, "{text}");
    let plain = PlanView {
        changes: true,
        added: vec!["a".into()],
        ..PlanView::default()
    };
    assert!(!printed(&plain).contains(STORE_LINE));
}

/// A layout decided at apply is its own line, never folded into the store line.
#[test]
fn decided_when_written_is_its_own_line() {
    let view = PlanView {
        changes: true,
        decided_at_apply: true,
        ..PlanView::default()
    };
    let text = printed(&view);
    assert!(
        text.contains("\n  decided when written: layout\n"),
        "{text}"
    );
    assert!(!text.contains(STORE_LINE), "{text}");
}

/// An adoption candidate is conditional, not a definite add.
#[test]
fn an_adoption_candidate_is_conditional() {
    let view = PlanView {
        changes: true,
        adopting: vec!["s".into()],
        ..PlanView::default()
    };
    let text = printed(&view);
    assert!(
        text.contains("  would adopt 's'; may be skipped when written: size\n"),
        "{text}"
    );
    assert!(!text.contains("add backend 's'"), "{text}");
}

/// A replacement says so: plain when nothing goes to the store, conditional on size when something does.
#[test]
fn a_replacement_is_named_as_one() {
    let view = PlanView {
        changes: true,
        replaced: vec!["r".into(), "s".into()],
        adopting: vec!["s".into()],
        ..PlanView::default()
    };
    let text = printed(&view);
    assert!(text.contains("\n  replace backend 'r'\n"), "{text}");
    assert!(
        text.contains("\n  would replace 's'; may be skipped when written: size\n"),
        "{text}"
    );
    assert!(!text.contains("'r'; may be skipped"), "{text}");
    assert!(!text.contains("would adopt"), "{text}");
}

/// Names are escaped for the terminal: no raw control or bidi character reaches the output.
#[test]
fn names_are_escaped() {
    let view = PlanView {
        changes: true,
        added: vec!["x\u{1b}[31m\u{202e}y".into()],
        ..PlanView::default()
    };
    let text = printed(&view);
    for raw in ['\u{1b}', '\u{202e}'] {
        assert!(!text.contains(raw), "{raw:?} in {text:?}");
    }
}

/// The header and footer the other four previews print.
#[test]
fn header_and_footer_read_alike() {
    let mut out = Vec::new();
    header(&mut out, "write 2 capability file(s) to capabilities/");
    footer(&mut out, "write them");
    assert_eq!(
        String::from_utf8(out).expect("utf-8"),
        "Dry run: would write 2 capability file(s) to capabilities/:\nRerun without --dry-run to write them.\n"
    );
}
