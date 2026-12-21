// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! The one dry-run format every `--dry-run` leaf prints (docs/design/dry-run-flags.md): a header, the change lines,
//! the store line when a value would go to the store, and a footer; or one "would not change" line, plus any skip
//! lines, with no footer. Every name goes through `cli_support::shown`; nothing here ever prints a value.

use std::io::Write;
use std::path::Path;

use crate::cli_support::{describe_skipped, shown};
use crate::config_persistence::PlanView;

/// Printed once when a value would go to the secret store, which a dry run never opens.
pub(crate) const STORE_LINE: &str = "Not checked: the secret store is not opened in a dry run, so its own refusals (store unavailable, value too large) can still stop the real run.";

/// `Dry run: would <what>:`.
pub(crate) fn header(out: &mut dyn Write, what: &str) {
    let _ = writeln!(out, "Dry run: would {what}:");
}

/// `Rerun without --dry-run to <what>.`
pub(crate) fn footer(out: &mut dyn Write, what: &str) {
    let _ = writeln!(out, "Rerun without --dry-run to {what}.");
}

/// `Dry run: <target> would not change.`, the whole output of a preview with nothing to do but its skips.
pub(crate) fn unchanged(out: &mut dyn Write, target: &str) {
    let _ = writeln!(out, "Dry run: {target} would not change.");
}

/// A config plan's view, as the four config writers print it, `target` being the config file.
pub(crate) fn print_plan(out: &mut dyn Write, target: &Path, view: &PlanView) {
    let target = shown(&target.display().to_string()).to_string();
    if !view.changes {
        unchanged(out, &target);
        skips(out, view);
        return;
    }
    let what = format!(
        "{} {target}",
        if view.creates { "create" } else { "change" }
    );
    header(out, &what);
    for path in &view.also_creates {
        let _ = writeln!(out, "  create {}", shown(&path.display().to_string()));
    }
    for name in &view.added {
        let _ = writeln!(out, "  add backend '{}'", shown(name));
    }
    for name in view.replaced.iter().filter(|n| !view.adopting.contains(n)) {
        let _ = writeln!(out, "  replace backend '{}'", shown(name));
    }
    for name in &view.adopting {
        let verb = if view.replaced.contains(name) {
            "replace"
        } else {
            "adopt"
        };
        let _ = writeln!(
            out,
            "  would {verb} '{}'; may be skipped when written: size",
            shown(name)
        );
    }
    for name in &view.removed {
        let _ = writeln!(out, "  remove backend '{}'", shown(name));
    }
    skips(out, view);
    for field in &view.stored_fields {
        let _ = writeln!(out, "  {} would go to the secret store", shown(field));
    }
    if !view.dropped_comments.is_empty() {
        let _ = writeln!(
            out,
            "  comments dropped: {}",
            view.dropped_comments.join("; ")
        );
    }
    if view.decided_at_apply {
        let _ = writeln!(out, "  decided when written: layout");
    }
    if !view.stored_fields.is_empty() {
        let _ = writeln!(out, "{STORE_LINE}");
    }
    footer(out, &what);
}

/// The plan-time skips on one line, in `describe_skipped`'s words, which escape every name and field.
fn skips(out: &mut dyn Write, view: &PlanView) {
    if !view.skipped.is_empty() {
        let _ = writeln!(out, "  skip {}", describe_skipped(&view.skipped));
    }
}

#[cfg(tp2)]
#[cfg(test)]
#[path = "dry_run_tests.rs"]
mod tests;
