// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! The one dry-run format every `--dry-run` leaf prints (docs/design/dry-run-flags.md): a header, the change lines,
//! the store line when a value would go to the store, and a footer; or one "would not change" line, plus any skip
//! lines, with no footer. Every name goes through `cli_support::shown`.
//!
//! Red stage: the functions are stubs that print nothing, so the rows below fail.

use std::io::Write;
use std::path::Path;

use crate::config_persistence::PlanView;

/// Printed once when a value would go to the secret store, which a dry run never opens.
pub(crate) const STORE_LINE: &str = "Not checked: the secret store is not opened in a dry run, so its own refusals (store unavailable, value too large) can still stop the real run.";

/// `Dry run: would <what>:`.
pub(crate) fn header(out: &mut dyn Write, what: &str) {
    let _ = (out, what);
}

/// `Rerun without --dry-run to <what>.`
pub(crate) fn footer(out: &mut dyn Write, what: &str) {
    let _ = (out, what);
}

/// A config plan's view, as the four config writers print it, `target` being the config file.
pub(crate) fn print_plan(out: &mut dyn Write, target: &Path, view: &PlanView) {
    let _ = (out, target, view);
}

#[cfg(tp2)]
#[cfg(test)]
#[path = "dry_run_tests.rs"]
mod tests;
