// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! A config write in two steps: `plan_config` works out the change under the config lock and writes nothing;
//! `ConfigPlan::apply` writes exactly that plan under the same hold. A dry run is a plan plus a print; a real run is a
//! plan plus `apply`.
//!
//! RED-STAGE STUBS: `plan_config` delegates to today's `edit_config`, which writes at once and keeps no lock past the
//! call; `apply` and `apply_with` do nothing; `plan_text` returns an empty view; `ConfigPlan`'s `Debug` is derived over a plan that holds the planned text.
//! Each row of the red fails on its own assertion against these (the builder notes' table); the green replaces them.

use std::path::{Path, PathBuf};

use crate::cli_support::{Outcome, SecretPlan};
use crate::config::Config;

use super::{CommentLoss, edit_config};

/// What a plan would do. Never holds a value.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PlanView {
    /// The config file does not exist yet, and `apply` would create it.
    pub creates: bool,
    /// The file would change: new text, or a value moving to the secret store.
    pub changes: bool,
    /// The comment lines the write would drop, as `line N`.
    pub dropped_comments: Vec<String>,
    /// The fields bound for the secret store, never their values.
    pub stored_fields: Vec<String>,
}

/// What an applied plan did.
#[derive(Debug, Default)]
pub struct Applied {
    /// The comment lines the final write dropped, as `line N`.
    pub dropped: Vec<String>,
    /// Each stored field with its reference, never a value.
    pub stored: Vec<(String, String)>,
    /// The final adoption outcomes.
    pub outcomes: Vec<Outcome>,
}

/// One planned write of the config file.
#[derive(Debug)]
#[allow(
    dead_code,
    reason = "red-stage stub; the green reads every field in apply"
)]
pub struct ConfigPlan {
    path: PathBuf,
    /// The text the write would leave, which names every backend's command and URL: the reason `Debug` must redact.
    text: String,
    view: PlanView,
    secrets: SecretPlan,
}

impl ConfigPlan {
    /// What the plan would do.
    #[must_use]
    pub fn view(&self) -> &PlanView {
        &self.view
    }

    /// Write exactly this plan, under the lock it holds.
    ///
    /// # Errors
    ///
    /// A message ready to print; nothing is written and every entry this call created is removed.
    pub fn apply(self) -> Result<Applied, String> {
        Ok(Applied::default())
    }

    /// `apply` over a secret store that `open` provides, once, and only when there is a value to store.
    #[allow(
        dead_code,
        reason = "red-stage stub; the green's apply calls it, and the D12 rows call it with a fake"
    )]
    pub(crate) fn apply_with(
        self,
        _open: impl FnOnce() -> Result<crate::cli_support::Opened, String>,
    ) -> Result<Applied, String> {
        // The store step runs here in the green; then the test-only panic point (row D14), still inside apply_with,
        // while the save is unsettled and before the write; then the write.
        #[cfg(test)]
        if PANIC_BEFORE_WRITE.with(std::cell::Cell::get) {
            panic!("the seam unwinds after the entries exist, before the write");
        }
        Ok(Applied::default())
    }

    /// Test seam (row D14): `apply_with` with its panic point armed, so it unwinds INSIDE `apply_with`, after the store
    /// step and before the write (grok red review r6 CRITICAL: a panic after `apply_with` returned would come after a
    /// real write and never cross the unsettled save).
    #[cfg(test)]
    pub(crate) fn apply_with_panic_before_write(
        self,
        open: impl FnOnce() -> Result<crate::cli_support::Opened, String>,
    ) -> Result<Applied, String> {
        /// Disarms the panic point however the call ends.
        struct Disarm;
        impl Drop for Disarm {
            fn drop(&mut self) {
                PANIC_BEFORE_WRITE.with(|armed| armed.set(false));
            }
        }
        PANIC_BEFORE_WRITE.with(|armed| armed.set(true));
        let _disarm = Disarm;
        self.apply_with(open)
    }
}

#[cfg(test)]
thread_local! {
    /// Row D14's panic point inside `apply_with`, armed only by `apply_with_panic_before_write`.
    static PANIC_BEFORE_WRITE: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

/// Test seam (row D15): a plan whose substitution step skips its planned fields, so `apply` must catch a literal
/// still in the config by its planned field. RED STAGE: this body only calls `plan_config` and skips nothing; the
/// green must make it really skip the substitution.
#[cfg(test)]
pub(crate) fn plan_skipping_substitution<F>(
    path: &Path,
    mode: CommentLoss,
    edit: F,
) -> Result<ConfigPlan, String>
where
    F: FnOnce(&mut Config) -> Result<SecretPlan, String>,
{
    plan_config(path, mode, edit)
}

/// Plan an edit of the config at `path`: take the lock, load, run `edit` on a copy, and work out the write it would
/// make, writing nothing. The plan holds the lock until it is applied or dropped.
///
/// # Errors
///
/// Every refusal a write can raise before it touches disk, in today's words.
pub fn plan_config<F>(path: &Path, mode: CommentLoss, edit: F) -> Result<ConfigPlan, String>
where
    F: FnOnce(&mut Config) -> Result<SecretPlan, String>,
{
    let mut secrets = None;
    edit_config(path, mode, |config| {
        secrets = Some(edit(config)?);
        Ok(())
    })?;
    Ok(ConfigPlan {
        path: path.to_path_buf(),
        // Red stage: today's writer has already written, so the file holds the text the plan stands for.
        text: std::fs::read_to_string(path).unwrap_or_default(),
        view: PlanView::default(),
        secrets: secrets.unwrap_or_default(),
    })
}

/// Plan `edit` against `current` (the config file's text; `None` when there is none) with no lock and no file
/// access: what a plan needs that no file can tell. `path` names the file in messages only.
#[allow(
    dead_code,
    reason = "red-stage stub; the green's wizard dry run calls it"
)]
pub(crate) fn plan_text<F>(
    _path: &Path,
    _current: Option<&str>,
    _mode: CommentLoss,
    _edit: F,
) -> Result<PlanView, String>
where
    F: FnOnce(&mut Config) -> Result<SecretPlan, String>,
{
    Ok(PlanView::default())
}
