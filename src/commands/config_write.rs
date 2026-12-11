// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! How a CLI command writes gateway.yaml: through the in-place splice,
//! refusing a write it cannot make in place unless `--force` is given
//! (MIK-8017).

use std::path::Path;

use mcp_gateway::cli_support::SecretPlan;
use mcp_gateway::config::Config;
pub use mcp_gateway::config_persistence::CommentLoss;
use mcp_gateway::config_persistence::{Applied, edit_config_text, plan_config};

use super::backend_url_keys::{UrlRewrite, rewrite_url_aliases};

/// `--force` rewrites a file the change cannot be made in place in; without
/// it that write is refused and nothing is written.
pub fn comment_loss(force: bool) -> CommentLoss {
    if force {
        CommentLoss::Rewrite
    } else {
        CommentLoss::Refuse
    }
}

/// Plan `edit` on `path`, then apply the plan; the error is a message ready
/// to print. The load, `edit` and the write share one hold of the config
/// lock, so another writer's change is never overwritten. `edit` returns the
/// literals it moves to the secret store (`SecretPlan::none()` for none).
///
/// A write that keeps the file's comments but removes an entry names the
/// comment lines that went with that entry. A write that cannot be made in
/// place is refused, naming any comment lines, or under `--force` rewrites
/// the file in full and names the lines it dropped.
pub fn write<F>(path: &Path, mode: CommentLoss, edit: F) -> Result<Applied, String>
where
    F: FnOnce(&mut Config) -> Result<SecretPlan, String>,
{
    let applied = plan_config(path, mode, edit)?.apply()?;
    let dropped = &applied.dropped;
    if !dropped.is_empty() {
        // A removed entry, or a `--force` full rewrite, takes comments with
        // it; say which lines, never their text.
        eprintln!(
            "Note: comments dropped by this write ({}): {}",
            path.display(),
            dropped.join("; ")
        );
    }
    Ok(applied)
}

/// Plan `edit` on `path` as `write` does and print, on `out`, what it would change; nothing is written. The plan is
/// returned still holding the config lock, for a caller that reads the planned config before dropping it. A refusal
/// is `write`'s own, message for message, and prints no preview.
pub(crate) fn preview<F>(
    path: &Path,
    mode: CommentLoss,
    edit: F,
    out: &mut dyn std::io::Write,
) -> Result<mcp_gateway::config_persistence::ConfigPlan, String>
where
    F: FnOnce(&mut Config) -> Result<SecretPlan, String>,
{
    let plan = plan_for_preview(path, mode, edit)?;
    super::dry_run::print_plan(out, path, plan.view());
    Ok(plan)
}

/// `preview` without the print, for a caller that adds to the view first (the setup wizard's merge skips): the plan
/// and the target check `apply` would make, writing nothing.
pub(crate) fn plan_for_preview<F>(
    path: &Path,
    mode: CommentLoss,
    edit: F,
) -> Result<mcp_gateway::config_persistence::ConfigPlan, String>
where
    F: FnOnce(&mut Config) -> Result<SecretPlan, String>,
{
    let plan = plan_config(path, mode, edit)?;
    plan.check_target()?;
    Ok(plan)
}

/// Whether a config write saves the file or only reports what it would change (`--dry-run`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum RewriteMode {
    /// Save the change.
    Apply,
    /// Report only, writing nothing (`--dry-run`).
    DryRun,
}

impl RewriteMode {
    /// The mode a `--dry-run` flag selects.
    pub(crate) fn from_dry_run(dry_run: bool) -> Self {
        if dry_run { Self::DryRun } else { Self::Apply }
    }
}

/// Where and how a CLI command writes the config: the file, what a write that cannot be made in place does
/// (`--force`), and whether it writes at all (`--dry-run`). Built only by `add`, which needs the `webui` feature.
#[cfg(feature = "webui")]
#[derive(Clone, Copy, Debug)]
pub(crate) struct ConfigWrite<'a> {
    /// The config file.
    pub(crate) path: &'a Path,
    /// Refuse a write that cannot be made in place, or rewrite the file.
    pub(crate) loss: CommentLoss,
    /// Save the change, or only print it.
    pub(crate) mode: RewriteMode,
}

/// Rewrite every backend's `http_url` or `ws_url` in the config at `path` as
/// `url`, saving only when a line changed and `mode` applies. The error is a
/// message ready to print.
///
/// The saved text is read under the config lock through the guard every
/// loader uses (`edit_config_text`), so a write landing before the save is
/// kept (MIK-8042) and a file another account can change is refused. A dry
/// run writes nothing: it reads the file once, takes no lock, and only
/// reports.
pub(crate) fn rewrite_url_aliases_in(path: &Path, mode: RewriteMode) -> Result<UrlRewrite, String> {
    if mode == RewriteMode::DryRun {
        // Refuses a FIFO or a device at once; the text only feeds the report.
        let text = super::regular_file::read_regular_text(path)
            .map_err(|e| format!("Failed to read {}: {e}", path.display()))?;
        refuse_unreadable(path, &text)?;
        return Ok(rewrite_of(&text));
    }
    let mut done = None;
    edit_config_text(path, |current| {
        let text =
            current.ok_or_else(|| format!("Failed to read {}: it was removed", path.display()))?;
        refuse_unreadable(path, text)?;
        let rewrite = rewrite_of(text);
        // Saved exactly when some pass changed the text.
        let saved = rewrite.saves.then(|| rewrite.text.clone());
        done = Some(rewrite);
        Ok(saved)
    })?;
    Ok(done.expect("edit_config_text ran the edit"))
}

/// Refuse a config that will not load because it cannot be read as a mapping
/// of keys: saying "nothing changed" would let `upgrade` pass on it
/// (MIK-8044). An empty or comments-only file reads as an empty mapping,
/// loads as the defaults, and passes. The reason names a line and column, never the parser's own
/// message, which can quote a value from the file (a secret, say), except a
/// MIK-8639 guard refusal, which is value-free by construction and is reported
/// in the guard's own words.
fn refuse_unreadable(path: &Path, text: &str) -> Result<(), String> {
    if super::retired_config_keys::loose(text).is_some() {
        return Ok(());
    }
    let why = match crate::yaml::from_str::<crate::yaml::Value>(text) {
        Ok(doc) if doc.is_mapping() => "it has a key the gateway's loader cannot read".to_owned(),
        Ok(_) => "its top level is not a mapping of keys".to_owned(),
        Err(e) => {
            if e.limit().is_some() {
                e.to_string()
            } else {
                e.location().map_or_else(
                    || "it is not valid YAML".to_owned(),
                    |at| {
                        format!(
                            "it is not valid YAML at line {}, column {}",
                            at.line(),
                            at.column()
                        )
                    },
                )
            }
        }
    };
    Err(format!(
        "{} could not be read as a config: {why}; nothing was upgraded.",
        path.display()
    ))
}

/// The URL alias rewrite of `text`, with the removed keys dropped and the
/// plaintext API keys hashed in the same pass, so the file is written once.
fn rewrite_of(text: &str) -> UrlRewrite {
    let mut rewrite = rewrite_url_aliases(text, None);
    let (dropped, removed) = super::retired_config_keys::drop_removed_keys(&rewrite.text);
    rewrite.removed = removed;
    if let Some(text) = dropped {
        rewrite.text = text;
    }
    let (hashed, api_keys) = super::api_key_rewrite::hash_plaintext_api_keys(&rewrite.text);
    rewrite.api_keys = api_keys;
    if let Some(text) = hashed {
        rewrite.text = text;
    }
    rewrite.saves = rewrite.text != text;
    rewrite
}

#[cfg(tp2)]
#[cfg(test)]
#[path = "config_write_tests.rs"]
mod tests;
