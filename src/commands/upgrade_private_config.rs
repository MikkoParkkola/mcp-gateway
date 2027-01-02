// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! `mcp-gateway upgrade` on Windows makes a 3.x config file private before it
//! does anything else, so the strict read that follows accepts it.

use crate::cli::stdout::println;

use std::path::Path;

use super::super::config_write::RewriteMode;
use crate::private_fs::upgrade::{ConfigAccess, Repair, config_access_at, make_config_private};

/// Make the config at `path` private when [`config_access_at`] allows it.
/// Returns whether a preview left that to do.
///
/// # Errors
///
/// A pending write, as the real run refuses it; the strict read's refusal of a
/// file left to the user, which a preview would not meet; a failed change.
pub(super) fn make_private(path: &Path, mode: RewriteMode, quiet: bool) -> Result<bool, String> {
    crate::config_persistence::refuse_pending_journal(path)?;
    let access = config_access_at(path);
    if access.repair == Repair::ByUpgrade
        && mode == RewriteMode::Apply
        && let Err(e) = make_config_private(path)
    {
        // The refusal carries the lines that repair it by hand.
        strict_read(path).map_err(|why| format!("It was not made private: {e}. {why}"))?;
    }
    if !quiet {
        for line in lines(path, access, mode) {
            println!("{line}");
        }
    }
    if access.repair == Repair::ByUser {
        strict_read(path)?;
    }
    Ok(access.repair == Repair::ByUpgrade && mode == RewriteMode::DryRun)
}

/// The guarded read's refusal of the config at `path`, if it refuses it.
fn strict_read(path: &Path) -> Result<(), String> {
    use crate::config::UnreadConfig::{Failed, NotTheConfig, Refused};
    match crate::config::read_config_text(path) {
        Ok(_) => Ok(()),
        Err(Refused(why) | Failed(why) | NotTheConfig(why)) => Err(why),
    }
}

/// What to tell the user about the config's permissions.
pub(super) fn lines(path: &Path, access: ConfigAccess, mode: RewriteMode) -> Vec<String> {
    let mut lines = Vec::new();
    if access.repair == Repair::ByUpgrade {
        let (verb, effect) = match mode {
            RewriteMode::Apply => ("Made", "only your account can open it now"),
            RewriteMode::DryRun => ("Would make", "only your account could open it then"),
        };
        lines.push(format!(
            "{verb} {} private: {effect}. A gateway that runs under another account needs its own \
             config file.",
            path.display()
        ));
    }
    if access.others_read {
        lines.push(format!(
            "Other accounts could read {}. Replace the keys in it once it is private.",
            path.display()
        ));
    }
    lines
}
