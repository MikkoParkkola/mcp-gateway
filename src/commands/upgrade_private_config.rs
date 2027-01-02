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
    if access.repair == Repair::ByUpgrade && mode == RewriteMode::Apply {
        make_config_private(path)
            .map_err(|e| format!("Failed to make {} private: {e}", path.display()))?;
    }
    if !quiet {
        for line in lines(path, access, mode) {
            println!("{line}");
        }
    }
    if access.repair == Repair::ByUser {
        crate::config::read_config_text(path).map_err(|e| {
            use crate::config::UnreadConfig as U;
            let (U::Refused(why) | U::Failed(why) | U::NotTheConfig(why)) = e;
            why
        })?;
    }
    Ok(access.repair == Repair::ByUpgrade && mode == RewriteMode::DryRun)
}

/// What to tell the user about the config's permissions.
pub(super) fn lines(path: &Path, access: ConfigAccess, mode: RewriteMode) -> Vec<String> {
    let mut lines = Vec::new();
    if access.repair == Repair::ByUpgrade {
        let (made, only) = match mode {
            RewriteMode::Apply => ("Made", "only your account can open it now"),
            RewriteMode::DryRun => ("Would make", "only your account could open it then"),
        };
        lines.push(format!(
            "{made} {} private: {only}. A gateway that runs under another account needs its own \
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
