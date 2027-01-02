// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! `mcp-gateway upgrade` on Windows makes a 3.x config file private before it
//! does anything else, so the strict read that follows accepts it.

use crate::cli::stdout::println;

use std::path::Path;

use super::super::config_write::RewriteMode;
use crate::config::{UnreadConfig, check_is_the_config};
use crate::private_fs::upgrade::{ConfigAccess, Repair, config_access_at, make_config_private};

/// Make the config at `path` private when [`config_access_at`] allows it.
/// Returns whether a preview left that to do.
///
/// # Errors
///
/// A file that crash recovery keeps beside a config; a pending write, as the
/// real run refuses it; the strict read's refusal of a
/// file left to the user, which a preview would not meet; a failed change.
pub(super) fn make_private(path: &Path, mode: RewriteMode, quiet: bool) -> Result<bool, String> {
    check_is_the_config(path).map_err(reason)?;
    crate::config_persistence::refuse_pending_journal(path)?;
    let mut access = config_access_at(path);
    if access.repair == Repair::ByUpgrade && mode == RewriteMode::Apply {
        access = apply(path, access)?;
    }
    let (done, warning) = lines(path, access, mode, quiet);
    if let Some(done) = done {
        println!("{done}");
    }
    if let Some(warning) = warning {
        eprintln!("{warning}");
    }
    if access.repair == Repair::ByUser {
        strict_read(path)?;
    }
    Ok(access.repair == Repair::ByUpgrade && mode == RewriteMode::DryRun)
}

/// Make it private; `seen` is the verdict that allowed it. Returns the verdict
/// to report: whether this run did it, and the readers either look saw.
pub(super) fn apply(path: &Path, seen: ConfigAccess) -> Result<ConfigAccess, String> {
    let (others_read, made) = make_config_private(path);
    let others_read = others_read || seen.others_read;
    let repair = match made {
        Ok(()) => Repair::ByUpgrade,
        Err(e) => {
            // The refusal carries the lines that repair it by hand.
            strict_read(path).map_err(|why| {
                let warning =
                    others_could_read(path, others_read).map_or_else(String::new, |w| w + " ");
                format!("It was not made private: {e}. {warning}{why}")
            })?;
            // Another program made it private, or removed it.
            Repair::NotNeeded
        }
    };
    Ok(ConfigAccess {
        repair,
        others_read,
    })
}

/// The guarded read's refusal of the config at `path`, if it refuses it.
fn strict_read(path: &Path) -> Result<(), String> {
    crate::config::read_config_text(path)
        .map(drop)
        .map_err(reason)
}

fn reason(unread: UnreadConfig) -> String {
    use UnreadConfig::{Failed, NotTheConfig, Refused};
    match unread {
        Refused(why) | Failed(why) | NotTheConfig(why) => why,
    }
}

/// What to tell the user about the config's permissions: what was done, for
/// stdout, and a warning, for stderr. `quiet` keeps the warning: after the
/// repair nothing can show it again.
pub(super) fn lines(
    path: &Path,
    access: ConfigAccess,
    mode: RewriteMode,
    quiet: bool,
) -> (Option<String>, Option<String>) {
    let (verb, effect) = match mode {
        RewriteMode::Apply => ("Made", "only your account can open it now"),
        RewriteMode::DryRun => ("Would make", "only your account could open it then"),
    };
    let done = (access.repair == Repair::ByUpgrade && !quiet).then(|| {
        format!(
            "{verb} {} private: {effect}. A gateway that runs under another account needs its own \
             config file.",
            path.display()
        )
    });
    (done, others_could_read(path, access.others_read))
}

/// The advice for a config that an account other than the user, SYSTEM and
/// Administrators could read.
fn others_could_read(path: &Path, others_read: bool) -> Option<String> {
    others_read.then(|| {
        format!(
            "Other accounts could read {}. Replace the keys in it once it is private.",
            path.display()
        )
    })
}
