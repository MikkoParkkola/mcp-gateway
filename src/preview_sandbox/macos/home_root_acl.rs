// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! The preview root's ACL step and the ACL listing check, run through the
//! home image's own bounded tool runner.

use std::path::PathBuf;

use super::super::home::Root;
use super::{Hdiutil, Output, Ran};
use crate::preview_sandbox::Refusal;

/// The roots this process has prepared, each with the device and inode its
/// ACL step saw: the step and the leftover report run once per root in a
/// gateway run, and again if the root's path later names another folder.
static PREPARED: std::sync::Mutex<std::collections::BTreeMap<PathBuf, (u64, u64)>> =
    std::sync::Mutex::new(std::collections::BTreeMap::new());

/// Before the first preview under `root` in this process: strip the root's
/// ACL and confirm it is gone (refusing otherwise), then report what earlier
/// gateway runs left under it. Later calls for the same root folder do
/// nothing.
pub(crate) fn prepare_root(tool: &Hdiutil, root: &Root) -> Result<(), Refusal> {
    use std::os::unix::fs::MetadataExt as _;
    let identity = || {
        std::fs::symlink_metadata(root.path())
            .map(|meta| (meta.dev(), meta.ino()))
            .map_err(|e| Refusal::Step(format!("reading the preview home root ({e})")))
    };
    let mut prepared = PREPARED
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let before = identity()?;
    if prepared.get(root.path()) == Some(&before) {
        return Ok(());
    }
    strip_acl(tool, root)?;
    // The folder checked must be the folder cleared.
    if identity()? != before {
        return Err(Refusal::Step(
            "the preview home root changed while its access control list was cleared".to_owned(),
        ));
    }
    root.report_leftovers();
    prepared.insert(root.path().to_path_buf(), before);
    Ok(())
}

/// Remove every ACL entry from the root and refuse unless a listing then
/// shows none. An entry is inherited only from its parent's inheritable
/// entries, so nothing made below a clean root gets one. `-h` acts on a link
/// itself, never its target, and the root is checked before and after. The
/// step goes by path, not by descriptor, on purpose: the root is a private
/// folder of the gateway's user, so only a process of that same user could
/// swap it, and such a process can already change that user's ACLs. An
/// entry added after this check is not seen (a stated limit).
fn strip_acl(tool: &Hdiutil, root: &Root) -> Result<(), Refusal> {
    let refused = || {
        Refusal::Step("the preview home root's access control list could not be cleared".to_owned())
    };
    root.check()?;
    let path = root.path().as_os_str();
    let (stripped, _) = tool.run_program(
        &tool.chmod,
        &["-h".as_ref(), "-N".as_ref(), path],
        std::time::Instant::now() + tool.info,
        Output::Exit,
    );
    if stripped != Ran::Ok || !listed_without_acl(tool, root.path()) {
        return Err(refused());
    }
    root.check()
}

/// `ls -lde` of `path` exited 0 within its deadline and shows no ACL.
pub(super) fn listed_without_acl(tool: &Hdiutil, path: &std::path::Path) -> bool {
    let (listed, printed) = tool.run_program(
        &tool.ls,
        &["-lde".as_ref(), path.as_os_str()],
        std::time::Instant::now() + tool.info,
        Output::End,
    );
    listed == Ran::Ok && printed.complete && printed.closed && no_acl_listed(&printed.bytes)
}

/// `ls -lde` of one folder shows no ACL: exactly one line (each entry would
/// add a line) and no `+` after the mode.
pub(super) fn no_acl_listed(printed: &[u8]) -> bool {
    let Ok(text) = std::str::from_utf8(printed) else {
        return false;
    };
    let mut lines = text.lines();
    match (lines.next(), lines.next()) {
        (Some(first), None) => first
            .split_whitespace()
            .next()
            .is_some_and(|mode| !mode.contains('+')),
        _ => false,
    }
}
