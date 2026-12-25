// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! Preparing the preview root before a gateway run's first preview, in the
//! one order that is safe, and the ACL listing check, run through the home
//! image's own bounded tool runner.

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use super::super::home::Root;
use super::leftovers::{GatewayFolder, clear_leftovers};
use super::{Hdiutil, Output, Ran};
use crate::preview_sandbox::Refusal;

/// How long the first preview waits, at most, for what dead gateway runs
/// left to be cleared.
const CLEAR_BUDGET: Duration = Duration::from_secs(20);

/// What a gateway run's previews use once the root is prepared: the root,
/// this run's own folder (its lock held while this lives), and the tool,
/// whose every step holds a copy of that lock.
#[derive(Debug)]
pub(crate) struct Prepared {
    root: Root,
    folder: GatewayFolder,
    tool: Hdiutil,
}

impl Prepared {
    /// The preview root.
    #[cfg(target_os = "macos")]
    pub(crate) fn root(&self) -> &Root {
        &self.root
    }

    /// This gateway run's folder: each preview's folder is made in it.
    pub(crate) fn folder(&self) -> &GatewayFolder {
        &self.folder
    }

    /// The tool every later step runs, holding this run's lock.
    pub(crate) fn tool(&self) -> &Hdiutil {
        &self.tool
    }
}

/// The roots this process has prepared, each with the device and inode its
/// ACL step saw: preparing runs once per root in a gateway run, and again
/// if the root's path later names another folder or this run's own folder or
/// lock file is gone.
type Seen = std::collections::BTreeMap<PathBuf, ((u64, u64), Arc<Prepared>)>;
static PREPARED: std::sync::Mutex<Seen> = std::sync::Mutex::new(std::collections::BTreeMap::new());

/// Before every preview: the root under `temp` (the system's temporary
/// directory), prepared once per gateway run with the real tool.
#[cfg(target_os = "macos")]
pub(crate) fn prepare_root(temp: &Path) -> Result<Arc<Prepared>, Refusal> {
    prepare_with(&Hdiutil::system(), temp)
}

/// [`prepare_root`] with `tool`. In order: open the root; strip its ACL and
/// confirm it gone (refusing otherwise); make and lock this run's folder and
/// give the tool its hold; clear what dead runs left, within
/// [`CLEAR_BUDGET`]. Later calls for the same root folder return the same
/// result and run nothing, while this run's folder and lock file are still
/// the ones made; once either is gone, all of it runs again.
pub(crate) fn prepare_with(tool: &Hdiutil, temp: &Path) -> Result<Arc<Prepared>, Refusal> {
    use std::os::unix::fs::MetadataExt as _;
    let root = Root::open(temp)?;
    let identity = || {
        std::fs::symlink_metadata(root.path())
            .map(|meta| (meta.dev(), meta.ino()))
            .map_err(|e| Refusal::Step(format!("reading the preview home root ({e})")))
    };
    let mut prepared = PREPARED
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let before = identity()?;
    if let Some((seen, ready)) = prepared.get(root.path())
        && *seen == before
        && ready.folder.still_ours()
    {
        return Ok(Arc::clone(ready));
    }
    // Its lock goes with it unless a preview still holds it, so the clearing
    // below can take what it left.
    prepared.remove(root.path());
    strip_acl(tool, &root)?;
    // The folder checked must be the folder cleared.
    if identity()? != before {
        return Err(Refusal::Step(
            "the preview home root changed while its access control list was cleared".to_owned(),
        ));
    }
    let folder = GatewayFolder::make(&root)?;
    let mut tool = tool.clone();
    tool.hold = Some(folder.lock());
    clear_leftovers(&tool, &root, &folder, CLEAR_BUDGET);
    let ready = Arc::new(Prepared { root, folder, tool });
    prepared.insert(
        ready.root.path().to_path_buf(),
        (before, Arc::clone(&ready)),
    );
    Ok(ready)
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
