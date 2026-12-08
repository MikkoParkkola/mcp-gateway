// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! The `files` store: one new owner-only file per secret under
//! `<config dir>/secrets/`, referenced as `file:<absolute path>` (ADR-028
//! rule 4).

use std::io::Write as _;
use std::path::{Path, PathBuf};

use super::{SecretStore, StoreError, StoreKind, failed};

// Each call holds the directory by handle and reaches entries through it:
// unix by openat and friends, Windows by handle-relative NtCreateFile. One
// small API on both, so no entry path is joined on either.
#[cfg(unix)]
#[path = "files_unix.rs"]
mod sys;
#[cfg(not(unix))]
#[path = "files_other.rs"]
mod sys;

/// The `file:` reader's limit, 64 KiB, less the one newline a file may get.
const LIMIT: usize = 64 * 1024 - 1;

/// Owner-only secret files in one directory.
pub(crate) struct FilesStore {
    dir: PathBuf,
    /// Unix: the directory this instance first held; later calls must find it.
    pin: sys::Pin,
}

impl FilesStore {
    /// The store for a config in `config_dir`: `<config_dir>/secrets/`.
    pub(crate) fn new(config_dir: &Path) -> Self {
        Self {
            dir: config_dir.join("secrets"),
            pin: sys::Pin::default(),
        }
    }

    /// The directory holding this store's entries.
    pub(crate) fn entries_dir(&self) -> &Path {
        &self.dir
    }

    /// The directory for one call, judged before any entry is touched: on
    /// unix a real directory (a link is refused), this account's own, the one
    /// this instance pinned, and held by handle for the rest of the call.
    /// `None`: there is no directory, so nothing to protect.
    fn open(&self) -> Result<Option<sys::Dir>, StoreError> {
        sys::open(&self.dir, &self.pin)
    }
}

/// `name` as one entry of `secrets/`: one plain file name, never a path. Every
/// store call that names an entry checks it here first, so a caller that
/// skipped the name check cannot reach outside the directory: not with a
/// separator, a `.` or `..`, nor (on Windows) a drive prefix such as `C:x`,
/// which a path join would follow; `:` is refused everywhere so the rule is
/// one rule. A trailing `.` or space is refused too (everywhere, the same
/// way): Windows path opens strip it and the handle-relative create keeps it,
/// so the entry and its `file:` reference would name different files. So is
/// a Windows device name, which a `file:` reference by path would open as
/// the device ([`device_name`]).
/// (`settle_absent` names no entry; it uses the directory alone.)
fn entry(name: &str) -> Result<&str, StoreError> {
    let mut parts = Path::new(name).components();
    let plain = matches!(
        (parts.next(), parts.next()),
        (Some(std::path::Component::Normal(part)), None) if part == name
    );
    if !plain
        || name.contains([':', '\\', '\0'])
        || name.ends_with(['.', ' '])
        || device_name(name)
    {
        return Err(StoreError::Failed(
            "a secret entry name is not a file name".into(),
        ));
    }
    Ok(name)
}

/// A Windows reserved device name: `CON`, `PRN`, `AUX`, `NUL`, `CONIN$`,
/// `CONOUT$`, `COM1`-`COM9` or `LPT1`-`LPT9` (also with a superscript 1-3),
/// in any case, alone or before any extension, trailing spaces ignored as
/// Win32 ignores them. Refused on every platform, like `:`, so the rule is one
/// rule; store-made names never match.
fn device_name(name: &str) -> bool {
    let base = name.split('.').next().unwrap_or(name).trim_end_matches(' ');
    let upper = base.to_ascii_uppercase();
    if matches!(
        upper.as_str(),
        "CON" | "PRN" | "AUX" | "NUL" | "CONIN$" | "CONOUT$"
    ) {
        return true;
    }
    let numbered = upper.strip_prefix("COM").or_else(|| upper.strip_prefix("LPT"));
    matches!(
        numbered,
        Some("1" | "2" | "3" | "4" | "5" | "6" | "7" | "8" | "9" | "\u{b9}" | "\u{b2}" | "\u{b3}")
    )
}

/// No directory where one must be: the same error an operation on its path
/// would have met.
fn no_dir(what: &str) -> StoreError {
    failed(what, &std::io::ErrorKind::NotFound.into())
}

/// A pinned store found another directory, or none, at its path.
fn changed() -> StoreError {
    StoreError::Failed("the secrets directory changed since this store first opened it".into())
}

/// What an unlink left behind.
enum Unlinked {
    /// The name is gone.
    Gone,
    /// Windows: the post-delete check could not establish absence (another
    /// holder keeps the delete pending, or the look failed), so the outcome
    /// is open.
    // Only the non-unix side (`files_other.rs`) can leave a name behind.
    #[cfg(not(unix))]
    Unconfirmed,
}

impl SecretStore for FilesStore {
    crate::secret_store::sync_delete_holding!();
    fn kind(&self) -> StoreKind {
        StoreKind::Files
    }

    fn limit(&self) -> usize {
        LIMIT
    }

    // Unix: judged and made private through the handle (never chmod by path,
    // never another account's directory); Windows judges the DACL.
    fn probe(&self) -> Result<(), StoreError> {
        sys::probe(&self.dir, &self.pin)
    }

    fn exists(&self, name: &str) -> Result<bool, StoreError> {
        let name = entry(name)?;
        let Some(dir) = self.open()? else {
            return Ok(false);
        };
        dir.exists(name)
            .map_err(|e| failed("cannot inspect a secret file", &e))
    }

    fn create(&self, name: &str, value: &[u8]) -> Result<String, StoreError> {
        let name = entry(name)?;
        let dir = self
            .open()?
            .ok_or_else(|| no_dir("cannot create a secret file"))?;
        // The reference is text for the `file:` reader; nothing here opens it.
        let path = std::path::absolute(&self.dir)
            .map_err(|e| failed("cannot resolve the secrets directory", &e))?
            .join(name);
        // A path that is not UTF-8 could not reopen.
        let shown = path.to_str().map(str::to_owned).ok_or_else(|| {
            StoreError::Failed("the secrets directory path is not UTF-8".to_owned())
        })?;
        let mut file = match dir.create_private(name) {
            Ok(file) => file,
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                return Err(StoreError::Exists);
            }
            Err(e) => return Err(failed("cannot create a secret file", &e)),
        };
        // The `file:` reader drops one trailing `\n` or `\r\n`, so one `\n` is
        // added and the value reads back byte for byte. A value ending in CR
        // gets none: `CR` plus the added `\n` would read as one newline.
        let pad: &[u8] = if value.ends_with(b"\r") { b"" } else { b"\n" };
        file.write_all(value)
            .and_then(|()| file.write_all(pad))
            .and_then(|()| file.sync_all())
            .map_err(|e| failed("cannot write a secret file", &e))?;
        dir.sync(&self.dir)
            .map_err(|e| failed("cannot sync the secrets directory", &e))?;
        // The reference is a path, checked here once, at return: it must
        // still name the directory the entry went into, or it would resolve
        // elsewhere. Whoever reads the `file:` reference later resolves it by
        // path again; only a pinned store open checks it (a stated limit).
        // If the check fails, the create is refused and takes its entry back
        // through the handle (unix: compare its identity, then unlink by name;
        // Windows: delete through the entry's own unshared handle); the error
        // says if an entry was left or may remain.
        let still = self.open();
        if !matches!(still, Ok(Some(_))) {
            #[cfg(unix)]
            crate::held_dir::before_take_back(&self.dir);
            let why = match still {
                Err(e) => e.reason(),
                Ok(_) => "it is gone".to_owned(),
            };
            // The take-back owns the creating handle and closes it before the
            // sync (on Windows a classic delete lands only at the last close).
            let taken = dir
                .take_back(name, file)
                .and_then(|taken| dir.sync(&self.dir).map(|()| taken));
            let left = match taken {
                Ok(true) => String::new(),
                Ok(false) => "; another entry under that name is left in place".to_owned(),
                Err(e) => format!("; the new entry may remain: {e}"),
            };
            return Err(StoreError::Failed(format!(
                "the secrets directory changed while a secret was saved ({why}){left}"
            )));
        }
        Ok(format!("file:{shown}"))
    }

    fn delete(&self, name: &str) -> Result<(), StoreError> {
        let name = entry(name)?;
        // No directory: nothing to remove, and nothing to sync, which leaves
        // the outcome open as a failed sync does below.
        let Some(dir) = self.open()? else {
            return Err(StoreError::TimedOut);
        };
        match dir.unlink(name) {
            // Gone already (a delete that landed first): the same absence.
            Ok(Unlinked::Gone) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            // Not confirmed gone: another holder may keep the delete pending,
            // and a crash before it closes would leave the file. An open
            // outcome, so the mark stays for the listing's probe to settle.
            #[cfg(not(unix))]
            Ok(Unlinked::Unconfirmed) => return Err(StoreError::TimedOut),
            Err(e) => return Err(failed("cannot remove a secret file", &e)),
        }
        // Durable before the index marks it removed, or a crash could bring
        // the entry back with its index line already gone. The unlink has
        // happened, so a failed sync leaves the outcome open: a timeout, which
        // keeps the mark for the listing's probe to settle.
        dir.sync(&self.dir).map_err(|_| StoreError::TimedOut)
    }

    // An unlink seen before its folder sync is not durable yet: a crash could
    // bring the file back after the index marks it removed.
    fn settle_absent(&self, _name: &str) -> Result<(), StoreError> {
        let dir = self
            .open()?
            .ok_or_else(|| no_dir("cannot sync the secrets directory"))?;
        dir.sync(&self.dir)
            .map_err(|e| failed("cannot sync the secrets directory", &e))
    }
}
