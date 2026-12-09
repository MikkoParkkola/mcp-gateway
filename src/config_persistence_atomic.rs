// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! The shared atomic writer.

#[cfg(not(unix))]
use std::io::Write;
use std::path::{Path, PathBuf};

/// The access a replaced file gets. The owner rules differ by platform; see
/// [`write_atomic`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FileMode {
    /// Unix: mode 0600 whatever the target had. That is the mode bits only:
    /// Linux and Android also drop an access list the new file got from its
    /// folder, but macOS does not strip one, so on macOS an inherited ACL can
    /// still let other users in. Windows: the new file is owned by the account
    /// the gateway runs as (its token user) and carries a protected DACL with
    /// one entry, for that account. A volume that keeps no access lists (FAT,
    /// exFAT) cannot hold either, so a `Private` save there is refused: the
    /// target is not replaced, and the empty scratch the create made is
    /// deleted, or, when that deletion fails, the failure is appended to the
    /// error and the empty scratch stays. Which existing Windows targets may
    /// be replaced: see [`write_atomic`].
    Private,
    /// On unix the mode bits are kept or narrowed, never widened; see
    /// `inherit_mode`. Access can still be wider than the mode bits show: on
    /// macOS an ACL entry inherited from the folder is not stripped. With no
    /// regular file to inherit from, the new file gets the platform's normal
    /// creation defaults (on unix the umask, or the folder's default ACL). On
    /// unix the group
    /// is kept when the process may take it; the full mode is kept only when
    /// the group matched and both files are proven to carry no POSIX access
    /// ACL (only Linux and Android can prove it), otherwise the mode is cut
    /// to the owner's bits. On Windows, on a volume that keeps access lists,
    /// the owner and access list of the target as the writer inspected it are
    /// kept or the save is refused (the rename does not check it again; see
    /// [`write_atomic`]); on a volume without access list support the file is
    /// created with the defaults.
    Inherit,
}

/// What a symlink at `path` means.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Symlink {
    /// Write through to the link's target, keeping the link (MIK-8153).
    Follow,
    /// Replace the link itself, as a plain rename over `path` does.
    Replace,
}

/// Replace `path` with `bytes` atomically. A failure before the rename leaves the
/// old file untouched, and the writer then tries to remove its scratch; see
/// below for when that removal can fail. NO directory fsync: a failure after
/// the rename would report a committed write as failed (MIK-8664 AC PR7.8).
///
/// Owner rules. On unix, for a regular file the writer finds at the path when
/// the save begins (its snapshot), the new file belongs to that snapshot's
/// owner. A process that may hand a file over
/// (root) does so, so a gateway running as root no longer turns a user's file
/// into a root-owned one. Any other process saving a file someone else owns
/// is refused with `foreign-owner`.
///
/// On Windows, on a volume that keeps access lists, a `Private` save replaces
/// an existing target only when its owner is one of two accounts: the account
/// the gateway runs as (its token user), or the default owner its token gives
/// new files (the Administrators group for an elevated gateway). Any other
/// owner, or none, is refused with `foreign-owner` before any scratch exists.
/// Before that test, a target that cannot be opened to read its owner, a
/// volume that cannot be asked whether it keeps access lists, an owner that
/// cannot be read, and a token whose user or default owner cannot be read
/// are each refused with `descriptor-unreadable`; that also comes before the
/// no-ACL refusal below.
/// The new file is then owned by the gateway's own account (see
/// [`FileMode::Private`]), so an Administrators-owned target becomes owned by
/// that account. On a volume without access lists the owner is not checked,
/// and the private create itself refuses (see [`FileMode::Private`]).
///
/// A Windows `Inherit` save over an existing target, on a volume that keeps
/// access lists, keeps the target's owner and access list or is refused; on a
/// volume without access list support it creates the file with the default
/// settings (see [`FileMode::Inherit`]). On Windows both modes judge the entry
/// the writer inspected before creating its scratch; the rename does not
/// check it again, so an entry swapped in after that is replaced unchecked.
/// A symlink replaced in place
/// (`Symlink::Replace`), or no file at all, has no owner to keep.
///
/// On unix the writer tries to remove its scratch file on every failure. The
/// four refusals below leave the target untouched; if removing the scratch
/// itself fails, that error is returned instead and the scratch can stay.
/// Off unix the writer also tries, and in most paths a removal that fails is
/// not reported: the original error is returned and the scratch can stay.
/// Two Windows paths do report it: an `Inherit` scratch created with the
/// target's protected list that then fails its check returns the removal
/// error instead, and the no-ACL private-create refusal appends it to its
/// message.
/// Each refusal is an
/// `io::ErrorKind::PermissionDenied` error whose message starts with its
/// code:
/// - `foreign-owner`: the target's owner fails the owner rules above. Run the
///   gateway as that owner or give it the file.
/// - `target-changed`: the check just before the rename found that the
///   target no longer matched the writer's snapshot, or that the new copy no
///   longer had the owner, group and mode it was given (on Linux and Android
///   also its labels and stripped ACL), or that the scratch's name no longer
///   names the open scratch, usually because another process
///   replaced or changed one of them. Save again. A
///   change made after that check and before the rename is not caught.
/// - `label-not-kept` (Linux, Android): the target's `SELinux` or SMACK label
///   could not be read, could not be set on the new file, or did not read
///   back. Allow the gateway to read and set it or drop the label.
/// - `acl-not-kept` (macOS): the first open of the target was denied, so its
///   access control list cannot be checked. Make sure the gateway can open
///   the file: read access on it and execute (traverse) permission on each
///   folder above it, then save again. The mode is still
///   cut to owner bits, as `Inherit` says, because macOS cannot show an ACL
///   is absent.
///
/// Other failures come back as ordinary I/O errors without a code, for
/// example the operating system's error when a root `chown` is refused.
/// Windows has its own codes for an access list that cannot be kept
/// (`acl-mismatch`, `security-label` and others); see the Windows module.
pub fn write_atomic(
    path: &Path,
    bytes: &[u8],
    mode: FileMode,
    link: Symlink,
) -> std::io::Result<()> {
    write_atomic_observed(path, bytes, mode, link, |_| {}, || Ok(()))
}

/// [`write_atomic`] with `check` run once the scratch's bytes are written and
/// synced, before the rename (on unix also before the scratch's access is
/// settled; elsewhere after the scratch is closed): an `Err` leaves `path`
/// untouched, and the writer tries to remove the scratch as above. Config history's save checks there that its
/// record is still the store's newest (design D-2), so a save past its
/// deadline never renames over newer history.
pub(crate) fn write_atomic_checked(
    path: &Path,
    bytes: &[u8],
    mode: FileMode,
    link: Symlink,
    check: impl FnOnce() -> std::io::Result<()>,
) -> std::io::Result<()> {
    write_atomic_observed(path, bytes, mode, link, |_| {}, check)
}

/// [`write_atomic_observed`] for tests outside this module (lead ruling
/// 2026-10-26): the capability writer's tests inject a failure at the rename
/// through it. Test builds with the web UI only (the writer's only
/// build), so production code cannot reach the observed variant.
#[cfg(all(test, feature = "webui"))]
pub(crate) fn write_atomic_observed_for_test(
    path: &Path,
    bytes: &[u8],
    mode: FileMode,
    link: Symlink,
    observe: impl FnOnce(&std::fs::File),
) -> std::io::Result<()> {
    write_atomic_observed(path, bytes, mode, link, observe, || Ok(()))
}

/// `write_atomic` with `observe` called on the open scratch after `sync_all`
/// and before its access settles: the seam that pins "nobody else can open it
/// while the bytes go in". `check` runs as [`write_atomic_checked`] says.
fn write_atomic_observed(
    path: &Path,
    bytes: &[u8],
    mode: FileMode,
    link: Symlink,
    observe: impl FnOnce(&std::fs::File),
    check: impl FnOnce() -> std::io::Result<()>,
) -> std::io::Result<()> {
    // The rename destination: through the link (MIK-8153) or onto it.
    let target: PathBuf = match link {
        Symlink::Follow => crate::identity_grants::journal::resolved(path),
        Symlink::Replace => path.to_path_buf(),
    };
    write_at(&target, bytes, mode, observe, check)
}

/// The save off unix: the writer keeps the mode (`Inherit`) and, on Windows,
/// the access list; see `windows` for its owner rule.
#[cfg(not(unix))]
fn write_at(
    target: &Path,
    bytes: &[u8],
    mode: FileMode,
    observe: impl FnOnce(&std::fs::File),
    check: impl FnOnce() -> std::io::Result<()>,
) -> std::io::Result<()> {
    // The target's metadata, when there is a file to inherit from. A symlink
    // at the destination is not one: the rename swaps the link itself away,
    // so there is no mode to keep. Absence reads as absent; any other stat
    // failure is returned before any scratch is created: under `Inherit` so a
    // target we could not stat is never replaced by a wider default-mode
    // file, and under `Private` on Windows so its owner check is never
    // skipped.
    let stat = std::fs::symlink_metadata(target);
    #[cfg(all(test, windows))]
    let stat = match windows::test_seams::METADATA_ERROR.with(std::cell::Cell::get) {
        Some(code) => Err(std::io::Error::from_raw_os_error(code)),
        None => stat,
    };
    let target_meta = match stat {
        Ok(meta) if !meta.file_type().is_symlink() => Some(meta),
        Ok(_) => None,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
        Err(e) => {
            if matches!(mode, FileMode::Inherit) || cfg!(windows) {
                return Err(e);
            }
            None
        }
    };
    // Windows: `Private` replaces only a target whose owner passes
    // `windows::private_owner_allows`, before any scratch; the scratch itself
    // follows the private creation policy of `create_new_private` (WRITER.5).
    #[cfg(windows)]
    if mode == FileMode::Private && target_meta.is_some() {
        windows::private_owner_allows(target)?;
    }
    let (mut file, scratch) = create_scratch(
        target,
        super::next_scratch_seed(),
        scratch_create_for(mode, target_meta.as_ref()),
    )?;
    // Leave no debris behind on any failure before the rename. The scratch
    // name is unique per call, so without cleanup each failure would strand
    // one more file next to the target.
    let cleanup = |leftover: &Path| {
        let _ = std::fs::remove_file(leftover);
    };
    // Write through the handle the exclusive create returned. Reopening by
    // path would reopen the gap the exclusive create just closed.
    let written = file.write_all(bytes).and_then(|()| file.sync_all());
    if let Err(e) = written {
        // Close before cleanup: Windows cannot delete a file held open
        // without delete sharing.
        drop(file);
        cleanup(&scratch);
        return Err(e);
    }
    #[cfg(test)]
    let staged = super::crash_fs::stage(target, &scratch, bytes);
    observe(&file);
    // Closed before the rename: Windows renames only a closed file.
    drop(file);
    if let Err(e) = check() {
        cleanup(&scratch);
        return Err(e);
    }
    if let Err(e) = super::rename_with_retry(&scratch, target) {
        cleanup(&scratch);
        return Err(e);
    }
    #[cfg(test)]
    if let Some(staged) = staged {
        super::crash_fs::bind(target, staged);
    }
    Ok(())
}

/// The typed code a writer refusal carries (`foreign-owner`,
/// `target-changed`, ...), or `None` when `e` is not one.
#[cfg(all(test, unix))]
pub(crate) fn refusal_code(e: &std::io::Error) -> Option<&'static str> {
    writer_refusal(e).map(|(code, _)| code)
}

/// A save the writer turned down: its code and the sentence the user reads,
/// which names the file and user ids only, so a caller may show it as is.
/// `None` for any other error, and off unix, where refusals carry no type.
pub(crate) fn writer_refusal(e: &std::io::Error) -> Option<(&'static str, String)> {
    #[cfg(unix)]
    {
        e.get_ref()
            .and_then(|inner| inner.downcast_ref::<unix::WriterRefusal>())
            .map(|refusal| (refusal.code, refusal.to_string()))
    }
    #[cfg(not(unix))]
    {
        let _ = e;
        None
    }
}

/// Remove the scratch of a refused save. A scratch that stays is not a clean
/// refusal, so its removal error is returned instead: a writer refusal then
/// always means nothing was left behind.
#[cfg_attr(not(any(unix, windows)), allow(dead_code))]
fn drop_scratch(scratch: &std::path::Path, refused: std::io::Error) -> std::io::Error {
    match std::fs::remove_file(scratch) {
        Err(kept) if kept.kind() != std::io::ErrorKind::NotFound => {
            // The returned error is the cleanup's; the cause stays in the log.
            tracing::warn!(cause = %refused, cleanup = %kept, "a refused save left its scratch");
            kept
        }
        _ => refused,
    }
}

// Windows `Inherit` keeps the target's access list.
#[cfg(windows)]
#[path = "config_persistence_atomic_windows.rs"]
mod windows;

// Unix: how a replacement takes the target's group and mode.
#[cfg(unix)]
#[path = "config_persistence_atomic_unix.rs"]
mod unix;
#[cfg(all(test, unix))]
pub(crate) use unix::seams as writer_seams;
#[cfg(unix)]
use unix::write as write_at;
#[cfg(all(test, unix))]
use unix::{AclPresence, GidMatch, inherit_mode};

/// How a scratch file is created.
#[derive(Clone, Copy)]
enum ScratchCreate {
    /// Owner-only from creation, via [`create_new_private`].
    #[cfg(not(unix))]
    Private,
    /// Unix: mode 0000, so nobody but the writer, through the descriptor the
    /// create returns, can open it until its access is settled.
    #[cfg(unix)]
    Closed,
    /// Default creation: the umask mode on unix, the directory's inherited
    /// ACL on Windows.
    Default,
    /// Windows `Inherit` over an existing target: the target's access list,
    /// checked before any byte is written.
    #[cfg(windows)]
    KeepTarget,
}

/// How the scratch for a (`mode`, `target`) write is created: private
/// from creation whenever the bytes must never sit in a wider file.
#[cfg(not(unix))]
fn scratch_create_for(mode: FileMode, target: Option<&std::fs::Metadata>) -> ScratchCreate {
    match mode {
        FileMode::Private => ScratchCreate::Private,
        // Unix: the mode step narrows the scratch after the sync, so the bytes
        // sit in a private file until then. Windows: the scratch is created
        // with the target's access list and checked before the write.
        FileMode::Inherit if target.is_some() && cfg!(unix) => ScratchCreate::Private,
        #[cfg(windows)]
        FileMode::Inherit if target.is_some() => ScratchCreate::KeepTarget,
        FileMode::Inherit => ScratchCreate::Default,
    }
}

/// Claim a scratch file next to `path` that no other writer holds, created
/// per `create`, through the parent's one candidate loop
/// ([`super::claim_scratch`]), with `io::Error`s for the shared atomic writer.
///
/// # Errors
///
/// Returns an error when every candidate name is taken, or on any I/O failure
/// other than a collision.
fn create_scratch(
    path: &Path,
    first: u64,
    create: ScratchCreate,
) -> std::io::Result<(std::fs::File, PathBuf)> {
    super::claim_scratch(path, first, |candidate| match create {
        #[cfg(not(unix))]
        ScratchCreate::Private => super::create_new_private(candidate),
        #[cfg(unix)]
        ScratchCreate::Closed => {
            use std::os::unix::fs::OpenOptionsExt as _;
            std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o000)
                .open(candidate)
        }
        ScratchCreate::Default => std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(candidate),
        #[cfg(windows)]
        ScratchCreate::KeepTarget => create_kept(path, candidate),
    })
    .map_err(|e| match e {
        super::ScratchClaimError::AllTaken => std::io::Error::other(format!(
            "{} scratch names next to {} were all in use",
            super::SCRATCH_ATTEMPTS,
            path.display()
        )),
        super::ScratchClaimError::Io(e) => e,
    })
}

/// The Windows `KeepTarget` scratch: the target's list when it is protected,
/// else a default create checked against the target. Refused before any byte
/// is written, with no scratch left.
#[cfg(windows)]
fn create_kept(target: &Path, candidate: &Path) -> std::io::Result<std::fs::File> {
    finish_kept(windows::prepare(target, candidate)?, target, candidate)
}

/// Turn the Windows decision into the scratch file: the kept one, or a
/// default create, checked when the volume keeps lists.
#[cfg(windows)]
fn finish_kept(
    decision: windows::KeptScratch,
    target: &Path,
    candidate: &Path,
) -> std::io::Result<std::fs::File> {
    use windows::KeptScratch;
    match decision {
        KeptScratch::Kept(file) => Ok(file),
        KeptScratch::NoAcls => std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(candidate),
        KeptScratch::Default(source) => {
            // The owner alone: the folder supplies the inherited list, and
            // the target's owner is kept (or the create is refused).
            let file = windows::create_like(
                candidate,
                &source,
                crate::win_acl::CopyWith::OwnerOnly,
                target,
            )?;
            if let Err(e) = windows::verify(&file, &source, target) {
                drop(file);
                let _ = std::fs::remove_file(candidate);
                return Err(e);
            }
            Ok(file)
        }
    }
}

/// Copy `src` to `dst` (a backup), keeping `src`'s access: on unix it is made
/// like a save with `src` as the model (its owner kept or `foreign-owner`
/// refused, never a wider mode, a link at `dst` replaced, the bytes and the
/// model read through one descriptor); on Windows, where a copy takes the
/// folder's list instead, the bytes are written to a scratch created with
/// `src`'s list (checked as an `Inherit` save is) and renamed over `dst`.
///
/// # Errors
///
/// Returns the copy's I/O error, or on Windows a refusal when `src`'s list
/// cannot be copied exactly; `dst` is then left as it was.
pub fn copy_keeping_access(src: &Path, dst: &Path) -> std::io::Result<()> {
    #[cfg(unix)]
    {
        unix::copy(src, dst)
    }
    #[cfg(windows)]
    {
        use std::io::Read as _;
        // One handle, following links, for both the bytes and the access
        // list: nothing swapped in by name between the two reads can pair
        // these bytes with another file's list. Plain read access carries
        // READ_CONTROL.
        let mut source = std::fs::File::open(src)?;
        let mut bytes = Vec::new();
        source.read_to_end(&mut bytes)?;
        let (mut file, scratch) =
            super::claim_scratch(dst, super::next_scratch_seed(), |candidate| {
                finish_kept(
                    windows::prepare_from(&source, src, candidate)?,
                    src,
                    candidate,
                )
            })
            .map_err(|e| match e {
                super::ScratchClaimError::AllTaken => std::io::Error::other(format!(
                    "{} scratch names next to {} were all in use",
                    super::SCRATCH_ATTEMPTS,
                    dst.display()
                )),
                super::ScratchClaimError::Io(e) => e,
            })?;
        if let Err(e) = file.write_all(&bytes).and_then(|()| file.sync_all()) {
            drop(file);
            let _ = std::fs::remove_file(&scratch);
            return Err(e);
        }
        drop(file);
        super::rename_with_retry(&scratch, dst).inspect_err(|_| {
            let _ = std::fs::remove_file(&scratch);
        })
    }
}

#[cfg(tp3)]
#[cfg(all(test, unix))]
#[path = "config_persistence_atomic_tests.rs"]
mod atomic_tests;

// WRITER.7: the pin, the order and the backup, unprivileged.
#[cfg(tp3)]
#[cfg(all(test, unix))]
#[path = "config_persistence_pin_tests.rs"]
mod pin_tests;

// Linux only: writes POSIX ACL xattrs, which only the Linux probe reads.
#[cfg(tp3)]
#[cfg(all(test, any(target_os = "linux", target_os = "android")))]
#[path = "config_persistence_acl_tests.rs"]
mod acl_tests;

// WRITER.6: the target's security labels, through the injected store.
#[cfg(tp3)]
#[cfg(all(test, any(target_os = "linux", target_os = "android")))]
#[path = "config_persistence_label_tests.rs"]
mod label_tests;

// Windows: an `Inherit` save keeps the target's access list on Windows.
#[cfg(tp3)]
#[cfg(all(test, windows))]
#[path = "config_persistence_winacl_tests.rs"]
mod winacl_tests;

// WRITER.5: a Windows `Private` save checks the target's owner or refuses.
#[cfg(tp3)]
#[cfg(all(test, windows))]
#[path = "config_persistence_winpriv_tests.rs"]
mod winpriv_tests;

// The same, through each runtime state caller.
#[cfg(tp3)]
#[cfg(all(test, windows))]
#[path = "config_persistence_winacl_callers_tests.rs"]
mod winacl_callers_tests;
