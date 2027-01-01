// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! The guarded reads of a replace journal and its staged original, and how
//! the config read tells either from gateway.yaml.

use std::path::Path;

use super::{GuardedRead, SecretFile, UnreadConfig, read_guarded_file};
use crate::wiped_bytes::WipedText;

/// `path`, canonical; for a missing file, its canonical parent plus its name;
/// `path` itself when even the parent cannot be resolved.
pub(crate) fn canonical_or_parent(path: &Path) -> std::path::PathBuf {
    std::fs::canonicalize(path)
        .ok()
        .or_else(|| {
            let parent = path.parent().filter(|p| !p.as_os_str().is_empty());
            let parent = std::fs::canonicalize(parent.unwrap_or_else(|| Path::new("."))).ok()?;
            Some(parent.join(path.file_name()?))
        })
        .unwrap_or_else(|| path.to_path_buf())
}

/// Whether `path`, resolved against `base` when relative, is the replace
/// journal or staged original of some config:
/// the config its name would belong to is derived, recovery's own helpers
/// are applied to that config, and the results are compared canonical, so a
/// symlink to one, or a spelling through another directory, is still that
/// file. Nothing here is listed or opened, so nothing can fail open.
pub(super) fn is_recovery_file(base: &Path, path: &Path) -> bool {
    use crate::config_persistence::journal::{config_beside, journal_path, original_path};
    let target = canonical_or_parent(&base.join(path));
    config_beside(&target).is_some_and(|config| {
        [journal_path(&config), original_path(&config)]
            .iter()
            .any(|file| canonical_or_parent(file) == target)
    })
}

/// Whether `path` is the same file as its own replace journal or staged
/// original under another name (a hard link), which no path comparison sees.
/// Compared only for files that exist; a hard link between two different
/// configs is out of scope.
pub(super) fn is_linked_to_its_recovery_files(path: &Path) -> bool {
    use crate::config_persistence::journal::{journal_path, original_path};
    // A config that cannot be stat'ed has nothing to compare; the read that
    // follows reports it.
    file_identity(path).is_ok_and(|config| {
        [journal_path(path), original_path(path)]
            .iter()
            .any(|file| file_identity(file).is_ok_and(|id| id == config))
    })
}

/// (device, inode) of what `path` names, read without opening it, so a FIFO
/// cannot block the read.
#[cfg(unix)]
fn file_identity(path: &Path) -> std::io::Result<(u64, u128)> {
    use std::os::unix::fs::MetadataExt;
    let meta = std::fs::metadata(path)?;
    Ok((meta.dev(), u128::from(meta.ino())))
}

/// (volume serial, file id) of what `path` names, from a handle opened for
/// attributes only. Unix keeps its own stat above: the shared helper opens
/// the file there, which would block on a FIFO.
#[cfg(windows)]
fn file_identity(path: &Path) -> std::io::Result<(u64, u128)> {
    crate::security::transparency_log::rotation::path_id(path)
}

/// [`read_config_text`](super::read_config_text) for a replace journal or its
/// staged original: the same rule, with a refusal that never suggests fixing
/// the file's owner or mode ([`SecretFile::RecoveryFile`]).
///
/// # Errors
///
/// As [`read_config_text`](super::read_config_text).
pub(crate) fn read_recovery_text(
    path: &Path,
) -> std::result::Result<Option<WipedText>, UnreadConfig> {
    read_text_of(path, SecretFile::RecoveryFile)
}

/// [`read_recovery_text`] with a 1 MiB limit for the v2 recovery journal.
///
/// # Errors
///
/// As [`read_recovery_text`], also refusing an oversized journal.
pub(crate) fn read_recovery_journal_v2(
    path: &Path,
) -> std::result::Result<Option<WipedText>, UnreadConfig> {
    read_text_of(path, SecretFile::RecoveryJournalV2)
}

pub(super) fn read_text_of(
    path: &Path,
    what: SecretFile,
) -> std::result::Result<Option<WipedText>, UnreadConfig> {
    match read_guarded_file(path, what) {
        Ok(text) => Ok(Some(text)),
        Err(GuardedRead::Io(e)) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(GuardedRead::Io(e)) => Err(UnreadConfig::Failed(format!(
            "Cannot read {} {}: {e}",
            what.noun(),
            path.display()
        ))),
        Err(GuardedRead::Refused(text)) => Err(UnreadConfig::Refused(text)),
    }
}
