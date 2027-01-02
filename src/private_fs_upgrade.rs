// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! The config file `mcp-gateway upgrade` may make private itself: 3.x left it
//! with the permissions of its folder, which the guarded read refuses.

use std::fs::{File, OpenOptions};
use std::io;
use std::os::windows::fs::OpenOptionsExt as _;
use std::path::Path;

use windows_sys::Win32::Foundation::GENERIC_READ;
use windows_sys::Win32::Storage::FileSystem::{
    FILE_ATTRIBUTE_DIRECTORY, FILE_ATTRIBUTE_REPARSE_POINT, FILE_FLAG_BACKUP_SEMANTICS,
    FILE_READ_ATTRIBUTES, FILE_READ_DATA, READ_CONTROL, WRITE_DAC,
};

use super::{
    GENERIC_ALL, INHERIT_ONLY, PrivacyRefusal, WRITE_BITS, attributes, is_system_or_admins,
    privacy_refusals, refusal_detail, refusals, runnable_path, user,
};
use crate::win_acl::{Ace, Inspection, Sid};

/// Who may make a config file private.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Repair {
    /// Nobody has to: it is private.
    NotNeeded,
    /// `mcp-gateway upgrade`: the repair only takes access away, from a file
    /// whose content only the user, SYSTEM and Administrators can have changed.
    ByUpgrade,
    /// The user, by hand.
    ByUser,
}

/// The verdict on a config file, and whether an account other than the user,
/// SYSTEM and Administrators can read it.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct ConfigAccess {
    pub(crate) repair: Repair,
    pub(crate) others_read: bool,
}

const fn by_user(others_read: bool) -> ConfigAccess {
    ConfigAccess {
        repair: Repair::ByUser,
        others_read,
    }
}

/// Judge an open config file, whose handle must carry `READ_CONTROL`.
fn config_access(file: &File) -> ConfigAccess {
    if !attributes(file)
        .is_ok_and(|a| a & (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT) == 0)
    {
        return by_user(false);
    }
    if keeps_no_rights(file) {
        return by_user(true);
    }
    match (user(), crate::win_acl::inspect(file)) {
        (Ok(user), Ok(inspection)) => judged(&inspection, user),
        _ => by_user(false),
    }
}

fn judged(inspection: &Inspection, user: &Sid) -> ConfigAccess {
    let Some(aces) = inspection.dacl.as_ref() else {
        // No list at all is open to everyone.
        return by_user(true);
    };
    // The user alone: unlike a trust file, no other owner is accepted.
    let mut safe = inspection.owner.as_ref() == Some(user);
    let mut others_read = false;
    for ace in aces {
        match ace {
            Ace::Allowed { flags, mask, sid } => {
                if sid != user && !is_system_or_admins(sid) && flags & INHERIT_ONLY == 0 {
                    safe &= mask & WRITE_BITS == 0;
                    others_read |= mask & (FILE_READ_DATA | GENERIC_READ | GENERIC_ALL) != 0;
                }
            }
            // A denied group may hold the user, whom the repair would then
            // give access.
            Ace::Denied { .. } | Ace::Other { .. } => safe = false,
        }
    }
    let repair = if refusals(inspection, user).is_empty() {
        Repair::NotNeeded
    } else if safe {
        Repair::ByUpgrade
    } else {
        Repair::ByUser
    };
    ConfigAccess {
        repair,
        others_read,
    }
}

/// Open the config at `path`, following a link as the guarded read does, with
/// the rights to judge it and `extra`, and none to its content.
fn open_config(path: &Path, extra: u32) -> io::Result<File> {
    OpenOptions::new()
        .access_mode(READ_CONTROL | FILE_READ_ATTRIBUTES | extra)
        .custom_flags(FILE_FLAG_BACKUP_SEMANTICS)
        .open(path)
}

/// [`config_access`] of the file at `path`; one that cannot be opened is left
/// to the user, and the guarded read says why.
pub(crate) fn config_access_at(path: &Path) -> ConfigAccess {
    open_config(path, 0).map_or_else(|_| by_user(false), |file| config_access(&file))
}

/// Make the config at `path` private where it is: judged, changed and checked
/// on one handle, so the file changed is the file judged. Returns whether
/// others could read that file, also when the change failed.
pub(crate) fn make_config_private(path: &Path) -> (bool, io::Result<()>) {
    match open_config(path, WRITE_DAC) {
        Ok(file) => {
            let access = config_access(&file);
            (access.others_read, make_private(&file, access.repair))
        }
        Err(e) => (false, Err(e)),
    }
}

fn make_private(file: &File, repair: Repair) -> io::Result<()> {
    if repair != Repair::ByUpgrade {
        return Err(io::Error::other("its permissions changed meanwhile"));
    }
    crate::win_acl::set_file_private(file, user()?)?;
    let left = privacy_refusals(file);
    if left.is_empty() {
        return Ok(());
    }
    Err(io::Error::other(format!(
        "it is still not private: {left:?}"
    )))
}

/// True on storage without access rights (FAT, exFAT), where no repair holds.
fn keeps_no_rights(file: &File) -> bool {
    matches!(crate::win_acl::volume_keeps_acls(file), Ok(false))
}

/// [`refusal_detail`] for a config file: `upgrade` first where it is the repair.
pub(crate) fn config_refusal_detail(file: &File, shown: &str, found: &[PrivacyRefusal]) -> String {
    let detail = refusal_detail(shown, found, crate::config::Protects::Secrecy);
    if !found.contains(&PrivacyRefusal::NotRegular) && keeps_no_rights(file) {
        return format!(
            " ({found:?}). Its drive keeps no access rights (FAT or exFAT), so it cannot be \
             private there. Move it to an NTFS folder.\n"
        );
    }
    if config_access(file).repair != Repair::ByUpgrade {
        return detail;
    }
    let Some((facts, by_hand)) = detail.split_once(" To repair it") else {
        return detail;
    };
    // The same gate as the lines that follow: no other path is put in a command.
    let command = if runnable_path(shown) {
        format!("run this command:\nmcp-gateway --config '{shown}' upgrade\n")
    } else {
        "run `mcp-gateway upgrade` with this file as its --config.\n".to_owned()
    };
    format!("{facts} To repair it, {command}Or by hand: to repair it{by_hand}")
}

#[cfg(tp3)]
#[cfg(test)]
#[path = "private_fs_upgrade_tests.rs"]
mod tests;
