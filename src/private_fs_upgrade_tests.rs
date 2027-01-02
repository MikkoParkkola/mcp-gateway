// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! Who may make a config file private, on synthetic `Inspection` values.

use super::*;
use windows_sys::Win32::Storage::FileSystem::{
    DELETE, FILE_ALL_ACCESS, FILE_APPEND_DATA, FILE_GENERIC_READ, FILE_WRITE_DATA, WRITE_OWNER,
};

fn me() -> Sid {
    Sid::from_parts(5, &[21, 1, 2, 3, 1001])
}
fn everyone() -> Sid {
    Sid::from_parts(1, &[0])
}
fn system() -> Sid {
    Sid::from_parts(5, &[18])
}
fn admins() -> Sid {
    Sid::from_parts(5, &[32, 544])
}

fn allow(sid: Sid, mask: u32) -> Ace {
    Ace::Allowed {
        flags: 0,
        mask,
        sid,
    }
}

/// What a folder in the user's profile gives a file: the user, SYSTEM and
/// Administrators, nothing protected; plus `extra`.
fn from_folder(extra: Vec<Ace>) -> Inspection {
    let mut dacl: Vec<Ace> = [me(), system(), admins()]
        .map(|sid| allow(sid, FILE_ALL_ACCESS))
        .into();
    dacl.extend(extra);
    Inspection {
        owner: Some(me()),
        dacl: Some(dacl),
        protected: false,
    }
}

fn verdict(inspection: &Inspection) -> (Repair, bool) {
    let access = judged(inspection, &me());
    (access.repair, access.others_read)
}

#[test]
fn upgrade_repairs_what_an_ordinary_folder_gives() {
    assert_eq!(verdict(&from_folder(vec![])), (Repair::ByUpgrade, false));
}

#[test]
fn others_who_only_read_are_reported() {
    for mask in [FILE_GENERIC_READ, GENERIC_READ] {
        let found = verdict(&from_folder(vec![allow(everyone(), mask)]));
        assert_eq!(found, (Repair::ByUpgrade, true), "{mask:#x}");
    }
    // An entry for children only gives nothing on the file itself.
    let children = Ace::Allowed {
        flags: INHERIT_ONLY,
        mask: FILE_ALL_ACCESS,
        sid: everyone(),
    };
    let found = verdict(&from_folder(vec![children]));
    assert_eq!(found, (Repair::ByUpgrade, false));
}

#[test]
fn a_file_others_can_change_is_left_to_the_user() {
    for mask in [
        FILE_WRITE_DATA,
        FILE_APPEND_DATA,
        DELETE,
        WRITE_DAC,
        WRITE_OWNER,
    ] {
        let found = verdict(&from_folder(vec![allow(everyone(), mask)]));
        assert_eq!(found, (Repair::ByUser, false), "{mask:#x}");
    }
    let found = verdict(&from_folder(vec![allow(everyone(), GENERIC_ALL)]));
    assert_eq!(found, (Repair::ByUser, true));
}

#[test]
fn only_the_users_own_file_is_repaired() {
    for owner in [Some(system()), Some(admins()), Some(everyone()), None] {
        let mut file = from_folder(vec![]);
        file.owner.clone_from(&owner);
        assert_eq!(verdict(&file), (Repair::ByUser, false), "{owner:?}");
    }
}

#[test]
fn a_denying_or_unknown_entry_is_left_to_the_user() {
    let deny = |sid| Ace::Denied {
        flags: 0,
        mask: FILE_WRITE_DATA,
        sid,
    };
    for ace in [deny(me()), deny(everyone()), Ace::Other { ace_type: 9 }] {
        let shown = format!("{ace:?}");
        let found = verdict(&from_folder(vec![ace]));
        assert_eq!(found, (Repair::ByUser, false), "{shown}");
    }
}

#[test]
fn no_list_at_all_is_open_to_everyone_and_left_to_the_user() {
    let mut file = from_folder(vec![]);
    file.dacl = None;
    assert_eq!(verdict(&file), (Repair::ByUser, true));
}

#[test]
fn a_private_file_needs_nothing() {
    let file = Inspection {
        owner: Some(me()),
        dacl: Some(vec![allow(me(), FILE_ALL_ACCESS)]),
        protected: true,
    };
    assert_eq!(verdict(&file), (Repair::NotNeeded, false));
}
