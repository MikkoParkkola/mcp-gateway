// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! WRITER.5: on Windows a `Private` save checks the file's owner before any
//! scratch exists, when the volume reports access-list support (W3 pins the
//! skip otherwise), and refuses `foreign-owner` unless the owner is the
//! token's user or its default owner. The private copy is always owned by the account
//! the gateway runs as, so an accepted Administrators-owned file becomes the
//! user's (W4), and a file another account owns is refused rather than handed
//! over. Owners other than the token's own are planted with the restore
//! privilege, which CI's elevated runner has.

use std::path::Path;

use super::winacl_tests::assert_refused_as;
use super::{FileMode, Symlink, write_atomic};
use crate::private_fs::test_support::{
    OwnerPlant, deny_user, everyone_full_dir, parse_sddl, plant_any, plant_owner, plant_owner_only,
    read_sddl, user_sid,
};

/// NT AUTHORITY\SYSTEM: an owner this token may not assign without a privilege.
const SYSTEM: &str = "S-1-5-18";
/// BUILTIN\Administrators: the owner an elevated token gives new files.
const ADMINISTRATORS: &str = "S-1-5-32-544";

/// `oauth.json` in a fresh folder, holding "old" and owned by `owner` (set
/// `how`), behind a protected list granting the user full access.
fn planted(row: &str, owner: &str, how: OwnerPlant) -> (tempfile::TempDir, std::path::PathBuf) {
    let dir = everyone_full_dir(row);
    let path = dir.path().join("oauth.json");
    std::fs::write(&path, b"old").unwrap();
    let user = user_sid();
    plant_any(row, &path, &format!("O:{user}D:P(A;;FA;;;{user})"));
    plant_owner(row, &path, owner, how);
    (dir, path)
}

/// The owner of the file at `path`.
fn owner_of(row: &str, path: &Path) -> String {
    parse_sddl(&read_sddl(row, path)).owner
}

/// W1: a file owned by NT AUTHORITY\SYSTEM is refused `foreign-owner` before
/// any scratch is created, naming that owner and the gateway's account; its
/// owner stays SYSTEM.
#[test]
fn w1_a_private_save_over_a_file_another_account_owns_is_refused() {
    let row = "WINPRIV-W1";
    let (dir, path) = planted(row, SYSTEM, OwnerPlant::WithRestorePrivilege);
    assert_eq!(owner_of(row, &path), SYSTEM, "{row}: owner not planted");
    // This token may not create files here, so a check that ran after the
    // scratch's create would surface that error, not foreign-owner.
    deny_user(row, dir.path(), "WD");
    let text = assert_refused_as(row, &path, FileMode::Private, "foreign-owner");
    assert!(
        text.contains(SYSTEM) && text.contains(&user_sid()),
        "{row}: {text}"
    );
    assert_eq!(owner_of(row, &path), SYSTEM, "{row}: owner changed");
}

/// W2: a file the user owns saves, and the user stays its owner.
#[test]
fn w2_a_private_save_over_the_users_own_file_keeps_its_owner() {
    let row = "WINPRIV-W2";
    let dir = everyone_full_dir(row);
    let path = dir.path().join("oauth.json");
    std::fs::write(&path, b"old").unwrap();
    plant_owner_only(row, &path);
    write_atomic(&path, b"new", FileMode::Private, Symlink::Replace)
        .unwrap_or_else(|e| panic!("{row}: the save failed: {e}"));
    assert_eq!(std::fs::read(&path).unwrap(), b"new", "{row}: not saved");
    assert_eq!(owner_of(row, &path), user_sid(), "{row}: owner changed");
}

/// W3: when the owner check is told the volume keeps no access lists (the
/// seam answers it; the test still runs on an ACL-capable volume), the owner
/// is not checked, so the SYSTEM-owned file saves. This pins the owner-check
/// exemption only: on a real FAT or exFAT volume the private create refuses.
#[test]
fn w3_a_volume_without_access_lists_has_no_owner_to_keep() {
    let row = "WINPRIV-W3";
    let (_dir, path) = planted(row, SYSTEM, OwnerPlant::WithRestorePrivilege);
    super::windows::test_seams::VOLUME.with(|answer| answer.set(Some(false)));
    let saved = write_atomic(&path, b"new", FileMode::Private, Symlink::Replace);
    super::windows::test_seams::VOLUME.with(|answer| answer.set(None));
    saved.unwrap_or_else(|e| panic!("{row}: the save failed: {e}"));
    assert_eq!(std::fs::read(&path).unwrap(), b"new", "{row}: not saved");
}

/// Fails loudly unless this token gives new files BUILTIN\Administrators as
/// owner (an elevated administrator, as on CI): W4 and W7 prove nothing
/// elsewhere.
fn assert_elevated(row: &str) {
    let dir = everyone_full_dir(row);
    let probe = dir.path().join("probe");
    std::fs::write(&probe, b"x").unwrap();
    assert_eq!(
        owner_of(row, &probe),
        ADMINISTRATORS,
        "{row}: needs an elevated runner, where new files belong to BUILTIN\\Administrators"
    );
}

/// W4: an elevated token gives new files BUILTIN\Administrators as owner,
/// so an Administrators-owned file is one this process could have created:
/// a `Private` save goes ahead, and the copy belongs to the user.
#[test]
fn w4_a_private_save_over_a_file_owned_by_the_tokens_default_owner_saves() {
    let row = "WINPRIV-W4";
    assert_elevated(row);
    let (_dir, path) = planted(row, ADMINISTRATORS, OwnerPlant::AsToken);
    assert_eq!(
        owner_of(row, &path),
        ADMINISTRATORS,
        "{row}: owner not planted"
    );
    write_atomic(&path, b"new", FileMode::Private, Symlink::Replace)
        .unwrap_or_else(|e| panic!("{row}: the save failed: {e}"));
    assert_eq!(std::fs::read(&path).unwrap(), b"new", "{row}: not saved");
    assert_eq!(owner_of(row, &path), user_sid(), "{row}: owner");
}

/// W7: on the same elevated token, a SYSTEM-owned file is still refused:
/// only the token's user and default owner count, nothing wider.
#[test]
fn w7_an_elevated_token_still_refuses_a_file_another_account_owns() {
    let row = "WINPRIV-W7";
    assert_elevated(row);
    let (_dir, path) = planted(row, SYSTEM, OwnerPlant::WithRestorePrivilege);
    let text = assert_refused_as(row, &path, FileMode::Private, "foreign-owner");
    assert!(text.contains(SYSTEM), "{row}: {text}");
    assert_eq!(owner_of(row, &path), SYSTEM, "{row}: owner changed");
}

/// W8: when the token's default owner cannot be read (forced by the seam),
/// a file only that owner would allow is refused `descriptor-unreadable`:
/// a failed query never falls through to a save.
#[test]
fn w8_a_failed_default_owner_query_refuses_rather_than_allows() {
    use super::windows::test_seams::OWNER_QUERY_ERROR;
    let row = "WINPRIV-W8";
    assert_elevated(row);
    let (_dir, path) = planted(row, ADMINISTRATORS, OwnerPlant::AsToken);
    OWNER_QUERY_ERROR.with(|forced| forced.set(Some(5)));
    let text = std::panic::catch_unwind(|| {
        assert_refused_as(row, &path, FileMode::Private, "descriptor-unreadable")
    });
    OWNER_QUERY_ERROR.with(|forced| forced.set(None));
    let text = text.unwrap_or_else(|panic| std::panic::resume_unwind(panic));
    assert!(!text.contains("foreign-owner"), "{row}: {text}");
}

/// W5: a SYSTEM-owned file this token is denied `READ_CONTROL` on is refused
/// `descriptor-unreadable`: the writer never hands itself a file it cannot
/// inspect.
#[test]
fn w5_a_private_save_over_a_file_whose_owner_cannot_be_read_is_refused() {
    let row = "WINPRIV-W5";
    let (_dir, path) = planted(row, SYSTEM, OwnerPlant::WithRestorePrivilege);
    // Owned by SYSTEM, so this token has no owner's implicit rights; a deny
    // entry then takes READ_CONTROL away from it.
    deny_user(row, &path, "RC");
    assert!(
        std::fs::File::open(&path).is_err(),
        "{row}: the planted file is still readable by this token"
    );
    assert_refused_as(row, &path, FileMode::Private, "descriptor-unreadable");
}

/// W6: a metadata error other than "not found" (forced by the seam) ends a
/// `Private` save with that error before any scratch, so the owner check
/// cannot be skipped.
#[test]
fn w6_a_metadata_error_ends_a_private_save_before_any_scratch() {
    let row = "WINPRIV-W6";
    let dir = everyone_full_dir(row);
    let path = dir.path().join("oauth.json");
    std::fs::write(&path, b"old").unwrap();
    super::windows::test_seams::METADATA_ERROR.with(|forced| forced.set(Some(5)));
    let result = write_atomic(&path, b"new", FileMode::Private, Symlink::Replace);
    super::windows::test_seams::METADATA_ERROR.with(|forced| forced.set(None));
    let err = result.expect_err("WINPRIV-W6: the save went ahead");
    assert_eq!(err.raw_os_error(), Some(5), "{row}: {err}");
    assert_eq!(std::fs::read(&path).unwrap(), b"old", "{row}: file changed");
    assert_eq!(
        std::fs::read_dir(dir.path()).unwrap().count(),
        1,
        "{row}: scratch left"
    );
}
