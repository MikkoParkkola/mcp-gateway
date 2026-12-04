// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! The store's custody rules, one rule per row: exact bytes, owner-only
//! places, no link followed, bounded buffers, a profile without the key, and
//! deletes that treat an absent entry as done. Bounds are literals here, never
//! the store's own constant, so a changed bound turns these rows red.

use std::path::{Path, PathBuf};

use super::test_vault::{TestVault, private_tempdir};
use super::{
    Backend, CredentialError, Profile, delete_secret, read_profile, read_secret, write_profile,
    write_secret,
};
use crate::secret_store::{StoreError, StoreKind};

fn keychain(vault: &TestVault) -> Backend<'_> {
    Backend::Keychain {
        store: vault,
        read: vault,
    }
}

fn files(root: &Path) -> Backend<'_> {
    Backend::Files { root }
}

fn read(backend: Backend<'_>, entry: &str) -> Result<Vec<u8>, CredentialError> {
    read_secret(backend, entry).map(|bytes| bytes.expose_bytes().to_vec())
}

fn entry_path(root: &Path, entry: &str) -> PathBuf {
    root.join("credentials").join(entry)
}

fn profile_path(root: &Path, name: &str) -> PathBuf {
    root.join("profiles").join(format!("{name}.json"))
}

fn a_profile(backend: StoreKind) -> Profile {
    Profile {
        origin: "https://gw.test:39400".to_owned(),
        entry: "e7".to_owned(),
        backend,
    }
}

#[cfg(unix)]
fn mode(path: &Path) -> u32 {
    use std::os::unix::fs::PermissionsExt as _;
    std::fs::symlink_metadata(path)
        .unwrap_or_else(|e| panic!("stat {}: {e}", path.display()))
        .permissions()
        .mode()
        & 0o777
}

/// A directory created at exactly `mode`, whatever the umask.
#[cfg(unix)]
fn dir_with_mode(path: &Path, mode: u32) {
    use std::os::unix::fs::{DirBuilderExt as _, PermissionsExt as _};
    // Folders made on the way are owner-only too: a group-writable one above
    // a root is refused by the ancestry rule.
    std::fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(path)
        .unwrap();
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).unwrap();
}

#[test]
fn keychain_round_trip_is_exact() {
    let vault = TestVault::working();
    let value = b"  key with spaces  ";
    assert_eq!(
        write_secret(keychain(&vault), "e1", value),
        Ok(()),
        "S1: write"
    );
    let back = read(keychain(&vault), "e1");
    assert_eq!(
        back.as_ref().map(Vec::len),
        Ok(19),
        "S1: 19 bytes come back, got {back:?}"
    );
    assert_eq!(back, Ok(value.to_vec()), "S1: the same 19 bytes");
    assert_eq!(
        vault.log(),
        vec!["create e1".to_owned()],
        "S1: one create, nothing else written"
    );
}

#[test]
fn keychain_over_its_limit_is_refused_without_files() {
    let vault = TestVault::new(2560, Ok(()));
    assert_eq!(
        write_secret(keychain(&vault), "fits", &[b'k'; 2560]),
        Ok(()),
        "S2: 2,560 bytes fit a 2,560-byte keychain"
    );
    assert_eq!(
        write_secret(keychain(&vault), "over", &[b'k'; 2561]),
        Err(CredentialError::Store(StoreError::TooLarge {
            limit: 2560,
            store: StoreKind::Keychain
        })),
        "S2: 2,561 bytes are refused with the keychain's own limit"
    );
    assert_eq!(
        vault.log(),
        vec!["create fits".to_owned()],
        "S2: the refused key went nowhere"
    );
}

fn round_trip_on_disk(row: &str, value: &[u8]) {
    let root = private_tempdir().unwrap();
    assert_eq!(
        write_secret(files(root.path()), "e", value),
        Ok(()),
        "{row}: write"
    );
    let disk = std::fs::read(entry_path(root.path(), "e"));
    assert_eq!(
        disk.as_ref().map(Vec::len).ok(),
        Some(value.len()),
        "{row}: the file holds exactly {} bytes",
        value.len()
    );
    assert_eq!(
        disk.ok(),
        Some(value.to_vec()),
        "{row}: and they are the key"
    );
    assert_eq!(
        read(files(root.path()), "e"),
        Ok(value.to_vec()),
        "{row}: read back exactly"
    );
}

#[test]
fn files_round_trip_is_exact() {
    round_trip_on_disk("S3a", b"abc");
}

#[test]
fn files_keep_a_trailing_newline() {
    round_trip_on_disk("S3b", b"abc\n");
}

#[test]
fn files_keep_a_trailing_carriage_return() {
    round_trip_on_disk("S3c", b"abc\r");
}

#[cfg(unix)]
#[test]
fn unix_new_store_is_0700_and_0600() {
    let root = private_tempdir().unwrap();
    assert_eq!(
        write_secret(files(root.path()), "e", b"k"),
        Ok(()),
        "S4: secret"
    );
    assert_eq!(
        write_profile(root.path(), "p", &a_profile(StoreKind::Files)),
        Ok(()),
        "S4: profile"
    );
    assert_eq!(
        mode(&root.path().join("credentials")),
        0o700,
        "S4: credentials/"
    );
    assert_eq!(mode(&root.path().join("profiles")), 0o700, "S4: profiles/");
    assert_eq!(mode(&entry_path(root.path(), "e")), 0o600, "S4: the entry");
    assert_eq!(
        mode(&profile_path(root.path(), "p")),
        0o600,
        "S4: the profile"
    );
}

#[cfg(unix)]
#[test]
fn unix_wider_existing_dir_is_narrowed() {
    let root = private_tempdir().unwrap();
    let dir = root.path().join("credentials");
    dir_with_mode(&dir, 0o755);
    assert_eq!(
        write_secret(files(root.path()), "e", b"k"),
        Ok(()),
        "S5: write"
    );
    assert_eq!(
        mode(&dir),
        0o700,
        "S5: the user's own wide directory is narrowed"
    );
}

#[cfg(unix)]
#[test]
fn unix_foreign_owned_store_dir_is_refused_not_narrowed() {
    struct Restore;
    impl Drop for Restore {
        fn drop(&mut self) {
            super::FOREIGN_FOR_TEST.with(|foreign| *foreign.borrow_mut() = None);
        }
    }
    let root = private_tempdir().unwrap();
    let dir = root.path().join("credentials");
    dir_with_mode(&dir, 0o755);
    let _restore = Restore;
    // The store works on the resolved root, so the stand-in names that path.
    let judged = std::fs::canonicalize(&dir).unwrap();
    super::FOREIGN_FOR_TEST.with(|foreign| *foreign.borrow_mut() = Some(judged));
    assert_eq!(
        write_secret(files(root.path()), "e", b"k"),
        Err(CredentialError::Refused("foreign-owner")),
        "S24: a directory another user owns is refused"
    );
    assert_eq!(mode(&dir), 0o755, "S24: and never chmodded");
    assert!(
        !entry_path(root.path(), "e").exists(),
        "S24: and nothing written into it"
    );
}

/// A root another account can write lets that account swap a store
/// directory between its check and its use, so it is refused untouched.
#[cfg(unix)]
#[test]
fn unix_group_writable_root_is_refused() {
    let root = private_tempdir().unwrap();
    dir_with_mode(root.path(), 0o770);
    assert_eq!(
        write_secret(files(root.path()), "e", b"k"),
        Err(CredentialError::Refused("root writable by others")),
        "S26: a group-writable root is refused"
    );
    assert_eq!(mode(root.path()), 0o770, "S26: the root is not chmodded");
    assert!(
        !root.path().join("credentials").exists(),
        "S26: and nothing is created under it"
    );
}

/// An owner-only root under a directory another account can write (and not
/// sticky) can be renamed away and replaced, so it is refused too.
#[cfg(unix)]
#[test]
fn unix_root_under_a_group_writable_parent_is_refused() {
    let parent = private_tempdir().unwrap();
    let root = parent.path().join("root");
    dir_with_mode(&root, 0o700);
    dir_with_mode(parent.path(), 0o770);
    assert_eq!(
        write_secret(files(&root), "e", b"k"),
        Err(CredentialError::Ancestry {
            path: std::fs::canonicalize(parent.path()).unwrap(),
            why: "writable by others and not sticky",
        }),
        "S27: a root under a group-writable, non-sticky parent is refused, naming the parent"
    );
    assert!(
        !root.join("credentials").exists(),
        "S27: and nothing is created under it"
    );
}

/// The `/tmp` shape: a world-writable parent with the sticky bit, where only
/// an entry's owner can rename it, holds a root the store accepts.
#[cfg(unix)]
#[test]
fn unix_root_under_a_sticky_world_writable_parent_is_accepted() {
    let parent = private_tempdir().unwrap();
    let root = parent.path().join("root");
    dir_with_mode(&root, 0o700);
    dir_with_mode(parent.path(), 0o1777);
    assert_eq!(
        write_secret(files(&root), "e", b"k"),
        Ok(()),
        "S28: a root under a sticky, world-writable parent is accepted"
    );
    assert_eq!(
        read(files(&root), "e"),
        Ok(b"k".to_vec()),
        "S28: and reads back"
    );
}

/// A root named through a linked parent is resolved once and used as
/// resolved: the key lands in the judged target, not wherever the link may
/// point later.
#[cfg(unix)]
#[test]
fn unix_root_through_a_linked_parent_lands_in_the_judged_target() {
    let base = private_tempdir().unwrap();
    let target = base.path().join("target");
    dir_with_mode(&target.join("root"), 0o700);
    std::os::unix::fs::symlink("target", base.path().join("link")).unwrap();
    let named = base.path().join("link").join("root");
    assert_eq!(
        write_secret(files(&named), "e", b"k"),
        Ok(()),
        "S29: write through the linked parent"
    );
    assert_eq!(
        std::fs::read(target.join("root").join("credentials").join("e")).ok(),
        Some(b"k".to_vec()),
        "S29: the key is in the judged target"
    );
}

/// The link in the root's path is moved after the root was judged: the store
/// still works in the judged target, never in the one the link now names.
#[cfg(unix)]
#[test]
fn unix_relinked_parent_after_the_check_still_uses_the_judged_target() {
    use std::cell::Cell;
    use std::rc::Rc;
    struct Restore;
    impl Drop for Restore {
        fn drop(&mut self) {
            super::AFTER_ROOT_JUDGED_FOR_TEST.with(|hook| *hook.borrow_mut() = None);
        }
    }
    let base = private_tempdir().unwrap();
    let judged_target = base.path().join("a");
    let other = base.path().join("b");
    dir_with_mode(&judged_target.join("root"), 0o700);
    dir_with_mode(&other.join("root"), 0o700);
    // A decoy in the other store, one that would pass every check.
    assert_eq!(
        write_secret(files(&other.join("root")), "e", b"decoy"),
        Ok(()),
        "S30: decoy setup"
    );
    let link = base.path().join("link");
    std::os::unix::fs::symlink("a", &link).unwrap();
    let named = link.join("root");
    let runs = Rc::new(Cell::new(0_u32));
    let _restore = Restore;
    super::AFTER_ROOT_JUDGED_FOR_TEST.with(|hook| {
        let (link, runs) = (link.clone(), Rc::clone(&runs));
        *hook.borrow_mut() = Some(Box::new(move || {
            runs.set(runs.get() + 1);
            std::fs::remove_file(&link).unwrap();
            std::os::unix::fs::symlink("b", &link).unwrap();
        }));
    });
    assert_eq!(write_secret(files(&named), "e", b"k"), Ok(()), "S30: write");
    assert_eq!(runs.get(), 1, "S30: the hook ran on the write");
    assert_eq!(
        std::fs::read(entry_path(&judged_target.join("root"), "e")).ok(),
        Some(b"k".to_vec()),
        "S30: the key is in the judged target"
    );
    assert_eq!(
        std::fs::read(entry_path(&other.join("root"), "e")).ok(),
        Some(b"decoy".to_vec()),
        "S30: the other store is untouched"
    );
    assert_eq!(
        std::fs::read_dir(other.join("root").join("credentials"))
            .unwrap()
            .count(),
        1,
        "S30: nothing was created in the other store"
    );
    // Name the judged target again, then move the link during the read.
    std::fs::remove_file(&link).unwrap();
    std::os::unix::fs::symlink("a", &link).unwrap();
    assert_eq!(
        read(files(&named), "e"),
        Ok(b"k".to_vec()),
        "S30: the read is served from the judged target, not the decoy"
    );
    assert_eq!(runs.get(), 2, "S30: the hook ran on the read");
}

#[cfg(unix)]
#[test]
fn unix_group_readable_entry_is_refused_on_read() {
    use std::os::unix::fs::PermissionsExt as _;
    let root = private_tempdir().unwrap();
    assert_eq!(
        write_secret(files(root.path()), "e", b"k"),
        Ok(()),
        "S6: control write"
    );
    assert_eq!(
        read(files(root.path()), "e"),
        Ok(b"k".to_vec()),
        "S6: control read"
    );
    std::fs::set_permissions(
        entry_path(root.path(), "e"),
        std::fs::Permissions::from_mode(0o640),
    )
    .unwrap();
    let got = read(files(root.path()), "e");
    assert!(
        got.is_err(),
        "S6: a group-readable entry is refused, got {got:?}"
    );
}

#[cfg(unix)]
#[test]
fn symlinked_entry_is_not_followed_on_read() {
    let root = private_tempdir().unwrap();
    assert_eq!(
        write_secret(files(root.path()), "e", b"k"),
        Ok(()),
        "S7: control write"
    );
    assert_eq!(
        read(files(root.path()), "e"),
        Ok(b"k".to_vec()),
        "S7: control read"
    );
    // Owner-only, so only following the link could read it: a decoy others
    // can read would be refused anyway and hide a link-following read.
    std::fs::write(root.path().join("decoy"), b"planted").unwrap();
    std::fs::set_permissions(
        root.path().join("decoy"),
        std::os::unix::fs::PermissionsExt::from_mode(0o600),
    )
    .unwrap();
    let entry = entry_path(root.path(), "e");
    std::fs::remove_file(&entry).unwrap();
    std::os::unix::fs::symlink("../decoy", &entry).unwrap();
    let got = read(files(root.path()), "e");
    assert_ne!(
        got,
        Ok(b"planted".to_vec()),
        "S7: the link's target is never read"
    );
    assert!(got.is_err(), "S7: a linked entry is refused, got {got:?}");
}

#[cfg(unix)]
#[test]
fn symlinked_store_dir_is_refused_before_any_change() {
    let plain = private_tempdir().unwrap();
    assert_eq!(
        write_secret(files(plain.path()), "e", b"k"),
        Ok(()),
        "S8: control write"
    );
    let root = private_tempdir().unwrap();
    let elsewhere = root.path().join("elsewhere");
    dir_with_mode(&elsewhere, 0o755);
    std::os::unix::fs::symlink("elsewhere", root.path().join("credentials")).unwrap();
    let got = write_secret(files(root.path()), "e", b"k");
    assert!(
        got.is_err(),
        "S8: a linked store directory is refused, got {got:?}"
    );
    assert_eq!(mode(&elsewhere), 0o755, "S8: its target is not chmodded");
    assert_eq!(
        std::fs::read_dir(&elsewhere).unwrap().count(),
        0,
        "S8: and nothing is written into it"
    );
}

#[cfg(unix)]
#[test]
fn symlinked_profile_is_replaced_not_followed() {
    let root = private_tempdir().unwrap();
    dir_with_mode(&root.path().join("profiles"), 0o700);
    std::fs::write(root.path().join("victim"), b"victim").unwrap();
    let link = profile_path(root.path(), "p");
    std::os::unix::fs::symlink("../victim", &link).unwrap();
    let profile = a_profile(StoreKind::Files);
    assert_eq!(
        write_profile(root.path(), "p", &profile),
        Ok(()),
        "S9: write"
    );
    assert_eq!(
        std::fs::read(root.path().join("victim")).ok(),
        Some(b"victim".to_vec()),
        "S9: the link's target is untouched"
    );
    assert!(
        std::fs::symlink_metadata(&link).is_ok_and(|m| m.file_type().is_file()),
        "S9: the profile is now a regular file"
    );
    assert_eq!(
        read_profile(root.path(), "p"),
        Ok(Some(profile)),
        "S9: holding the new profile"
    );
}

#[test]
fn profile_has_exactly_three_fields_and_no_secret() {
    let root = private_tempdir().unwrap();
    assert_eq!(
        write_secret(files(root.path()), "e7", b"canary-7f3a"),
        Ok(()),
        "S10: secret"
    );
    assert_eq!(
        write_profile(root.path(), "p", &a_profile(StoreKind::Keychain)),
        Ok(()),
        "S10: profile"
    );
    let bytes = std::fs::read(profile_path(root.path(), "p")).unwrap();
    let value: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    let mut keys: Vec<&str> = value
        .as_object()
        .map(|o| o.keys().map(String::as_str).collect())
        .unwrap_or_default();
    keys.sort_unstable();
    assert_eq!(
        keys,
        ["backend", "entry", "origin"],
        "S10: exactly three fields"
    );
    assert_eq!(value["backend"], "keychain", "S10: the backend by name");
    assert!(
        !bytes.windows(11).any(|w| w == b"canary-7f3a"),
        "S10: the profile never holds the key"
    );
}

/// Replaces `path`'s content in place, keeping its owner and mode or DACL,
/// so only the content breaks the rule under test.
fn overwrite_keeping_access(path: &Path, bytes: &[u8]) {
    std::fs::write(path, bytes).unwrap_or_else(|e| panic!("overwrite {}: {e}", path.display()));
}

#[test]
fn reads_are_bounded_for_a_file_entry() {
    let root = private_tempdir().unwrap();
    assert_eq!(
        write_secret(files(root.path()), "e", &[b'k'; 4096]),
        Ok(()),
        "S14a: write 4,096"
    );
    let got = read(files(root.path()), "e");
    assert_eq!(
        got.as_ref().map(Vec::len),
        Ok(4096),
        "S14a: 4,096 bytes read back"
    );
    overwrite_keeping_access(&entry_path(root.path(), "e"), &[b'k'; 4097]);
    let got = read(files(root.path()), "e");
    assert!(
        got.is_err(),
        "S14a: a 4,097-byte entry is refused, got len {:?}",
        got.as_ref().map(Vec::len)
    );
}

#[test]
fn reads_are_bounded_for_a_profile() {
    let root = private_tempdir().unwrap();
    assert_eq!(
        write_profile(root.path(), "p", &a_profile(StoreKind::Files)),
        Ok(()),
        "S14b: write"
    );
    let path = profile_path(root.path(), "p");
    let sized = |len: usize| {
        let frame = r#"{"origin":"https://gw.test/","entry":"e7","backend":"files"}"#;
        let pad = "a".repeat(len - frame.len());
        format!(r#"{{"origin":"https://gw.test/{pad}","entry":"e7","backend":"files"}}"#)
    };
    let exact = sized(4096);
    assert_eq!(exact.len(), 4096, "S14b: fixture");
    overwrite_keeping_access(&path, exact.as_bytes());
    let got = read_profile(root.path(), "p");
    assert!(
        matches!(got, Ok(Some(_))),
        "S14b: a 4,096-byte profile reads, got {got:?}"
    );
    overwrite_keeping_access(&path, sized(4097).as_bytes());
    let got = read_profile(root.path(), "p");
    assert!(
        got.is_err(),
        "S14b: a 4,097-byte profile is refused, got {got:?}"
    );
}

#[test]
fn reads_are_bounded_for_the_keychain() {
    let vault = TestVault::working();
    vault.plant("at", &[b'k'; 4096]);
    vault.plant("over", &[b'k'; 4097]);
    let got = read(keychain(&vault), "at");
    assert_eq!(
        got.as_ref().map(Vec::len),
        Ok(4096),
        "S14c: 4,096 bytes read back"
    );
    let got = read(keychain(&vault), "over");
    assert!(
        got.is_err(),
        "S14c: a 4,097-byte keychain entry is refused, got len {:?}",
        got.as_ref().map(Vec::len)
    );
}

#[test]
fn write_over_the_bound_touches_nothing() {
    let root = private_tempdir().unwrap();
    assert_eq!(
        write_secret(files(root.path()), "ok", &[b'k'; 4096]),
        Ok(()),
        "S15: control 4,096"
    );
    let got = write_secret(files(root.path()), "over", &[b'k'; 4097]);
    assert!(got.is_err(), "S15: 4,097 bytes are refused, got {got:?}");
    let names: Vec<_> = std::fs::read_dir(root.path().join("credentials"))
        .unwrap()
        .map(|e| e.unwrap().file_name())
        .collect();
    assert_eq!(names, ["ok"], "S15: only the control entry exists");

    let vault = TestVault::working();
    assert_eq!(
        write_secret(keychain(&vault), "ok", &[b'k'; 4096]),
        Ok(()),
        "S15: keychain control"
    );
    let got = write_secret(keychain(&vault), "over", &[b'k'; 4097]);
    assert!(
        got.is_err(),
        "S15: 4,097 bytes are refused on the keychain too, got {got:?}"
    );
    assert_eq!(
        vault.log(),
        vec!["create ok".to_owned()],
        "S15: no second create"
    );
}

#[test]
fn missing_profile_is_none() {
    let root = private_tempdir().unwrap();
    assert_eq!(
        read_profile(root.path(), "p"),
        Ok(None),
        "S20: no profile is None"
    );
}

#[test]
fn corrupt_profile_is_an_error() {
    let root = private_tempdir().unwrap();
    assert_eq!(
        write_profile(root.path(), "p", &a_profile(StoreKind::Files)),
        Ok(()),
        "S20: control write"
    );
    overwrite_keeping_access(&profile_path(root.path(), "p"), br#"{"origin":"#);
    let got = read_profile(root.path(), "p");
    assert!(
        got.is_err(),
        "S20: a corrupt profile read as {got:?}, never Ok(None)"
    );
}

fn deletes_treat_absence_as_done(row: &str, backend: Backend<'_>) {
    assert_eq!(
        delete_secret(backend, "never"),
        Ok(()),
        "{row}: a never-written entry is deleted already"
    );
    assert_eq!(write_secret(backend, "e", b"k"), Ok(()), "{row}: write");
    assert_eq!(delete_secret(backend, "e"), Ok(()), "{row}: delete");
    assert_eq!(
        read(backend, "e"),
        Err(CredentialError::Missing),
        "{row}: gone"
    );
}

#[test]
fn delete_of_an_absent_entry_is_done() {
    let vault = TestVault::working();
    deletes_treat_absence_as_done("S21 keychain", keychain(&vault));
    let root = private_tempdir().unwrap();
    deletes_treat_absence_as_done("S21 files", files(root.path()));
}

/// The uid stand-in and the test vault exist only under cfg(test): a
/// production build of the store has neither.
#[test]
fn the_test_seams_are_compiled_out_of_production() {
    let source = |file: &str| {
        std::fs::read_to_string(format!(
            "{}/src/cli/credential/{file}",
            env!("CARGO_MANIFEST_DIR")
        ))
        .expect("source")
    };
    let module = source("mod.rs");
    assert!(
        module.contains("FOREIGN_FOR_TEST")
            && module.contains("AFTER_ROOT_JUDGED_FOR_TEST")
            && module.contains("BEFORE_ROOT_CREATE_FOR_TEST")
            && module.contains("mod test_vault;"),
        "S25: the scan must see the seams it rules out"
    );
    for file in ["mod.rs", "files.rs"] {
        let production = crate::test_source_text::production_text(&source(file));
        for seam in [
            "FOREIGN_FOR_TEST",
            "AFTER_ROOT_JUDGED_FOR_TEST",
            "BEFORE_ROOT_CREATE_FOR_TEST",
            "test_vault",
        ] {
            assert!(
                !production.contains(seam),
                "S25: {file}: `{seam}` is in a production build"
            );
        }
    }
}

/// Fold 1: a name is refused unless every byte is an ASCII letter, digit,
/// `.`, `_` or `-`, it neither starts nor ends with `.`, and the part before
/// its first `.` is no Windows device name. Same answer on every platform, for
/// keys and profiles, and nothing is created for a refused name.
#[test]
fn names_outside_the_allowlist_are_refused_everywhere() {
    let refused = [
        "CON", "con", "Nul.txt", "aux.json", "prn", "COM0", "com9.x", "LPT1", "lpt0", "e.", ".e",
        "e ", "a:b", "a b", "\u{e9}", "a$", "a*b", "a/b", "..", "a\\b", "",
    ];
    for name in refused {
        let root = private_tempdir().unwrap();
        let key = write_secret(files(root.path()), name, b"k");
        assert!(
            matches!(key, Err(CredentialError::Refused(_))),
            "S31: key name {name:?} refused, got {key:?}"
        );
        let profile = write_profile(root.path(), name, &a_profile(StoreKind::Files));
        assert!(
            matches!(profile, Err(CredentialError::Refused(_))),
            "S31: profile name {name:?} refused, got {profile:?}"
        );
        assert_eq!(
            std::fs::read_dir(root.path()).unwrap().count(),
            0,
            "S31: nothing created for {name:?}"
        );
    }
    for name in [
        "e",
        "a.b_c-1",
        "mcp-gateway.x.1.00ff",
        "CONSOLE",
        "com10",
        "LPT",
    ] {
        let root = private_tempdir().unwrap();
        assert_eq!(
            write_secret(files(root.path()), name, b"k"),
            Ok(()),
            "S31: control {name:?}"
        );
    }
}

/// Fold 2: a link planted where the missing root will be, after the check and
/// before the create, is refused, and the folder it points at keeps its mode
/// and stays empty.
#[cfg(unix)]
#[test]
fn unix_root_planted_as_a_link_before_create_is_refused_untouched() {
    struct Clear;
    impl Drop for Clear {
        fn drop(&mut self) {
            super::BEFORE_ROOT_CREATE_FOR_TEST.set(None);
        }
    }
    let base = private_tempdir().unwrap();
    let elsewhere = base.path().join("elsewhere");
    dir_with_mode(&elsewhere, 0o755);
    let root = base.path().join("root");
    let _clear = Clear;
    let (at, target) = (root.clone(), elsewhere.clone());
    super::BEFORE_ROOT_CREATE_FOR_TEST.set(Some(Box::new(move || {
        std::os::unix::fs::symlink(&target, &at).unwrap();
    })));
    let got = write_secret(files(&root), "e", b"k");
    assert!(
        got.is_err(),
        "S32: the planted root is refused, got {got:?}"
    );
    assert_eq!(mode(&elsewhere), 0o755, "S32: its target keeps its mode");
    assert_eq!(
        std::fs::read_dir(&elsewhere).unwrap().count(),
        0,
        "S32: and nothing is written into it"
    );
}

/// Fold 2: a missing root, with missing parents, is made owner-only.
#[cfg(unix)]
#[test]
fn unix_missing_root_is_created_owner_only() {
    let base = private_tempdir().unwrap();
    let root = base.path().join("a").join("b").join("root");
    assert_eq!(write_secret(files(&root), "e", b"k"), Ok(()), "S33: write");
    assert_eq!(mode(&root), 0o700, "S33: the root");
    assert_eq!(mode(&base.path().join("a")), 0o700, "S33: a parent it made");
    assert_eq!(
        mode(&base.path().join("a").join("b")),
        0o700,
        "S33: the next"
    );
    assert_eq!(read(files(&root), "e"), Ok(b"k".to_vec()), "S33: read back");
}

/// Where S34's child writes; set only by the parent row.
#[cfg(unix)]
const S34_ROOT: &str = "MCPGW_S34_STORE_ROOT";

/// Fold 2: a root the store makes is exactly 0700 even when the umask takes
/// the owner's own write bit (0o277), and the store can then use it. The
/// umask is per process, so the write runs in a child test binary started
/// under that umask; this process's umask, shared by every other row, is
/// never touched.
#[cfg(unix)]
#[test]
fn unix_new_root_is_0700_under_an_owner_stripping_umask() {
    let base = private_tempdir().unwrap();
    let root = base.path().join("root");
    let child = std::process::Command::new("sh")
        .args(["-c", "umask 277; exec \"$0\" \"$@\""])
        .arg(std::env::current_exe().unwrap())
        .args([
            "--exact",
            "cli::credential::store_tests::s34_child_writes_under_the_umask",
            "--ignored",
            "--nocapture",
        ])
        .env(S34_ROOT, &root)
        .output()
        .unwrap();
    let said = String::from_utf8_lossy(&child.stdout);
    assert!(
        child.status.success(),
        "S34: the child write failed:\n{said}\n{}",
        String::from_utf8_lossy(&child.stderr)
    );
    // Printed after the child's own asserts, so a child that matched no test
    // or skipped the write cannot pass for one that wrote.
    assert!(
        said.contains("S34 child wrote"),
        "S34: the child did not write"
    );
    assert_eq!(mode(&root), 0o700, "S34: the root is exactly 0700");
    assert_eq!(read(files(&root), "e"), Ok(b"k".to_vec()), "S34: read back");
}

/// S34's child: does nothing unless the parent row named a root.
#[cfg(unix)]
#[test]
#[ignore = "run only by unix_new_root_is_0700_under_an_owner_stripping_umask"]
fn s34_child_writes_under_the_umask() {
    let Some(root) = std::env::var_os(S34_ROOT) else {
        return;
    };
    let root = std::path::PathBuf::from(root);
    assert_eq!(
        write_secret(files(&root), "e", b"k"),
        Ok(()),
        "S34 child: write"
    );
    println!("S34 child wrote");
}
