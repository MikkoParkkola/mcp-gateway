// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! The store's Windows custody: everything it creates is owner-only from its
//! first instant, an entry another account can read is refused, and a store
//! directory that is a junction is refused with its target untouched.

use std::path::Path;

use super::{Backend, CredentialError, Profile, read_secret, write_profile, write_secret};
use crate::private_fs::test_support::{assert_owner_only, everyone_full_dir, plant_file_with};
use crate::secret_store::StoreKind;

/// The refusal for a root that is not the user's own private folder.
const ROOT_REFUSED: CredentialError =
    CredentialError::Refused("root not the user's own private folder");

fn files(root: &Path) -> Backend<'_> {
    Backend::Files { root }
}

fn a_profile() -> Profile {
    Profile {
        origin: "https://gw.test:39400".to_owned(),
        entry: "e".to_owned(),
        backend: StoreKind::Files,
    }
}

#[test]
fn windows_store_objects_are_owner_only() {
    let row = "W1";
    // The root is made by the store under a parent Everyone may write: a root
    // that itself lets others write is refused now (W4).
    let parent = everyone_full_dir(row);
    let root = Root(parent.path().join("store"));
    assert_eq!(
        write_secret(files(root.path()), "e", b"k"),
        Ok(()),
        "{row}: secret"
    );
    assert_eq!(
        write_profile(root.path(), "p", &a_profile()),
        Ok(()),
        "{row}: profile"
    );
    assert_owner_only(row, root.path(), true);
    assert_owner_only(row, &root.path().join("credentials"), true);
    assert_owner_only(row, &root.path().join("profiles"), true);
    assert_owner_only(row, &root.path().join("credentials").join("e"), false);
    assert_owner_only(row, &root.path().join("profiles").join("p.json"), false);
}

#[test]
fn windows_foreign_ace_entry_is_refused() {
    let row = "W2";
    let root = tempfile::tempdir().unwrap();
    assert_eq!(
        write_secret(files(root.path()), "e", b"k"),
        Ok(()),
        "{row}: control write"
    );
    assert!(
        read_secret(files(root.path()), "e").is_ok(),
        "{row}: control read"
    );
    let readable = root.path().join("credentials").join("readable");
    std::fs::write(&readable, b"k").unwrap();
    plant_file_with(row, &readable, "(A;;FR;;;WD)");
    let got = read_secret(files(root.path()), "readable");
    assert!(got.is_err(), "{row}: an entry Everyone can read is refused");
}

#[test]
fn windows_junctioned_store_dir_is_refused() {
    let row = "W3";
    let plain = tempfile::tempdir().unwrap();
    assert_eq!(
        write_secret(files(plain.path()), "e", b"k"),
        Ok(()),
        "{row}: control write"
    );
    let root = tempfile::tempdir().unwrap();
    let elsewhere = root.path().join("elsewhere");
    std::fs::create_dir(&elsewhere).unwrap();
    let made = std::process::Command::new("cmd")
        .args(["/C", "mklink", "/J"])
        .arg(root.path().join("credentials"))
        .arg(&elsewhere)
        .status();
    assert!(
        made.is_ok_and(|s| s.success()),
        "{row}: fixture: mklink /J failed"
    );
    let got = write_secret(files(root.path()), "e", b"k");
    assert!(
        got.is_err(),
        "{row}: a junctioned store directory is refused"
    );
    assert_eq!(
        std::fs::read_dir(&elsewhere).unwrap().count(),
        0,
        "{row}: and nothing is written into its target"
    );
}

/// A root path the store creates itself; W1 names it like a temp dir.
struct Root(std::path::PathBuf);

impl Root {
    fn path(&self) -> &Path {
        &self.0
    }
}

/// The HIGH from review r1b: a root another account may write is refused,
/// and no store folder is made inside it.
#[test]
fn windows_root_others_can_write_is_refused_untouched() {
    let row = "W4";
    let root = everyone_full_dir(row);
    let got = write_secret(files(root.path()), "e", b"k");
    assert_eq!(got, Err(ROOT_REFUSED), "{row}: refused as not private");
    assert_eq!(
        std::fs::read_dir(root.path()).unwrap().count(),
        0,
        "{row}: nothing created in it"
    );
}

/// The HIGH from review r1b: a root that is a junction is refused, and its
/// target is left empty.
#[test]
fn windows_junctioned_root_is_refused_untouched() {
    let row = "W5";
    let base = tempfile::tempdir().unwrap();
    let elsewhere = base.path().join("elsewhere");
    std::fs::create_dir(&elsewhere).unwrap();
    let root = base.path().join("root");
    let made = std::process::Command::new("cmd")
        .args(["/C", "mklink", "/J"])
        .arg(&root)
        .arg(&elsewhere)
        .status();
    assert!(made.is_ok_and(|s| s.success()), "{row}: fixture: mklink /J");
    let got = write_secret(files(&root), "e", b"k");
    assert_eq!(got, Err(ROOT_REFUSED), "{row}: refused as not private");
    assert_eq!(
        std::fs::read_dir(&elsewhere).unwrap().count(),
        0,
        "{row}: its target stays empty"
    );
}

/// W3b: a read through a store folder that is a junction is refused and never
/// returns the bytes of the file the junction leads to.
#[test]
fn windows_read_through_a_junctioned_store_dir_is_refused() {
    let row = "W3b";
    let root = tempfile::tempdir().unwrap();
    let elsewhere = root.path().join("elsewhere");
    std::fs::create_dir(&elsewhere).unwrap();
    let planted = elsewhere.join("e");
    std::fs::write(&planted, b"planted").unwrap();
    plant_file_with(row, &planted, "");
    let made = std::process::Command::new("cmd")
        .args(["/C", "mklink", "/J"])
        .arg(root.path().join("credentials"))
        .arg(&elsewhere)
        .status();
    assert!(made.is_ok_and(|s| s.success()), "{row}: fixture: mklink /J");
    let got = read_secret(files(root.path()), "e").map(|k| k.expose_bytes().to_vec());
    assert!(got.is_err(), "{row}: refused, got {got:?}");
}

/// W3c: as W3b, but the folder the junction leads to is owner-only too, so
/// its access alone would pass: the read is refused because the store folder
/// is a junction (the folder judge's path recheck refuses it as well).
#[test]
fn windows_read_through_a_junction_to_an_owner_only_folder_is_refused() {
    let row = "W3c";
    let root = tempfile::tempdir().unwrap();
    let elsewhere = root.path().join("elsewhere");
    std::fs::create_dir(&elsewhere).unwrap();
    plant_file_with(row, &elsewhere, "");
    let planted = elsewhere.join("e");
    std::fs::write(&planted, b"planted").unwrap();
    plant_file_with(row, &planted, "");
    let made = std::process::Command::new("cmd")
        .args(["/C", "mklink", "/J"])
        .arg(root.path().join("credentials"))
        .arg(&elsewhere)
        .status();
    assert!(made.is_ok_and(|s| s.success()), "{row}: fixture: mklink /J");
    let got = read_secret(files(root.path()), "e").map(|k| k.expose_bytes().to_vec());
    assert_ne!(
        got,
        Ok(b"planted".to_vec()),
        "{row}: the target is never read"
    );
    assert!(got.is_err(), "{row}: refused, got {got:?}");
}
