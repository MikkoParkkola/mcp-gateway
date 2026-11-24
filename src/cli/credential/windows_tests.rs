// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! The store's Windows custody: everything it creates is owner-only from its
//! first instant, an entry another account can read is refused, and a store
//! directory that is a junction is refused with its target untouched.

use std::path::Path;

use super::{Backend, Profile, read_secret, write_profile, write_secret};
use crate::private_fs::test_support::{assert_owner_only, everyone_full_dir, plant_file_with};
use crate::secret_store::StoreKind;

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
    let root = everyone_full_dir(row);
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
    plant_file_with(
        row,
        &root.path().join("credentials").join("readable"),
        "(A;;FR;;;WD)",
    );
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
