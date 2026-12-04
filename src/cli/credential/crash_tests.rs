// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! Power loss at a fixed point, through the persistence layer's crash overlay:
//! a profile replaced or a key saved before the cut is the one there after it,
//! whole. Every cut is a fixed mode and seed, never a race or a kill.

use std::path::Path;

use super::test_vault::private_tempdir;
use super::{Backend, Profile, read_profile, write_profile, write_secret};
use crate::config_persistence::crash_fs::{self, Mode};
use crate::secret_store::StoreKind;

fn profile(origin: &str) -> Profile {
    Profile {
        origin: origin.to_owned(),
        entry: "e7".to_owned(),
        backend: StoreKind::Files,
    }
}

/// Writes profile A, arms the profile directory (A counts as durable), writes
/// B, then cuts the power with `mode`.
fn replace_then_cut(root: &Path, mode: Mode) {
    let row = "S11/S12";
    assert_eq!(
        write_profile(root, "p", &profile("https://a.test")),
        Ok(()),
        "{row}: profile A"
    );
    let dir = root.join("profiles");
    let _armed = crash_fs::arm(&dir);
    assert_eq!(
        write_profile(root, "p", &profile("https://b.test")),
        Ok(()),
        "{row}: profile B"
    );
    crash_fs::cut(&dir, mode);
}

#[test]
fn profile_replace_survives_power_loss() {
    let root = private_tempdir().unwrap();
    replace_then_cut(root.path(), Mode::DropAll);
    assert_eq!(
        read_profile(root.path(), "p"),
        Ok(Some(profile("https://b.test"))),
        "S11: the replacement is the profile after the cut"
    );
}

#[test]
fn profile_replace_is_never_torn() {
    for seed in 1..=7 {
        let root = private_tempdir().unwrap();
        replace_then_cut(root.path(), Mode::KeepRenameDropData { seed });
        assert_eq!(
            read_profile(root.path(), "p"),
            Ok(Some(profile("https://b.test"))),
            "S12: seed {seed}: the profile is B, whole"
        );
    }
}

#[test]
fn secret_file_is_durable_when_write_returns() {
    let root = private_tempdir().unwrap();
    let files = Backend::Files { root: root.path() };
    assert_eq!(
        write_secret(files, "e1", b"k1"),
        Ok(()),
        "S13: control entry"
    );
    let dir = root.path().join("credentials");
    let _armed = crash_fs::arm(&dir);
    assert_eq!(write_secret(files, "e2", b"k2"), Ok(()), "S13: the save");
    crash_fs::cut(&dir, Mode::DropAll);
    assert_eq!(
        std::fs::read(dir.join("e2")).ok(),
        Some(b"k2".to_vec()),
        "S13: the saved key survives the cut, exactly"
    );
}
