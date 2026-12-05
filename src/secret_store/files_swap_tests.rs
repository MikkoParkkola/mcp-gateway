// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! `secrets` swapped for a link between the directory judge and the entry
//! operation: every files-store call acts on the judged directory alone, and
//! whatever the link points at is left untouched.

use std::os::unix::fs::{DirBuilderExt as _, PermissionsExt as _};
use std::path::{Path, PathBuf};

use super::{FilesStore, SecretStore as _, fresh_name};
use crate::held_dir::seam;

struct Rig {
    _home: tempfile::TempDir,
    store: FilesStore,
    /// Where the judged `secrets` sits once the swap moved it aside.
    real: PathBuf,
    elsewhere: tempfile::TempDir,
}

fn rig() -> Rig {
    let home = tempfile::tempdir().expect("home");
    let store = FilesStore::new(home.path());
    std::fs::DirBuilder::new()
        .mode(0o700)
        .create(store.entries_dir())
        .expect("the secrets folder");
    let real = home.path().join("secrets.real");
    let elsewhere = tempfile::tempdir().expect("another directory");
    Rig {
        _home: home,
        store,
        real,
        elsewhere,
    }
}

/// At the next directory judge on this thread, `secrets` moves aside to
/// `secrets.real` and a link to `target` takes its place.
fn swap_at_judge(target: PathBuf) {
    seam::arm(move |dir: &Path| {
        std::fs::rename(dir, dir.with_extension("real")).expect("moved aside");
        std::os::unix::fs::symlink(&target, dir).expect("the link");
    });
}

fn plant(dir: &Path, name: &str) {
    std::fs::write(dir.join(name), b"kept\n").expect("an entry");
}

#[test]
fn exists_answers_for_the_judged_directory_not_the_link() {
    let rig = rig();
    let name = fresh_name("swap", 18, 0x1);
    plant(rig.elsewhere.path(), &name);
    swap_at_judge(rig.elsewhere.path().to_owned());
    assert_eq!(rig.store.exists(&name), Ok(false));
}

#[test]
fn create_lands_in_the_judged_directory_not_the_link() {
    let rig = rig();
    let name = fresh_name("swap", 18, 0x2);
    swap_at_judge(rig.elsewhere.path().to_owned());
    rig.store.create(&name, b"v").expect("created");
    assert!(rig.real.join(&name).exists(), "not in the judged directory");
    assert!(
        !rig.elsewhere.path().join(&name).exists(),
        "created through the link"
    );
}

/// A link to nowhere: only the held directory can take the entry and its sync.
#[test]
fn create_with_a_dangling_link_still_lands_and_syncs_in_the_judged_directory() {
    let rig = rig();
    let name = fresh_name("swap", 18, 0x3);
    swap_at_judge(rig.elsewhere.path().join("gone"));
    rig.store.create(&name, b"v").expect("created");
    assert!(rig.real.join(&name).exists(), "not in the judged directory");
}

#[test]
fn delete_removes_from_the_judged_directory_and_leaves_the_linked_entry() {
    let rig = rig();
    let name = fresh_name("swap", 18, 0x4);
    plant(rig.store.entries_dir(), &name);
    plant(rig.elsewhere.path(), &name);
    swap_at_judge(rig.elsewhere.path().to_owned());
    assert_eq!(rig.store.delete(&name), Ok(()));
    assert!(!rig.real.join(&name).exists(), "the judged entry stayed");
    assert!(
        rig.elsewhere.path().join(&name).exists(),
        "the linked entry was removed"
    );
}

#[test]
fn delete_with_a_dangling_link_removes_and_syncs_in_the_judged_directory() {
    let rig = rig();
    let name = fresh_name("swap", 18, 0x5);
    plant(rig.store.entries_dir(), &name);
    swap_at_judge(rig.elsewhere.path().join("gone"));
    assert_eq!(rig.store.delete(&name), Ok(()));
    assert!(!rig.real.join(&name).exists(), "the judged entry stayed");
}

#[test]
fn settle_with_a_dangling_link_syncs_the_judged_directory() {
    let rig = rig();
    let name = fresh_name("swap", 18, 0x6);
    swap_at_judge(rig.elsewhere.path().join("gone"));
    assert_eq!(rig.store.settle_absent(&name), Ok(()));
}

/// The probe makes the judged directory private, never the link's target.
#[test]
fn the_probe_repairs_the_judged_directory_and_leaves_the_linked_one() {
    let rig = rig();
    let victim = rig.elsewhere.path().join("victim");
    std::fs::DirBuilder::new()
        .mode(0o755)
        .create(&victim)
        .expect("a victim");
    std::fs::set_permissions(&victim, std::fs::Permissions::from_mode(0o755)).expect("0755");
    std::fs::set_permissions(
        rig.store.entries_dir(),
        std::fs::Permissions::from_mode(0o755),
    )
    .expect("an open secrets folder");
    swap_at_judge(victim.clone());
    let got = rig.store.probe();
    let mode = |dir: &Path| {
        std::fs::metadata(dir)
            .expect("a directory")
            .permissions()
            .mode()
            & 0o777
    };
    assert_eq!(mode(&victim), 0o755, "the probe chmodded through the link");
    assert_eq!(got, Ok(()));
    assert_eq!(
        mode(&rig.real),
        0o700,
        "the judged directory was not repaired"
    );
}

/// One store instance pins the directory it first opened: a later call that
/// finds another directory at the path (moved in between calls, same owner)
/// is refused, and neither directory's entry is touched.
#[test]
fn a_later_call_refuses_a_directory_moved_in_since_the_first() {
    let rig = rig();
    let name = fresh_name("pin", 18, 0x7);
    rig.store.create(&name, b"v").expect("created, which pins");
    std::fs::rename(rig.store.entries_dir(), &rig.real).expect("moved aside");
    std::fs::DirBuilder::new()
        .mode(0o700)
        .create(rig.store.entries_dir())
        .expect("a stand-in");
    plant(rig.store.entries_dir(), &name);
    let changed = |call: &str, got: Result<(), super::StoreError>| {
        assert!(
            matches!(&got, Err(super::StoreError::Failed(why)) if why.contains("changed")),
            "{call}: {got:?}"
        );
    };
    changed("exists", rig.store.exists(&name).map(|_| ()));
    changed("delete", rig.store.delete(&name));
    changed("settle", rig.store.settle_absent(&name));
    assert!(
        rig.real.join(&name).exists(),
        "the pinned entry was removed"
    );
    assert!(
        rig.store.entries_dir().join(&name).exists(),
        "the stand-in entry was removed"
    );
}

/// A directory this account owns but cannot read is refused, not passed:
/// the handle cannot be opened, and the probe no longer chmods by path.
#[test]
fn an_unreadable_secrets_directory_is_refused_with_a_clear_error() {
    if rustix::process::geteuid().is_root() {
        return; // root opens a mode-000 directory; the row needs an account that cannot
    }
    let rig = rig();
    let dir = rig.store.entries_dir().to_owned();
    std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o000)).expect("000");
    let probed = rig.store.probe();
    let exists = rig.store.exists("any").map(|_| ());
    std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).expect("restored");
    for (call, got) in [("probe", probed), ("exists", exists)] {
        assert!(
            matches!(&got, Err(super::StoreError::Failed(why)) if why.contains("cannot open the secrets directory")),
            "{call}: {got:?}"
        );
    }
}

/// A link planted as an entry is seen, never followed: exists says it is
/// there, create of that name is refused, and the link's target is untouched.
#[test]
fn a_planted_entry_link_is_never_followed() {
    let rig = rig();
    let name = fresh_name("planted", 18, 0x8);
    let target = rig.elsewhere.path().join("target");
    std::fs::write(&target, b"theirs\n").expect("a target");
    std::os::unix::fs::symlink(&target, rig.store.entries_dir().join(&name)).expect("the link");
    assert_eq!(rig.store.exists(&name), Ok(true));
    assert_eq!(
        rig.store.create(&name, b"mine").map(|_| ()),
        Err(super::StoreError::Exists)
    );
    assert_eq!(std::fs::read(&target).expect("target"), b"theirs\n");
}

/// A link planted where the probe is about to make a missing directory is
/// refused, and the directory it points at keeps its mode.
#[test]
fn a_link_planted_before_the_probe_makes_the_directory_is_refused() {
    let home = tempfile::tempdir().expect("home");
    let store = FilesStore::new(home.path());
    let victim = tempfile::tempdir().expect("a victim");
    std::fs::set_permissions(victim.path(), std::fs::Permissions::from_mode(0o755)).expect("0755");
    let target = victim.path().to_owned();
    seam::arm(move |dir: &Path| {
        std::os::unix::fs::symlink(&target, dir).expect("the link");
    });
    let got = store.probe();
    let mode = std::fs::metadata(victim.path())
        .expect("victim")
        .permissions()
        .mode();
    assert_eq!(mode & 0o777, 0o755, "the probe chmodded through the link");
    assert!(
        matches!(&got, Err(super::StoreError::Failed(why)) if why.contains("not a directory")),
        "{got:?}"
    );
}

/// The unix side reaches nothing by path: no entry join, no path chmod (the
/// shared `create_private_dir` chmods by path), no path sync.
#[test]
fn the_unix_store_side_names_no_path_operation() {
    let unix = include_str!("files_unix.rs");
    for banned in [
        "create_private_dir",
        ".join(",
        "sync_dir(",
        "remove_file",
        "symlink_metadata",
        "set_permissions",
        "File::open",
    ] {
        assert!(!unix.contains(banned), "files_unix.rs uses {banned}");
    }
    let store = include_str!("files.rs");
    for banned in [
        "create_private_dir",
        "sync_dir(",
        "remove_file",
        "symlink_metadata",
    ] {
        assert!(!store.contains(banned), "files.rs uses {banned}");
    }
}
