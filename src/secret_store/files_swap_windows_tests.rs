// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! Windows: `secrets` (or its parent) swapped for a junction between the
//! directory judge and the entry operation. Each row ends one of two ways,
//! both asserted: the OS refuses the swap (the held directory handle shares
//! no delete), or the swap lands and the call acts on the judged directory
//! alone. Either way the junction's target is untouched.

use std::cell::Cell;
use std::path::{Path, PathBuf};
use std::rc::Rc;

use super::{FilesStore, SecretStore as _, StoreError, fresh_name};
use crate::private_fs::{Hook, instrument};

/// How the armed swap went.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Swap {
    NotFired,
    /// The rename aside failed: the judged directory stayed in place.
    Refused,
    /// Moved aside, and a junction to the target stands in its place.
    Landed,
}

struct Rig {
    home: tempfile::TempDir,
    store: FilesStore,
    elsewhere: tempfile::TempDir,
}

/// The store lives in `<home>\cfg\secrets`, so the parent can be swapped too.
/// `secrets` is made as the store makes it (owner this user): an elevated run
/// gives a `create_dir_all` directory the Administrators owner, which the
/// per-call owner rule refuses.
fn rig() -> Rig {
    let home = tempfile::tempdir().expect("home");
    let cfg = home.path().join("cfg");
    let store = FilesStore::new(&cfg);
    std::fs::create_dir_all(&cfg).expect("the config folder");
    crate::private_fs::create_dir_private(store.entries_dir()).expect("the secrets folder");
    Rig {
        home,
        store,
        elsewhere: tempfile::tempdir().expect("another directory"),
    }
}

fn junction(at: &Path, target: &Path) {
    let made = std::process::Command::new("cmd")
        .args(["/C", "mklink", "/J"])
        .arg(at)
        .arg(target)
        .output()
        .expect("cmd");
    assert!(made.status.success(), "fixture: mklink /J failed: {made:?}");
}

/// At the next judge of `secrets` on this thread, `victim` (the secrets
/// directory, or its parent) is moved aside to `<victim>.real` and a junction
/// to `target` takes its place. Returns how that went once the call is over.
fn swap_at_judge(victim: PathBuf, target: PathBuf) -> Rc<Cell<Swap>> {
    let seen = Rc::new(Cell::new(Swap::NotFired));
    let out = Rc::clone(&seen);
    instrument::set_hook(Some(Box::new(move |which, dir: &Path| {
        if which != Hook::AfterDirJudged || out.get() != Swap::NotFired {
            return;
        }
        if !dir.ends_with("secrets") {
            return;
        }
        if std::fs::rename(&victim, victim.with_extension("real")).is_err() {
            out.set(Swap::Refused);
            return;
        }
        junction(&victim, &target);
        out.set(Swap::Landed);
    })));
    seen
}

/// Disarms the hook and reports the outcome (the PR cites these lines).
fn outcome(row: &str, seen: &Cell<Swap>) -> Swap {
    instrument::set_hook(None);
    let got = seen.get();
    eprintln!("{row}: swap {got:?}");
    assert_ne!(got, Swap::NotFired, "{row}: the judge seam never fired");
    got
}

fn plant(dir: &Path, name: &str) {
    std::fs::write(dir.join(name), b"kept\n").expect("an entry");
}

/// Where the judged entries are after the row: moved aside, or in place.
fn judged(rig: &Rig, swap: Swap) -> PathBuf {
    let secrets = rig.store.entries_dir().to_owned();
    match swap {
        Swap::Landed => secrets.with_extension("real"),
        _ => secrets,
    }
}

#[test]
fn w_exists_answers_for_the_judged_directory_not_the_junction() {
    let rig = rig();
    let name = fresh_name("wswap", 18, 0x1);
    plant(rig.elsewhere.path(), &name);
    let seen = swap_at_judge(
        rig.store.entries_dir().to_owned(),
        rig.elsewhere.path().to_owned(),
    );
    let got = rig.store.exists(&name);
    outcome("exists", &seen);
    assert_eq!(got, Ok(false), "exists answered for the junction's target");
}

#[test]
fn w_create_never_writes_through_the_junction() {
    let rig = rig();
    let name = fresh_name("wswap", 18, 0x2);
    let seen = swap_at_judge(
        rig.store.entries_dir().to_owned(),
        rig.elsewhere.path().to_owned(),
    );
    let got = rig.store.create(&name, b"v").map(|_| ());
    let swap = outcome("create", &seen);
    assert!(
        !rig.elsewhere.path().join(&name).exists(),
        "created through the junction"
    );
    if swap == Swap::Landed {
        // The path no longer names the judged directory: refused, taken back.
        assert!(got.is_err(), "a stale reference: {got:?}");
        assert!(!judged(&rig, swap).join(&name).exists(), "left behind");
    } else {
        assert_eq!(got, Ok(()));
        assert!(judged(&rig, swap).join(&name).exists(), "not created");
    }
}

#[test]
fn w_delete_removes_from_the_judged_directory_and_leaves_the_linked_entry() {
    let rig = rig();
    let name = fresh_name("wswap", 18, 0x3);
    plant(rig.store.entries_dir(), &name);
    plant(rig.elsewhere.path(), &name);
    let seen = swap_at_judge(
        rig.store.entries_dir().to_owned(),
        rig.elsewhere.path().to_owned(),
    );
    let got = rig.store.delete(&name);
    let swap = outcome("delete", &seen);
    assert!(
        rig.elsewhere.path().join(&name).exists(),
        "the linked entry was removed"
    );
    assert_eq!(got, Ok(()));
    assert!(
        !judged(&rig, swap).join(&name).exists(),
        "the judged entry stayed"
    );
}

#[test]
fn w_settle_syncs_the_judged_directory() {
    let rig = rig();
    let name = fresh_name("wswap", 18, 0x4);
    let seen = swap_at_judge(
        rig.store.entries_dir().to_owned(),
        rig.elsewhere.path().to_owned(),
    );
    let got = rig.store.settle_absent(&name);
    outcome("settle", &seen);
    assert_eq!(got, Ok(()));
}

/// The parent of `secrets` swapped for a junction to a tree holding its own
/// `secrets` and entry: the delete still acts on the judged directory only.
#[test]
fn w_a_parent_swap_leaves_the_linked_tree_untouched() {
    let rig = rig();
    let name = fresh_name("wswap", 18, 0x5);
    plant(rig.store.entries_dir(), &name);
    let other = rig.elsewhere.path().join("secrets");
    std::fs::create_dir(&other).expect("their secrets");
    plant(&other, &name);
    let parent = rig.home.path().join("cfg");
    let seen = swap_at_judge(parent.clone(), rig.elsewhere.path().to_owned());
    let got = rig.store.delete(&name);
    let swap = outcome("parent delete", &seen);
    assert!(other.join(&name).exists(), "the linked entry was removed");
    let mine = match swap {
        Swap::Landed => parent.with_extension("real").join("secrets"),
        _ => rig.store.entries_dir().to_owned(),
    };
    assert_eq!(got, Ok(()));
    assert!(!mine.join(&name).exists(), "the judged entry stayed");
}

/// A pinned store refuses a directory moved in since its first open.
#[test]
fn w_a_later_call_refuses_a_directory_moved_in_since_the_first() {
    let rig = rig();
    let name = fresh_name("wpin", 18, 0x6);
    rig.store.create(&name, b"v").expect("created, which pins");
    let real = rig.store.entries_dir().with_extension("real");
    std::fs::rename(rig.store.entries_dir(), &real).expect("moved aside");
    crate::private_fs::create_dir_private(rig.store.entries_dir()).expect("a stand-in");
    plant(rig.store.entries_dir(), &name);
    for (call, got) in [
        ("exists", rig.store.exists(&name).map(|_| ())),
        ("delete", rig.store.delete(&name)),
        ("settle", rig.store.settle_absent(&name)),
    ] {
        assert!(
            matches!(&got, Err(StoreError::Failed(why)) if why.contains("changed")),
            "{call}: {got:?}"
        );
    }
    assert!(real.join(&name).exists(), "the pinned entry was removed");
    assert!(
        rig.store.entries_dir().join(&name).exists(),
        "the stand-in entry was removed"
    );
}

/// A delete whose name outlives it (another handle shares delete, and the
/// volume takes only the classic disposition) is not reported done: the
/// outcome stays open, so the index keeps its mark for the listing to settle.
#[test]
fn w_a_delete_that_leaves_the_name_pending_is_not_reported_done() {
    use std::os::windows::fs::OpenOptionsExt as _;
    let rig = rig();
    let name = fresh_name("wpend", 18, 0x7);
    plant(rig.store.entries_dir(), &name);
    // FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE.
    let other = std::fs::OpenOptions::new()
        .read(true)
        .share_mode(0x7)
        .open(rig.store.entries_dir().join(&name))
        .expect("another holder");
    crate::win_acl::classic_delete_only(true);
    let got = rig.store.delete(&name);
    crate::win_acl::classic_delete_only(false);
    assert_eq!(
        got,
        Err(StoreError::TimedOut),
        "a pending delete read as done"
    );
    drop(other);
    assert_eq!(
        rig.store.exists(&name),
        Ok(false),
        "the classic delete never landed"
    );
}

/// The Windows side reaches no entry by path: every entry operation goes
/// through the held, judged directory handle.
#[test]
fn w_the_windows_store_side_names_no_path_operation() {
    let win = include_str!("files_other.rs");
    for banned in [
        ".join(",
        "remove_file",
        "symlink_metadata",
        "create_new_private",
        "sync_dir(",
        "File::open",
    ] {
        assert!(!win.contains(banned), "files_other.rs uses {banned}");
    }
}
