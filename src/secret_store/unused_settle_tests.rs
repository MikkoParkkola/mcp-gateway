// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! A settle retires a mark only once the store has made the absence durable:
//! the rows L18, L18b and L18c.

use super::super::tests::index_bytes;
use super::super::tests::rig as bare_dir;
use super::{
    DeleteRefused, Deleted, Rig, delete_now, fault_rig, index_text, live_names, mark_of,
    marked_rig, pending, removed_after_mark,
};
#[cfg(unix)]
use crate::events::sync_fault;
use crate::secret_store::fresh_name;
use crate::secret_store::index::Index;
use crate::secret_store::inflight::{Probed, probe_all};
use crate::secret_store::{SecretStore, StoreError};
use std::sync::{Arc, Mutex};

/// Probes `rig`'s marks directly, so a row can read each outcome.
fn probe_rig(rig: &Rig) -> Vec<Probed> {
    probe_all(
        &Index::at(rig.dir.path()),
        &[&rig.store as &dyn SecretStore],
    )
    .into_iter()
    .map(|(_, _, outcome)| outcome)
    .collect()
}

#[test]
fn l18_settle_retires_only_after_absence_is_durable() {
    const ROW: &str = "L18 settle_retires_only_after_absence_is_durable";
    let (rig, _) = marked_rig();
    rig.store.delete(&rig.name).expect("the late delete lands");
    let (dir, name) = (rig.dir.path().to_path_buf(), rig.name.clone());
    let removed_at_settle = Arc::new(Mutex::new(None));
    let seen = Arc::clone(&removed_at_settle);
    rig.store.on_settle(move || {
        *seen.lock().expect("seen") = Some(removed_after_mark(&dir, &name));
    });
    let outcomes = probe_rig(&rig);
    assert_eq!(
        *removed_at_settle.lock().expect("seen"),
        Some(false),
        "{ROW}: the store was not asked to settle the absence before the removal line"
    );
    assert_eq!(outcomes, [Probed::Retired], "{ROW}: {outcomes:?}");
    assert!(
        removed_after_mark(rig.dir.path(), &rig.name),
        "{ROW}: no removal line:\n{}",
        index_text(rig.dir.path())
    );
}

#[test]
fn l18b_a_failed_settle_keeps_the_mark() {
    const ROW: &str = "L18b a_failed_settle_keeps_the_mark";
    let (rig, _) = marked_rig();
    rig.store.delete(&rig.name).expect("the late delete lands");
    let before = index_bytes(rig.dir.path());
    rig.store
        .set_settle(StoreError::Failed("injected settle failure".to_owned()));
    let outcomes = probe_rig(&rig);
    assert!(rig.store.saw("settle "), "{ROW}: settle was not asked");
    assert!(
        matches!(outcomes.as_slice(), [Probed::Kept { class: Some(why) }] if why.text.contains("injected settle failure") && why.word == "failed"),
        "{ROW}: {outcomes:?}"
    );
    assert_eq!(
        index_bytes(rig.dir.path()),
        before,
        "{ROW}: a line was written"
    );
    assert_eq!(pending(rig.dir.path()), mark_of(&rig), "{ROW}: mark lost");
}

#[cfg(unix)]
#[test]
fn l18c_files_settle_absent_syncs_its_folder() {
    const ROW: &str = "L18c files_settle_absent_syncs_its_folder";
    let (dir, _vault) = bare_dir();
    let store = crate::secret_store::FilesStore::new(dir.path());
    let name = fresh_name("settle", 18, 0xc);
    let folder = store.entries_dir().to_path_buf();
    let _ = std::fs::remove_dir_all(&folder);
    let got = store.settle_absent(&name);
    assert!(
        got.is_err(),
        "{ROW}: settling with no secrets folder answered {got:?}"
    );
    // A good settle syncs the folder exactly once; opening it is not enough.
    std::fs::create_dir_all(&folder).expect("the secrets folder");
    let before = sync_fault::synced(&folder);
    let got = store.settle_absent(&name);
    assert_eq!(got, Ok(()), "{ROW}: a settle with the folder present");
    assert_eq!(
        sync_fault::synced(&folder),
        before + 1,
        "{ROW}: the settle did not sync the secrets folder"
    );
    // A folder sync that fails fails the settle.
    sync_fault::arm(&folder, 1);
    let got = store.settle_absent(&name);
    assert!(got.is_err(), "{ROW}: a failed folder sync answered {got:?}");
}

/// A files delete that finds its file already gone (a delete that landed
/// first) has the same absence to record: removed, not a failure.
#[test]
fn files_delete_of_a_file_already_gone_is_removed() {
    const ROW: &str = "files_delete_of_a_file_already_gone_is_removed";
    let (dir, _vault) = bare_dir();
    let store = crate::secret_store::FilesStore::new(dir.path());
    // Windows: made as the store makes it (owner this user); an elevated run
    // gives a `create_dir_all` directory the Administrators owner.
    #[cfg(windows)]
    crate::private_fs::create_dir_private(store.entries_dir()).expect("the secrets folder");
    #[cfg(not(windows))]
    std::fs::create_dir_all(store.entries_dir()).expect("the secrets folder");
    let got = store.delete(&fresh_name("gone", 18, 0xf));
    assert_eq!(got, Ok(()), "{ROW}: {got:?}");
}

/// The unlink has happened but its folder sync failed: whether the removal
/// survives a crash is open, so the delete answers a timeout (the mark is
/// kept for the listing's probe), never a definite failure.
#[cfg(unix)]
#[test]
fn files_delete_whose_folder_sync_fails_is_a_timeout() {
    const ROW: &str = "files_delete_whose_folder_sync_fails_is_a_timeout";
    let (dir, _vault) = bare_dir();
    let store = crate::secret_store::FilesStore::new(dir.path());
    let name = fresh_name("unsynced", 18, 0xe);
    std::fs::create_dir_all(store.entries_dir()).expect("the secrets folder");
    store.create(&name, b"value").expect("an entry");
    sync_fault::arm(store.entries_dir(), 1);
    let got = store.delete(&name);
    assert_eq!(got, Err(StoreError::TimedOut), "{ROW}: {got:?}");
}

/// Whether the index holds a removal line for `name`.
fn has_removal(dir: &std::path::Path, name: &str, store: &str) -> bool {
    // Parsed, not searched: the removal must be this entry's, in this store.
    index_text(dir).lines().any(|line| {
        let parsed: serde_json::Value = serde_json::from_str(line).expect("an index line");
        parsed["name"] == name && parsed["store"] == store && parsed["removed_at"].is_u64()
    })
}

/// [`fault_rig`] with its entry gone from the store but still listed.
fn gone_but_listed() -> Rig {
    let rig = fault_rig();
    rig.store
        .delete(&rig.name)
        .expect("the entry leaves the store");
    rig
}

#[test]
fn l18d_already_gone_settles_before_the_removal() {
    const ROW: &str = "L18d already_gone_settles_before_the_removal";
    let rig = gone_but_listed();
    let kind = rig.store.kind().as_str().to_owned();
    let (dir, name) = (rig.dir.path().to_path_buf(), rig.name.clone());
    let removed_at_settle = Arc::new(Mutex::new(None));
    let seen = Arc::clone(&removed_at_settle);
    rig.store.on_settle(move || {
        *seen.lock().expect("seen") = Some(has_removal(&dir, &name, &kind));
    });
    let got = delete_now(&rig.vault, &rig.store, &rig.name, &rig.sources);
    assert_eq!(got, Ok(Deleted::AlreadyGone), "{ROW}: {got:?}");
    assert_eq!(
        *removed_at_settle.lock().expect("seen"),
        Some(false),
        "{ROW}: the store was not asked to settle the absence before the removal line"
    );
    assert!(
        has_removal(rig.dir.path(), &rig.name, rig.store.kind().as_str()),
        "{ROW}: no removal line"
    );
}

#[test]
fn l18e_a_failed_settle_on_the_already_gone_arm_writes_nothing() {
    const ROW: &str = "L18e a_failed_settle_on_the_already_gone_arm_writes_nothing";
    // Both come before the store's delete call: nothing was attempted.
    let cases = [
        (
            StoreError::TimedOut,
            Err(DeleteRefused::NotAttempted(
                "the secret store did not answer in time".to_owned(),
            )),
        ),
        (
            StoreError::Failed("injected settle failure".to_owned()),
            Err(DeleteRefused::NotAttempted(
                "the secret store could not be read".to_owned(),
            )),
        ),
    ];
    for (error, want) in cases {
        let rig = gone_but_listed();
        let before = index_bytes(rig.dir.path());
        rig.store.set_settle(error.clone());
        let got = delete_now(&rig.vault, &rig.store, &rig.name, &rig.sources);
        assert!(
            rig.store.saw("settle "),
            "{ROW} {error:?}: settle was not asked"
        );
        assert_eq!(got, want, "{ROW} {error:?}");
        assert_eq!(
            index_bytes(rig.dir.path()),
            before,
            "{ROW} {error:?}: a line was written"
        );
        assert!(
            live_names(rig.dir.path()).contains(&rig.name),
            "{ROW} {error:?}: no longer listed"
        );
    }
}

/// A retry whose probe finds the earlier delete landed (and records its
/// removal) is already done: a later read that times out must not turn the
/// settled answer back into an open one.
#[test]
fn l13b_a_retry_whose_probe_retired_the_entry_is_already_gone() {
    const ROW: &str = "L13b a_retry_whose_probe_retired_the_entry_is_already_gone";
    let (rig, _) = marked_rig();
    rig.store
        .delete(&rig.name)
        .expect("the earlier delete lands");
    // The probe's read sees it gone; any read after that times out.
    rig.store
        .script_exists(vec![Ok(false), Err(StoreError::TimedOut)]);
    let reads = || {
        rig.store
            .calls()
            .iter()
            .filter(|call| call.starts_with("exists "))
            .count()
    };
    let before = reads();
    let got = delete_now(&rig.vault, &rig.store, &rig.name, &rig.sources);
    assert_eq!(got, Ok(Deleted::AlreadyGone), "{ROW}: {got:?}");
    // One read only, the probe's: a second one could time out unseen.
    assert_eq!(reads() - before, 1, "{ROW}: {:?}", rig.store.calls());
    assert!(
        removed_after_mark(rig.dir.path(), &rig.name),
        "{ROW}: the probe recorded no removal:\n{}",
        index_text(rig.dir.path())
    );
}

/// A private directory must be owner-only and this account's own; root gets
/// no pass for another account's directory.
#[cfg(unix)]
#[test]
fn a_private_directory_must_be_owner_only_and_owned_by_this_account() {
    use crate::secret_store::inflight::judge_owner_only;
    let cases = [
        ((0o700, 501, 501), true),
        ((0o750, 501, 501), false),
        ((0o700, 502, 501), false),
        ((0o700, 501, 0), false),
    ];
    for ((mode, uid, euid), allowed) in cases {
        let got = judge_owner_only(mode, uid, euid, "the directory");
        assert_eq!(
            got.is_ok(),
            allowed,
            "mode {mode:o} uid {uid} euid {euid}: {got:?}"
        );
    }
}

/// Runs `body` as if this process were another account, so a directory this
/// test made reads as someone else's.
#[cfg(unix)]
fn as_another_account<R>(body: impl FnOnce() -> R) -> R {
    use crate::secret_store::inflight::TEST_OWNER;
    let other = rustix::process::geteuid().as_raw().wrapping_add(1);
    TEST_OWNER.with(|owner| owner.set(Some(other)));
    let got = body();
    TEST_OWNER.with(|owner| owner.set(None));
    got
}

#[cfg(unix)]
#[test]
fn a_delete_refuses_a_lock_directory_of_another_account() {
    let rig = fault_rig();
    let got = as_another_account(|| rig.delete());
    assert!(
        matches!(&got, Err(DeleteRefused::NotAttempted(why)) if why.contains("belongs to another account")),
        "{got:?}"
    );
    assert!(!rig.store.saw("delete "), "{:?}", rig.store.calls());
}

#[cfg(unix)]
#[test]
fn the_files_store_refuses_a_secrets_directory_of_another_account() {
    let (dir, _vault) = bare_dir();
    let store = crate::secret_store::FilesStore::new(dir.path());
    let got = as_another_account(|| store.probe());
    assert!(
        matches!(&got, Err(StoreError::Failed(why)) if why.contains("belongs to another account")),
        "{got:?}"
    );
}

/// The files store joins an entry name onto its directory only when the name
/// is one plain file name: no separator, no `.` or `..`, and no `:`, which on
/// Windows would make `C:x` a drive-relative path outside the directory. Every
/// store call that names an entry (exists, create, delete) is refused for such
/// a name, on every platform; `settle_absent` names none. A trailing dot or
/// space is refused too: Windows path APIs strip it and the handle-relative
/// open keeps it, so the entry and its `file:` reference would differ. So is
/// a Windows device name (`CON`, `nul.txt`, `COM1`, any case, any extension),
/// which a `file:` reference by path would open as the device.
#[test]
fn the_files_store_refuses_any_name_that_is_not_one_plain_file_name() {
    let (dir, _vault) = bare_dir();
    let store = crate::secret_store::FilesStore::new(dir.path());
    std::fs::create_dir_all(store.entries_dir()).expect("the secrets folder");
    for name in [
        "C:x",
        "c:",
        "a:b",
        "..",
        ".",
        "",
        "a/b",
        "a/",
        "a\\b",
        "a\0b",
        "a.",
        "a ",
        "a. ",
        "CON",
        "con",
        "Nul.txt",
        "aux.a.b",
        "PRN",
        "COM1",
        "lpt9.log",
        "com\u{b9}",
        "CONIN$",
        "conout$.x",
        "con .txt",
    ] {
        let refused = |got: &Result<(), StoreError>| matches!(got, Err(StoreError::Failed(why)) if why.contains("not a file name"));
        let exists = store.exists(name).map(|_| ());
        let created = store.create(name, b"v").map(|_| ());
        let deleted = store.delete(name);
        assert!(refused(&exists), "exists {name:?}: {exists:?}");
        assert!(refused(&created), "create {name:?}: {created:?}");
        assert!(refused(&deleted), "delete {name:?}: {deleted:?}");
    }
    // Only the device name itself is refused, not a name that starts with one.
    for name in ["console", "com10", "nul-x", "lpt", "conx.txt", "x.con"] {
        let exists = store.exists(name);
        assert!(
            !matches!(&exists, Err(StoreError::Failed(why)) if why.contains("not a file name")),
            "{name:?} refused: {exists:?}"
        );
    }
}

/// Every files-store call that touches the secrets directory checks its owner
/// first, not only the probe: a delete or a settle can come without a probe.
#[cfg(unix)]
#[test]
fn every_files_store_call_refuses_a_secrets_directory_of_another_account() {
    let (dir, _vault) = bare_dir();
    let store = crate::secret_store::FilesStore::new(dir.path());
    std::fs::create_dir_all(store.entries_dir()).expect("the secrets folder");
    let name = fresh_name("owned", 18, 0xd);
    store.create(&name, b"value").expect("an entry");
    let (exists, created, deleted, settled) = as_another_account(|| {
        (
            store.exists(&name).map(|_| ()),
            store
                .create(&fresh_name("owned", 18, 0xe), b"v")
                .map(|_| ()),
            store.delete(&name),
            store.settle_absent(&name),
        )
    });
    for (call, got) in [
        ("exists", exists),
        ("create", created),
        ("delete", deleted),
        ("settle", settled),
    ] {
        assert!(
            matches!(&got, Err(StoreError::Failed(why)) if why.contains("belongs to another account")),
            "{call}: {got:?}"
        );
    }
    assert!(
        store.entries_dir().join(&name).exists(),
        "the entry was removed"
    );
}

/// A secrets path that is a link is refused by every call, whoever owns the
/// link: the calls would follow it to a directory the owner check never saw.
#[cfg(unix)]
#[test]
fn every_files_store_call_refuses_a_secrets_path_that_is_a_link() {
    let (dir, _vault) = bare_dir();
    let elsewhere = tempfile::tempdir().expect("another directory");
    let name = fresh_name("linked", 18, 0xf);
    std::fs::write(elsewhere.path().join(&name), b"kept\n").expect("an entry over there");
    let store = crate::secret_store::FilesStore::new(dir.path());
    std::os::unix::fs::symlink(elsewhere.path(), store.entries_dir()).expect("the link");
    let calls = [
        ("exists", store.exists(&name).map(|_| ())),
        (
            "create",
            store
                .create(&fresh_name("linked", 18, 0xa), b"v")
                .map(|_| ()),
        ),
        ("delete", store.delete(&name)),
        ("settle", store.settle_absent(&name)),
    ];
    for (call, got) in calls {
        assert!(
            matches!(&got, Err(StoreError::Failed(why)) if why.contains("not a directory")),
            "{call}: {got:?}"
        );
    }
    assert!(
        elsewhere.path().join(&name).exists(),
        "the linked entry was removed"
    );
}

/// The probe refuses another account's secrets directory before making it
/// private, so the directory's mode is left as it was.
#[cfg(unix)]
#[test]
fn the_probe_leaves_another_accounts_directory_mode_unchanged() {
    use std::os::unix::fs::PermissionsExt as _;
    let (dir, _vault) = bare_dir();
    let store = crate::secret_store::FilesStore::new(dir.path());
    std::fs::create_dir_all(store.entries_dir()).expect("the secrets folder");
    std::fs::set_permissions(store.entries_dir(), std::fs::Permissions::from_mode(0o755))
        .expect("an open mode");
    let got = as_another_account(|| store.probe());
    assert!(
        matches!(&got, Err(StoreError::Failed(why)) if why.contains("belongs to another account")),
        "{got:?}"
    );
    let mode = std::fs::metadata(store.entries_dir())
        .expect("the folder")
        .permissions()
        .mode();
    assert_eq!(mode & 0o777, 0o755, "the refused probe changed the mode");
}
