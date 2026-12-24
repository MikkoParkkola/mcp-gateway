// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! The same file, whichever root's spelling reaches it: a root reached
//! through a link can own a recorded file and can serve it.

#[cfg(unix)]
use std::sync::Arc;

use super::CapabilityBackend;
use super::verify_fixture_tests::{Fx, cap_yaml, digest};
#[cfg(unix)]
use super::{CapabilityExecutor, RugPullReason, RugPullRecord};

fn runtime() -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("a current-thread runtime")
}

/// A backend over `roots`, with the lock beside `fx`'s config.
#[cfg(unix)]
fn over(fx: &Fx, roots: &[String]) -> CapabilityBackend {
    let backend = CapabilityBackend::new("caps", Arc::new(CapabilityExecutor::new()))
        .with_config_path(fx.config.clone());
    backend.register_directories(roots);
    backend
}

/// A link to `fx`'s first root, in a folder the caller keeps.
#[cfg(unix)]
fn linked_root(fx: &Fx) -> (tempfile::TempDir, String) {
    let folder = tempfile::TempDir::new().expect("a folder for the link");
    let link = folder.path().join("linked");
    std::os::unix::fs::symlink(fx.roots[0].path(), &link).expect("the link");
    (folder, link.to_str().expect("utf-8").to_owned())
}

/// `a.yaml` under `fx`'s first root, as a record and the loader name it.
#[cfg(unix)]
fn direct_file(fx: &Fx) -> String {
    super::loader::source_path(&fx.root(0), &fx.roots[0].path().join("a.yaml"))
}

/// The lock lists a file of the same name under a root that is a link to the
/// record's own root, at a path that cannot be resolved. That entry may be
/// the very file, so whether it lists it cannot be told: the record stays.
#[cfg(unix)]
#[test]
fn an_unresolvable_entry_under_a_linked_root_keeps_the_record() {
    let fx = Fx::new(1);
    fx.write(0, "a.yaml", &cap_yaml("foo", "the bytes on disk"));
    let (_folder, linked) = linked_root(&fx);
    fx.lock_as(&[(linked.clone(), "missing/a.yaml", b"other bytes", "other")]);
    let backend = over(&fx, &[fx.root(0), linked]);
    runtime().block_on(backend.reload()).expect("loads");
    let file = direct_file(&fx);
    backend.mark_rug_pull(RugPullRecord {
        capability: "foo".to_owned(),
        file: file.clone(),
        expected: digest("an earlier text"),
        actual: digest("bytes an earlier pass read"),
        loaded_as: None,
        reason: RugPullReason::Mismatch,
        root: fx.root(0),
        relative: "a.yaml".to_owned(),
        lock_digest: String::new(),
        accept_at: None,
    });
    let _ = backend.current_mismatches();
    let kept = backend.rug_pull_records().iter().any(|r| r.file == file);
    assert!(kept, "the record is kept, not cleared as listed nowhere");
}

/// A record whose root is a link left dangling: its file cannot be found,
/// but that does not prove the file gone, so the record stays, reported as
/// one the pass could not judge.
#[cfg(unix)]
#[test]
fn a_record_under_a_dangling_linked_root_is_kept_unjudged() {
    let fx = Fx::new(1);
    let target = tempfile::TempDir::new().expect("a folder the link reaches");
    let bytes = cap_yaml("foo", "the bytes on disk");
    std::fs::write(target.path().join("a.yaml"), bytes).expect("the file");
    let folder = tempfile::TempDir::new().expect("a folder for the link");
    let link = folder.path().join("linked");
    std::os::unix::fs::symlink(target.path(), &link).expect("the link");
    let root = link.to_str().expect("utf-8").to_owned();
    let backend = over(&fx, std::slice::from_ref(&root));
    let file = super::loader::source_path(&root, &link.join("a.yaml"));
    backend.mark_rug_pull(RugPullRecord {
        capability: "foo".to_owned(),
        file: file.clone(),
        expected: digest("an earlier text"),
        actual: digest("bytes an earlier pass read"),
        loaded_as: None,
        reason: RugPullReason::Mismatch,
        root,
        relative: "a.yaml".to_owned(),
        lock_digest: String::new(),
        accept_at: None,
    });
    drop(target);
    let pass = backend.current_mismatches();
    let kept = backend.rug_pull_records().iter().any(|r| r.file == file);
    assert!(kept, "the record is kept, not cleared as gone");
    let unjudged = pass.unreadable.iter().any(|(r, _)| r.file == file);
    assert!(unjudged, "and reported as not judged");
}

/// A file served through a root that is a link. The link is then pointed at
/// another folder holding a file of the same name: that other file was never
/// read, so it is not served, whatever the link resolves to now.
#[cfg(unix)]
#[test]
fn a_link_retargeted_after_the_load_does_not_make_another_file_served() {
    let fx = Fx::new(2);
    let text = cap_yaml("foo", "the served text");
    fx.write(0, "a.yaml", &text);
    fx.write(1, "a.yaml", &cap_yaml("foo", "never read"));
    let folder = tempfile::TempDir::new().expect("a folder for the link");
    let link = folder.path().join("linked");
    std::os::unix::fs::symlink(fx.roots[0].path(), &link).expect("the link");
    let root = link.to_str().expect("utf-8").to_owned();
    fx.lock_as(&[(root.clone(), "a.yaml", text.as_bytes(), "foo")]);
    let backend = over(&fx, std::slice::from_ref(&root));
    runtime().block_on(backend.reload()).expect("loads");
    assert!(backend.serves_file(&super::loader::source_path(&root, &link.join("a.yaml"))));
    let real = std::fs::canonicalize(fx.roots[0].path().join("a.yaml")).expect("its real path");
    let real = real.to_str().expect("utf-8");
    assert!(backend.serves_file(real), "found by its real path");
    std::fs::remove_file(&link).expect("the old link goes");
    std::os::unix::fs::symlink(fx.roots[1].path(), &link).expect("the new link");
    let other = super::loader::source_path(&fx.root(1), &fx.roots[1].path().join("a.yaml"));
    assert!(!backend.serves_file(&other), "the other file is not served");
    let through = super::loader::source_path(&root, &link.join("a.yaml"));
    assert!(!backend.serves_file(&through), "nor the link spelling");
    assert!(backend.serves_file(&direct_file(&fx)), "the read file is");
}

/// The served file is saved the way many editors save: new bytes written
/// beside it and renamed over it, so it is a new file. Its folder and name
/// are the same, so it still counts as served, under either spelling.
#[cfg(unix)]
#[test]
fn a_file_saved_by_rename_is_still_served_under_either_spelling() {
    let fx = Fx::new(1);
    let text = cap_yaml("foo", "the served text");
    fx.write(0, "a.yaml", &text);
    let (_folder, linked) = linked_root(&fx);
    fx.lock_as(&[(fx.root(0), "a.yaml", text.as_bytes(), "foo")]);
    let backend = over(&fx, &[fx.root(0), linked.clone()]);
    runtime().block_on(backend.reload()).expect("loads");
    let beside = fx.roots[0].path().join("a.yaml.new");
    std::fs::write(&beside, cap_yaml("foo", "saved again")).expect("written beside");
    std::fs::rename(&beside, fx.roots[0].path().join("a.yaml")).expect("renamed over");
    let through =
        super::loader::source_path(&linked, &std::path::Path::new(&linked).join("a.yaml"));
    assert!(backend.serves_file(&direct_file(&fx)), "by its own path");
    assert!(backend.serves_file(&through), "and through the link");
}

/// Both locks refuse the file, so a pass rebuilds the listed item under the
/// disk lock. The disk lock then approves it while the lock in force still
/// refuses, so the next pass keeps the item: as last judged, by that rebuild.
#[test]
fn a_kept_item_shows_the_last_rebuild_not_an_older_mark() {
    let fx = Fx::new(1);
    let bytes = cap_yaml("foo", "the bytes on disk");
    fx.write(0, "a.yaml", &bytes);
    fx.lock(&[(0, "a.yaml", "a first review", "foo")]);
    let backend = fx.backend();
    runtime()
        .block_on(backend.reload())
        .expect("loads and marks");
    fx.lock(&[(0, "a.yaml", "a second review", "foo")]);
    let expected = |backend: &CapabilityBackend| {
        let pass = backend.current_mismatches();
        pass.changes
            .first()
            .map(|(record, _, _)| record.expected.clone())
    };
    assert_eq!(
        expected(&backend),
        Some(digest("a second review")),
        "rebuilt"
    );
    fx.lock(&[(0, "a.yaml", &bytes, "foo")]);
    assert_eq!(
        expected(&backend),
        Some(digest("a second review")),
        "kept as the rebuild judged it"
    );
}

/// A file served through one root is served under the spelling of a root
/// that is a link to it too.
#[cfg(unix)]
#[test]
fn a_file_served_through_a_linked_root_is_served_under_either_spelling() {
    let fx = Fx::new(1);
    let text = cap_yaml("foo", "the served text");
    fx.write(0, "a.yaml", &text);
    let (_folder, linked) = linked_root(&fx);
    fx.lock_as(&[(fx.root(0), "a.yaml", text.as_bytes(), "foo")]);
    let backend = over(&fx, &[fx.root(0), linked.clone()]);
    runtime().block_on(backend.reload()).expect("loads");
    let through =
        super::loader::source_path(&linked, &std::path::Path::new(&linked).join("a.yaml"));
    assert!(backend.serves_file(&direct_file(&fx)), "served as loaded");
    assert!(backend.serves_file(&through), "and through the link");
}

/// The lock lists the file only under a root that is a link to the record's
/// own root, with other bytes, so both locks refuse it and the pass rebuilds
/// the record from that entry. The rebuilt record is still read where it was
/// found; only an accept goes to the entry's key.
#[cfg(unix)]
#[test]
fn a_rebuild_from_an_entry_under_a_linked_root_keeps_its_own_read_path() {
    let fx = Fx::new(1);
    fx.write(0, "a.yaml", &cap_yaml("foo", "the bytes on disk"));
    let (_folder, linked) = linked_root(&fx);
    fx.lock_as(&[(linked.clone(), "a.yaml", b"other bytes", "foo")]);
    let backend = over(&fx, &[fx.root(0), linked.clone()]);
    runtime().block_on(backend.reload()).expect("loads");
    let file = direct_file(&fx);
    backend.mark_rug_pull(RugPullRecord {
        capability: "foo".to_owned(),
        file: file.clone(),
        expected: digest("an earlier text"),
        actual: digest("bytes an earlier pass read"),
        loaded_as: None,
        reason: RugPullReason::Mismatch,
        root: fx.root(0),
        relative: "a.yaml".to_owned(),
        lock_digest: String::new(),
        accept_at: None,
    });
    let _ = backend.current_mismatches();
    let records = backend.rug_pull_records();
    let stored = records.into_iter().find(|r| r.file == file);
    let stored = stored.expect("the record is kept");
    assert_eq!(stored.root, fx.root(0), "read where it was found");
    let key = stored.change_key().expect("a lock key");
    assert_eq!(key.root, linked, "accepted at the entry's own key");
}
