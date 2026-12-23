// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! The same file, whichever root's spelling reaches it: a root reached
//! through a link can own a recorded file and can serve it.

use std::sync::Arc;

use super::verify_fixture_tests::{Fx, cap_yaml, digest};
use super::{CapabilityBackend, CapabilityExecutor, RugPullReason, RugPullRecord};

fn runtime() -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("a current-thread runtime")
}

/// A backend over `roots`, with the lock beside `fx`'s config.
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
    });
    let _ = backend.current_mismatches();
    let kept = backend.rug_pull_records().iter().any(|r| r.file == file);
    assert!(kept, "the record is kept, not cleared as listed nowhere");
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
    let served = backend.served_files();
    assert!(served.serves(&direct_file(&fx)), "served as loaded");
    assert!(served.serves(&through), "and through the link");
}
