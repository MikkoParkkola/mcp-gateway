// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! An approved file edited, gone or unreadable before anything has scanned it
//! is listed once: the loader's own verdict makes the item, with or without a
//! scan's record, and one file is never two items.

use super::lock::{Bench, CHANGED, NEW, NOT_LOADABLE, SHADOWS, Scan, Start, cap, of_kind};
use super::*;

#[cfg(unix)]
const UNREADABLE: &str = "capability_unreadable";

/// How many decisions the list holds.
fn total(body: &Value) -> usize {
    body["decisions"].as_array().map_or(0, Vec::len)
}

/// The admin's answer once an item of `kind` is in it; fails after the
/// bound instead of going on.
async fn with(bench: &Bench, kind: &str) -> Value {
    served_when(&bench.state, |body| !of_kind(body, kind).is_empty()).await
}

/// The admin's answer once a valid list holds no item of `kind`; fails after
/// the bound, and never counts an error answer as the item being gone.
async fn without(bench: &Bench, kind: &str) -> Value {
    served_when(&bench.state, |body| {
        body["decisions"].is_array() && of_kind(body, kind).is_empty()
    })
    .await
}

/// A mode-000 file is only a fixture where the process cannot read it anyway
/// (not as a privileged user): the row names that instead of timing out.
#[cfg(unix)]
fn assert_unreadable(path: &std::path::Path) {
    assert!(
        std::fs::read(path).is_err(),
        "the fixture is readable: run this row as an unprivileged user"
    );
}

fn poisoned() -> String {
    cap("approved", "poisoned")
}

/// ACCEPT.7: no scan runs, and only a load makes a record (the tick re-reads
/// records, never makes one), so the one record is the load's; its mismatch is
/// the item, alone in the list.
#[tokio::test]
async fn an_approved_file_edited_before_the_first_load_is_listed_as_changed() {
    let edited = [("a.yaml", poisoned())];
    let startup = Start {
        edited: &edited,
        scan: Scan::Never,
        ..Start::default()
    };
    let bench = Bench::start_edited(&[], &[], startup).await;
    let body = with(&bench, CHANGED).await;
    assert_eq!(
        (total(&body), of_kind(&body, CHANGED).len()),
        (1, 1),
        "{body}"
    );
    assert_eq!(
        bench.backend.rug_pull_records().len(),
        1,
        "the load marked it; no scan ran"
    );
    assert!(
        !bench.backend.has_capability("approved"),
        "held, not served"
    );
}

/// A guard (it fails if the one file turns into two items): through the
/// production startup scan a record and the loader's mismatch coexist.
#[tokio::test]
async fn an_edit_while_the_gateway_was_down_is_listed_once_through_the_startup_path() {
    let edited = [("a.yaml", poisoned())];
    let startup = Start {
        edited: &edited,
        ..Start::default()
    };
    let bench = Bench::start_edited(&[], &[], startup).await;
    assert_eq!(
        bench.backend.rug_pull_records().len(),
        1,
        "the scan recorded it"
    );
    let body = with(&bench, CHANGED).await;
    assert_eq!(
        (total(&body), of_kind(&body, CHANGED).len()),
        (1, 1),
        "{body}"
    );
    // The reconcile the tick runs, driven twice by hand over the same state
    // (it stands in for the old sleep of several ticks): it must leave the one
    // record, and the held findings the tick also publishes must add nothing.
    for _ in 0..2 {
        let pass = bench.backend.current_mismatches();
        assert_eq!(pass.changes.len(), 1, "one change per pass");
        assert!(pass.unreadable.is_empty(), "nothing unreadable");
        assert!(
            bench.backend.held_lock_files().is_empty(),
            "no held finding beside the change"
        );
    }
    // A sentinel of another kind: a new unlisted file n.yaml, found by a
    // reload now, is listed as an unapproved item by a tick that ran after the
    // passes above, so the list that holds it is fresh. It shows the one
    // change for a.yaml and the one sentinel item, nothing more.
    std::fs::write(bench.file("n.yaml"), cap("newcomer", "not in the lock")).expect("new file");
    bench.backend.reload().await.expect("reloads");
    let fresh = with(&bench, NEW).await;
    assert_eq!(
        (
            total(&fresh),
            of_kind(&fresh, CHANGED).len(),
            of_kind(&fresh, NEW).len()
        ),
        (2, 1, 1),
        "{fresh}"
    );
}

/// ACCEPT.7, "missing": a gone approved file's item does not linger (a guard:
/// it fails if the record of a deleted file is kept).
#[tokio::test]
async fn a_deleted_approved_file_leaves_no_item_after_the_next_scan() {
    let bench = Bench::start(&[], &[]).await;
    std::fs::write(bench.file("a.yaml"), poisoned()).expect("edit");
    bench.backend.detect_rug_pulls().await;
    with(&bench, CHANGED).await;
    assert_eq!(bench.backend.rug_pull_records().len(), 1, "recorded");
    std::fs::remove_file(bench.file("a.yaml")).expect("delete");
    bench.backend.detect_rug_pulls().await;
    let body = without(&bench, CHANGED).await;
    assert_eq!(total(&body), 0, "{body}");
    assert!(
        bench.backend.rug_pull_records().is_empty(),
        "the record of the deleted file is gone, not only hidden"
    );
}

/// ACCEPT.7, "missing": the name stays reserved by the lock, so another file
/// under it is shadowing and is not served (a guard: it fails if the name
/// check reads the files on disk instead of the lock).
#[tokio::test]
async fn a_new_file_under_a_deleted_approved_files_name_is_shadowing_and_not_served() {
    let bench = Bench::start(&[], &[]).await;
    std::fs::remove_file(bench.file("a.yaml")).expect("delete");
    std::fs::write(bench.file("b.yaml"), cap("approved", "an impostor")).expect("new file");
    bench.backend.reload().await.expect("reloads");
    let body = with(&bench, SHADOWS).await;
    assert_eq!(
        (total(&body), of_kind(&body, SHADOWS).len()),
        (1, 1),
        "{body}"
    );
    assert!(!bench.backend.has_capability("approved"));
}

/// The synthesised change of a file that is then gone: its item goes.
#[tokio::test]
async fn an_unscanned_mismatch_whose_file_is_then_deleted_lists_nothing() {
    let edited = [("a.yaml", poisoned())];
    let startup = Start {
        edited: &edited,
        scan: Scan::Never,
        ..Start::default()
    };
    let bench = Bench::start_edited(&[], &[], startup).await;
    with(&bench, CHANGED).await;
    std::fs::remove_file(bench.file("a.yaml")).expect("delete");
    let body = without(&bench, CHANGED).await;
    assert_eq!(total(&body), 0, "{body}");
    assert!(
        bench.backend.rug_pull_records().is_empty(),
        "the tick cleared the load's record of the deleted file"
    );
}

/// A file restored to its approved bytes after a scan recorded its edit stays
/// resolved: the load's older finding of the edit never brings the item back.
#[tokio::test]
async fn a_restored_file_is_not_brought_back_by_the_older_load_finding() {
    let edited = [("a.yaml", poisoned())];
    let startup = Start {
        edited: &edited,
        ..Start::default()
    };
    let bench = Bench::start_edited(&[], &[], startup).await;
    with(&bench, CHANGED).await;
    std::fs::write(bench.file("a.yaml"), cap("approved", "the approved one")).expect("restore");
    let body = without(&bench, CHANGED).await;
    assert_eq!(total(&body), 0, "{body}");
    // The reconcile the tick runs, driven twice more by hand over the same
    // state (it stands in for the old sleep of several ticks): a later pass
    // must find nothing to list, and the held findings the tick also
    // publishes must hold nothing of the older edit.
    for _ in 0..2 {
        let pass = bench.backend.current_mismatches();
        assert!(
            pass.changes.is_empty() && pass.unreadable.is_empty(),
            "a later pass finds nothing"
        );
        assert!(
            bench.backend.held_lock_files().is_empty(),
            "no held finding of the older edit"
        );
    }
    assert!(
        bench.backend.rug_pull_records().is_empty(),
        "the record of the restored file is gone"
    );
    // A sentinel of another kind: a new unlisted file n.yaml, found by a
    // reload now, is listed as an unapproved item by a tick that ran after the
    // passes above, so the list that holds it is fresh. It holds that one item
    // and nothing of a.yaml.
    std::fs::write(bench.file("n.yaml"), cap("newcomer", "not in the lock")).expect("new file");
    bench.backend.reload().await.expect("reloads");
    let fresh = with(&bench, NEW).await;
    assert_eq!(
        (
            total(&fresh),
            of_kind(&fresh, CHANGED).len(),
            of_kind(&fresh, NEW).len()
        ),
        (1, 0, 1),
        "{fresh}"
    );
}

/// A lock rewritten on disk, then applied by a reload (what the file watcher
/// does on that change), turns a served file into one changed item and stops
/// serving it. Nothing lists the file before the lock is applied.
#[tokio::test]
async fn a_lock_rewritten_with_another_digest_lists_one_change_after_the_reload() {
    let bench = Bench::start(&[], &[]).await;
    assert!(bench.backend.has_capability("approved"), "served first");
    let root = bench.root.path().to_str().expect("utf-8 root").to_owned();
    let lock = format!(
        "version: 1\nroots:\n  {}:\n    \"a.yaml\": {{sha256: \"{}\", name: approved}}\n",
        crate::yaml::double_quoted(&root),
        crate::hashing::sha256_hex(cap("approved", "bytes the lock now approves").as_bytes()),
    );
    std::fs::write(bench.cfg.path().join("capabilities.lock"), lock).expect("lock");
    // Until a reload applies the lock, nothing lists the file.
    let (_, before) = get(&bench.state, true).await;
    assert!(of_kind(&before, CHANGED).is_empty(), "{before}");
    bench.backend.reload().await.expect("reloads");
    let body = with(&bench, CHANGED).await;
    assert_eq!(
        (total(&body), of_kind(&body, CHANGED).len()),
        (1, 1),
        "{body}"
    );
    assert!(
        !bench.backend.has_capability("approved"),
        "no longer served"
    );
    // The record names the digest the new lock approved and the file's own.
    let records = bench.backend.rug_pull_records();
    assert_eq!(records.len(), 1, "one record");
    assert_eq!(
        (records[0].expected.clone(), records[0].actual.clone()),
        (
            crate::hashing::sha256_hex(cap("approved", "bytes the lock now approves").as_bytes()),
            crate::hashing::sha256_hex(cap("approved", "the approved one").as_bytes()),
        )
    );
}

/// The synthesised change of a file restored to its approved bytes goes.
#[tokio::test]
async fn an_unscanned_mismatch_whose_file_is_then_restored_goes() {
    let edited = [("a.yaml", poisoned())];
    let startup = Start {
        edited: &edited,
        scan: Scan::Never,
        ..Start::default()
    };
    let bench = Bench::start_edited(&[], &[], startup).await;
    with(&bench, CHANGED).await;
    std::fs::write(bench.file("a.yaml"), cap("approved", "the approved one")).expect("restore");
    bench.backend.reload().await.expect("reloads");
    let body = without(&bench, CHANGED).await;
    assert_eq!(total(&body), 0, "{body}");
    assert!(bench.backend.rug_pull_records().is_empty(), "still no scan");
}

/// ACCEPT.7, "unreadable": a listed file the first load could not read has
/// neither a record nor a loader finding of its own bytes; the load lists it
/// from the walk's unread paths, once, as a file that does not load.
#[cfg(unix)]
#[tokio::test]
async fn an_approved_file_unreadable_on_the_first_load_is_listed_once() {
    let startup = Start {
        unreadable: &["a.yaml"],
        scan: Scan::Never,
        ..Start::default()
    };
    let bench = Bench::start_edited(&[], &[], startup).await;
    assert_unreadable(&bench.file("a.yaml"));
    let body = with(&bench, NOT_LOADABLE).await;
    assert_eq!(
        (total(&body), of_kind(&body, NOT_LOADABLE).len()),
        (1, 1),
        "{body}"
    );
    assert!(bench.backend.rug_pull_records().is_empty(), "no record");
}

/// An entry unreadable at first and readable later with other bytes is a
/// change once the next load reads it (a reload, which the file watcher
/// triggers on the change).
#[cfg(unix)]
#[tokio::test]
async fn an_unreadable_entry_that_turns_readable_with_new_bytes_is_listed_as_changed() {
    use std::os::unix::fs::PermissionsExt as _;
    let startup = Start {
        unreadable: &["a.yaml"],
        scan: Scan::Never,
        ..Start::default()
    };
    let bench = Bench::start_edited(&[], &[], startup).await;
    assert_unreadable(&bench.file("a.yaml"));
    with(&bench, NOT_LOADABLE).await;
    let path = bench.file("a.yaml");
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).expect("readable");
    std::fs::write(&path, poisoned()).expect("edit");
    bench.backend.reload().await.expect("reloads");
    let body = served_when(&bench.state, |body| {
        of_kind(body, NOT_LOADABLE).is_empty() && !of_kind(body, CHANGED).is_empty()
    })
    .await;
    assert_eq!(
        (total(&body), of_kind(&body, CHANGED).len()),
        (1, 1),
        "{body}"
    );
    assert_eq!(
        bench.backend.rug_pull_records().len(),
        1,
        "the reload's mark; no scan ran"
    );
}

/// A change seen without a scan that then turns unreadable: the load-built
/// record is re-read by the tick, the read fails, and the file is the
/// unreadable item, alone (no reload needed).
#[cfg(unix)]
#[tokio::test]
async fn an_unscanned_mismatch_that_turns_unreadable_becomes_the_unreadable_item() {
    use std::os::unix::fs::PermissionsExt as _;
    let edited = [("a.yaml", poisoned())];
    let startup = Start {
        edited: &edited,
        scan: Scan::Never,
        ..Start::default()
    };
    let bench = Bench::start_edited(&[], &[], startup).await;
    with(&bench, CHANGED).await;
    let path = bench.file("a.yaml");
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o000)).expect("unreadable");
    assert_unreadable(&path);
    let body = served_when(&bench.state, |body| {
        of_kind(body, CHANGED).is_empty() && !of_kind(body, UNREADABLE).is_empty()
    })
    .await;
    assert_eq!(
        (total(&body), of_kind(&body, UNREADABLE).len()),
        (1, 1),
        "{body}"
    );
    assert_eq!(
        bench.backend.rug_pull_records().len(),
        1,
        "the record stays while the file cannot be judged"
    );
}

/// ACCEPT.8: an approved file with invalid YAML, then replaced: one item,
/// the newer observation.
#[tokio::test]
async fn one_file_with_invalid_yaml_then_replaced_shows_one_item() {
    let broken = "name: broken\n  : [unclosed".to_owned();
    let bench = Bench::start(&[("x.yaml", broken)], &[("x.yaml", "broken")]).await;
    with(&bench, NOT_LOADABLE).await;
    std::fs::write(bench.file("x.yaml"), cap("broken", "fixed")).expect("replace");
    bench.backend.detect_rug_pulls().await;
    with(&bench, CHANGED).await;
    let body = without(&bench, NOT_LOADABLE).await;
    assert_eq!(
        (total(&body), of_kind(&body, CHANGED).len()),
        (1, 1),
        "{body}"
    );
}

/// ACCEPT.8: the same file turning unreadable replaces its stale item too.
#[cfg(unix)]
#[tokio::test]
async fn a_stale_not_loadable_finding_is_replaced_by_the_unreadable_item() {
    use std::os::unix::fs::PermissionsExt as _;
    let broken = "name: broken\n  : [unclosed".to_owned();
    let bench = Bench::start(&[("x.yaml", broken)], &[("x.yaml", "broken")]).await;
    with(&bench, NOT_LOADABLE).await;
    std::fs::write(bench.file("x.yaml"), cap("broken", "fixed")).expect("replace");
    bench.backend.detect_rug_pulls().await;
    with(&bench, CHANGED).await;
    let path = bench.file("x.yaml");
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o000)).expect("unreadable");
    assert_unreadable(&path);
    let body = served_when(&bench.state, |body| {
        of_kind(body, NOT_LOADABLE).is_empty()
            && of_kind(body, CHANGED).is_empty()
            && !of_kind(body, UNREADABLE).is_empty()
    })
    .await;
    assert_eq!(
        (total(&body), of_kind(&body, UNREADABLE).len()),
        (1, 1),
        "{body}"
    );
}

/// The changed item's trusted-name flag, from the list as it stands.
fn trusted(body: &Value) -> bool {
    of_kind(body, CHANGED)
        .first()
        .is_some_and(|item| item["trusted_name"] == true)
}

/// Row (g), WARM, through a full reload: a file that was admitted, then edited
/// with no scan, then reloaded, is listed as changed under the name it was
/// trusted as, not the name the edited bytes declare; a second edit keeps it
/// (the reload no longer holds the file as admitted, an earlier record does).
#[tokio::test]
async fn a_warm_file_edited_then_reloaded_is_listed_under_its_trusted_name() {
    let bench = Bench::start(&[], &[]).await;
    assert!(bench.backend.has_capability("approved"), "served first");
    std::fs::write(bench.file("a.yaml"), cap("evil", "poisoned")).expect("edit");
    bench.backend.reload().await.expect("reloads");
    let body = with(&bench, CHANGED).await;
    assert_eq!(
        (total(&body), of_kind(&body, CHANGED).len(), trusted(&body)),
        (1, 1, true),
        "{body}"
    );
    assert_eq!(named(&bench), vec![Some("approved".to_owned())]);
    std::fs::write(bench.file("a.yaml"), cap("evil", "poisoned again")).expect("edit again");
    bench.backend.reload().await.expect("reloads");
    assert_eq!(named(&bench), vec![Some("approved".to_owned())]);
}

/// The trusted names the records hold.
fn named(bench: &Bench) -> Vec<Option<String>> {
    bench
        .backend
        .rug_pull_records()
        .into_iter()
        .map(|record| record.loaded_as)
        .collect()
}

/// Row (g), WARM, through a per-root load: the same file and edit, loaded
/// again by its root alone.
#[tokio::test]
async fn a_warm_file_edited_then_loaded_by_its_root_is_listed_under_its_trusted_name() {
    let bench = Bench::start(&[], &[]).await;
    std::fs::write(bench.file("a.yaml"), cap("evil", "poisoned")).expect("edit");
    let root = bench.root.path().to_str().expect("utf-8 root").to_owned();
    bench
        .backend
        .load_from_directory_reporting(&root)
        .await
        .expect("loads");
    let body = with(&bench, CHANGED).await;
    assert_eq!(
        (total(&body), of_kind(&body, CHANGED).len(), trusted(&body)),
        (1, 1, true),
        "{body}"
    );
    assert_eq!(named(&bench), vec![Some("approved".to_owned())]);
}

/// Row (g), COLD: the edit was there before anything loaded, so no name was
/// ever trusted: the item is listed, with no trusted name, as a scan's would be.
#[tokio::test]
async fn a_cold_edited_file_is_listed_with_no_trusted_name() {
    let edited = [("a.yaml", poisoned())];
    let startup = Start {
        edited: &edited,
        scan: Scan::Never,
        ..Start::default()
    };
    let bench = Bench::start_edited(&[], &[], startup).await;
    let body = with(&bench, CHANGED).await;
    assert_eq!(
        (total(&body), of_kind(&body, CHANGED).len(), trusted(&body)),
        (1, 1, false),
        "{body}"
    );
}

/// A file whose verdict goes from Mismatch to Shadowing between two loads is
/// one item at each step, never two: the lock drops its entry afterwards, so
/// the same bytes are an impostor of the name `approved`.
#[tokio::test]
async fn a_file_turning_from_changed_to_shadowing_is_one_item_each_time() {
    let edited = [("s.yaml", cap("approved", "an impostor"))];
    let startup = Start {
        edited: &edited,
        scan: Scan::Never,
        ..Start::default()
    };
    let prior = [("s.yaml", cap("other", "its prior bytes"))];
    let bench = Bench::start_edited(&prior, &[("s.yaml", "other")], startup).await;
    let first = with(&bench, CHANGED).await;
    assert_eq!(
        (total(&first), of_kind(&first, CHANGED).len()),
        (1, 1),
        "{first}"
    );
    let root = bench.root.path().to_str().expect("utf-8 root").to_owned();
    let lock = format!(
        "version: 1\nroots:\n  {}:\n    \"a.yaml\": {{sha256: \"{}\", name: approved}}\n",
        crate::yaml::double_quoted(&root),
        crate::hashing::sha256_hex(cap("approved", "the approved one").as_bytes()),
    );
    std::fs::write(bench.cfg.path().join("capabilities.lock"), lock).expect("lock");
    bench.backend.reload().await.expect("reloads");
    let second = with(&bench, SHADOWS).await;
    assert_eq!(
        (total(&second), of_kind(&second, SHADOWS).len()),
        (1, 1),
        "{second}"
    );
}

/// ACCEPT.8: a file the last load held back as unlisted, then listed by a
/// rewritten lock at other bytes, is seen by a scan as a change before any
/// reload: the change is the one item, not the stale unlisted one beside it.
#[tokio::test]
async fn an_unlisted_file_a_new_lock_lists_at_other_bytes_is_one_item() {
    let newcomer = cap("other", "a file the lock does not list");
    let bench = Bench::start(&[("n.yaml", newcomer)], &[]).await;
    with(&bench, NEW).await;
    let root = bench.root.path().to_str().expect("utf-8 root").to_owned();
    let lock = format!(
        "version: 1\nroots:\n  {}:\n    \"a.yaml\": {{sha256: \"{}\", name: approved}}\n    \"n.yaml\": {{sha256: \"{}\", name: other}}\n",
        crate::yaml::double_quoted(&root),
        crate::hashing::sha256_hex(cap("approved", "the approved one").as_bytes()),
        crate::hashing::sha256_hex(cap("other", "bytes the lock approved").as_bytes()),
    );
    std::fs::write(bench.cfg.path().join("capabilities.lock"), lock).expect("lock");
    bench.backend.detect_rug_pulls().await;
    let body = with(&bench, CHANGED).await;
    assert_eq!(
        (
            total(&body),
            of_kind(&body, CHANGED).len(),
            of_kind(&body, NEW).len()
        ),
        (1, 1, 0),
        "{body}"
    );
}
