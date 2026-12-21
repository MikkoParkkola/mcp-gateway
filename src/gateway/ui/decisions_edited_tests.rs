// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! An approved file edited, gone or unreadable before anything has scanned it
//! is listed once: the loader's own verdict makes the item, with or without a
//! scan's record, and one file is never two items.

use std::time::Duration;

use super::lock::{Bench, CHANGED, NOT_LOADABLE, SHADOWS, Scan, Start, cap, of_kind};
use super::*;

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

/// ACCEPT.7: no scan has run, so no record exists; the loader's mismatch is
/// the item, alone in the list, and no record has appeared by the time it is.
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
    assert!(bench.backend.rug_pull_records().is_empty(), "no scan ran");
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
    with(&bench, CHANGED).await;
    // Two more ticks over the same state, then the list again.
    tokio::time::sleep(Duration::from_secs(5)).await;
    let (status, body) = get(&bench.state, true).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(
        (total(&body), of_kind(&body, CHANGED).len()),
        (1, 1),
        "{body}"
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
    std::fs::remove_file(bench.file("a.yaml")).expect("delete");
    bench.backend.detect_rug_pulls().await;
    let body = without(&bench, CHANGED).await;
    assert_eq!(total(&body), 0, "{body}");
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
    assert!(bench.backend.rug_pull_records().is_empty(), "still no scan");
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
    let body = without(&bench, CHANGED).await;
    assert_eq!(total(&body), 0, "{body}");
    assert!(bench.backend.rug_pull_records().is_empty(), "still no scan");
}

/// ACCEPT.7, "unreadable": a listed file the first load could not read has
/// neither a finding nor a record, and is listed once.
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
    let body = with(&bench, UNREADABLE).await;
    assert_eq!(
        (total(&body), of_kind(&body, UNREADABLE).len()),
        (1, 1),
        "{body}"
    );
    assert!(bench.backend.rug_pull_records().is_empty(), "no record");
}

/// An entry unreadable at first and readable later with other bytes is a
/// change, not a file left unlisted until a reload.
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
    with(&bench, UNREADABLE).await;
    let path = bench.file("a.yaml");
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).expect("readable");
    std::fs::write(&path, poisoned()).expect("edit");
    let body = served_when(&bench.state, |body| {
        of_kind(body, UNREADABLE).is_empty() && !of_kind(body, CHANGED).is_empty()
    })
    .await;
    assert_eq!(
        (total(&body), of_kind(&body, CHANGED).len()),
        (1, 1),
        "{body}"
    );
    assert!(bench.backend.rug_pull_records().is_empty(), "no record");
}

/// A change seen without a record that then turns unreadable becomes the
/// unreadable item, alone.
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
    assert!(bench.backend.rug_pull_records().is_empty(), "no record");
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

/// ACCEPT.8: a stale shadowing item does not hide a newer mismatch: the file
/// is listed in the lock afterwards (prior bytes declaring the name `other`)
/// and edited again.
#[tokio::test]
async fn a_stale_shadow_finding_does_not_hide_a_newer_mismatch() {
    let impostor = cap("approved", "an impostor");
    let bench = Bench::start(&[("s.yaml", impostor)], &[]).await;
    with(&bench, SHADOWS).await;
    let root = bench.root.path().to_str().expect("utf-8 root").to_owned();
    let lock = format!(
        "version: 1\nroots:\n  {}:\n    \"a.yaml\": {{sha256: \"{}\", name: approved}}\n    \"s.yaml\": {{sha256: \"{}\", name: other}}\n",
        crate::yaml::double_quoted(&root),
        crate::hashing::sha256_hex(cap("approved", "the approved one").as_bytes()),
        crate::hashing::sha256_hex(cap("other", "its prior bytes").as_bytes()),
    );
    std::fs::write(bench.cfg.path().join("capabilities.lock"), lock).expect("lock");
    bench.backend.detect_rug_pulls().await;
    with(&bench, CHANGED).await;
    let body = without(&bench, SHADOWS).await;
    assert_eq!(
        (total(&body), of_kind(&body, CHANGED).len()),
        (1, 1),
        "{body}"
    );
}

/// A held file deleted with no reload (a watcher that never started, or has
/// not fired yet) leaves no item: the periodic check sees the file gone.
async fn a_held_file_deleted_with_no_reload_leaves_no_item(
    extra: &[(&str, String)],
    listed: &[(&str, &str)],
    rel: &str,
    kind: &str,
) {
    let bench = Bench::start(extra, listed).await;
    with(&bench, kind).await;
    std::fs::remove_file(bench.file(rel)).expect("delete");
    let body = without(&bench, kind).await;
    assert_eq!(total(&body), 0, "{body}");
}

/// ACCEPT.7, "missing": a not-loadable approved file that is deleted.
#[tokio::test]
async fn a_deleted_not_loadable_file_leaves_no_item_without_a_reload() {
    let broken = "name: broken\n  : [unclosed".to_owned();
    a_held_file_deleted_with_no_reload_leaves_no_item(
        &[("x.yaml", broken)],
        &[("x.yaml", "broken")],
        "x.yaml",
        NOT_LOADABLE,
    )
    .await;
}

/// The memo of a file read once is only about what the list shows: the load
/// judges the bytes against the lock itself. A file edited to the same size
/// and the same modified time after the pass memoised it is refused by the
/// next load, not served, and listed.
#[cfg(unix)]
#[tokio::test]
async fn a_same_size_same_time_edit_after_the_memo_is_refused_by_the_next_load() {
    use std::os::unix::fs::PermissionsExt as _;
    let startup = Start {
        unreadable: &["a.yaml"],
        scan: Scan::Never,
        ..Start::default()
    };
    let bench = Bench::start_edited(&[], &[], startup).await;
    assert_unreadable(&bench.file("a.yaml"));
    with(&bench, UNREADABLE).await;
    let path = bench.file("a.yaml");
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).expect("readable");
    // Approved bytes again: the pass reads them, lists nothing, and memoises.
    without(&bench, UNREADABLE).await;
    let stamp = std::fs::metadata(&path)
        .and_then(|meta| meta.modified())
        .expect("a modified time");
    let same_size = cap("approved", "the poisoned one");
    assert_eq!(same_size.len(), cap("approved", "the approved one").len());
    std::fs::write(&path, same_size).expect("edit");
    std::fs::File::options()
        .write(true)
        .open(&path)
        .and_then(|file| file.set_modified(stamp))
        .expect("the time put back");
    // The next load judges the bytes against the lock: refused, never served.
    bench.backend.reload().await.expect("reloads");
    assert!(!bench.backend.has_capability("approved"), "never served");
    let body = with(&bench, CHANGED).await;
    assert_eq!(
        (total(&body), of_kind(&body, CHANGED).len()),
        (1, 1),
        "{body}"
    );
}

/// A lock entry under a root that is not configured now (renamed away) is no
/// file this gateway reads: an unreadable file there lists nothing, and the
/// pass does not read it again each time.
#[cfg(unix)]
#[tokio::test]
async fn an_entry_under_a_root_no_longer_configured_lists_nothing() {
    use std::os::unix::fs::PermissionsExt as _;
    let bench = Bench::start(&[], &[]).await;
    let other = tempfile::TempDir::new().expect("an old root");
    let old = other.path().join("o.yaml");
    std::fs::write(&old, cap("old", "from a root renamed away")).expect("old file");
    std::fs::set_permissions(&old, std::fs::Permissions::from_mode(0o000)).expect("unreadable");
    assert_unreadable(&old);
    let root = bench.root.path().to_str().expect("utf-8 root").to_owned();
    let other_root = other.path().to_str().expect("utf-8 root").to_owned();
    let lock = format!(
        "version: 1\nroots:\n  {}:\n    \"a.yaml\": {{sha256: \"{}\", name: approved}}\n  {}:\n    \"o.yaml\": {{sha256: \"{}\", name: old}}\n",
        crate::yaml::double_quoted(&root),
        crate::hashing::sha256_hex(cap("approved", "the approved one").as_bytes()),
        crate::yaml::double_quoted(&other_root),
        crate::hashing::sha256_hex(cap("old", "from a root renamed away").as_bytes()),
    );
    std::fs::write(bench.cfg.path().join("capabilities.lock"), lock).expect("lock");
    bench.backend.detect_rug_pulls().await;
    tokio::time::sleep(Duration::from_secs(5)).await;
    let (status, body) = get(&bench.state, true).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(total(&body), 0, "{body}");
}

/// A held file put back after it was gone lists again on the next pass, with
/// no reload: the clean-up never forgets what the loader found.
#[tokio::test]
async fn a_held_file_put_back_after_a_deletion_is_listed_again_without_a_reload() {
    let impostor = cap("approved", "an impostor");
    let bench = Bench::start(&[("s.yaml", impostor.clone())], &[]).await;
    with(&bench, SHADOWS).await;
    std::fs::remove_file(bench.file("s.yaml")).expect("delete");
    without(&bench, SHADOWS).await;
    std::fs::write(bench.file("s.yaml"), impostor).expect("put back");
    let body = with(&bench, SHADOWS).await;
    assert_eq!(
        (total(&body), of_kind(&body, SHADOWS).len()),
        (1, 1),
        "{body}"
    );
}

/// ACCEPT.7, "missing": a shadowing file that is deleted.
#[tokio::test]
async fn a_deleted_shadowing_file_leaves_no_item_without_a_reload() {
    a_held_file_deleted_with_no_reload_leaves_no_item(
        &[("s.yaml", cap("approved", "an impostor"))],
        &[],
        "s.yaml",
        SHADOWS,
    )
    .await;
}
