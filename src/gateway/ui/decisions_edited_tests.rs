// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! An approved file edited, gone or unreadable before anything has scanned it
//! is listed once: the loader's own verdict makes the item, with or without a
//! scan's record, and one file is never two items.

use std::time::Duration;

use super::lock::{Bench, CHANGED, NOT_LOADABLE, SHADOWS, Scan, Start, cap, of_kind};
use super::*;

const UNREADABLE: &str = "capability_unreadable";

/// The list once no item of `kind` is in it (or after a generous bound).
async fn gone(bench: &Bench, kind: &str) -> Value {
    let bound = tokio::time::Instant::now() + Duration::from_secs(30);
    loop {
        let (_, body) = get(&bench.state, true).await;
        if of_kind(&body, kind).is_empty() || tokio::time::Instant::now() >= bound {
            return body;
        }
        tokio::time::sleep(Duration::from_millis(40)).await;
    }
}

/// The list after the tick has run a few times over the state as it is.
async fn settled(bench: &Bench) -> Value {
    tokio::time::sleep(Duration::from_secs(6)).await;
    get(&bench.state, true).await.1
}

fn poisoned() -> String {
    cap("approved", "poisoned")
}

/// ACCEPT.7: no scan has run, so no record exists; the loader's mismatch is
/// the item.
#[tokio::test]
async fn an_approved_file_edited_before_the_first_load_is_listed_as_changed() {
    let edited = [("a.yaml", poisoned())];
    let start = Start {
        edited: &edited,
        scan: Scan::Never,
        ..Start::default()
    };
    let bench = Bench::start_edited(&[], &[], start).await;
    assert!(bench.backend.rug_pull_records().is_empty(), "no scan ran");
    let body = bench.listed(CHANGED).await;
    assert_eq!(of_kind(&body, CHANGED).len(), 1, "{body}");
    assert!(
        !bench.backend.has_capability("approved"),
        "held, not served"
    );
}

/// A guard: through the production startup scan a record and the loader's
/// mismatch coexist, and the file is still one item.
#[tokio::test]
async fn an_edit_while_the_gateway_was_down_is_listed_once_through_the_startup_path() {
    let edited = [("a.yaml", poisoned())];
    let start = Start {
        edited: &edited,
        ..Start::default()
    };
    let bench = Bench::start_edited(&[], &[], start).await;
    assert_eq!(
        bench.backend.rug_pull_records().len(),
        1,
        "the scan recorded it"
    );
    bench.listed(CHANGED).await;
    let body = settled(&bench).await;
    assert_eq!(of_kind(&body, CHANGED).len(), 1, "{body}");
}

/// ACCEPT.7, "missing": a gone approved file's item does not linger.
#[tokio::test]
async fn a_deleted_approved_file_leaves_no_item_after_the_next_scan() {
    let bench = Bench::start(&[], &[]).await;
    std::fs::write(bench.file("a.yaml"), poisoned()).expect("edit");
    bench.backend.detect_rug_pulls().await;
    bench.listed(CHANGED).await;
    std::fs::remove_file(bench.file("a.yaml")).expect("delete");
    bench.backend.detect_rug_pulls().await;
    let body = gone(&bench, CHANGED).await;
    assert!(of_kind(&body, CHANGED).is_empty(), "{body}");
}

/// ACCEPT.7, "missing": the name stays reserved by the lock, so another file
/// under it is shadowing and is not served.
#[tokio::test]
async fn a_new_file_under_a_deleted_approved_files_name_is_shadowing_and_not_served() {
    let bench = Bench::start(&[], &[]).await;
    std::fs::remove_file(bench.file("a.yaml")).expect("delete");
    std::fs::write(bench.file("b.yaml"), cap("approved", "an impostor")).expect("new file");
    bench.backend.reload().await.expect("reloads");
    let body = bench.listed(SHADOWS).await;
    assert_eq!(of_kind(&body, SHADOWS).len(), 1, "{body}");
    assert!(!bench.backend.has_capability("approved"));
}

/// The synthesised change of a file that is gone lists nothing.
#[tokio::test]
async fn an_unscanned_mismatch_whose_file_is_then_deleted_lists_nothing() {
    let edited = [("a.yaml", poisoned())];
    let start = Start {
        edited: &edited,
        scan: Scan::Never,
        ..Start::default()
    };
    let bench = Bench::start_edited(&[], &[], start).await;
    std::fs::remove_file(bench.file("a.yaml")).expect("delete");
    let body = settled(&bench).await;
    assert!(of_kind(&body, CHANGED).is_empty(), "{body}");
}

/// The synthesised change of a file restored to its approved bytes goes.
#[tokio::test]
async fn an_unscanned_mismatch_whose_file_is_then_restored_goes() {
    let edited = [("a.yaml", poisoned())];
    let start = Start {
        edited: &edited,
        scan: Scan::Never,
        ..Start::default()
    };
    let bench = Bench::start_edited(&[], &[], start).await;
    bench.listed(CHANGED).await;
    std::fs::write(bench.file("a.yaml"), cap("approved", "the approved one")).expect("restore");
    let body = gone(&bench, CHANGED).await;
    assert!(of_kind(&body, CHANGED).is_empty(), "{body}");
}

/// ACCEPT.7, "unreadable": a listed file the first load could not read has
/// neither a finding nor a record, and is listed once.
#[cfg(unix)]
#[tokio::test]
async fn an_approved_file_unreadable_on_the_first_load_is_listed_once() {
    let start = Start {
        unreadable: &["a.yaml"],
        scan: Scan::Never,
        ..Start::default()
    };
    let bench = Bench::start_edited(&[], &[], start).await;
    assert!(bench.backend.rug_pull_records().is_empty(), "no record");
    let body = bench.listed(UNREADABLE).await;
    assert_eq!(of_kind(&body, UNREADABLE).len(), 1, "{body}");
}

/// An entry unreadable at first and readable later with other bytes is a
/// change, not a file left unlisted until a reload.
#[cfg(unix)]
#[tokio::test]
async fn an_unreadable_entry_that_turns_readable_with_new_bytes_is_listed_as_changed() {
    use std::os::unix::fs::PermissionsExt as _;
    let start = Start {
        unreadable: &["a.yaml"],
        scan: Scan::Never,
        ..Start::default()
    };
    let bench = Bench::start_edited(&[], &[], start).await;
    bench.listed(UNREADABLE).await;
    let path = bench.file("a.yaml");
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).expect("readable");
    std::fs::write(&path, poisoned()).expect("edit");
    let body = bench.listed(CHANGED).await;
    assert_eq!(of_kind(&body, CHANGED).len(), 1, "{body}");
}

/// ACCEPT.8: an approved file with invalid YAML, then replaced: one item,
/// the newer observation.
#[tokio::test]
async fn one_file_with_invalid_yaml_then_replaced_shows_one_item() {
    let broken = "name: broken\n  : [unclosed".to_owned();
    let bench = Bench::start(&[("x.yaml", broken)], &[("x.yaml", "broken")]).await;
    bench.listed(NOT_LOADABLE).await;
    std::fs::write(bench.file("x.yaml"), cap("broken", "fixed")).expect("replace");
    bench.backend.detect_rug_pulls().await;
    bench.listed(CHANGED).await;
    let body = gone(&bench, NOT_LOADABLE).await;
    assert_eq!(of_kind(&body, CHANGED).len(), 1, "{body}");
    assert!(of_kind(&body, NOT_LOADABLE).is_empty(), "{body}");
}

/// ACCEPT.8: the same file turning unreadable replaces its stale item too.
#[cfg(unix)]
#[tokio::test]
async fn a_stale_not_loadable_finding_is_replaced_by_the_unreadable_item() {
    use std::os::unix::fs::PermissionsExt as _;
    let broken = "name: broken\n  : [unclosed".to_owned();
    let bench = Bench::start(&[("x.yaml", broken)], &[("x.yaml", "broken")]).await;
    bench.listed(NOT_LOADABLE).await;
    std::fs::write(bench.file("x.yaml"), cap("broken", "fixed")).expect("replace");
    bench.backend.detect_rug_pulls().await;
    bench.listed(CHANGED).await;
    std::fs::set_permissions(bench.file("x.yaml"), std::fs::Permissions::from_mode(0o000))
        .expect("unreadable");
    bench.listed(UNREADABLE).await;
    let body = gone(&bench, NOT_LOADABLE).await;
    assert_eq!(of_kind(&body, UNREADABLE).len(), 1, "{body}");
    assert!(of_kind(&body, NOT_LOADABLE).is_empty(), "{body}");
    assert!(of_kind(&body, CHANGED).is_empty(), "{body}");
}

/// ACCEPT.8: a stale shadowing item does not hide a newer mismatch: the file
/// is listed in the lock afterwards and edited again.
#[tokio::test]
async fn a_stale_shadow_finding_does_not_hide_a_newer_mismatch() {
    let impostor = cap("approved", "an impostor");
    let bench = Bench::start(&[("s.yaml", impostor.clone())], &[]).await;
    bench.listed(SHADOWS).await;
    let root = bench.root.path().to_str().expect("utf-8 root").to_owned();
    let lock = format!(
        "version: 1\nroots:\n  {}:\n    \"a.yaml\": {{sha256: \"{}\", name: approved}}\n    \"s.yaml\": {{sha256: \"{}\", name: other}}\n",
        crate::yaml::double_quoted(&root),
        crate::hashing::sha256_hex(cap("approved", "the approved one").as_bytes()),
        crate::hashing::sha256_hex(impostor.as_bytes()),
    );
    std::fs::write(bench.cfg.path().join("capabilities.lock"), lock).expect("lock");
    std::fs::write(bench.file("s.yaml"), cap("approved", "edited again")).expect("edit");
    bench.backend.detect_rug_pulls().await;
    bench.listed(CHANGED).await;
    let body = gone(&bench, SHADOWS).await;
    assert_eq!(of_kind(&body, CHANGED).len(), 1, "{body}");
    assert!(of_kind(&body, SHADOWS).is_empty(), "{body}");
}
