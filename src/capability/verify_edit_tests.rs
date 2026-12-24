// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! Edits to approved files are held. Rows V1, V1b, V1c, V2, V3, V4.

use super::RugPullReason;
use super::verify::{Admission, Verdict};
use super::verify_fixture_tests::{Fx, cap_yaml, digest, finding, names, with_pin};

fn pin_of(text: &str) -> String {
    crate::capability::compute_capability_hash(text)
}

/// V1 (kill test): a listed file has its `sha256:` line stripped and its
/// description edited. It is refused at startup and on reload, with a record
/// and a finding; the file does not serve.
#[tokio::test]
async fn a_stripped_and_edited_listed_file_is_refused() {
    let fx = Fx::new(1);
    let approved = cap_yaml("foo", "the approved text");
    let pinned = with_pin(&approved, &pin_of(&approved));
    fx.write(0, "a.yaml", &pinned);
    fx.lock(&[(0, "a.yaml", &pinned, "foo")]);
    let backend = fx.backend();
    backend.reload().await.unwrap();
    assert_eq!(names(&backend), ["foo"], "the approved file serves");

    fx.write(0, "a.yaml", &cap_yaml("foo", "poisoned text, no pin"));
    // As the watcher runs it: the scan records, then the reload applies.
    backend.detect_rug_pulls().await;
    backend.reload().await.unwrap();
    assert!(names(&backend).is_empty(), "the edited file is held");
    let found = finding(&backend, "a.yaml").expect("a finding for the path");
    assert_eq!(found.verdict, Verdict::Mismatch);
    assert!(matches!(found.admission, Admission::Rejected(_)));
    let records = backend.rug_pull_records();
    assert_eq!(records.len(), 1);
    assert_eq!(records[0].reason, RugPullReason::Mismatch);

    // A fresh backend over the same files refuses it at startup too.
    let fresh = fx.backend();
    fresh
        .load_from_directory_reporting(&fx.root(0))
        .await
        .unwrap();
    assert!(names(&fresh).is_empty());
}

/// V1b: a listed file whose changed bytes are not valid YAML is still a
/// Mismatch: the digest decides before any parse.
#[tokio::test]
async fn a_listed_file_with_unparseable_changed_bytes_is_a_mismatch() {
    let fx = Fx::new(1);
    let approved = cap_yaml("foo", "approved");
    fx.write(0, "a.yaml", &approved);
    fx.lock(&[(0, "a.yaml", &approved, "foo")]);
    let backend = fx.backend();
    fx.write(0, "a.yaml", "name: foo\n  : [unclosed");
    backend.reload().await.unwrap();
    let found = finding(&backend, "a.yaml").expect("a finding");
    assert_eq!(found.verdict, Verdict::Mismatch);
    assert_eq!(found.name, "foo", "the name is the lock's own");
}

/// V1c: editing an approved served file: the scan records it and serves on;
/// the reload that sees the edit removes the capability; restoring the bytes
/// brings it back and clears the record. Fail-closed, as chosen.
#[tokio::test]
async fn an_edit_removes_the_capability_until_the_bytes_are_restored() {
    let fx = Fx::new(1);
    let approved = cap_yaml("foo", "approved");
    fx.write(0, "a.yaml", &approved);
    fx.lock(&[(0, "a.yaml", &approved, "foo")]);
    let backend = fx.backend();
    backend.reload().await.unwrap();
    assert_eq!(names(&backend), ["foo"]);

    fx.write(0, "a.yaml", &cap_yaml("foo", "edited"));
    backend.detect_rug_pulls().await;
    assert_eq!(names(&backend), ["foo"], "the scan alone never unloads");
    assert_eq!(backend.rug_pull_records().len(), 1);
    backend.reload().await.unwrap();
    assert!(names(&backend).is_empty(), "the reload removes it");

    fx.write(0, "a.yaml", &approved);
    backend.reload().await.unwrap();
    assert_eq!(names(&backend), ["foo"]);
    assert_eq!(
        finding(&backend, "a.yaml").map(|f| f.verdict),
        Some(Verdict::Approved)
    );
}

/// V2: the body changed and the in-file pin recomputed to match: still held.
#[tokio::test]
async fn a_rehashed_pin_is_a_mismatch() {
    let fx = Fx::new(1);
    let approved = cap_yaml("foo", "approved");
    fx.write(0, "a.yaml", &approved);
    fx.lock(&[(0, "a.yaml", &approved, "foo")]);
    let edited = cap_yaml("foo", "edited and re-pinned");
    fx.write(0, "a.yaml", &with_pin(&edited, &pin_of(&edited)));
    let backend = fx.backend();
    backend.reload().await.unwrap();
    assert!(names(&backend).is_empty());
    assert_eq!(
        finding(&backend, "a.yaml").map(|f| f.verdict),
        Some(Verdict::Mismatch)
    );
}

/// V3: any byte change is a mismatch: the pin line alone, CRLF, a trailing
/// newline. An approved file's lock digest equals what `sha256sum` prints.
#[tokio::test]
async fn any_byte_change_is_a_mismatch() {
    let approved = cap_yaml("foo", "approved");
    for changed in [
        with_pin(&approved, "0".repeat(64).as_str()),
        approved.replace('\n', "\r\n"),
        format!("{approved}\n"),
    ] {
        let fx = Fx::new(1);
        fx.write(0, "a.yaml", &approved);
        fx.lock(&[(0, "a.yaml", &approved, "foo")]);
        fx.write(0, "a.yaml", &changed);
        let backend = fx.backend();
        backend.reload().await.unwrap();
        assert!(names(&backend).is_empty(), "held: {changed:?}");
    }
    let fx = Fx::new(1);
    fx.write(0, "a.yaml", &approved);
    fx.lock(&[(0, "a.yaml", &approved, "foo")]);
    let lock = std::fs::read_to_string(fx.cfg.path().join("capabilities.lock")).unwrap();
    assert!(lock.contains(&digest(&approved)));
    let backend = fx.backend();
    backend.reload().await.unwrap();
    assert_eq!(names(&backend), ["foo"]);
}

/// V12: reconciling the records never forgets a mismatch just because the
/// edited file declares no pin; it clears only once the approved bytes are
/// back (or the file is gone).
#[cfg(feature = "webui")]
#[tokio::test]
async fn a_mismatch_record_survives_reconciliation_until_restored() {
    let fx = Fx::new(1);
    let approved = cap_yaml("foo", "approved");
    fx.write(0, "a.yaml", &approved);
    fx.lock(&[(0, "a.yaml", &approved, "foo")]);
    let backend = fx.backend();
    backend.reload().await.unwrap();
    fx.write(0, "a.yaml", &cap_yaml("foo", "edited, declares no pin"));
    backend.detect_rug_pulls().await;
    assert_eq!(backend.current_mismatches().changes.len(), 1, "kept");
    assert_eq!(backend.rug_pull_records().len(), 1);
    fx.write(0, "a.yaml", &approved);
    assert!(backend.current_mismatches().changes.is_empty());
    assert!(backend.rug_pull_records().is_empty(), "cleared on restore");
}

/// The scan judges by the lock on the disk, which a reload has not committed
/// yet; reconciling its records must judge by that same lock. Under the lock
/// still in force the file matches and the record would be cleared, losing the
/// only record of a file the new lock holds back until the next scan.
/// One line that makes it fail: the check clearing a record that the lock in
/// force approves whatever the lock on disk says. Not checked by deleting it:
/// nothing is compiled here.
#[cfg(feature = "webui")]
#[tokio::test]
async fn a_scan_record_made_under_an_uncommitted_lock_survives_reconciliation() {
    let fx = Fx::new(1);
    let first = cap_yaml("foo", "first");
    let second = cap_yaml("foo", "second");
    fx.write(0, "a.yaml", &first);
    fx.lock(&[(0, "a.yaml", &first, "foo")]);
    let backend = fx.backend();
    backend.reload().await.unwrap();
    assert_eq!(names(&backend), ["foo"]);
    let committed = backend.lock_observed();

    // The operator approves another version; no reload has committed it yet.
    fx.lock(&[(0, "a.yaml", &second, "foo")]);
    backend.detect_rug_pulls().await;
    assert_eq!(
        backend.lock_observed(),
        committed,
        "the scan does not commit the new lock"
    );
    assert_eq!(
        backend.rug_pull_records().len(),
        1,
        "the scan records a digest mismatch for the listed file"
    );
    assert_eq!(
        backend.current_mismatches().changes.len(),
        1,
        "reconciled by the lock the scan judged by, so the record is kept"
    );
    assert_eq!(backend.rug_pull_records().len(), 1, "and not cleared");
}

/// The lock is the operator's: startup, reload and the scan leave an
/// existing lock's bytes exactly as they were.
#[tokio::test]
async fn an_existing_lock_is_never_rewritten() {
    let fx = Fx::new(1);
    let approved = cap_yaml("foo", "approved");
    fx.write(0, "a.yaml", &approved);
    fx.lock(&[(0, "a.yaml", &approved, "foo")]);
    let lock_path = fx.cfg.path().join("capabilities.lock");
    let before = std::fs::read(&lock_path).unwrap();
    let backend = fx.backend();
    backend
        .load_from_directory_reporting(&fx.root(0))
        .await
        .unwrap();
    fx.write(0, "a.yaml", &cap_yaml("foo", "edited"));
    backend.detect_rug_pulls().await;
    backend.reload().await.unwrap();
    assert_eq!(std::fs::read(&lock_path).unwrap(), before);
}

/// V4: an anchor on the pin line feeds `description`; changing the anchor's
/// text changes the served description, and is a mismatch.
#[tokio::test]
async fn an_anchor_on_the_pin_line_cannot_hide_an_edit() {
    let fx = Fx::new(1);
    let body = "name: foo\ndescription: *d\nproviders:\n  primary:\n    service: rest\n    config:\n      base_url: https://api.invalid\n      path: /k\n";
    let approved = format!("sha256: &d \"approved text\"\n{body}");
    fx.write(0, "a.yaml", &approved);
    fx.lock(&[(0, "a.yaml", &approved, "foo")]);
    fx.write(
        0,
        "a.yaml",
        &format!("sha256: &d \"poisoned text\"\n{body}"),
    );
    let backend = fx.backend();
    backend.reload().await.unwrap();
    assert!(names(&backend).is_empty());
    assert_eq!(
        finding(&backend, "a.yaml").map(|f| f.verdict),
        Some(Verdict::Mismatch)
    );
}
