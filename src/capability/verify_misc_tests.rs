// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! Degraded-open, the startup scan, the scan never unloading, unloadable
//! approved files, summary counts, name resolution and alias roots.
//! Rows V8, V9, V10, V11, V13, V18, V20.

use super::RugPullReason;
use super::verify::{Admission, Counts, Finding, Verdict};
use super::verify_fixture::{Fx, cap_yaml, finding, names, served, with_pin};

/// V8 (T5): with no lock, 3.x behaviour: a matching in-file pin is verified,
/// an unpinned file loads unpinned, nothing is written beside the config.
#[tokio::test]
async fn no_lock_keeps_the_in_file_check_and_writes_nothing() {
    let fx = Fx::new(1);
    let pinned = cap_yaml("pinned", "p");
    fx.write(
        0,
        "pinned.yaml",
        &with_pin(&pinned, &crate::capability::compute_capability_hash(&pinned)),
    );
    fx.write(0, "plain.yaml", &cap_yaml("plain", "u"));
    let backend = fx.backend();
    backend.reload().await.unwrap();
    assert_eq!(names(&backend), ["pinned", "plain"]);
    assert!(backend.lock_findings().is_empty());
    assert!(!fx.cfg.path().join("capabilities.lock").exists());
}

/// V9 (T12): a file edited while the gateway was down is recorded by the
/// startup scan alone, with no watcher event.
#[tokio::test]
async fn the_startup_scan_records_a_change_made_while_down() {
    let fx = Fx::new(1);
    let approved = cap_yaml("foo", "approved");
    fx.write(0, "a.yaml", &approved);
    fx.lock(&[(0, "a.yaml", &approved, "foo")]);
    fx.write(0, "a.yaml", &cap_yaml("foo", "edited while down"));
    let backend = fx.backend();
    backend.load_from_directory_reporting(&fx.root(0)).await.unwrap();
    backend.detect_rug_pulls().await;
    let records = backend.rug_pull_records();
    assert_eq!(records.len(), 1);
    assert_eq!(records[0].reason, RugPullReason::Mismatch);
}

/// V10 (T26): an approved `foo` serves; an unlisted file of the same name
/// appears in another root. The scan records Shadowing and never unloads.
#[tokio::test]
async fn the_scan_never_unloads_the_approved_capability() {
    let fx = Fx::new(2);
    let approved = cap_yaml("foo", "approved");
    fx.write(1, "foo.yaml", &approved);
    fx.lock(&[(1, "foo.yaml", &approved, "foo")]);
    let backend = fx.backend();
    backend.reload().await.unwrap();
    fx.write(0, "evil.yaml", &cap_yaml("foo", "imposter"));
    backend.detect_rug_pulls().await;
    assert_eq!(names(&backend), ["foo"]);
    assert_eq!(served(&backend, "foo").unwrap().description, "approved");
    let records = backend.rug_pull_records();
    assert_eq!(records.len(), 1);
    assert_eq!(records[0].reason, RugPullReason::Shadowing);
}

/// V11 (T38): an approved digest of invalid YAML is not served and the
/// finding carries the error.
#[tokio::test]
async fn an_approved_but_unloadable_file_is_visible() {
    let fx = Fx::new(1);
    let text = "name: [unclosed\n";
    fx.write(0, "a.yaml", text);
    fx.lock(&[(0, "a.yaml", text, "foo")]);
    let backend = fx.backend();
    backend.reload().await.unwrap();
    assert!(names(&backend).is_empty());
    let found = finding(&backend, "a.yaml").expect("a finding");
    assert_eq!(found.verdict, Verdict::Approved);
    assert!(matches!(found.admission, Admission::Rejected(why) if !why.is_empty()));
}

/// V13: the summary counts each outcome once, and is clean only when every
/// file is approved and admitted.
#[test]
fn the_summary_counts_final_outcomes() {
    let one = |verdict, admission| Finding {
        root: "/r".into(),
        relative: "x.yaml".into(),
        path: "/r/x.yaml".into(),
        name: "x".into(),
        verdict,
        admission,
    };
    let rejected = || Admission::Rejected("why".into());
    let counts = Counts::of(&[
        one(Verdict::Approved, Admission::Admitted),
        one(Verdict::Approved, rejected()),
        one(Verdict::Unapproved, Admission::Admitted),
        one(Verdict::Mismatch, rejected()),
        one(Verdict::Shadowing, rejected()),
    ]);
    assert_eq!(
        (counts.approved, counts.not_loadable, counts.unapproved),
        (1, 1, 1)
    );
    assert_eq!((counts.mismatch, counts.shadowing), (1, 1));
    assert!(!counts.clean());
    assert!(Counts::of(&[one(Verdict::Approved, Admission::Admitted)]).clean());
}

/// V18: a file whose declared name is empty is known by its file stem, and
/// that name is reserved too.
#[tokio::test]
async fn an_empty_declared_name_falls_back_to_the_stem() {
    let fx = Fx::new(2);
    let approved = cap_yaml("foo", "approved");
    fx.write(1, "foo.yaml", &approved);
    fx.lock(&[(1, "foo.yaml", &approved, "foo")]);
    fx.write(0, "foo.yaml", &cap_yaml("\"\"", "name left empty"));
    let backend = fx.backend();
    backend.reload().await.unwrap();
    assert_eq!(
        finding(&backend, "foo.yaml").map(|f| (f.root, f.verdict)),
        Some((fx.root(0), Verdict::Shadowing))
    );
}

/// V20: one file reached through two roots (a link to the first) and listed
/// under one of them: an edit that gives it a new name is refused through
/// both, never served unpinned through the alias.
#[cfg(unix)]
#[tokio::test]
async fn an_alias_root_cannot_route_around_a_listing() {
    let fx = Fx::new(1);
    let approved = cap_yaml("foo", "approved");
    fx.write(0, "a.yaml", &approved);
    fx.lock(&[(0, "a.yaml", &approved, "foo")]);
    fx.write(0, "a.yaml", &cap_yaml("other", "edited, new name"));
    let holder = tempfile::TempDir::new().unwrap();
    let alias = holder.path().join("alias");
    std::os::unix::fs::symlink(fx.roots[0].path(), &alias).unwrap();
    let backend = fx.backend();
    backend.register_directories(&[alias.to_str().unwrap().to_owned()]);
    backend.reload().await.unwrap();
    assert!(names(&backend).is_empty());
}
