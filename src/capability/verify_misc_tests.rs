// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! Degraded-open, the startup scan, the scan never unloading, unloadable
//! approved files, summary counts, name resolution and alias roots.
//! Rows V8, V9, V10, V11, V13, V18, V20.

use std::sync::Arc;

use tracing::Level;

use super::Integrity;
use super::RugPullReason;
use super::verify::{Admission, Counts, Finding, Verdict};
use super::verify_fixture_tests::{Fx, cap_yaml, finding, names, served, with_pin};
use super::{CapabilityBackend, CapabilityExecutor};

/// V8 (T5): with no lock, 3.x behaviour: a matching in-file pin is verified,
/// an unpinned file loads unpinned, nothing is written beside the config.
#[tokio::test]
async fn no_lock_keeps_the_in_file_check_and_writes_nothing() {
    let fx = Fx::new(1);
    let pinned = cap_yaml("pinned", "p");
    fx.write(
        0,
        "pinned.yaml",
        &with_pin(
            &pinned,
            &crate::capability::compute_capability_hash(&pinned),
        ),
    );
    fx.write(0, "plain.yaml", &cap_yaml("plain", "u"));
    fx.write(
        0,
        "badpin.yaml",
        &with_pin(&cap_yaml("badpin", "b"), &"0".repeat(64)),
    );
    let backend = fx.backend();
    backend.reload().await.unwrap();
    assert_eq!(
        names(&backend),
        ["pinned", "plain"],
        "a wrong pin is refused"
    );
    assert_eq!(
        served(&backend, "pinned").unwrap().providers.integrity(),
        Integrity::Verified
    );
    assert_eq!(
        served(&backend, "plain").unwrap().providers.integrity(),
        Integrity::Unpinned
    );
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
    backend
        .load_from_directory_reporting(&fx.root(0))
        .await
        .unwrap();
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
        digest: "0".repeat(64),
        expected: String::new(),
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
    let listed = backend.lock_findings();
    let by_root = |root: String| {
        listed
            .iter()
            .find(|f| f.root == root && f.relative == "foo.yaml")
    };
    assert_eq!(
        by_root(fx.root(0)).map(|f| f.verdict),
        Some(Verdict::Shadowing)
    );
    assert_eq!(
        by_root(fx.root(1)).map(|f| f.verdict),
        Some(Verdict::Approved)
    );
    assert_eq!(names(&backend), ["foo"]);
    assert_eq!(served(&backend, "foo").unwrap().description, "approved");
}

/// Two refused files with one name keep two records, each resolvable alone.
#[tokio::test]
async fn two_shadowing_refusals_keep_separate_records() {
    let fx = Fx::new(3);
    let approved = cap_yaml("foo", "approved");
    fx.write(2, "foo.yaml", &approved);
    fx.lock(&[(2, "foo.yaml", &approved, "foo")]);
    fx.write(0, "one.yaml", &cap_yaml("foo", "first imposter"));
    fx.write(1, "two.yaml", &cap_yaml("foo", "second imposter"));
    let backend = fx.backend();
    backend.reload().await.unwrap();
    backend.detect_rug_pulls().await;
    let mut records = backend.rug_pull_records();
    records.sort_by(|a, b| a.file.cmp(&b.file));
    assert_eq!(records.len(), 2, "one record per path");
    assert_ne!(records[0].file, records[1].file);
    assert!(backend.clear_rug_pull_if(&records[0].file, &records[0].actual));
    assert_eq!(backend.rug_pull_records().len(), 1, "the other remains");
}

/// A root written with a trailing slash is the lock's key as written: its
/// approved file serves, and an edit is a mismatch.
#[tokio::test]
async fn a_root_with_a_trailing_slash_is_keyed_as_written() {
    let fx = Fx::new(1);
    let approved = cap_yaml("foo", "approved");
    fx.write(0, "a.yaml", &approved);
    fx.lock_as(&[(fx.root_slash(0), "a.yaml", approved.as_bytes(), "foo")]);
    let backend = CapabilityBackend::new("caps", Arc::new(CapabilityExecutor::new()))
        .with_config_path(fx.config.clone());
    backend.register_directories(&[fx.root_slash(0)]);
    backend.reload().await.unwrap();
    assert_eq!(names(&backend), ["foo"]);
    fx.write(0, "a.yaml", &cap_yaml("foo", "edited"));
    backend.reload().await.unwrap();
    assert!(names(&backend).is_empty());
    assert_eq!(
        finding(&backend, "a.yaml").map(|f| f.verdict),
        Some(Verdict::Mismatch)
    );
}

/// V13: with every file approved the summary logs at INFO and nothing warns.
#[tokio::test(flavor = "current_thread")]
async fn a_clean_load_summarises_at_info() {
    let (_guard, counts) = crate::test_log_capture::live_counts_at(&[
        (Level::INFO, "capabilities: all files approved"),
        (Level::WARN, "capabilities: files held or unapproved"),
    ]);
    let fx = Fx::new(1);
    let approved = cap_yaml("foo", "approved");
    fx.write(0, "a.yaml", &approved);
    fx.lock(&[(0, "a.yaml", &approved, "foo")]);
    fx.backend().reload().await.unwrap();
    assert_eq!(counts.borrow()[0], 1, "one INFO summary");
    assert_eq!(counts.borrow()[1], 0, "no WARN summary");
}

/// V13: any unapproved or refused file makes the summary WARN, and each
/// unapproved file warns by itself.
#[tokio::test(flavor = "current_thread")]
async fn a_mixed_load_summarises_at_warn_and_warns_per_file() {
    let (_guard, counts) = crate::test_log_capture::live_counts_at(&[
        (Level::INFO, "capabilities: all files approved"),
        (Level::WARN, "capabilities: files held or unapproved"),
        (Level::WARN, "capability file is not approved"),
    ]);
    let fx = Fx::new(1);
    let approved = cap_yaml("foo", "approved");
    fx.write(0, "a.yaml", &approved);
    fx.lock(&[(0, "a.yaml", &approved, "foo")]);
    fx.write(0, "new.yaml", &cap_yaml("fresh", "not approved"));
    fx.backend().reload().await.unwrap();
    assert_eq!(counts.borrow()[0], 0);
    assert_eq!(counts.borrow()[1], 1);
    assert_eq!(counts.borrow()[2], 1);
}

/// An unlisted file that does not parse is logged once, with its path and the
/// reason, and with nothing of the value the parser refused.
#[test]
fn an_unparseable_files_reason_is_logged_without_its_value() {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let fx = Fx::new(1);
    let approved = cap_yaml("foo", "approved");
    fx.write(0, "a.yaml", &approved);
    fx.lock(&[(0, "a.yaml", &approved, "foo")]);
    fx.write(0, "bad.yaml", "name: fresh\nschema: canary-7f3a\n");
    let backend = fx.backend();
    let (loaded, log) =
        crate::test_log_capture::capture_warnings(|| runtime.block_on(backend.reload()));
    loaded.unwrap();
    let lines: Vec<&str> = log.lines().filter(|l| l.contains("bad.yaml")).collect();
    assert_eq!(lines.len(), 1, "{log}");
    assert!(lines[0].contains("invalid type"), "{log}");
    assert!(!log.contains("canary-7f3a"), "{log}");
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

/// V20b: the same through the startup path, one root at a time, the alias
/// root first: nothing yet loaded names the listed file, so the verdict must
/// come from the lock, not from the roots that happened to load earlier.
#[cfg(unix)]
#[tokio::test]
async fn an_alias_root_loaded_first_cannot_route_around_a_listing() {
    let fx = Fx::new(1);
    let approved = cap_yaml("foo", "approved");
    fx.write(0, "a.yaml", &approved);
    fx.lock(&[(0, "a.yaml", &approved, "foo")]);
    fx.write(0, "a.yaml", &cap_yaml("other", "edited, new name"));
    let holder = tempfile::TempDir::new().unwrap();
    let alias = holder.path().join("alias");
    std::os::unix::fs::symlink(fx.roots[0].path(), &alias).unwrap();
    let backend = fx.backend();
    backend
        .load_from_directory_reporting(alias.to_str().unwrap())
        .await
        .unwrap();
    backend
        .load_from_directory_reporting(&fx.root(0))
        .await
        .unwrap();
    assert!(names(&backend).is_empty());
}
