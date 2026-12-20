// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! An unlocked start is visible without debug logging.

use tracing::Level;

use super::verify_fixture_tests::{Fx, cap_yaml};

const NO_LOCK: &str = "no capability lock beside the config file";

/// Starting with a config path and no lock beside it warns. The first
/// observation, `Missing`, equals the initial state, so it must log anyway:
/// it is the one an operator most needs to see.
#[tokio::test(flavor = "current_thread")]
async fn a_start_with_no_lock_warns_without_debug_logging() {
    let (_guard, counts) = crate::test_log_capture::live_counts_at(&[(Level::WARN, NO_LOCK)]);
    let fx = Fx::new(1);
    fx.write(0, "a.yaml", &cap_yaml("foo", "unlocked"));
    fx.backend().reload().await.unwrap();
    assert_eq!(counts.borrow()[0], 1, "exactly one warning");
}

/// The warning follows a change, not each reload: a second reload over the
/// same absent lock stays quiet.
#[tokio::test(flavor = "current_thread")]
async fn an_absent_lock_warns_once_across_reloads() {
    let (_guard, counts) = crate::test_log_capture::live_counts_at(&[(Level::WARN, NO_LOCK)]);
    let fx = Fx::new(1);
    fx.write(0, "a.yaml", &cap_yaml("foo", "unlocked"));
    let backend = fx.backend();
    backend.reload().await.unwrap();
    backend.reload().await.unwrap();
    assert_eq!(counts.borrow()[0], 1, "one warning over two reloads");
}

/// The original attack, with the lock as the pin: a
/// locked file that carried its own `sha256:` line loses that line and
/// nothing else. Its bytes no longer equal the approved ones, so the lock
/// holds it back.
#[tokio::test]
async fn removing_just_the_pin_line_of_a_locked_file_is_held() {
    use super::verify::Verdict;
    use super::verify_fixture_tests::{finding, names, with_pin};

    let fx = Fx::new(1);
    let body = cap_yaml("bar", "text under approval");
    let pinned = with_pin(&body, &crate::capability::compute_capability_hash(&body));
    fx.write(0, "b.yaml", &pinned);
    fx.lock(&[(0, "b.yaml", &pinned, "bar")]);
    let backend = fx.backend();
    backend.reload().await.unwrap();
    assert_eq!(names(&backend), ["bar"]);

    // Only the first line goes; the rest is byte-identical.
    fx.write(0, "b.yaml", &body);
    backend.detect_rug_pulls().await;
    backend.reload().await.unwrap();
    assert!(names(&backend).is_empty());
    let result = finding(&backend, "b.yaml").unwrap();
    assert_eq!(result.verdict, Verdict::Mismatch);
    assert_ne!(result.admission, super::verify::Admission::Admitted);
    assert_eq!(backend.rug_pull_records().len(), 1);
}
