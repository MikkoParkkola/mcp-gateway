// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! The checks on a Google login that need no provider: its age, and a missing
//! sign-in time.

use super::*;
use crate::config::KeyServerConfig;

/// The verdict on a login at `auth_time` for a connect started at `started`,
/// with no domain list, and what was logged.
fn verdict(auth_time: Option<u64>, started: u64) -> (Option<JourneyReason>, String) {
    let claims = ConsentClaims {
        sub: "alice".to_owned(),
        hd: None,
        email: None,
        email_verified: false,
        auth_time: auth_time.map(serde_json::Value::from),
    };
    let open = GoogleDomains::of(&KeyServerConfig::default());
    crate::test_log_capture::capture_at(tracing::Level::INFO, || {
        refusal(&claims, Some(started), &open)
    })
}

#[test]
fn a_login_sixty_seconds_before_the_connect_is_the_oldest_accepted() {
    let started = 1_800_000_000;
    assert_eq!(verdict(Some(started - 60), started).0, None);
    let older = verdict(Some(started - 61), started).0;
    assert_eq!(older, Some(JourneyReason::LoginNotFresh));
}

#[test]
fn a_login_without_a_sign_in_time_is_accepted_and_logged() {
    let line = "Google sent no sign-in time";
    let (reason, log) = verdict(None, 1_800_000_000);
    assert_eq!(reason, None);
    assert_eq!(log.matches(line).count(), 1, "{log}");
    let (_, log) = verdict(Some(1_800_000_000), 1_800_000_000);
    assert!(!log.contains(line), "only when the time is missing: {log}");
}
