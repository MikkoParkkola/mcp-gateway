// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! Pacing rows: the host key pacing counts by (RL7), and the exact wait.

use std::time::Duration;

use governor::clock::FakeRelativeClock;

use super::pacing::{HostKey, host_key, quota};
use crate::failsafe::{Acquire, RateLimiter};

/// Control, passes before and after the demo: the wait a refusal names is the
/// wait that is left, and the next call is admitted when it is over, not a
/// millisecond before.
#[test]
fn the_named_wait_is_exact() {
    let clock = FakeRelativeClock::default();
    let limiter = RateLimiter::always_on(quota(60_000), clock.clone());
    let left = |ms: u64| match limiter.acquire() {
        Acquire::Refused { wait, .. } => assert_eq!(wait, Duration::from_millis(ms)),
        _ => panic!("admitted {ms} ms early"),
    };
    assert!(matches!(limiter.acquire(), Acquire::Admitted));
    left(60_000);
    clock.advance(Duration::from_millis(59_999));
    left(1);
    // limit-under-test (injected-clock): the row moves the clock itself, nothing waits
    clock.advance(Duration::from_millis(1));
    assert!(matches!(limiter.acquire(), Acquire::Admitted));
}

fn key(host: &str, port: u16) -> HostKey {
    HostKey {
        host: host.to_owned(),
        port,
    }
}

#[test]
fn rl7_host_case_is_folded() {
    assert_eq!(
        host_key("HTTPS://Example.ORG/x"),
        Some(key("example.org", 443))
    );
}

#[test]
fn rl7_an_explicit_default_port_is_the_same_key() {
    assert_eq!(
        host_key("https://example.org:443/x"),
        Some(key("example.org", 443))
    );
}

#[test]
fn rl7_another_port_is_another_key() {
    assert_eq!(
        host_key("https://example.org:8443/x"),
        Some(key("example.org", 8443))
    );
}

#[test]
fn rl7_plain_http_counts_port_80() {
    assert_eq!(
        host_key("http://example.org/x"),
        Some(key("example.org", 80))
    );
}

#[test]
fn rl7_a_url_without_a_host_has_no_key() {
    assert_eq!(host_key("data:text/plain,hi"), None);
}

#[test]
fn rl7c_a_trailing_dot_is_the_same_host() {
    assert_eq!(
        host_key("https://maps.test./x"),
        Some(key("maps.test", 443))
    );
    assert_eq!(host_key("https://./x"), None, "a lone dot is no host");
}
