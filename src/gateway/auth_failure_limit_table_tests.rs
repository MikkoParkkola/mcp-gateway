// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! The two tables of the failed-login limit, on their own.

use super::*;

const PLACES: &[Place] = &[Place::Gateway];

fn address(n: usize) -> LoginAddress {
    let n = u32::try_from(n).expect("a small number");
    LoginAddress(Some(IpAddr::V4(n.into())))
}

fn digest(n: usize) -> u64 {
    u64::try_from(n).expect("a small number")
}

fn guess(limit: &FailureLimit, from: LoginAddress, secret: &str) -> Option<()> {
    limit.judge(from, PLACES, secret, || ((), Verdict::Refused))
}

fn accept(limit: &FailureLimit, from: LoginAddress, secret: &str) -> Option<()> {
    let verdict = Verdict::Accepted(Place::Gateway);
    limit.judge(from, PLACES, secret, || ((), verdict))
}

fn block(limit: &FailureLimit, from: LoginAddress) {
    for n in 0..FAILURES {
        assert!(guess(limit, from, &format!("wrong-{n}")).is_some());
    }
}

/// Notes [`FAILURES`] different failures.
fn fill(failed: &mut Failed, from: LoginAddress, now: Instant) {
    for n in 0..FAILURES {
        failed.note(from, digest(n), now);
    }
}

#[test]
fn a_success_leaves_every_count_alone() {
    let limit = FailureLimit::default();
    for n in 1..FAILURES {
        guess(&limit, address(1), &format!("wrong-{n}"));
    }
    assert!(accept(&limit, address(1), "good").is_some());
    assert!(accept(&limit, address(2), "good").is_some());
    guess(&limit, address(1), "the last one");
    assert!(guess(&limit, address(1), "one more").is_none());
}

#[test]
fn an_address_stores_at_most_ten_digests() {
    let mut failed = Failed::default();
    let now = Instant::now();
    for n in 0..50 {
        let noted = failed.note(address(1), digest(n), now);
        assert_eq!(noted.blocked, n == FAILURES - 1, "told once, at {n}");
    }
    assert_eq!(failed.addresses[&address(1)].digests.len(), FAILURES);
}

#[test]
fn a_full_failure_table_evicts_in_order_and_tells_once() {
    let start = Instant::now();
    let later = |secs| start + Duration::from_secs(secs);
    let mut failed = Failed::default();
    // The oldest is blocked, the next one is not, and one window ends first.
    failed.note(address(0), digest(0), start);
    fill(&mut failed, address(1), later(10));
    failed.note(address(2), digest(0), later(11));
    for n in 3..FAILED_ADDRESSES {
        failed.note(address(n), digest(0), later(12));
    }
    assert_eq!(failed.addresses.len(), FAILED_ADDRESSES);

    let noted = failed.note(address(9001), digest(0), later(60));
    assert!(!noted.evicted_live, "an ended window is no loss");
    assert!(!failed.addresses.contains_key(&address(0)));

    let noted = failed.note(address(9002), digest(0), later(61));
    assert!(noted.evicted_live);
    assert!(!failed.addresses.contains_key(&address(2)), "not blocked");
    assert!(failed.addresses.contains_key(&address(1)), "blocked stays");
    assert!(failed.addresses.contains_key(&address(9002)));

    let noted = failed.note(address(9003), digest(0), later(62));
    assert!(!noted.evicted_live, "told once per window");
}

#[test]
fn with_every_address_blocked_the_oldest_makes_room() {
    let start = Instant::now();
    let mut failed = Failed::default();
    fill(&mut failed, address(0), start);
    for n in 1..FAILED_ADDRESSES {
        fill(&mut failed, address(n), start + Duration::from_secs(1));
    }
    failed.note(address(9001), digest(0), start + Duration::from_secs(2));
    assert!(!failed.addresses.contains_key(&address(0)));
    assert!(failed.addresses.contains_key(&address(9001)));
    assert_eq!(failed.addresses.len(), FAILED_ADDRESSES);
}

#[test]
fn a_full_address_drops_only_its_own_longest_unused() {
    let start = Instant::now();
    let mut remembered = Remembered::default();
    remembered.insert(address(2), (Place::Gateway, digest(0)), start);
    let later = start + Duration::from_secs(1);
    for n in 0..REMEMBERED_PER_ADDRESS {
        remembered.insert(address(1), (Place::Gateway, digest(n)), later);
    }
    // Used again, so the second one is now the longest unused.
    let used = later + Duration::from_secs(2);
    for n in (0..REMEMBERED_PER_ADDRESS).filter(|n| *n != 1) {
        assert!(remembered.touch(address(1), PLACES, digest(n), used));
    }
    let new = (Place::Gateway, digest(REMEMBERED_PER_ADDRESS));
    remembered.insert(address(1), new, used);
    assert_eq!(
        remembered.addresses[&address(1)].len(),
        REMEMBERED_PER_ADDRESS
    );
    assert!(!remembered.touch(address(1), PLACES, digest(1), used));
    assert!(remembered.touch(address(2), PLACES, digest(0), used));
}

#[test]
fn a_full_table_drops_the_longest_unused_of_all() {
    let start = Instant::now();
    let mut remembered = Remembered::default();
    remembered.insert(address(0), (Place::Gateway, digest(0)), start);
    let later = start + Duration::from_secs(1);
    for n in 1..REMEMBERED {
        let from = address(1 + n / 1000);
        remembered.insert(from, (Place::Gateway, digest(n)), later);
    }
    assert_eq!(remembered.total, REMEMBERED);
    remembered.insert(address(99), (Place::Gateway, digest(0)), later);
    assert_eq!(remembered.total, REMEMBERED);
    assert!(
        !remembered.addresses.contains_key(&address(0)),
        "an address without entries is removed"
    );
    assert!(remembered.touch(address(99), PLACES, digest(0), later));
}

#[test]
fn a_remembered_credential_that_expired_is_forgotten_and_not_counted() {
    let limit = FailureLimit::default();
    accept(&limit, address(1), "good");
    let expired = limit.judge(address(1), PLACES, "good", || ((), Verdict::Expired));
    assert!(expired.is_some());
    assert!(lock(&limit.failed).addresses.is_empty());
    assert!(lock(&limit.remembered).addresses.is_empty());
}

#[test]
fn a_remembered_credential_that_fails_is_forgotten_and_counted() {
    let limit = FailureLimit::default();
    accept(&limit, address(1), "good");
    guess(&limit, address(1), "good");
    assert_eq!(lock(&limit.failed).addresses.len(), 1);
    assert!(lock(&limit.remembered).addresses.is_empty());
}

#[test]
fn a_flood_of_wrong_credentials_leaves_the_remembered_ones() {
    let limit = FailureLimit::default();
    accept(&limit, address(1), "good");
    block(&limit, address(1));
    for n in 0..10_000 {
        guess(&limit, address(n), &format!("flood-{n}"));
    }
    assert_eq!(lock(&limit.failed).addresses.len(), FAILED_ADDRESSES);
    assert_eq!(lock(&limit.remembered).total, 1);
    assert!(accept(&limit, address(1), "good").is_some());
}

#[tokio::test(start_paused = true)]
async fn an_address_stays_blocked_until_its_minute_ends() {
    let limit = FailureLimit::default();
    block(&limit, address(1));
    // limit-under-test (paused-clock): the last moment of the minute, no real wait
    let last = Duration::from_millis(1);
    tokio::time::advance(WINDOW.saturating_sub(last)).await;
    assert!(accept(&limit, address(1), "new").is_none(), "too early");
    tokio::time::advance(last).await;
    assert!(accept(&limit, address(1), "new").is_some(), "too late");
}
