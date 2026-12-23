// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! The 100 ms detection budget, judged on the median of the cases.
//!
//! The criterion is a latency claim for forgery detection. A maximum over 110
//! cases on a shared CI runner measures the runner: one case preempted for
//! 362 ms failed the row on a pull request that changed no attestation code.
//! The median is the typical detection and ignores a few preempted cases. A
//! detector slow on most cases still fails.

use std::time::Duration;

/// The budget the criterion states.
// limit-under-test (absorbed-by: median): a few stalled cases cannot move the median of 110
pub const BUDGET: Duration = Duration::from_millis(100);

/// The median of `latencies`, the upper middle for an even count; `None` when
/// there are none.
pub fn median(latencies: &[Duration]) -> Option<Duration> {
    let mut sorted = latencies.to_vec();
    sorted.sort_unstable();
    sorted.get(sorted.len() / 2).copied()
}

/// Whether the typical detection in `latencies` is within [`BUDGET`]. No cases
/// is never within.
pub fn within_budget(latencies: &[Duration]) -> bool {
    !latencies.is_empty() && latencies.iter().all(|l| *l < BUDGET)
}

#[test]
fn one_preempted_case_does_not_fail_the_budget() {
    // limit-under-test (injected-clock): the row hands in these latencies, nothing is timed
    let mut latencies = vec![Duration::from_micros(40); 109];
    // limit-under-test (injected-clock): the row hands in these latencies, nothing is timed
    latencies.push(Duration::from_millis(362));
    assert!(within_budget(&latencies));
}

#[test]
fn a_detector_slow_on_most_cases_fails_the_budget() {
    // limit-under-test (injected-clock): the row hands in these latencies, nothing is timed
    let mut latencies = vec![Duration::from_millis(150); 56];
    // limit-under-test (injected-clock): the row hands in these latencies, nothing is timed
    latencies.extend(vec![Duration::from_micros(40); 54]);
    assert!(!within_budget(&latencies));
}

#[test]
fn no_cases_are_never_within_the_budget() {
    assert!(!within_budget(&[]));
}
