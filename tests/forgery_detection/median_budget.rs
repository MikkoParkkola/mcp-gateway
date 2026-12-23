// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! Forgery detection latency, judged per kind of forgery on its median.
//!
//! The criterion is a latency claim. Judging the maximum over all cases on a
//! shared CI runner measures the runner: a single case preempted for 362 ms
//! failed the row on a pull request that changed no attestation code. One
//! median over all cases would hide a whole kind of forgery turning slow. So
//! the row judges the median of each kind it builds. A few stalled cases cannot
//! move a kind's median; a kind that is slow on most of its cases still fails.

use std::time::Duration;

/// The kinds of forgery the row builds, in the order it builds them, with how
/// many cases of each.
pub const KINDS: [(&str, usize); 4] = [
    ("foreign key", 40),
    ("changed payload", 40),
    ("changed signature", 20),
    ("mangled", 10),
];

/// The median of `latencies`, the upper middle for an even count; `None` when
/// there are none.
pub fn median(latencies: &[Duration]) -> Option<Duration> {
    let mut sorted = latencies.to_vec();
    sorted.sort_unstable();
    sorted.get(sorted.len() / 2).copied()
}

/// Each kind's median latency, in [`KINDS`] order, from one latency per case
/// in the order the cases were built.
///
/// # Panics
/// When `latencies` does not hold exactly one entry per case of [`KINDS`].
pub fn kind_medians(latencies: &[Duration]) -> Vec<(&'static str, Duration)> {
    let cases: usize = KINDS.iter().map(|(_, count)| count).sum();
    assert_eq!(latencies.len(), cases, "one latency per forgery case");
    let mut start = 0;
    KINDS
        .iter()
        .map(|&(kind, count)| {
            let of_kind = &latencies[start..start + count];
            start += count;
            // Red proof: the old per-case rule, each kind judged on its slowest case.
            (
                kind,
                of_kind.iter().copied().max().expect("every kind has cases"),
            )
        })
        .collect()
}

/// The forced condition: one kind slow on all its cases, the rest instant.
/// The median over all cases stays instant and would pass; that kind's own
/// median shows it.
#[test]
fn one_slow_kind_among_fast_ones_shows_in_its_own_median() {
    let slow = Duration::from_secs(1);
    let mut latencies = Vec::new();
    for &(kind, count) in &KINDS {
        let each = if kind == "mangled" {
            slow
        } else {
            Duration::ZERO
        };
        latencies.extend(std::iter::repeat_n(each, count));
    }
    assert_eq!(
        median(&latencies),
        Some(Duration::ZERO),
        "one median hides it"
    );
    assert_eq!(
        kind_medians(&latencies),
        vec![
            ("foreign key", Duration::ZERO),
            ("changed payload", Duration::ZERO),
            ("changed signature", Duration::ZERO),
            ("mangled", slow),
        ]
    );
}

/// A few stalled cases in a kind leave its median where its other cases are.
#[test]
fn a_few_stalled_cases_do_not_move_a_kinds_median() {
    let mut latencies = vec![Duration::ZERO; 110];
    latencies[3] = Duration::from_secs(2);
    latencies[41] = Duration::from_secs(2);
    assert!(
        kind_medians(&latencies)
            .iter()
            .all(|&(_, m)| m == Duration::ZERO)
    );
}
