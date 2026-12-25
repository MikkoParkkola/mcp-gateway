// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! Latency counts in log-linear buckets: fixed memory, under 1% error.

use std::time::Duration;

/// Linear steps inside each power of two.
const STEPS: usize = 128;
/// Powers of two covered above the first `STEPS` nanoseconds (over an hour).
const POWERS: usize = 36;

/// Counts of durations, mergeable across connections.
pub struct Histogram {
    counts: Vec<u64>,
    total: u64,
    max: u64,
}

impl Histogram {
    /// An empty histogram.
    pub fn new() -> Self {
        Self {
            counts: vec![0; STEPS * (POWERS + 1)],
            total: 0,
            max: 0,
        }
    }

    /// Counts one duration.
    pub fn record(&mut self, elapsed: Duration) {
        let nanos = u64::try_from(elapsed.as_nanos()).unwrap_or(u64::MAX);
        let slot = slot_of(nanos).min(self.counts.len() - 1);
        self.counts[slot] += 1;
        self.total += 1;
        self.max = self.max.max(nanos);
    }

    /// Adds every count of `other`.
    pub fn merge(&mut self, other: &Self) {
        for (mine, theirs) in self.counts.iter_mut().zip(&other.counts) {
            *mine += theirs;
        }
        self.total += other.total;
        self.max = self.max.max(other.max);
    }

    /// How many durations were counted.
    pub const fn total(&self) -> u64 {
        self.total
    }

    /// The duration, in microseconds, that `per_mille` of the calls stayed under.
    #[allow(clippy::cast_precision_loss)]
    pub fn micros_at(&self, per_mille: u64) -> f64 {
        let wanted = (self.total * per_mille).div_ceil(1000).max(1);
        let mut seen = 0;
        for (slot, count) in self.counts.iter().enumerate() {
            seen += count;
            if seen >= wanted {
                return floor_of(slot).min(self.max) as f64 / 1000.0;
            }
        }
        self.max as f64 / 1000.0
    }
}

fn slot_of(nanos: u64) -> usize {
    let steps = STEPS as u64;
    if nanos < steps {
        return usize::try_from(nanos).unwrap_or(0);
    }
    let power = nanos.ilog2() - STEPS.ilog2();
    let step = (nanos >> power) - steps;
    STEPS * (power as usize + 1) + usize::try_from(step).unwrap_or(0)
}

fn floor_of(slot: usize) -> u64 {
    if slot < STEPS {
        return slot as u64;
    }
    let power = slot / STEPS - 1;
    ((STEPS + slot % STEPS) as u64) << power
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_bucket_floor_is_within_one_percent_of_its_values() {
        for nanos in [0, 1, 127, 128, 129, 1_000, 35_123, 1_000_000, 9_999_999_999] {
            let floor = floor_of(slot_of(nanos));
            assert!(floor <= nanos && (nanos - floor) * 100 <= nanos, "{nanos}");
        }
    }

    #[test]
    fn percentiles_split_the_counts_where_they_should() {
        let mut histogram = Histogram::new();
        for micros in 1..=100 {
            histogram.record(Duration::from_micros(micros));
        }
        assert!((histogram.micros_at(500) - 50.0).abs() < 0.5);
        assert!((histogram.micros_at(990) - 99.0).abs() < 1.0);
        assert_eq!(histogram.total(), 100);
    }

    #[test]
    fn merging_adds_the_counts_and_keeps_the_larger_maximum() {
        let (mut left, mut right) = (Histogram::new(), Histogram::new());
        left.record(Duration::from_micros(1));
        right.record(Duration::from_micros(500));
        left.merge(&right);
        assert_eq!(left.total(), 2);
        assert!(left.micros_at(1000) > 490.0);
    }
}
