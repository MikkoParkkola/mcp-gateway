// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! Counting by borrowed names keeps what counting by copied names kept: the
//! same calls through both leave the same store and the same saved file.

use std::time::Duration;

use chrono_tz::Europe::Amsterdam;

use super::*;

const T0: u64 = 1_792_454_400;

/// The reference: each dimension's `add` with a key copied for every call.
fn add_copied<K: Hash + Eq + Clone>(
    dimension: &mut Dimension<K>,
    key: Option<K>,
    at: u64,
    day: Option<u64>,
    counts: [u64; 5],
) -> bool {
    let Some(key) = key else {
        dimension.overflow.add(at, day, counts);
        return false;
    };
    if let Some(series) = dimension.labels.get_mut(&key) {
        series.add(at, day, counts);
        return false;
    }
    let mut swept = false;
    let bucket = at / HALF;
    if dimension.labels.len() >= dimension.cap && dimension.last_sweep != Some(bucket) {
        dimension.last_sweep = Some(bucket);
        dimension.labels.retain(|_, series| !series.aged(at, day));
        swept = true;
    }
    if dimension.labels.len() < dimension.cap {
        dimension
            .labels
            .entry(key)
            .or_insert_with(|| Series::admitted_at(at))
            .add(at, day, counts);
    } else {
        dimension.overflow.add(at, day, counts);
    }
    swept
}

/// The reference `record_timed`: every label copied before the lock.
fn record_copied(store: &CounterStore, call: &Call<'_>, at: u64, sample: Option<(Duration, End)>) {
    if call.tally.is_empty() {
        return;
    }
    let counts = call.tally.counts();
    let server = match call.server {
        Label::Known(name) => Some(normalize(name)),
        Label::Untrusted => None,
    };
    let tool = match (&server, call.tool) {
        (Some(server), Label::Known(tool)) => Some((server.clone(), normalize(tool))),
        _ => None,
    };
    let caller = normalize(call.caller);
    let pair = server.clone().map(|server| (caller.clone(), server));
    let mut inner = store.inner.lock();
    let day = Some(inner.day_of(at, &Amsterdam));
    inner.global.add(at, day, counts);
    let swept = [
        add_copied(&mut inner.server, server.clone(), at, day, counts),
        add_copied(&mut inner.tool, tool, at, day, counts),
        add_copied(&mut inner.caller, Some(caller), at, day, counts),
        add_copied(&mut inner.caller_server, pair, at, day, counts),
    ];
    inner.sweeps += swept.iter().map(|&s| u64::from(s)).sum::<u64>();
    if let Some(sample) = sample {
        inner.global.latency.add(at, day, sample.0, sample.1);
        let series = match server.and_then(|name| inner.server.labels.get_mut(&name)) {
            Some(series) => series,
            None => &mut inner.server.overflow,
        };
        series.latency.add(at, day, sample.0, sample.1);
    }
}

/// A fixed sequence of pseudo-random numbers (xorshift64*), so a failure
/// repeats.
struct Draw(u64);

impl Draw {
    fn below(&mut self, bound: u64) -> u64 {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        (self.0.wrapping_mul(0x2545_F491_4F6C_DD1D) >> 32) % bound
    }

    fn pick<'a>(&mut self, names: &'a [String]) -> &'a str {
        let at = self.below(names.len() as u64);
        &names[usize::try_from(at).expect("a small index")]
    }
}

/// Short names, names past the length limit that share a prefix, an empty
/// one, and names of more than one byte a character.
fn names(kind: &str) -> Vec<String> {
    let mut names: Vec<String> = (0..9).map(|i| format!("{kind}-{i}")).collect();
    names.extend((0..3).map(|i| format!("{kind}{}{i}", "x".repeat(MAX_LABEL_BYTES))));
    names.extend([String::new(), "é".repeat(MAX_LABEL_BYTES)]);
    names
}

/// Mutants: a pair's names swapped, the sample put on the overflow, a cut
/// label looked up uncut, and the sweep count dropped each change a store.
#[test]
fn borrowed_names_count_as_copied_names_did() {
    let (servers, tools, callers) = (names("server"), names("tool"), names("caller"));
    for seed in 1..=8_u64 {
        // Caps below the number of names, so labels are refused and swept too.
        let [new, old] =
            [(); 2].map(|()| CounterStore::from_inner(Inner::new(T0, [6, 20, MAX_MARKERS])));
        let mut draw = Draw(seed);
        let mut at = T0;
        for step in 0..4_000 {
            // Mostly the same half hour; at times days later, or a step back.
            at = match draw.below(40) {
                0 => at + draw.below(3 * 86_400),
                1 => at.saturating_sub(draw.below(HALF)),
                _ => at + draw.below(60),
            };
            let known = |draw: &mut Draw| draw.below(8) != 0;
            let (server, tool) = (draw.pick(&servers), draw.pick(&tools));
            let call = Call {
                caller: draw.pick(&callers),
                server: if known(&mut draw) {
                    Label::Known(server)
                } else {
                    Label::Untrusted
                },
                tool: if known(&mut draw) {
                    Label::Known(tool)
                } else {
                    Label::Untrusted
                },
                tally: Tally {
                    blocked: draw.below(5) == 0,
                    error: draw.below(5) == 0,
                    firewall: draw.below(9) == 0,
                    cache_hit: draw.below(5) == 0,
                    replay: draw.below(20) == 0,
                },
            };
            let end = [End::Answered, End::Failed, End::TimedOut]
                [usize::try_from(draw.below(3)).expect("a small index")];
            let sample =
                (draw.below(4) != 0).then(|| (Duration::from_micros(draw.below(9_000_000)), end));
            new.record_timed(&call, at, &Amsterdam, sample);
            record_copied(&old, &call, at, sample);
            if step % 500 == 499 {
                assert_eq!(
                    new.encode("4.0.0", at),
                    old.encode("4.0.0", at),
                    "seed {seed}, step {step}: the saved file"
                );
            }
        }
        let [new, old] = [&new, &old].map(CounterStore::snapshot);
        assert!(old.sweeps > 0, "seed {seed}: the run sweeps a full store");
        assert_eq!(new.sweeps, old.sweeps, "seed {seed}");
        assert_eq!(held(&new), held(&old), "seed {seed}: the live store");
    }
}

/// Everything a store holds, in a fixed order: the file leaves out which
/// bucket was swept last.
fn held(inner: &Inner) -> Vec<String> {
    fn rows<K: Hash + Eq + Ord + std::fmt::Debug>(dimension: &Dimension<K>) -> Vec<String> {
        let mut labels: Vec<_> = dimension.labels.iter().collect();
        labels.sort_by(|a, b| a.0.cmp(b.0));
        let mut rows: Vec<String> = labels.iter().map(|row| format!("{row:?}")).collect();
        rows.push(format!(
            "{:?} {:?}",
            dimension.overflow, dimension.last_sweep
        ));
        rows
    }
    let mut all = vec![format!("{:?}", inner.global)];
    all.extend(rows(&inner.server));
    all.extend(rows(&inner.tool));
    all.extend(rows(&inner.caller));
    all.extend(rows(&inner.caller_server));
    all
}
