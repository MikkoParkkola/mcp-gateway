// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! A `cfg(test)`-only global allocator that counts real allocations on ONE
//! thread while a scope is open.
//!
//! Why a global allocator and not a proxy: the claim under test is "a refused
//! dispatch allocates within its caps" (MIK-8400: small allocations and
//! large ones apart). Retained heap, bytes hashed, or a counter
//! wrapped around one suspected call site would all answer a different
//! question. Only `GlobalAlloc` sees what the dispatch actually asks the
//! allocator for, including the allocations nobody wrote down.
//!
//! Three properties this file is reviewed on:
//!
//! 1. **The inactive path is trivial.** This allocator is installed for the
//!    whole lib-test binary, so every other test in the crate runs through it.
//!    When no scope is open the cost is one relaxed thread-local `bool` read,
//!    one relaxed atomic `bool` load (the process-wide mode, MIK-8412) and a
//!    forward to `System`. No lock, no buffer, no allocation, no
//!    initialiser — the cells are `const`-initialised, so touching them cannot
//!    allocate and cannot register a destructor.
//! 2. **Deallocation is never counted and never touches the cells.** The
//!    checkpoint asks for allocated bytes, never net bytes, so `dealloc` has
//!    nothing to do but forward — which also removes the thread-teardown
//!    hazard entirely on that path.
//! 3. **Failure is silent, never a panic.** A panic raised inside the
//!    allocator is not recoverable in any useful way. `try_with` losing a
//!    record during teardown drops the record.
//!
//! Contamination is handled a second time by the caller: every measuring test
//! re-executes itself as a child process running exactly one test on a
//! current-thread runtime, so no unrelated test's allocations can land in a
//! total. See [`isolate`].

use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::Cell;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

thread_local! {
    /// Whether THIS thread is inside an open measurement scope.
    static ACTIVE: Cell<bool> = const { Cell::new(false) };
    static BYTES: Cell<u64> = const { Cell::new(0) };
    static CALLS: Cell<u64> = const { Cell::new(0) };
    static LARGEST: Cell<u64> = const { Cell::new(0) };
    static LARGE: Cell<u64> = const { Cell::new(0) };
    static LARGE_TOTAL: Cell<u64> = const { Cell::new(0) };
    // PROBE (throwaway, never merged): the first 16 large sizes, in order.
    static PROBE_SIZES: Cell<[u64; 16]> = const { Cell::new([0; 16]) };
    static PROBE_N: Cell<usize> = const { Cell::new(0) };
}

/// PROBE (throwaway, never merged): the large allocation sizes the last
/// process-wide measurement saw, in order (at most 16), and how many there were.
pub(crate) fn probe_large_sizes() -> (Vec<u64>, u64) {
    let n = PROBE_WIDE_N.load(Ordering::SeqCst);
    let shown = usize::try_from(n).unwrap_or(16).min(16);
    let sizes = PROBE_WIDE[..shown]
        .iter()
        .map(|slot| slot.load(Ordering::SeqCst))
        .collect();
    (sizes, n)
}

/// Installed for the test binary only — this module is `cfg(test)` through its
/// parent declaration in `server/mod.rs`.
#[global_allocator]
static METERED_SYSTEM: MeteredSystem = MeteredSystem;

pub(super) struct MeteredSystem;

/// An allocation this size or larger is counted in [`Measured::large`]. On a
/// refused dispatch the only ones today are boxed dispatch futures; any
/// allocation this large counts, a long string included.
pub(crate) const LARGE_BYTES: usize = 2 * 1024;

/// Process-wide counters for [`measure_async_process_wide`]: every thread's
/// allocations while set, the blocking pool's included (MIK-8412: custody
/// work runs in `spawn_blocking`). Only an isolated child may set it, where
/// no other test runs. Atomics, so recording still never allocates.
static WIDE: AtomicBool = AtomicBool::new(false);
static WIDE_BYTES: AtomicU64 = AtomicU64::new(0);
static WIDE_CALLS: AtomicU64 = AtomicU64::new(0);
static WIDE_LARGEST: AtomicU64 = AtomicU64::new(0);
static WIDE_LARGE: AtomicU64 = AtomicU64::new(0);
static WIDE_LARGE_TOTAL: AtomicU64 = AtomicU64::new(0);
// PROBE (throwaway, never merged): the first 16 large sizes the process-wide
// meter saw, in order. Atomics, so recording still never allocates.
static PROBE_WIDE: [AtomicU64; 16] = [const { AtomicU64::new(0) }; 16];
static PROBE_WIDE_N: AtomicU64 = AtomicU64::new(0);

/// Nothing below allocates, so recording cannot re-enter the allocator.
fn record(bytes: usize) {
    if WIDE.load(Ordering::Relaxed) {
        let bytes = bytes as u64;
        WIDE_BYTES.fetch_add(bytes, Ordering::Relaxed);
        WIDE_CALLS.fetch_add(1, Ordering::Relaxed);
        WIDE_LARGEST.fetch_max(bytes, Ordering::Relaxed);
        if bytes >= LARGE_BYTES as u64 {
            WIDE_LARGE.fetch_add(1, Ordering::Relaxed);
            WIDE_LARGE_TOTAL.fetch_add(bytes, Ordering::Relaxed);
            let i = PROBE_WIDE_N.fetch_add(1, Ordering::Relaxed);
            if let Some(slot) = usize::try_from(i).ok().and_then(|i| PROBE_WIDE.get(i)) {
                slot.store(bytes, Ordering::Relaxed);
            }
        }
    }
    let _ = ACTIVE.try_with(|active| {
        if active.get() {
            let _ = BYTES.try_with(|total| total.set(total.get().saturating_add(bytes as u64)));
            let _ = CALLS.try_with(|calls| calls.set(calls.get().saturating_add(1)));
            let _ = LARGEST.try_with(|largest| largest.set(largest.get().max(bytes as u64)));
            if bytes >= LARGE_BYTES {
                let _ = LARGE.try_with(|large| large.set(large.get().saturating_add(1)));
                let _ = LARGE_TOTAL
                    .try_with(|total| total.set(total.get().saturating_add(bytes as u64)));
                let _ = PROBE_N.try_with(|n| {
                    let i = n.get();
                    if i < 16 {
                        let _ = PROBE_SIZES.try_with(|sizes| {
                            let mut all = sizes.get();
                            all[i] = bytes as u64;
                            sizes.set(all);
                        });
                    }
                    n.set(i.saturating_add(1));
                });
            }
        }
    });
}

// SAFETY: every method forwards its exact arguments to the `System` allocator
// and returns its exact result, so the allocator contract is whatever `System`
// already guarantees. `record` runs before the forward, performs no allocation
// and no deallocation, and never unwinds. The crate keeps `deny(unsafe_code)`;
// this allowance is confined to this delegating impl in a test-only module.
#[allow(unsafe_code)]
unsafe impl GlobalAlloc for MeteredSystem {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        record(layout.size());
        unsafe { System.alloc(layout) }
    }

    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        record(layout.size());
        unsafe { System.alloc_zeroed(layout) }
    }

    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        // The new block is what was asked for. The old one is not subtracted:
        // a growing `Vec` that reallocates four times really did ask the
        // allocator for four blocks, and hiding three of them is exactly the
        // blindness the positive control exists to detect.
        record(new_size);
        unsafe { System.realloc(ptr, layout, new_size) }
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        unsafe { System.dealloc(ptr, layout) }
    }
}

/// What one scope observed. Bytes AND calls: a byte total alone cannot
/// distinguish "one big copy" from "many small ones", and the diagnostics in a
/// failing assertion are worth more than the assertion. The largest single
/// allocation and the count of large ones name a big copy outright
/// (MIK-8400).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Measured {
    pub(crate) bytes: u64,
    pub(crate) calls: u64,
    pub(crate) largest: u64,
    pub(crate) large: u64,
    /// The bytes of those large allocations, included in `bytes`.
    pub(crate) large_bytes: u64,
}

impl std::fmt::Display for Measured {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "{} bytes allocated across {} allocator calls (largest {}, {} of {}+ bytes)",
            self.bytes, self.calls, self.largest, self.large, LARGE_BYTES
        )
    }
}

/// An open measurement scope. RAII so an unwind through the awaited dispatch
/// still closes it — a leaked-open scope would silently meter the rest of the
/// process.
pub(super) struct Meter;

impl Meter {
    fn start() -> Self {
        // Refused BEFORE anything is mutated. A nested `start` that zeroed the
        // counters and only then panicked would leave the outer scope open on
        // a total that lost its first half — a corrupted reading that still
        // looks like a reading.
        assert!(
            !ACTIVE.with(Cell::get),
            "allocation meters must not nest: an inner scope would zero the outer total"
        );
        BYTES.with(|total| total.set(0));
        CALLS.with(|calls| calls.set(0));
        LARGEST.with(|largest| largest.set(0));
        LARGE.with(|large| large.set(0));
        LARGE_TOTAL.with(|total| total.set(0));
        PROBE_N.with(|n| n.set(0));
        ACTIVE.with(|active| active.set(true));
        Self
    }

    #[expect(
        clippy::unused_self,
        reason = "self is consumed by value on purpose: taking ownership ends the \
                  RAII scope explicitly here rather than at the end of the caller's \
                  block, even though Meter itself carries no fields to read"
    )]
    fn stop(self) -> Measured {
        ACTIVE.with(|active| active.set(false));
        Measured {
            bytes: BYTES.with(Cell::get),
            calls: CALLS.with(Cell::get),
            largest: LARGEST.with(Cell::get),
            large: LARGE.with(Cell::get),
            large_bytes: LARGE_TOTAL.with(Cell::get),
        }
    }
}

impl Drop for Meter {
    fn drop(&mut self) {
        ACTIVE.with(|active| active.set(false));
    }
}

/// Measure a synchronous body. Used by the two controls.
pub(crate) fn measure<T>(body: impl FnOnce() -> T) -> (T, Measured) {
    let meter = Meter::start();
    let value = body();
    (value, meter.stop())
}

/// Measure an awaited body, with the future CONSTRUCTED INSIDE the scope.
///
/// Taking a future would leave its construction — and any clone a caller
/// performed while assembling the arguments — outside the total. Taking the
/// closure means the only work outside the scope is what the test prepared
/// before calling.
pub(crate) async fn measure_async<F, Fut>(make: F) -> (Fut::Output, Measured)
where
    F: FnOnce() -> Fut,
    Fut: std::future::Future,
{
    let meter = Meter::start();
    let value = make().await;
    (value, meter.stop())
}

/// Set in a re-executed child. Its presence is what tells a test body it is
/// the one that must actually measure.
const CHILD_ENV: &str = "MCPGW_ALLOC_METER_CHILD";

/// Returns `true` in the PARENT, after running this one test in a child that
/// did the measuring. Returns `false` in the child, meaning "you are the
/// measurement, proceed".
///
/// Why a child at all: thread-local totals already keep other tests out of a
/// reading, but [`measure_async_process_wide`] counts every thread, so only a
/// process running exactly one test can use it.
///
/// `--exact` plus the assertion on `1 passed` is load-bearing. A child that
/// matched zero tests exits 0, and the parent would go green on a test that
/// never ran — a case that can never fail is not a test.
pub(crate) fn isolate(test_path: &str) -> bool {
    if std::env::var_os(CHILD_ENV).is_some() {
        return false;
    }
    let output = crate::test_home::test_binary()
        .args([test_path, "--exact", "--nocapture", "--test-threads=1"])
        .env(CHILD_ENV, "1")
        .output()
        .expect("re-executing the test binary must succeed");
    let stdout = String::from_utf8_lossy(&output.stdout).into_owned();
    let stderr = String::from_utf8_lossy(&output.stderr).into_owned();
    assert!(
        output.status.success(),
        "isolated child failed for {test_path}\n--- child stdout ---\n{stdout}\n--- child stderr ---\n{stderr}"
    );
    assert!(
        stdout.contains("1 passed"),
        "isolated child for {test_path} did not run exactly one test\n--- child stdout ---\n{stdout}"
    );
    // a passing child's measurements reach the log too.
    // A direct stderr write, because libtest captures only the print
    // macros; one write with its own newlines, so the block starts and
    // ends on a line of its own.
    let lines = forwarded(&stdout);
    if !lines.is_empty() {
        use std::io::Write as _;
        let block = format!("\n{}\n", lines.join("\n"));
        let _ = std::io::stderr().write_all(block.as_bytes());
    }
    true
}

/// A child's stdout line starting with this is a measurement the parent
/// forwards to the log on a pass.
pub(crate) const TAG: &str = "alloc-meter: ";

/// The tagged lines of a child's stdout, in order.
fn forwarded(stdout: &str) -> Vec<&str> {
    stdout
        .lines()
        .map(|l| l.trim_end_matches('\r'))
        .filter(|l| l.starts_with(TAG))
        .collect()
}

/// Clears the process-wide flag on every exit, an unwind included.
struct WideScope;

impl Drop for WideScope {
    fn drop(&mut self) {
        WIDE.store(false, Ordering::SeqCst);
    }
}

/// [`measure_async`] counting EVERY thread's allocations, the blocking pool's
/// included, for a dispatch that offloads work (MIK-8412). Only inside an
/// [`isolate`]d child: elsewhere other tests' threads would land in it.
pub(crate) async fn measure_async_process_wide<F, Fut>(make: F) -> (Fut::Output, Measured)
where
    F: FnOnce() -> Fut,
    Fut: std::future::Future,
{
    assert!(
        std::env::var_os(CHILD_ENV).is_some(),
        "process-wide metering runs only in an isolated child"
    );
    assert!(
        !WIDE.load(Ordering::SeqCst),
        "process-wide meters must not nest"
    );
    // Zeroed before arming, so no allocation lands between the two.
    for counter in [
        &WIDE_BYTES,
        &WIDE_CALLS,
        &WIDE_LARGEST,
        &WIDE_LARGE,
        &WIDE_LARGE_TOTAL,
        &PROBE_WIDE_N,
    ] {
        counter.store(0, Ordering::SeqCst);
    }
    WIDE.store(true, Ordering::SeqCst);
    let scope = WideScope;

    let value = make().await;
    drop(scope);
    let read = |counter: &AtomicU64| counter.load(Ordering::SeqCst);
    (
        value,
        Measured {
            bytes: read(&WIDE_BYTES),
            calls: read(&WIDE_CALLS),
            largest: read(&WIDE_LARGEST),
            large: read(&WIDE_LARGE),
            large_bytes: read(&WIDE_LARGE_TOTAL),
        },
    )
}

/// MIK-8412: the process-wide mode is off unless an isolated child arms it.
/// In this (parent) process nothing arms it, so an allocation lands in no
/// process-wide counter.
#[cfg(tp5)]
#[test]
fn the_process_wide_mode_is_off_by_default() {
    assert!(
        std::env::var_os(CHILD_ENV).is_none() && !WIDE.load(Ordering::SeqCst),
        "process-wide metering is armed outside an isolated child"
    );
    let before = WIDE_CALLS.load(Ordering::SeqCst);
    drop(std::hint::black_box(vec![0_u8; 4 * LARGE_BYTES]));
    assert_eq!(
        WIDE_CALLS.load(Ordering::SeqCst),
        before,
        "an allocation was counted process-wide while the mode was off"
    );
}

/// Outside an isolated child the process-wide meter refuses to start.
#[cfg(tp5)]
#[test]
#[should_panic(expected = "process-wide metering runs only in an isolated child")]
fn the_process_wide_meter_refuses_outside_a_child() {
    tokio::runtime::Builder::new_current_thread()
        .build()
        .expect("runtime")
        .block_on(measure_async_process_wide(|| async {}));
}

/// only lines that start with the tag are forwarded, in
/// order; libtest's own lines and an untagged print stay in the child.
#[cfg(tp5)]
#[test]
fn only_tagged_child_lines_are_forwarded() {
    let stdout = "running 1 test\n\
                  test a::b ... \n\
                  alloc-meter: one size=1\n\
                  noise alloc-meter: not at the start\n\
                  alloc-meter: two size=3\r\n\
                  ok\n\
                  test result: ok. 1 passed; 0 failed\n";
    assert_eq!(
        forwarded(stdout),
        ["alloc-meter: one size=1", "alloc-meter: two size=3"]
    );
    assert!(forwarded("running 0 tests\n").is_empty());
}
