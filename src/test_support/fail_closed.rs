// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! The fail-closed tally both identity harnesses assert on.
//!
//! Mounted by `#[path]` from the in-crate direct-route rows and from the
//! `a0_per_caller_cache` integration test, so it may name nothing but `std`
//! and the `telemetry_metrics` facade.

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use telemetry_metrics as m;

/// Counters that move only when a caller resolves to no principal.
const UNRESOLVED_COUNTERS: [&str; 2] = [
    "mcp_cache_bypass_total",
    "mcp_idempotency_guard_skipped_total",
];

#[derive(Clone, Default)]
struct Sum(Arc<AtomicU64>);

impl m::CounterFn for Sum {
    fn increment(&self, value: u64) {
        self.0.fetch_add(value, Ordering::SeqCst);
    }
    fn absolute(&self, value: u64) {
        self.0.fetch_max(value, Ordering::SeqCst);
    }
}

/// Sends the unresolved-caller counters into one [`Sum`]; ignores the rest.
struct UnresolvedRecorder(Sum);

impl m::Recorder for UnresolvedRecorder {
    fn describe_counter(&self, _: m::KeyName, _: Option<m::Unit>, _: m::SharedString) {}
    fn describe_gauge(&self, _: m::KeyName, _: Option<m::Unit>, _: m::SharedString) {}
    fn describe_histogram(&self, _: m::KeyName, _: Option<m::Unit>, _: m::SharedString) {}
    fn register_counter(&self, key: &m::Key, _: &m::Metadata<'_>) -> m::Counter {
        if UNRESOLVED_COUNTERS.contains(&key.name()) {
            m::Counter::from_arc(Arc::new(self.0.clone()))
        } else {
            m::Counter::noop()
        }
    }
    fn register_gauge(&self, _: &m::Key, _: &m::Metadata<'_>) -> m::Gauge {
        m::Gauge::noop()
    }
    fn register_histogram(&self, _: &m::Key, _: &m::Metadata<'_>) -> m::Histogram {
        m::Histogram::noop()
    }
}

/// Awaits `case` with the recorder installed for this thread, then asserts no
/// caller went unresolved. Callers here all resolve, so a nonzero sum means a
/// pass came from a skipped guard or a bypassed cache. The recorder is
/// thread-local: run under a current-thread runtime (`#[tokio::test]`).
pub(crate) async fn resolved<T>(case: impl std::future::Future<Output = T>) -> T {
    let sum = Sum::default();
    let recorder = UnresolvedRecorder(sum.clone());
    let out = {
        let _installed = m::set_default_local_recorder(&recorder);
        case.await
    };
    assert_eq!(
        sum.0.load(Ordering::SeqCst),
        0,
        "a resolvable caller was left unresolved (cache bypassed or guard skipped)"
    );
    out
}
