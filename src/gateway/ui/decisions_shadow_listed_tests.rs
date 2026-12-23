// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! A file both locks refuse as shadowing is one shadowing item in the list,
//! never a changed item beside it.

use super::lock::{Bench, CHANGED, SHADOWS, cap, of_kind};

/// The startup scan recorded the impostor under the reason shadowing, and
/// each pass rebuilds that record under the disk lock; the list still shows
/// only the held shadowing finding for it.
#[tokio::test]
async fn a_file_both_locks_refuse_as_shadowing_is_one_shadowing_item() {
    let bench = Bench::start(&[("s.yaml", cap("approved", "an impostor"))], &[]).await;
    let records = bench.backend.rug_pull_records();
    assert_eq!(records.len(), 1, "the scan recorded the impostor");
    let body = bench.listed(SHADOWS).await;
    let counts = (of_kind(&body, SHADOWS).len(), of_kind(&body, CHANGED).len());
    assert_eq!(counts, (1, 0), "{body}");
    let published = body["decisions"].as_array().map_or(0, Vec::len);
    assert_eq!(published, 1, "nothing else is published: {body}");
}
