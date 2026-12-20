// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! A gap confirmation falls due in the middle of a page: it gets the same full
//! access check an event page gets, and an undated check keeps the gap owed.

use std::sync::Arc;
use std::time::Duration;

use serde_json::Value;

use super::stream_test_support::{
    ACTIVE, Fixture, RESULT, TERMINATED, code, fixture, fixture_with, in_seconds, key_caller,
    keyed_config, method, methods, services,
};

fn tag(frame: &Value) -> &str {
    frame["params"]["data"]["tag"].as_str().unwrap_or_default()
}

// The stream holds a page of e0 to e2, the ring then evicts the place after
// them, and the caller's live view loses the backend while the next page is
// being read (the hook runs just before the read's snapshot, after the check
// that precedes the read, and the read's own re-judgement does not ask the
// live view). The page arrives with a gap owed: the confirmation's check is
// the first to see the loss, so the stream closes with no confirmation.
#[tokio::test(start_paused = true)]
async fn gap_confirmation_runs_the_full_check() {
    let f = fixture();
    let mut reader = f.open().await;
    for i in 0..3 {
        f.put(&format!("e{i}")).await;
    }
    // The stream holds its first page and waits on the reader.
    tokio::time::sleep(Duration::from_millis(1)).await;
    // The ring keeps the last 128: the place after e2 is evicted.
    for i in 0..200 {
        f.put(&format!("g{i}")).await;
    }
    let gate = Arc::clone(&f.gate);
    f.hub.tap_before_snapshot(Box::new(move || {
        gate.hidden_backends.lock().insert("b".to_owned());
    }));
    for want in ["e0", "e1", "e2"] {
        assert_eq!(tag(&reader.frame().await), want);
    }
    let close = reader.terminal().await;
    assert_eq!(
        methods(&close),
        [TERMINATED, RESULT],
        "no confirmation first"
    );
    assert_eq!(code(&close[0]), -32024);
}

// The same page, but the clock fails to read once the page has been dated
// (the probe source's first match, which runs after the page's own clock
// read): the confirmation's check is undated. Nothing is written, the stream
// stays open, and the gap stays owed: when the clock reads again the
// confirmation goes out, truncated, in place of a plain heartbeat.
#[tokio::test(start_paused = true)]
async fn an_undated_check_mid_page_keeps_the_gap_owed() {
    let mut config = keyed_config(&["k1"]);
    config.auth.api_keys[0].expires_at = Some(in_seconds(86_400));
    let f = fixture_with(&crate::config::EventsConfig::default(), services(config));
    let mut reader = f.open_for(key_caller("k1")).await;
    for i in 0..3 {
        f.put(&format!("e{i}")).await;
    }
    tokio::time::sleep(Duration::from_millis(1)).await;
    for i in 0..200 {
        f.put(&format!("g{i}")).await;
    }
    *f.probe.on_match.lock() = Some(Box::new(|| {
        std::mem::forget(crate::clock::test_clock::before_epoch());
    }));
    for want in ["e0", "e1", "e2"] {
        assert_eq!(tag(&reader.frame().await), want);
    }
    let judged = f.gate.judged.lock().len();
    tokio::time::sleep(Duration::from_secs(6)).await;
    assert!(
        reader.opened.items.try_recv().is_err(),
        "no confirmation and no heartbeat under an unreadable clock"
    );
    assert_eq!(
        f.gate.judged.lock().len(),
        judged,
        "and none reached the judge: the check ended the attempt first"
    );
    assert_eq!(f.hub.stream_tasks(), 1, "and the stream is still open");
    // Setting the clock again and dropping it restores the real one.
    drop(crate::clock::test_clock::before_epoch());
    let gap = reader.frame().await;
    assert_eq!(method(&gap), ACTIVE, "the gap was kept, not a heartbeat");
    assert_eq!(gap["params"]["truncated"], true);
}

/// The view of the backend the stream's caller has, taken away.
fn lose_the_view(f: &Fixture) {
    f.gate.hidden_backends.lock().insert("b".to_owned());
}

// A tick that falls due mid-page with an undated check leaves unmoved the
// signals the stream last saw. The next frame then finds them moved (a config
// republished while the caller's live view loses the backend, which only the
// full check asks), runs that check again and ends the stream. The one failed
// clock read is the tick's own.
#[tokio::test(start_paused = true)]
async fn an_undated_tick_mid_page_leaves_the_signals_unseen() {
    let mut config = keyed_config(&["k1"]);
    config.auth.api_keys[0].expires_at = Some(in_seconds(86_400));
    let services = services(config);
    let f = fixture_with(&crate::config::EventsConfig::default(), services);
    let mut reader = f.open_for(key_caller("k1")).await;
    for page_item in ["e1", "e2", "e3"] {
        f.put(page_item).await;
    }
    // The tick is due while the reader sits on the page.
    tokio::time::sleep(Duration::from_secs(6)).await;
    lose_the_view(&f);
    // The same key, still valid and still expiring: only the signal moves.
    let mut republished = keyed_config(&["k1"]);
    republished.auth.api_keys[0].expires_at = Some(in_seconds(86_400));
    f.hub
        .runtime
        .services
        .get()
        .expect("services")
        .live
        .set(republished);
    std::mem::forget(crate::clock::test_clock::queued(&[None]));
    assert_eq!(tag(&reader.frame().await), "e1", "was already queued");
    let close = reader.terminal().await;
    assert_eq!(methods(&close), [TERMINATED, RESULT], "e2 never went");
    assert_eq!(code(&close[0]), -32024);
}
