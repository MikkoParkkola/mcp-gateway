// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! `maxAgeMs` on a stream: a cursor sent with it restarts from now, and
//! says so when that skipped anything the reader was owed.

use serde_json::{Value, json};

use super::stream_test_support::{
    EVENT, Fixture, HEARTBEAT, NAME, Reader, caller, fixture, method,
};

fn tag(frame: &Value) -> &str {
    frame["params"]["data"]["tag"].as_str().unwrap_or_default()
}

/// Alice's stream with `extra` merged into its params.
async fn open(f: &Fixture, extra: Value) -> Reader {
    let mut params = json!({ "name": NAME, "heartbeatMs": 5000 });
    for (key, value) in extra.as_object().expect("an object") {
        params[key] = value.clone();
    }
    Reader::of(f.open_as(caller("alice"), params).await.expect("opened"))
}

/// A cursor at the head now.
async fn head(f: &Fixture) -> String {
    let reader = open(f, json!({})).await;
    reader.first["params"]["cursor"]
        .as_str()
        .expect("a cursor")
        .to_owned()
}

// 3.23 and 3.27: a stale cursor sent with maxAgeMs gets no replay: the
// stream starts from now, truncated, and what comes next is delivered.
#[tokio::test(start_paused = true)]
async fn max_age_with_stale_cursor_restarts_from_now_truncated() {
    let f = fixture();
    let stale = head(&f).await;
    for t in ["old1", "old2"] {
        f.put(t).await;
    }
    let mut reader = open(&f, json!({ "cursor": stale, "maxAgeMs": 300_000 })).await;
    assert_eq!(reader.first["params"]["truncated"], true);
    f.put("new").await;
    let next = reader.frame().await;
    assert_eq!(method(&next), EVENT);
    assert_eq!(tag(&next), "new", "the backlog was not replayed");
    // Control: the same cursor without maxAgeMs replays it.
    let mut replay = open(&f, json!({ "cursor": stale })).await;
    assert_eq!(replay.first["params"]["truncated"], false);
    assert_eq!(tag(&replay.frame().await), "old1");
}

// 3.24: a cursor already at the head skipped nothing.
#[tokio::test(start_paused = true)]
async fn max_age_with_current_cursor_is_not_truncated() {
    let f = fixture();
    let current = head(&f).await;
    let mut reader = open(&f, json!({ "cursor": current, "maxAgeMs": 300_000 })).await;
    assert_eq!(reader.first["params"]["truncated"], false);
    assert_eq!(method(&reader.frame().await), HEARTBEAT);
}

// 3.25: without a cursor, maxAgeMs asks nothing.
#[tokio::test(start_paused = true)]
async fn max_age_with_null_cursor_is_ignored() {
    let f = fixture();
    f.put("old").await;
    for cursor in [json!({}), json!({ "cursor": null })] {
        let mut params = cursor;
        params["maxAgeMs"] = json!(1);
        let mut reader = open(&f, params).await;
        assert_eq!(reader.first["params"]["truncated"], false);
        assert_eq!(method(&reader.frame().await), HEARTBEAT, "from now");
    }
}

// A backlog the read verdict would withhold from this reader is not told
// to it either: the gap signal is judged frame by frame, as delivery is,
// never taken from the tap's count of what lies ahead.
#[tokio::test(start_paused = true)]
async fn max_age_does_not_reveal_a_withheld_backlog() {
    let f = fixture();
    let stale = head(&f).await;
    f.put("secret1").await;
    f.put("secret2").await;
    f.gate.block("secret1");
    f.gate.block("secret2");
    let judged_before = f.gate.judged.lock().len();
    let reader = open(&f, json!({ "cursor": stale, "maxAgeMs": 300_000 })).await;
    assert_eq!(reader.first["params"]["truncated"], false, "nothing owed");
    // The verdict alone: nothing but the confirmation went through the
    // recording judge.
    assert_eq!(f.gate.judged.lock().len(), judged_before + 1);
    // Control: one occurrence the reader may have makes it a gap.
    f.put("mine").await;
    let reader = open(&f, json!({ "cursor": stale, "maxAgeMs": 300_000 })).await;
    assert_eq!(reader.first["params"]["truncated"], true);
}

// A `maxAgeMs` that is sent must be a non-negative integer: null is not.
#[tokio::test(start_paused = true)]
async fn max_age_null_is_invalid() {
    let f = fixture();
    let params = json!({ "name": NAME, "maxAgeMs": null });
    let refusal = f
        .open_as(caller("alice"), params)
        .await
        .err()
        .expect("refused");
    assert_eq!(refusal, super::types::RpcError::invalid("maxAgeMs"));
}

// A malformed `maxAgeMs` is refused as invalid params before anything else
// about the request is looked at: an unknown type does not answer first.
#[tokio::test(start_paused = true)]
async fn max_age_null_is_invalid_before_the_type_is_looked_up() {
    let f = fixture();
    let params = json!({ "name": "webhook.nothing", "maxAgeMs": null });
    let refusal = f
        .open_as(caller("alice"), params)
        .await
        .err()
        .expect("refused");
    assert_eq!(refusal, super::types::RpcError::invalid("maxAgeMs"));
}

// A maxAgeMs restart places the reader and judges what it skipped on one
// ring snapshot, however many pages the scan reads: a busy ring cannot be
// chased, and the gap flag and the cursor come from the same moment.
#[tokio::test(start_paused = true)]
async fn max_age_restart_takes_one_snapshot() {
    let f = fixture();
    let mine = json!({ "arguments": {"only": "mine"} });
    let cursor = open(&f, mine.clone()).await.first["params"]["cursor"].clone();
    // More than one scan page of occurrences this reader cannot see.
    for i in 0..100 {
        f.put(&format!("x{i}")).await;
    }
    let before = f.hub.tap_snapshots();
    let mut params = mine;
    params["cursor"] = cursor;
    params["maxAgeMs"] = json!(300_000);
    let reader = open(&f, params).await;
    assert_eq!(
        f.hub.tap_snapshots() - before,
        1,
        "placement and scan share one snapshot"
    );
    assert_eq!(
        reader.first["params"]["truncated"], false,
        "nothing it may see was skipped"
    );
}

/// Open alice's stream with `params` while the ring snapshot's own clock read
/// fails (before 1970), on the thread that takes it and nowhere else; the
/// refusal, if any. The hook runs just before the snapshot; the read after it
/// is the grant check's (`caller.sees`), so that one is answered with the real
/// time, and the one after that is the snapshot's: it fails. Every later read
/// (the open's own admission checks) is real, so only the snapshot's guard can
/// refuse. The open runs on a thread of its own: if it regresses to a loop that
/// never returns, no timeout inside this runtime could interrupt it, but the
/// wait below still fails the row. The thread dies with the run.
fn open_on_an_undated_snapshot(f: &Fixture, params: Value) -> Option<super::types::RpcError> {
    f.hub.tap_before_snapshot(Box::new(|| {
        // Read before the queue is filled: a read made after it would pop one
        // of the queued values.
        let now = crate::clock::unix_secs().expect("a readable clock");
        std::mem::forget(crate::clock::test_clock::queued(&[Some(now), None]));
    }));
    let (hub, gate, stop) = (
        std::sync::Arc::clone(&f.hub),
        std::sync::Arc::clone(&f.gate) as std::sync::Arc<dyn super::StreamGate>,
        f.stop.subscribe(),
    );
    let (done, outcome) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let open = super::StreamOpen {
            id: json!(7),
            params: Some(params),
            param_headers: Vec::new(),
        };
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("a runtime");
        let refusal = runtime
            .block_on(hub.open_stream(caller("alice"), open, gate, stop))
            .err();
        let _ = done.send(refusal);
    });
    match outcome.recv_timeout(std::time::Duration::from_secs(10)) {
        Ok(refusal) => refusal,
        Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {
            panic!("the open did not answer within ten seconds: timeout")
        }
        Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => {
            panic!("the open thread panicked before it answered")
        }
    }
}

// A clock that cannot be read at a plain open's snapshot refuses the open as
// retryable too, as it does for a restart: an undated page dates nothing, so
// the stream would be placed from a page that says "more" and does not move.
#[tokio::test(start_paused = true)]
async fn an_open_on_an_undated_snapshot_is_refused_without_max_age() {
    let f = fixture();
    let cursor = head(&f).await;
    f.put("later").await;
    let params = json!({ "name": NAME, "cursor": cursor, "heartbeatMs": 5000 });
    let refusal = open_on_an_undated_snapshot(&f, params);
    assert!(
        refusal
            .as_ref()
            .is_some_and(super::types::RpcError::is_clock_unreadable),
        "retryable, got {refusal:?}"
    );
}

// A reader opened at the head, with no cursor, is refused on an undated
// snapshot too: one rule for every open, and the next attempt reads the clock
// again.
#[tokio::test(start_paused = true)]
async fn a_head_open_on_an_undated_snapshot_is_refused() {
    let f = fixture();
    let params = json!({ "name": NAME, "heartbeatMs": 5000 });
    let refusal = open_on_an_undated_snapshot(&f, params);
    assert!(
        refusal
            .as_ref()
            .is_some_and(super::types::RpcError::is_clock_unreadable),
        "retryable, got {refusal:?}"
    );
}

// A clock that cannot be read at the restart's snapshot refuses the open as
// retryable, as poll does; the scan never starts on an undated snapshot (it
// would answer "more" without moving, for ever).
#[tokio::test(start_paused = true)]
async fn max_age_restart_on_an_undated_snapshot_is_refused() {
    let f = fixture();
    let cursor = head(&f).await;
    f.put("later").await;
    let params = json!({ "name": NAME, "cursor": cursor, "maxAgeMs": 300_000 });
    let refusal = open_on_an_undated_snapshot(&f, params);
    assert!(
        refusal
            .as_ref()
            .is_some_and(super::types::RpcError::is_clock_unreadable),
        "retryable, got {refusal:?}"
    );
}

// 3.28: a backlog this reader could not see anyway is not a gap.
#[tokio::test(start_paused = true)]
async fn max_age_with_hidden_only_backlog_is_not_truncated() {
    let f = fixture();
    let mine = json!({ "arguments": {"only": "mine"} });
    let stale = open(&f, mine.clone()).await.first["params"]["cursor"].clone();
    for _ in 0..3 {
        f.put("theirs").await;
    }
    let mut params = mine;
    params["cursor"] = stale;
    params["maxAgeMs"] = json!(300_000);
    let reader = open(&f, params).await;
    assert_eq!(reader.first["params"]["truncated"], false);
}

// A full page the judge withholds, then one occurrence the reader is owed:
// the restart skipped something it was owed, past the first page, so it says
// so.
#[tokio::test(start_paused = true)]
async fn max_age_with_an_owed_occurrence_after_a_full_withheld_page_is_truncated() {
    let f = fixture();
    let stale = open(&f, json!({})).await.first["params"]["cursor"].clone();
    f.gate.block("hidden");
    for _ in 0..64 {
        f.put("hidden").await;
    }
    let hidden_only = open(&f, json!({ "cursor": stale.clone(), "maxAgeMs": 300_000 })).await;
    assert_eq!(
        hidden_only.first["params"]["truncated"], false,
        "a full page of hidden occurrences is no gap, and the ring evicted nothing"
    );
    drop(hidden_only);
    f.put("owed").await;
    let reader = open(&f, json!({ "cursor": stale, "maxAgeMs": 300_000 })).await;
    assert_eq!(reader.first["params"]["truncated"], true);
}
