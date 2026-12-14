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

// The restart's scan for an owed occurrence reads again after the place was
// found. When the ring evicts past the cursor in between, what was lost is
// told as a gap even though nothing the reader may see is left.
#[tokio::test(start_paused = true)]
async fn max_age_scan_that_loses_its_place_is_truncated() {
    let f = fixture();
    let mine = json!({ "arguments": {"only": "mine"} });
    let cursor = open(&f, mine.clone()).await.first["params"]["cursor"].clone();
    f.put("mine").await;
    let hub = std::sync::Arc::clone(&f.hub);
    f.hub.tap_before_snapshot(Box::new(move || {
        // Armed by the placing read, fired before the scan's read.
        let flooder = std::sync::Arc::clone(&hub);
        hub.tap_before_snapshot(Box::new(move || {
            let services = std::sync::Arc::clone(flooder.runtime.services.get().expect("services"));
            futures::executor::block_on(async {
                for i in 0..130 {
                    let other = super::stream_test_support::occurrence(&format!("x{i}"), json!({}));
                    flooder.fan_out(&services, &other).await;
                }
            });
        }));
    }));
    let mut params = mine;
    params["cursor"] = cursor;
    params["maxAgeMs"] = json!(300_000);
    let reader = open(&f, params).await;
    assert_eq!(
        reader.first["params"]["truncated"], true,
        "the scan lost its place"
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
