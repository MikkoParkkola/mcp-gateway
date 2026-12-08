// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! A request holding an old-generation binding races a disconnect. Each test
//! parks the request at one point, retires the generation to completion, then
//! lets the request go: it must never be served and never open a session.

use std::sync::Arc;

use super::{DRIVE, alice, bounded, call, rig, until};

/// REGISTRATION. The request is inside its transport start (the peer holds its
/// `initialize`) when the disconnect retires the generation. The start then
/// finishes, but nothing may register or serve under the retired generation.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn retired_generation_cannot_open_session() {
    // GIVEN: a request whose start is parked at the peer
    let rig = rig(&[DRIVE], None).await;
    let old = rig.binding();
    let (entered, release) = rig.peer.park_next_initialize();
    let racing = tokio::spawn(call(Arc::clone(&rig.backend), old.clone()));
    bounded("the start reaching the peer", entered)
        .await
        .expect("peer gate");

    // WHEN: the disconnect commits, and only then the start completes
    rig.store().begin_disconnect(&alice()).expect("disconnect");
    release.send(()).expect("the peer is still parked");
    let outcome = bounded("the racing request", racing).await.expect("join");

    // THEN: refused, never served, and no second session is ever opened
    assert!(
        outcome.is_err(),
        "a request under a retired generation must not be served: {outcome:?}"
    );
    assert_eq!(
        rig.peer.count("tools/call"),
        0,
        "nothing may reach the upstream tool"
    );
    let again = super::call(Arc::clone(&rig.backend), old.clone()).await;
    assert!(
        again.is_err(),
        "the retired binding must stay refused: {again:?}"
    );
    assert_eq!(
        rig.peer.count("initialize"),
        1,
        "the retired generation must not open another upstream session"
    );
    assert!(
        !rig.has_slot(&old),
        "no slot may remain under the retired generation"
    );
}

/// CHECKOUT. The request has taken its first checkout of the slot (it exists)
/// and waits for a concurrency permit when the disconnect retires the
/// generation. Its claim and start come after, and must be refused.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn retired_generation_cannot_check_out_slot() {
    // GIVEN: a request parked between its checkout and its claim
    let rig = rig(&[DRIVE], None).await;
    let old = rig.binding();
    let permits = rig.backend.hold_all_permits_for_test().await;
    let racing = tokio::spawn(call(Arc::clone(&rig.backend), old.clone()));
    until("the racing request checking out its slot", || {
        rig.has_slot(&old)
    })
    .await;

    // WHEN: the disconnect commits while it waits, then it proceeds
    rig.store().begin_disconnect(&alice()).expect("disconnect");
    let swept = !rig.has_slot(&old);
    drop(permits);
    let outcome = bounded("the racing request", racing).await.expect("join");

    // THEN: the slot was swept, and the request neither started nor was served
    assert!(
        swept,
        "the retirement must sweep the slot the request checked out"
    );
    assert!(
        outcome.is_err(),
        "a request under a retired generation must not be served: {outcome:?}"
    );
    assert_eq!(
        rig.peer.count("initialize"),
        0,
        "no session may open after retirement"
    );
    assert_eq!(
        rig.peer.count("tools/call"),
        0,
        "nothing may reach the upstream tool"
    );
}
