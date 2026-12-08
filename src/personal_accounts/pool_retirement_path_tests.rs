// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! What moves the session key and what does not: a refresh keeps the pooled
//! session, and every path that advances the authorization generation,
//! including a scope-mismatch fence, retires the old one.

use std::sync::Arc;

use super::{CALENDAR, DRIVE, Rig, alice, bounded, cache_binding, call, grant, key, rig};
use crate::personal_accounts::PersonalAccountStore;
use crate::personal_accounts::service::AccountServiceError;

impl Rig {
    async fn serve(&self, binding: &str) {
        call(Arc::clone(&self.backend), binding.to_owned())
            .await
            .expect("a live generation is served");
    }

    /// Refresh alice's grant through the real service and return the binding
    /// the refreshed lease publishes.
    async fn refreshed_binding(&self) -> String {
        let lease = self
            .service
            .refresh_if_expired(&alice())
            .await
            .expect("the refresh commits");
        assert_eq!(lease.token_revision, 2, "the refresh must have committed");
        cache_binding(&alice(), &lease).expect("binding")
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn refresh_keeps_the_pooled_session() {
    // GIVEN: alice is served once, opening one upstream session
    let rig = rig(&[DRIVE], None).await;
    let before = rig.binding();
    rig.serve(&before).await;
    let session = rig
        .backend
        .pooled_transport_for_test(&key(&before))
        .expect("slot");

    // WHEN: her token is refreshed and she is served again
    let after = rig.refreshed_binding().await;
    rig.serve(&after).await;

    // THEN: same cache and session key, same slot, same upstream session
    assert_eq!(
        after, before,
        "a routine refresh must keep the cache and session key"
    );
    let still = rig
        .backend
        .pooled_transport_for_test(&key(&after))
        .expect("slot");
    assert!(
        Arc::ptr_eq(&session, &still),
        "the refresh must reuse the pooled slot"
    );
    assert_eq!(
        rig.peer.count("initialize"),
        1,
        "one upstream session across a refresh"
    );
    assert_eq!(
        rig.peer.count("DELETE"),
        0,
        "the refresh must not close the session"
    );
    assert_eq!(rig.peer.count("tools/call"), 2);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn scope_mismatch_fence_retires_pooled_session() {
    // GIVEN: alice holds one scope and is served once
    let rig = rig(&[DRIVE], Some(&[CALENDAR, DRIVE])).await;
    let old = rig.binding();
    rig.serve(&old).await;

    // WHEN: a refresh reply carries a scope she never granted
    let refused = rig.service.refresh_if_expired(&alice()).await;

    // THEN: reconnect, and the fence retired her slot and closed its session
    assert_eq!(
        refused.expect_err("a foreign scope must fence"),
        AccountServiceError::ReconnectRequired
    );
    assert!(
        !rig.has_slot(&old),
        "the fenced generation's slot must be retired"
    );
    bounded("the retired session's close", rig.peer.session_closed()).await;
    assert!(call(Arc::clone(&rig.backend), old).await.is_err());
    assert_eq!(rig.peer.count("initialize"), 1, "no new session for it");
}

type Advance = fn(&PersonalAccountStore);

/// Every writer that advances the authorization generation.
const ADVANCES: [(&str, Advance); 3] = [
    ("reconnect commit", |store| {
        store
            .commit_grant(&alice(), &grant("synthetic-reconnected-access"))
            .expect("reconnect");
    }),
    ("fence", |store| {
        store.fence_authorization(&alice()).expect("fence");
    }),
    ("disconnect", |store| {
        store.begin_disconnect(&alice()).expect("disconnect");
    }),
];

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn generation_advance_retires_pooled_session() {
    for (path, advance) in ADVANCES {
        // GIVEN: alice is served, so her generation holds a live session
        let rig = rig(&[DRIVE], None).await;
        let old = rig.binding();
        rig.serve(&old).await;

        // WHEN: the path advances her authorization generation
        advance(rig.store());

        // THEN: the slot is gone, the upstream session is closed, and the old
        // binding opens nothing new
        assert!(
            !rig.has_slot(&old),
            "{path}: the old generation's slot must be retired"
        );
        bounded("the retired session's close", rig.peer.session_closed()).await;
        let again = call(Arc::clone(&rig.backend), old.clone()).await;
        assert!(
            again.is_err(),
            "{path}: the retired binding must be refused: {again:?}"
        );
        assert_eq!(
            rig.peer.count("initialize"),
            1,
            "{path}: no new session for it"
        );
    }
}
