// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! Custody that poisons itself can no longer say which generations are live,
//! so the pool fence closes managed-account admission and retires every
//! account slot rather than keep serving what custody cannot vouch for.

use std::sync::Arc;

use super::{DRIVE, alice, call, rig};
use crate::personal_accounts::{AccountKey, faults};

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn poisoned_custody_retires_account_sessions() {
    // GIVEN: alice is served over a live pooled session
    let rig = rig(&[DRIVE], None).await;
    let live = rig.binding();
    call(Arc::clone(&rig.backend), live.clone())
        .await
        .expect("served before the poison");
    assert!(rig.has_slot(&live));
    // WHEN: an unrelated write fails after its manifest rename
    let other = AccountKey {
        principal_subject: "carol".into(),
        ..alice()
    };
    {
        let armed = faults::arm(faults::Boundary::ParentSync);
        let poisoned = rig.store().fence_authorization(&other);
        assert!(armed.fired() && poisoned.is_err());
    }
    // THEN: alice's session is retired and no account request is admitted
    assert!(!rig.has_slot(&live));
    assert!(call(Arc::clone(&rig.backend), live).await.is_err());
}
