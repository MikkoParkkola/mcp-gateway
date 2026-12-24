// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! Who an inner cache entry belongs to. A hit names the call that stored it
//! only when the entry belongs to one caller; an entry callers share (no
//! identity, or the one child of a single-user gateway) names none.

use std::sync::atomic::Ordering;
use std::time::Duration;

use serde_json::json;

use super::tests::{caller, capability};
use crate::cache::{EntryOwner, HitMarker};
use crate::capability::executor::CapabilityExecutor;
use crate::capability::{CapabilityDefinition, CapabilityExecutionContext, parse_capability};
use crate::gateway::gateway_writes::WriteRecord;

/// The call that stores in each row.
const STORING: &str = "gw-storing-call";

/// Who `context`'s call of `cap` keys its entry for, and what a hit of the
/// entry that call stores says about itself.
fn owner_and_hit(
    executor: &CapabilityExecutor,
    cap: &CapabilityDefinition,
    context: &CapabilityExecutionContext,
) -> (EntryOwner, HitMarker) {
    let (key, owner) = executor
        .build_cache_key(cap, &json!({}), context)
        .expect("the call has a key");
    let stored = crate::gateway::trace::TRACE_ID.sync_scope(STORING.to_owned(), || {
        executor.cache.set_payload(
            &key,
            json!({"ok": true}),
            (None, WriteRecord::default(), owner),
            Duration::from_secs(60),
        )
    });
    assert!(stored, "premise: the entry is stored");
    let hit = executor.cache.get_read(&key).expect("the entry is served");
    (owner, hit.marker)
}

fn rest() -> CapabilityDefinition {
    parse_capability(
        "name: lookup\ndescription: d\nproviders:\n  primary:\n    service: rest\n    \
         config:\n      base_url: http://127.0.0.1:9\n      path: /probe\n      method: GET\n",
    )
    .expect("fixture capability")
}

/// k0: a caller with no identity keys under `0:`, which every such caller
/// shares, so its hit names no storing call. Mutant: every entry treated as
/// one caller's.
#[test]
fn k0_no_identity_shares_the_entry() {
    let context = CapabilityExecutionContext::default();
    let (owner, hit) = owner_and_hit(&CapabilityExecutor::new(), &rest(), &context);
    assert_eq!(owner, EntryOwner::Shared);
    assert_eq!(hit.stored_by, None, "a shared entry named its storing call");
}

/// k1: an identified caller owns its entry, and its hit names the call that
/// stored it. Mutant: every entry shared.
#[test]
fn k1_an_identified_caller_owns_the_entry() {
    let (owner, hit) = owner_and_hit(&CapabilityExecutor::new(), &rest(), &caller("alice"));
    assert_eq!(owner, EntryOwner::OneCaller);
    assert_eq!(hit.stored_by.as_deref(), Some(STORING));
}

/// k2: on a single-user gateway every unnamed caller gets the one child, so
/// its entries are shared and a hit names no storing call. Mutant: the child
/// key read as one caller's.
#[test]
fn k2_a_single_user_child_is_shared() {
    let context = CapabilityExecutionContext::default();
    let (owner, hit) = owner_and_hit(&CapabilityExecutor::new(), &capability(), &context);
    assert_eq!(owner, EntryOwner::Shared);
    assert_eq!(
        hit.stored_by, None,
        "a shared child entry named its storing call"
    );
}

/// k2n: on a single-user gateway a named caller still gets a child of its
/// own, so its entry is one caller's. "Shared" is the unnamed fallback, not
/// the single-user mode. Mutant: shared decided by the mode or by a name.
#[test]
fn k2n_a_named_caller_on_a_single_user_gateway_owns_the_entry() {
    let (owner, hit) = owner_and_hit(&CapabilityExecutor::new(), &capability(), &caller("alice"));
    assert_eq!(owner, EntryOwner::OneCaller);
    assert_eq!(hit.stored_by.as_deref(), Some(STORING));
}

/// k2o: a caller whose child name is exactly the shared child's keys into the
/// shared child's entries, so its entry counts as shared and names no
/// storing call. Mutant: shared decided by the variant, not by the key.
#[test]
fn k2o_a_caller_named_like_the_shared_child_is_shared() {
    assert_eq!(super::Child::Shared.name(), "operator", "premise");
    let named = super::Child::Named("operator".to_owned());
    assert_eq!(named.owner(), EntryOwner::Shared);
    assert_eq!(
        super::Child::Named("alice".to_owned()).owner(),
        EntryOwner::OneCaller
    );
}

/// k2m: on a multi-user gateway a child is one caller's. Mutant: every child
/// key read as shared.
#[test]
fn k2m_a_multi_user_child_is_one_callers() {
    let executor = CapabilityExecutor::new();
    executor.multi_user.store(true, Ordering::Release);
    let (owner, hit) = owner_and_hit(&executor, &capability(), &caller("alice"));
    assert_eq!(owner, EntryOwner::OneCaller);
    assert_eq!(hit.stored_by.as_deref(), Some(STORING));
}
