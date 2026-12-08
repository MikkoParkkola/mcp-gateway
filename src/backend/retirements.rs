// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! The pool-side fence for personal-account grants: once custody advances a
//! grant's authorization generation, no pool slot keyed on an older one may be
//! checked out, registered, or kept open.
//!
//! ONE LOCK. Checkout, registration and retirement all decide under `state`,
//! so "is this generation still live?" and "retire everything below N" are
//! ordered against each other. Lock order is custody authority, then this
//! fence, then a pool shard, then a slot's transport; none is held across an
//! await. Closing the retired transports is async, so it happens after the
//! lock is released, on the runtime the caller is running on.

use std::collections::HashMap;
use std::sync::{Arc, Weak};

use dashmap::DashMap;

use super::pool::{PoolKey, PooledEntry};
use crate::transport::Transport;

#[cfg(test)]
#[path = "retirements_tests.rs"]
mod retirements_tests;

/// A backend's pool map, shared so the fence can reach it.
pub(crate) type PoolMap = DashMap<PoolKey, Arc<PooledEntry>>;

/// Lowest live authorization generation per grant, and the pools to sweep.
///
/// Owned by the personal-account store, which retires under its authority
/// lock, and attached to every backend that serves a managed account.
#[derive(Default)]
pub(crate) struct GrantRetirements {
    state: parking_lot::Mutex<State>,
}

#[derive(Default)]
struct State {
    /// Account digest to the lowest generation still allowed a slot.
    ///
    /// ponytail: one entry per account key ever advanced in this process;
    /// bounded by the store's own entry cap, never pruned.
    floors: HashMap<String, u64>,
    pools: Vec<Weak<PoolMap>>,
}

impl State {
    fn retired(&self, key: &PoolKey) -> bool {
        let PoolKey::PerUser { binding } = key else {
            return false;
        };
        crate::personal_accounts::grant_of_binding(binding).is_some_and(|(digest, generation)| {
            self.floors
                .get(digest)
                .is_some_and(|floor| generation < *floor)
        })
    }
}

impl GrantRetirements {
    /// Let retirements reach `pool`. A dropped backend is skipped and pruned.
    pub(crate) fn attach(&self, pool: &Arc<PoolMap>) {
        self.state.lock().pools.push(Arc::downgrade(pool));
    }

    /// Run `act` under the fence if `key`'s generation is still live, so a
    /// checkout or a registration cannot interleave with a retirement.
    /// `None` means the generation was retired.
    pub(crate) fn admit<R>(&self, key: &PoolKey, act: impl FnOnce() -> R) -> Option<R> {
        let state = self.state.lock();
        (!state.retired(key)).then(act)
    }

    /// Retire every slot of `digest` below `generation` in every attached pool.
    ///
    /// Slots are removed even with requests in flight: a generation move means
    /// the grant behind them was replaced, fenced or disconnected, and nothing
    /// opened under it may keep serving. Their transports are closed after the
    /// fence is released.
    pub(crate) fn retire(&self, digest: &str, generation: u64) {
        let retired = {
            let mut state = self.state.lock();
            let floor = state.floors.entry(digest.to_owned()).or_insert(0);
            *floor = (*floor).max(generation);
            state.pools.retain(|pool| pool.strong_count() > 0);
            let pools: Vec<Arc<PoolMap>> = state.pools.iter().filter_map(Weak::upgrade).collect();
            pools
                .iter()
                .flat_map(|pool| take_retired(&state, pool))
                .collect::<Vec<_>>()
        };
        close_detached(retired);
    }
}

/// Remove `pool`'s retired slots and take their transports. Called under the
/// fence, so the shard and transport locks nest inside it.
fn take_retired(state: &State, pool: &PoolMap) -> Vec<Arc<dyn Transport>> {
    let keys: Vec<PoolKey> = pool
        .iter()
        .map(|slot| slot.key().clone())
        .filter(|key| state.retired(key))
        .collect();
    keys.iter()
        .filter_map(|key| pool.remove(key))
        .filter_map(|(_, entry)| entry.transport.write().take())
        .collect()
}

/// Close retired transports without blocking the custody caller, which is
/// synchronous and may hold the authority lock.
fn close_detached(transports: Vec<Arc<dyn Transport>>) {
    if transports.is_empty() {
        return;
    }
    let Ok(runtime) = tokio::runtime::Handle::try_current() else {
        tracing::warn!(
            count = transports.len(),
            "Retired pooled sessions dropped without a close: no async runtime"
        );
        return;
    };
    for transport in transports {
        runtime.spawn(async move {
            let _ = transport.close().await;
        });
    }
}
