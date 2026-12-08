// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! The pool-side fence for personal-account grants: once custody advances a
//! grant's authorization generation, no pool slot keyed on an older one may be
//! checked out, registered, resent on, or kept open.
//!
//! ONE LOCK. Checkout, registration and retirement all decide under `state`,
//! so "is this generation still live?" and "retire everything below N" are
//! ordered against each other. Lock order is custody authority, then this
//! fence, then a pool shard, then a slot's transport; none is held across an
//! await. Closing the retired transports is async, so it happens after the
//! lock is released, on the runtime the caller is running on, and each close
//! is registered with its backend so shutdown waits for it.

use std::collections::HashMap;
use std::sync::{Arc, Weak};
use std::time::Duration;

use dashmap::DashMap;

use super::pool::{PoolKey, PooledEntry};
use super::{Backend, CleanupState};
use crate::transport::Transport;

#[cfg(test)]
#[path = "retirements_tests.rs"]
mod retirements_tests;

/// A backend's pool map, shared so the fence can reach it.
pub(crate) type PoolMap = DashMap<PoolKey, Arc<PooledEntry>>;

/// Transports taken out of a pool, on their way to a bounded close.
pub(super) type Closing = Vec<Arc<dyn Transport>>;

/// One attached backend: its pool, where its shutdown collects pending
/// closes, and the name and budget its own close stage uses.
pub(crate) struct PoolPeer {
    pub(crate) pool: Weak<PoolMap>,
    pub(crate) closes: Weak<parking_lot::Mutex<CleanupState>>,
    pub(crate) name: String,
    pub(crate) budget: Duration,
}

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
    peers: Vec<PoolPeer>,
    /// Set once custody poisons itself: it can vouch for no generation, so
    /// every account slot stays refused until a restart re-reads it.
    closed: bool,
}

impl State {
    /// Whether `key` is an account slot that may not be used. A binding that
    /// carries the account prefix but does not decode is refused too.
    fn retired(&self, key: &PoolKey) -> bool {
        let PoolKey::PerUser { binding } = key else {
            return false;
        };
        if !crate::personal_accounts::is_account_binding(binding) {
            return false;
        }
        let below_floor = |(digest, generation): (&str, u64)| {
            self.floors
                .get(digest)
                .is_some_and(|floor| generation < *floor)
        };
        self.closed || crate::personal_accounts::grant_of_binding(binding).is_none_or(below_floor)
    }
}

/// Transports one backend must close, and where to register that close.
type Swept = (
    Weak<parking_lot::Mutex<CleanupState>>,
    String,
    Duration,
    Vec<Arc<dyn Transport>>,
);

impl GrantRetirements {
    /// Let retirements reach a backend's pool. A dropped backend is pruned.
    pub(crate) fn attach(&self, peer: PoolPeer) {
        self.state.lock().peers.push(peer);
    }

    /// Run `act` under the fence if `key`'s generation is still live, so a
    /// checkout or a registration cannot interleave with a retirement.
    /// `None` means the generation was retired.
    pub(crate) fn admit<R>(&self, key: &PoolKey, act: impl FnOnce() -> R) -> Option<R> {
        let state = self.state.lock();
        (!state.retired(key)).then(act)
    }

    /// Whether `key` may still be used, for a resend that opens no slot.
    pub(crate) fn admits(&self, key: &PoolKey) -> bool {
        !self.state.lock().retired(key)
    }

    /// [`Self::admits`] for the per-user slot `binding` names, for a cached
    /// answer that never reaches a pool.
    pub(crate) fn admits_binding(&self, binding: &str) -> bool {
        self.admits(&PoolKey::PerUser {
            binding: binding.to_owned(),
        })
    }

    /// Retire every slot of `digest` below `generation` in every attached pool.
    ///
    /// Slots are removed even with requests in flight: a generation move means
    /// the grant behind them was replaced, fenced or disconnected, and nothing
    /// opened under it may keep serving. Their transports are closed after the
    /// fence is released.
    pub(crate) fn retire(&self, digest: &str, generation: u64) {
        self.sweep_after(|state| {
            let floor = state.floors.entry(digest.to_owned()).or_insert(0);
            *floor = (*floor).max(generation);
        });
    }

    /// Custody poisoned itself: refuse every account slot from now on and
    /// retire the open ones.
    pub(crate) fn close_admission(&self) {
        self.sweep_after(|state| state.closed = true);
    }

    /// Apply `change` under the fence, take what it retired, then close that
    /// once the fence is released.
    fn sweep_after(&self, change: impl FnOnce(&mut State)) {
        let swept: Vec<Swept> = {
            let mut state = self.state.lock();
            change(&mut state);
            state.peers.retain(|peer| peer.pool.strong_count() > 0);
            let state = &*state;
            state
                .peers
                .iter()
                .filter_map(|peer| {
                    let taken = take_retired(state, &*peer.pool.upgrade()?);
                    let closes = peer.closes.clone();
                    Some((closes, peer.name.clone(), peer.budget, taken))
                })
                .filter(|swept| !swept.3.is_empty())
                .collect()
        };
        swept.into_iter().for_each(close_detached);
    }
}

/// Remove `pool`'s retired slots and take their transports. Called under the
/// fence, so the shard and transport locks nest inside it.
fn take_retired(state: &State, pool: &PoolMap) -> Closing {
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
/// synchronous and may hold the authority lock. The close runs through the
/// backend's own bounded close stage, and its task joins the backend's
/// cleanups, so `Backend::stop` waits for it.
fn close_detached((closes, name, budget, transports): Swept) {
    let Ok(runtime) = tokio::runtime::Handle::try_current() else {
        tracing::warn!(
            count = transports.len(),
            "Retired pooled sessions dropped without a close: no async runtime"
        );
        return;
    };
    let task = runtime.spawn(async move {
        Backend::close_pooled_transports(&name, transports, budget).await;
    });
    if let Some(closes) = closes.upgrade() {
        let mut pending = closes.lock();
        pending.handles.retain(|handle| !handle.is_finished());
        pending.handles.push(task);
    }
}
