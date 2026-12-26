// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! The limit on failed logins, per caller address.
//!
//! Ten different wrong credentials from one address within a minute block it
//! until the minute ends: only credentials already accepted from there are
//! still checked. Different ones, so a client retrying one old key never
//! blocks the people it shares an address with. No credential is kept, only a
//! digest keyed per process; a collision skips the limit, never the check.

use std::collections::HashMap;
use std::hash::{BuildHasher, RandomState};
use std::net::{IpAddr, Ipv6Addr, SocketAddr};
use std::sync::{Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use axum::http::HeaderMap;
use axum::response::Response;
use tokio::time::Instant;
use tracing::warn;

use super::rate_limited_response;
use crate::security::caller_identity::CallerIdentityConfig;
use crate::security::security_metrics::{AuthFailureKind, auth_failure};

/// Different wrong credentials one address may present in a window.
const FAILURES: usize = 10;
/// Matches the `Retry-After` that [`rate_limited_response`] sends.
const WINDOW: Duration = Duration::from_secs(60);
const FAILED_ADDRESSES: usize = 4096;
const REMEMBERED_PER_ADDRESS: usize = 1024;
const REMEMBERED: usize = 8192;

/// Whom a login is counted against: an IPv4 address, or an IPv6 /64. Requests
/// without a known peer share one entry.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub(crate) struct LoginAddress(Option<IpAddr>);

impl LoginAddress {
    /// The connection's `peer`, or the address a trusted proxy forwarded for.
    pub(crate) fn of(
        peer: Option<SocketAddr>,
        headers: &HeaderMap,
        config: &CallerIdentityConfig,
    ) -> Self {
        let address = peer.map(|peer| {
            if config.trusts_peer(peer) {
                forwarded_for(headers, config).unwrap_or_else(|| peer.ip())
            } else {
                peer.ip()
            }
        });
        Self(address.map(|ip| match ip.to_canonical() {
            IpAddr::V6(ip) => IpAddr::V6(Ipv6Addr::from_bits(ip.to_bits() & (u128::MAX << 64))),
            v4 @ IpAddr::V4(_) => v4,
        }))
    }
}

/// The last `X-Forwarded-For` entry that is not itself a trusted proxy. What
/// stands left of it was written by the client, so it is never read.
fn forwarded_for(headers: &HeaderMap, config: &CallerIdentityConfig) -> Option<IpAddr> {
    for line in headers.get_all("x-forwarded-for").iter().rev() {
        for entry in line.as_bytes().rsplit(|byte| *byte == b',') {
            let entry = std::str::from_utf8(entry).ok()?.trim();
            // Some proxies write an IPv6 address in brackets, without a port.
            let bare = entry
                .strip_prefix('[')
                .and_then(|entry| entry.strip_suffix(']'))
                .unwrap_or(entry);
            let ip = bare
                .parse::<IpAddr>()
                .or_else(|_| entry.parse::<SocketAddr>().map(|address| address.ip()))
                .ok()?;
            if !config.trusts_peer(SocketAddr::new(ip, 0)) {
                return Some(ip);
            }
        }
    }
    None
}

/// Who accepted a credential. One accepted in one place is not remembered in
/// another.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub(crate) enum Place {
    Gateway,
    Agent,
    KeyServerAdmin,
}

/// What a check found out about a credential.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Verdict {
    Accepted(Place),
    Refused,
    /// Proven to have been real, and expired: not a guess.
    Expired,
    /// A later check decides, and reports.
    Open,
}

/// The limit's two tables, each with its own lock.
pub(crate) struct FailureLimit {
    key: RandomState,
    failed: Mutex<Failed>,
    remembered: Mutex<Remembered>,
}

impl Default for FailureLimit {
    fn default() -> Self {
        Self {
            key: RandomState::new(),
            failed: Mutex::default(),
            remembered: Mutex::default(),
        }
    }
}

impl std::fmt::Debug for FailureLimit {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FailureLimit").finish_non_exhaustive()
    }
}

fn lock<T>(table: &Mutex<T>) -> MutexGuard<'_, T> {
    table.lock().unwrap_or_else(PoisonError::into_inner)
}

impl super::ResolvedAuthConfig {
    /// The failed-login limit. It lives in the store every reload shares.
    pub(super) fn failures(&self) -> &FailureLimit {
        &self.runtime.failures
    }
}

impl FailureLimit {
    /// Runs `check` on `secret`, or `None` when `address` is blocked and none
    /// of `places` remembers the secret. The question, the check and the count
    /// are one step for a secret not remembered; `check` cannot await.
    pub(crate) fn judge<T>(
        &self,
        address: LoginAddress,
        places: &[Place],
        secret: &str,
        check: impl FnOnce() -> (T, Verdict),
    ) -> Option<T> {
        let digest = self.key.hash_one(secret);
        let now = Instant::now();
        if lock(&self.remembered).touch(address, places, digest, now) {
            let (found, verdict) = check();
            if matches!(verdict, Verdict::Refused | Verdict::Expired) {
                self.settle(address, places, digest, verdict);
            }
            return Some(found);
        }
        let mut failed = lock(&self.failed);
        if failed.blocked(address, now) {
            return None;
        }
        let (found, verdict) = check();
        let noted = (verdict == Verdict::Refused).then(|| failed.note(address, digest, now));
        drop(failed);
        if let Some(noted) = noted {
            noted.log(address);
        } else {
            self.settle(address, places, digest, verdict);
        }
        Some(found)
    }

    /// What a check that ran outside [`Self::judge`] found out.
    pub(crate) fn report(
        &self,
        address: LoginAddress,
        places: &[Place],
        secret: &str,
        verdict: Verdict,
    ) {
        self.settle(address, places, self.key.hash_one(secret), verdict);
    }

    fn settle(&self, address: LoginAddress, places: &[Place], digest: u64, verdict: Verdict) {
        match verdict {
            Verdict::Accepted(place) => {
                lock(&self.remembered).insert(address, (place, digest), Instant::now());
            }
            Verdict::Refused => {
                lock(&self.remembered).forget(address, places, digest);
                let noted = lock(&self.failed).note(address, digest, Instant::now());
                noted.log(address);
            }
            Verdict::Expired => lock(&self.remembered).forget(address, places, digest),
            Verdict::Open => {}
        }
    }
}

/// The answer to a login from a blocked address, counted as its own kind.
pub(crate) fn limited_response() -> Response {
    auth_failure(AuthFailureKind::TooManyFailures);
    rate_limited_response("Too many failed sign-ins from this address. Try again in a minute.")
}

/// What noting a failure did that an operator should read once.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct Noted {
    blocked: bool,
    evicted_live: bool,
}

impl Noted {
    fn log(self, address: LoginAddress) {
        if self.blocked {
            warn!(address = ?address.0, "Too many failed logins from this address: blocked until the minute ends");
        }
        if self.evicted_live {
            warn!(
                "Failed logins from more addresses than the gateway tracks: the oldest counts were dropped"
            );
        }
    }
}

struct Failures {
    since: Instant,
    digests: Vec<u64>,
}

impl Failures {
    fn live(&self, now: Instant) -> bool {
        now.duration_since(self.since) < WINDOW
    }

    fn full(&self) -> bool {
        self.digests.len() >= FAILURES
    }
}

#[derive(Default)]
struct Failed {
    addresses: HashMap<LoginAddress, Failures>,
    /// When dropping a live count was last logged.
    warned: Option<Instant>,
}

impl Failed {
    fn blocked(&self, address: LoginAddress, now: Instant) -> bool {
        self.addresses
            .get(&address)
            .is_some_and(|failures| failures.full() && failures.live(now))
    }

    fn note(&mut self, address: LoginAddress, digest: u64, now: Instant) -> Noted {
        let mut noted = Noted::default();
        if !self.addresses.contains_key(&address) {
            noted.evicted_live = self.make_room(now);
        }
        let failures = self.addresses.entry(address).or_insert(Failures {
            since: now,
            digests: Vec::new(),
        });
        if !failures.live(now) {
            failures.since = now;
            failures.digests.clear();
        }
        if !failures.full() && !failures.digests.contains(&digest) {
            failures.digests.push(digest);
            noted.blocked = failures.full();
        }
        noted
    }

    /// Frees a place in a full table: ended windows, else the oldest address
    /// not blocked, else the oldest blocked one. Whether to log a live one.
    fn make_room(&mut self, now: Instant) -> bool {
        if self.addresses.len() < FAILED_ADDRESSES {
            return false;
        }
        self.addresses.retain(|_, failures| failures.live(now));
        if self.addresses.len() < FAILED_ADDRESSES {
            return false;
        }
        let oldest = self
            .addresses
            .iter()
            .min_by_key(|(_, failures)| (failures.full(), failures.since))
            .map(|(address, _)| *address);
        if let Some(oldest) = oldest {
            self.addresses.remove(&oldest);
        }
        let quiet = self
            .warned
            .is_some_and(|warned| now.duration_since(warned) < WINDOW);
        if !quiet {
            self.warned = Some(now);
        }
        !quiet
    }
}

type Known = (Place, u64);

/// Accepted credentials and their last use. No address is kept without one.
#[derive(Default)]
struct Remembered {
    addresses: HashMap<LoginAddress, HashMap<Known, Instant>>,
    total: usize,
}

impl Remembered {
    /// Whether one of `places` remembers `digest`, renewing its last use.
    fn touch(
        &mut self,
        address: LoginAddress,
        places: &[Place],
        digest: u64,
        now: Instant,
    ) -> bool {
        let Some(known) = self.addresses.get_mut(&address) else {
            return false;
        };
        let mut found = false;
        for place in places {
            if let Some(used) = known.get_mut(&(*place, digest)) {
                *used = now;
                found = true;
            }
        }
        found
    }

    fn insert(&mut self, address: LoginAddress, entry: Known, now: Instant) {
        let own = self.addresses.get(&address);
        if !own.is_some_and(|known| known.contains_key(&entry)) {
            if own.is_some_and(|known| known.len() >= REMEMBERED_PER_ADDRESS) {
                self.drop_oldest(Some(address));
            } else if self.total >= REMEMBERED {
                self.drop_oldest(None);
            }
            self.total += 1;
        }
        self.addresses
            .entry(address)
            .or_default()
            .insert(entry, now);
    }

    fn forget(&mut self, address: LoginAddress, places: &[Place], digest: u64) {
        for place in places {
            self.remove(address, (*place, digest));
        }
    }

    /// Drops the longest unused entry, of one address or of all.
    fn drop_oldest(&mut self, only: Option<LoginAddress>) {
        let oldest = self
            .addresses
            .iter()
            .filter(|(address, _)| only.is_none_or(|only| only == **address))
            .flat_map(|(address, known)| {
                known
                    .iter()
                    .map(move |(entry, used)| (used, *address, *entry))
            })
            .min_by_key(|(used, ..)| **used)
            .map(|(_, address, entry)| (address, entry));
        if let Some((address, entry)) = oldest {
            self.remove(address, entry);
        }
    }

    fn remove(&mut self, address: LoginAddress, entry: Known) {
        let Some(known) = self.addresses.get_mut(&address) else {
            return;
        };
        if known.remove(&entry).is_some() {
            self.total -= 1;
        }
        if known.is_empty() {
            self.addresses.remove(&address);
        }
    }
}

#[cfg(tp4)]
#[cfg(test)]
#[path = "auth_failure_limit_table_tests.rs"]
mod tests;
