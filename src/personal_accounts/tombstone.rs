// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! The bound on fences of keys that hold no grant. Each such fence keeps a
//! generation counter the entry cap does not count, so without a bound they
//! could fill the manifest and starve the writes that fence real grants.

use crate::personal_accounts::{AccountError, Authority, StoreConfig};

/// Headroom no new tombstone may consume. Writes about grants already in the
/// manifest (a disconnect's subject fence, a generation bump) spend it.
///
/// ponytail: fixed at 4 KiB, which holds a few dozen subject fences before a
/// restart; make it scale with the entry count if deployments outgrow that.
pub(super) const GROWTH_RESERVE: usize = 4096;

/// `Ok(true)` when the fence would add a key the manifest lacks. Past
/// `max_entries` such keys it refuses with the cap the entries answer to.
pub(super) fn adds_tombstone(
    config: &StoreConfig,
    authority: Option<&Authority>,
    digest: &str,
) -> Result<bool, AccountError> {
    let authority = authority.ok_or(AccountError::StorageUnavailable)?;
    let known = |key: &str| authority.entries.contains_key(key);
    if known(digest) || authority.authorization_generations.contains_key(digest) {
        return Ok(false);
    }
    let orphans = authority
        .authorization_generations
        .keys()
        .filter(|key| !known(key))
        .count();
    if orphans >= config.max_entries {
        return Err(AccountError::CapacityExhausted);
    }
    Ok(true)
}
