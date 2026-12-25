// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! Cache configuration for response caching.

use std::time::Duration;

use serde::{Deserialize, Serialize};

// ── Constants ──────────────────────────────────────────────────────────────────

const DEFAULT_TTL_SECS: u64 = 60;
const DEFAULT_MAX_ENTRIES: usize = 10_000;

// ── Cache ──────────────────────────────────────────────────────────────────────

/// Cache configuration for response caching. The cache is always on and
/// stores only results of tools their annotations mark read-only (MIK-8783).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct CacheConfig {
    /// Default TTL for cached responses.
    #[serde(with = "crate::config::humantime_serde")]
    pub default_ttl: Duration,
    /// Maximum number of entries before eviction (`0`: no limit on the count).
    /// Whatever it says, this cache holds at most 64 MiB. The capabilities'
    /// own cache has the same limit, so both together hold at most 128 MiB.
    pub max_entries: usize,
}

impl Default for CacheConfig {
    fn default() -> Self {
        Self {
            default_ttl: Duration::from_secs(DEFAULT_TTL_SECS),
            max_entries: DEFAULT_MAX_ENTRIES,
        }
    }
}
