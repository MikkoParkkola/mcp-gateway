// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! Whether a cache answered any part of this delivery, for the marker the
//! delivered result carries (`_meta["io.mcp-gateway/cache"]`).
//!
//! The fact is per delivered message: a composite whose steps were partly
//! served from a cache is marked, because its reader needs to know some of it
//! may be old. Whether a fresh answer is stored, and what its receipt says,
//! stay per execution and are not read from here.

use crate::cache::HitMarker;

use super::{FACTS, with};

/// A cache answered part of this delivery with `marker`.
pub(crate) fn note(marker: HitMarker) {
    with(|facts| merge(&mut facts.cache_hit, Some(marker)));
}

/// What [`note`] noted for the open delivery, if anything.
pub(crate) fn noted() -> Option<HitMarker> {
    FACTS
        .try_with(|cell| cell.borrow().cache_hit.clone())
        .ok()
        .flatten()
}

/// Fold `other` into `held`: the oldest entry's store time, and a storing
/// call only when every hit names the same one, so a mixed answer names none.
pub(super) fn merge(held: &mut Option<HitMarker>, other: Option<HitMarker>) {
    let Some(other) = other else {
        return;
    };
    *held = Some(match held.take() {
        None => other,
        Some(mine) => HitMarker {
            stored_at: mine.stored_at.min(other.stored_at),
            stored_by: (mine.stored_by == other.stored_by)
                .then_some(mine.stored_by)
                .flatten(),
        },
    });
}
