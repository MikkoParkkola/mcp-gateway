// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! What `tools_for_check` and discovery read from a tools slot, beside it so
//! `tools_slot` stays private (MIK-8014 PERF.12). For a check, a fresh slot is
//! answered here, before any fill machinery: no fetch runs, so it needs no
//! pool lease, abandon hook, boxed fill or deadline. A stale or empty slot
//! takes the fill path, whose lease keeps the transport open for the fetch
//! (MIK-7334.CATALOGUE.1 R3).

use std::sync::Arc;
use std::sync::atomic::Ordering;

use super::{Backend, Completeness, FillBound};
use crate::Result;
use crate::protocol::Tool;
use crate::transport::LentCredential;

impl Backend {
    /// The list a fresh `binding` slot holds and its completeness, read under
    /// one cache guard: read apart, a list stored between them could pair one
    /// list with another's truncation flag. `None` when the slot is stale or
    /// holds nothing.
    pub(super) fn fresh_tools_for_check(
        &self,
        binding: Option<&str>,
    ) -> Option<(Arc<Vec<Tool>>, Completeness)> {
        let slot = self.tools_slot(binding);
        slot.tools_cache
            .with_cached_populated_fresh(self.cache_ttl, |held, _populated, fresh| {
                held.filter(|_| fresh).map(|held| {
                    let truncated = slot.tools_truncated.load(Ordering::SeqCst);
                    (Arc::clone(held), Completeness::held(truncated))
                })
            })
    }

    /// `tools`' completeness: `Complete` or `Truncated` only while `binding`'s
    /// slot still holds that very list (`Arc::ptr_eq`, read under its guard),
    /// so a voided store is `Unknown`.
    pub(super) fn held_completeness(
        &self,
        binding: Option<&str>,
        tools: &Arc<Vec<Tool>>,
    ) -> Completeness {
        let slot = self.tools_slot(binding);
        slot.tools_cache.with_cached(|current| match current {
            Some(held) if Arc::ptr_eq(held, tools) => {
                Completeness::held(slot.tools_truncated.load(Ordering::SeqCst))
            }
            _ => Completeness::Unknown,
        })
    }

    /// What discovery may show of `binding`'s slot without a fetch, and the
    /// completeness of that very list: one cache guard, as above. A slot that
    /// holds no list reads as empty and `Unknown`; one whose tools are all
    /// withheld reads as empty with the completeness of what it holds.
    pub(crate) fn tools_snapshot_for_discovery(
        &self,
        binding: Option<&str>,
    ) -> (Arc<Vec<Tool>>, Completeness) {
        let (tools, completeness) = self
            .held_tools_for(binding)
            .unwrap_or_else(|| (Arc::new(Vec::new()), Completeness::Unknown));
        (self.without_blocked(tools), completeness)
    }

    /// [`Backend::get_tools_for_binding_lent`] with the completeness of the
    /// list it returns.
    pub(crate) async fn fetch_tools_for_discovery(
        &self,
        binding: Option<&str>,
        headers: LentCredential,
    ) -> Result<(Arc<Vec<Tool>>, Completeness)> {
        let tools = self
            .tools_fill(binding, headers, FillBound::DrainBudget, false)
            .await?;
        let completeness = self.held_completeness(binding, &tools);
        Ok((self.without_blocked(tools), completeness))
    }
}
