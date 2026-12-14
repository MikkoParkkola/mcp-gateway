// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! The secret step's planning half: every check that needs no store, and the list of literals a write would move to
//! it. Nothing here opens a store; `ConfigPlan::apply` does, and only then.

use crate::config::Config;
use crate::discovery::DiscoveredServer;
use crate::secret_store::PlannedBackend;

use super::SecretPlan;

/// Plan the store step for the backends `names` in `config`: refuse what the store step refuses before it opens a
/// store (a name given twice, a missing backend, a literal the shared rule refuses, a `--keep-as-text` field no named
/// backend has), then list the literals the shared rule stores (never a field listed in `keep_as_text`). The literals
/// stay in `config` until `apply` swaps each for its reference.
pub(crate) fn plan_backend_literals(
    config: &Config,
    names: &[&str],
    keep_as_text: &[String],
) -> Result<SecretPlan, String> {
    let planned = super::backend_candidates(config, names, keep_as_text)?
        .into_iter()
        .map(|candidate| PlannedBackend {
            name: candidate.name,
            outcome: None,
            literals: candidate.literals,
        })
        .collect();
    Ok(SecretPlan::of(planned, Vec::new()))
}

/// Plan an adoption: classify `servers`, put the adoptable ones into `config` with their literals still in place, and
/// carry each server's outcome in the plan. A value too large for the store is known only to the store, so it skips
/// its server at `apply`, not here.
pub(crate) fn plan_adopt_literals(
    config: &mut Config,
    servers: &[DiscoveredServer],
) -> Result<SecretPlan, String> {
    let (outcomes, candidates) = super::classify(config, servers);
    // Nothing adopted fails the run only when a server was refused; a run whose only finds were left out by rule
    // writes nothing and succeeds.
    if candidates.is_empty() && super::any_refused(&outcomes) {
        return Err(super::nothing_adoptable(&outcomes));
    }
    let overlay = config.env_overlay();
    for candidate in &candidates {
        // A field bound for the store becomes a fresh reference at apply, so only the rest is checked here: a stored
        // value that merely looks like a reference (`file:...`) is bytes to store, never a reference to resolve.
        let mut rest = candidate.backend.clone();
        for (header, key, _) in &candidate.literals {
            if *header {
                rest.headers.remove(key);
            } else {
                rest.env.remove(key);
            }
        }
        rest.check_secret_references(&candidate.name, &overlay)
            .map_err(|refused| super::unresolved_references(&candidate.name, &refused))?;
    }
    let mut planned = Vec::with_capacity(candidates.len());
    for candidate in candidates {
        planned.push(PlannedBackend {
            name: candidate.name.clone(),
            outcome: Some(candidate.outcome),
            literals: candidate.literals,
        });
        config.backends.insert(candidate.name, candidate.backend);
    }
    Ok(SecretPlan::of(planned, outcomes))
}
