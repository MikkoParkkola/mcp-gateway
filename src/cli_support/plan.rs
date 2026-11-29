// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! The secret step's planning half: every check that needs no store, and the list of literals a write would move to
//! it. Nothing here opens a store; `ConfigPlan::apply` does, and only then.
//!
//! RED-STAGE STUBS: `plan_backend_literals` lists every env value of the named backends with no rule and no check;
//! `plan_adopt_literals` returns an empty plan. The green moves today's front halves of `store_backend_with` and
//! `adopt_with` here.

use crate::config::Config;
use crate::discovery::DiscoveredServer;

use super::SecretPlan;

/// Plan the store step for the backends `names` in `config`: refuse what today's step refuses before it opens a store,
/// then list the literals the shared rule stores (never a field listed in `keep_as_text`).
#[allow(
    dead_code,
    reason = "red-stage stub; the green's add and setup call it"
)]
pub(crate) fn plan_backend_literals(
    config: &Config,
    names: &[&str],
    _keep_as_text: &[String],
) -> Result<SecretPlan, String> {
    let mut literals = Vec::new();
    for name in names {
        if let Some(backend) = config.backends.get(*name) {
            for (key, value) in &backend.env {
                literals.push((format!("backends.{name}.env.{key}"), value.clone()));
            }
        }
    }
    Ok(SecretPlan::of(literals))
}

/// Plan an adoption: classify `servers`, put the adoptable ones into `config` with their literals still in place, and
/// carry each server's outcome in the plan.
#[allow(dead_code, reason = "red-stage stub; the green's discover calls it")]
pub(crate) fn plan_adopt_literals(
    _config: &mut Config,
    _servers: &[DiscoveredServer],
) -> Result<SecretPlan, String> {
    Ok(SecretPlan::none())
}
