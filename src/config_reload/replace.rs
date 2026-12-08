// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! The replacement instance a reload builds for a modified backend.

use std::sync::Arc;
use std::time::Duration;

use crate::backend::Backend;
use crate::config::{BackendConfig, FailsafeConfig};

/// Build the reload replacement for `name`, attached to the account fence the
/// instance it replaces answered to.
///
/// A managed backend's per-user sessions are retired by custody's fence when
/// an account's authorization generation moves. Reload never re-runs the
/// account install, so a replacement built without the old fence would serve
/// unfenced. It is attached here, before it can be registered or serve.
pub(super) fn replacement(
    name: &str,
    cfg: &BackendConfig,
    old: Option<&Backend>,
    failsafe_config: &FailsafeConfig,
    cache_ttl: Duration,
    plan: Option<crate::runtime::RuntimePlan>,
) -> Arc<Backend> {
    let backend = Arc::new(Backend::new_with_runtime_plan(
        name,
        cfg.clone(),
        failsafe_config,
        cache_ttl,
        plan,
    ));
    if let Some(fence) = old.and_then(Backend::retirements) {
        backend.attach_retirements(&fence);
    }
    backend
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A reload replacement must answer to the same fence as the instance it
    /// replaces, or O4 reopens for that backend after any reload.
    #[test]
    fn replacement_inherits_the_account_fence() {
        // GIVEN: a backend attached to custody's fence
        let cfg = BackendConfig::default();
        let failsafe = FailsafeConfig::default();
        let old = Backend::new("mail", cfg.clone(), &failsafe, Duration::from_secs(60));
        let fence = Arc::new(crate::backend::GrantRetirements::default());
        old.attach_retirements(&fence);
        // WHEN: reload builds its replacement
        let new = replacement(
            "mail",
            &cfg,
            Some(&old),
            &failsafe,
            Duration::from_secs(60),
            None,
        );
        // THEN: the replacement answers to the very same fence
        let inherited = new.retirements().expect("the replacement must be fenced");
        assert!(
            Arc::ptr_eq(&inherited, &fence),
            "a different fence would never be retired"
        );
    }
}
