// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

use std::sync::Arc;

use crate::config_reload::ReloadContext;

// File-backed reload contexts for test rows that write gateway.yaml and
// reload it, or that need a write route's reload over a router state.

/// A reload context over `state`'s live config, reading `path`.
pub(crate) fn reloader(
    state: &Arc<crate::gateway::test_helpers::AppState>,
    path: &std::path::Path,
) -> ReloadContext {
    ReloadContext::new(
        path.to_path_buf(),
        Arc::clone(&state.live_config),
        Arc::clone(&state.backends),
        crate::config::FailsafeConfig::default(),
        std::time::Duration::from_secs(60),
    )
    .expect("the registry pairs with the config")
}
