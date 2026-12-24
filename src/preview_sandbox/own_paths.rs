// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! The gateway's own paths every preview hides (ADR-027): one list, for the
//! Linux binds, the macOS profile and the macOS startup probe alike, so a
//! probe that passes proves the list a preview gets.

use std::path::PathBuf;

/// The gateway's data folder and, off macOS, its config folder, then `extra`
/// (the loaded config file's folder, which the route passes). As given: the
/// caller resolves them where its sandbox needs resolved paths.
pub(crate) fn gateway_own_paths(extra: &[PathBuf]) -> Vec<PathBuf> {
    [
        Some(crate::config_persistence::gateway_data_dir()),
        config_folder(),
    ]
    .into_iter()
    .flatten()
    .chain(extra.iter().cloned())
    .collect()
}

/// `<OS config dir>/mcp-gateway`.
#[cfg(not(target_os = "macos"))]
fn config_folder() -> Option<PathBuf> {
    crate::home_dir::config_dir().map(|c| c.join("mcp-gateway"))
}

/// None: macOS has no OS config lookup in the gateway, which uses the home
/// there (`home_dir.rs`), so there is no config folder to hide.
#[cfg(target_os = "macos")]
fn config_folder() -> Option<PathBuf> {
    None
}
