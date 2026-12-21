// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! Playbook configuration for multi-step tool chains.

use serde::{Deserialize, Serialize};

// ── Playbooks ──────────────────────────────────────────────────────────────────

/// Playbook configuration for multi-step tool chains.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct PlaybooksConfig {
    /// Enable the playbook engine: `Some` as spelled, `Some(false)` when nothing
    /// configures it, `None` (on) when the loader found the section and no
    /// spelled switch (`config::presence::decide`).
    #[serde(
        default = "crate::config::presence::switched_off",
        deserialize_with = "crate::config::presence::null_is_off",
        skip_serializing_if = "Option::is_none"
    )]
    pub enabled: Option<bool>,
    /// Directories to load playbook definitions from.
    pub directories: Vec<String>,
}

impl Default for PlaybooksConfig {
    fn default() -> Self {
        Self {
            enabled: crate::config::presence::switched_off(),
            directories: vec!["playbooks".to_string()],
        }
    }
}

impl PlaybooksConfig {
    /// Whether the engine runs: an explicit switch wins, else the section's
    /// presence decides, settled by the loader: an unset switch is on (surface-4.0 AUTO).
    #[must_use]
    pub(crate) fn is_enabled(&self) -> bool {
        self.enabled.unwrap_or(true)
    }
}
