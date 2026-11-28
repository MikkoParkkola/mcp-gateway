// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! Playbook configuration for multi-step tool chains.

use serde::{Deserialize, Serialize};

// ── Playbooks ──────────────────────────────────────────────────────────────────

/// Playbook configuration for multi-step tool chains.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct PlaybooksConfig {
    /// Enable the playbook engine, `Some` exactly when the file or the
    /// environment spells it; `None` lets the section's presence decide
    /// ([`Self::is_enabled`]).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub enabled: Option<bool>,
    /// Whether the playbooks section is present (the loader sets it from its
    /// presence table); never read from or written to a file.
    #[serde(skip)]
    pub(crate) present: bool,
    /// Directories to load playbook definitions from.
    pub directories: Vec<String>,
}

impl Default for PlaybooksConfig {
    fn default() -> Self {
        Self {
            enabled: None,
            present: false,
            directories: vec!["playbooks".to_string()],
        }
    }
}

impl PlaybooksConfig {
    /// Whether the engine runs: an explicit switch wins, else the section's
    /// presence decides (surface-4.0 AUTO).
    #[must_use]
    pub(crate) fn is_enabled(&self) -> bool {
        self.enabled.unwrap_or(self.present)
    }
}
