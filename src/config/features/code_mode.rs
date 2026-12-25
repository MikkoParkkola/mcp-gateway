// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! Code Mode configuration — the search+execute pattern for minimal context usage.

use std::path::PathBuf;
use std::time::Duration;

use serde::{Deserialize, Serialize};

// ── Code Mode ──────────────────────────────────────────────────────────────────

/// Code Mode configuration — the search+execute pattern for minimal context usage.
///
/// When enabled, `tools/list` returns only two meta-tools (`gateway_search` and
/// `gateway_execute`) instead of the full meta-tool set.
///
/// # Example
///
/// ```yaml
/// code_mode:
///   enabled: true
///   programs: true
///   kits_dir: ./kits
/// ```
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct CodeModeConfig {
    /// Enable Code Mode.
    pub enabled: bool,
    /// Let `gateway_execute` take a `program`: a small model-written script
    /// that calls many tools in one request (ADR-031). Each of its calls is
    /// checked as a call of its own. Off by default.
    pub programs: bool,
    /// Tool calls one program may make.
    pub program_max_calls: usize,
    /// Wall time one program may take, its tool calls included.
    #[serde(with = "crate::config::humantime_serde")]
    pub program_timeout: Duration,
    /// Directory of kits: tested programs for repeated jobs, one YAML file
    /// each. Used only with `programs` on, and read at startup.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub kits_dir: Option<PathBuf>,
}

impl Default for CodeModeConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            programs: false,
            program_max_calls: 100,
            program_timeout: Duration::from_mins(1),
            kits_dir: None,
        }
    }
}
