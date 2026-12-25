// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! Undo (ADR-033): taking an agent's writes back.
//!
//! Off by default. With `enabled: false` nothing is read before a write,
//! nothing is kept, and the undo route answers that it is off.

use std::collections::BTreeMap;
use std::time::Duration;

use gateway_undo::UndoBlock;
use serde::{Deserialize, Serialize};

use crate::config::humantime_serde;
use crate::{Error, Result};

/// The longest a write may be kept for undo.
const MAX_KEEP: Duration = Duration::from_secs(24 * 60 * 60);

/// Before which calls the caller must say that it knows they cannot be
/// undone.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UndoAcknowledge {
    /// Never: the mark is only reported with the result.
    Never,
    /// Before a call that is known to write and cannot be undone: its rule
    /// says so, or its definition declares a write and no way back.
    #[default]
    Irreversible,
    /// Before every call that is not known to be fully undoable, tools that
    /// declare nothing about themselves included.
    NotFullyUndoable,
}

/// Undoing agents' writes.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct UndoConfig {
    /// Whether writes are marked and can be undone.
    pub enabled: bool,
    /// Before which calls the caller must confirm that they are final.
    pub acknowledge: UndoAcknowledge,
    /// How long a write can be undone. What is kept is in memory only.
    #[serde(with = "humantime_serde")]
    pub keep_for: Duration,
    /// How many writes are kept.
    pub max_records: usize,
    /// How long after a lost answer the write may still land.
    #[serde(with = "humantime_serde")]
    pub settle: Duration,
    /// The longest one read before a write may hold that write up.
    #[serde(with = "humantime_serde")]
    pub read_within: Duration,
    /// Ways back for tools whose definition declares none, by
    /// `server:tool`. An entry here wins over the definition's own.
    pub rules: BTreeMap<String, UndoBlock>,
}

impl Default for UndoConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            acknowledge: UndoAcknowledge::default(),
            keep_for: Duration::from_secs(60 * 60),
            max_records: 1_000,
            settle: Duration::from_secs(10),
            read_within: Duration::from_secs(10),
            rules: BTreeMap::new(),
        }
    }
}

impl UndoConfig {
    /// Whether nothing is configured: such a section is not written out.
    pub(crate) fn is_default(&self) -> bool {
        *self == Self::default()
    }

    /// Check the bounds and every rule.
    ///
    /// # Errors
    /// The first value that cannot be used.
    pub fn validate(&self) -> Result<()> {
        let fail = |msg: String| Err(Error::ConfigValidation(format!("undo.{msg}")));
        if self.keep_for.is_zero() || self.keep_for > MAX_KEEP {
            return fail("keep_for must be above zero and at most 24h".into());
        }
        if self.max_records == 0 || self.max_records > 100_000 {
            return fail("max_records must be 1 to 100000".into());
        }
        if self.settle > Duration::from_secs(120) {
            return fail("settle must be at most 2m".into());
        }
        if self.read_within.is_zero() || self.read_within > Duration::from_secs(60) {
            return fail("read_within must be above zero and at most 60s".into());
        }
        for (target, block) in &self.rules {
            if target
                .split_once(':')
                .is_none_or(|(s, t)| s.is_empty() || t.is_empty())
            {
                return fail(format!("rules: `{target}` must be `server:tool`"));
            }
            if let Some(problem) = block.problems().first() {
                return fail(format!("rules.{target}: {problem}"));
            }
        }
        Ok(())
    }
}
