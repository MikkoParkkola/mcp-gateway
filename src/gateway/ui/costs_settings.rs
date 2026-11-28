// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! Costs › Settings: what the tab's one "at the limit" choice edits, read
//! from the alert rules as gateway.yaml writes them (not as the running
//! gateway resolved them): the save's index is a position in the file's list.

use crate::cost_accounting::config::{AlertAction, AlertRule};
use crate::cost_accounting::enforcer::evaluate_alerts;

/// What a change of the at-the-limit choice stages.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct AtLimitEdit {
    /// What happens at exactly the limit now: `"block"`, `"notify"`, `"log"`,
    /// or `None` when no rule acts there.
    pub(crate) action: Option<&'static str>,
    /// The rule the choice edits (`exists`), or the index a new rule takes.
    pub(crate) index: usize,
    /// A rule at 100 % is written; the choice edits its action.
    pub(crate) exists: bool,
    /// No `alerts` key: the choice writes the default list whole.
    pub(crate) defaults: bool,
}

const fn word(action: AlertAction) -> &'static str {
    match action {
        AlertAction::Block => "block",
        AlertAction::Notify => "notify",
        AlertAction::Log => "log",
    }
}

/// The edit for `written`, the `alerts` list as the file has it (`None` with
/// no `alerts` key). With several rules at 100 % the last one is edited: it
/// is the one the enforcer obeys. With none, what happens at the limit is the
/// enforcer's own answer there.
pub(crate) fn at_limit_edit(written: Option<&[AlertRule]>) -> AtLimitEdit {
    let Some(rules) = written else {
        // The defaults' rule at 100 % blocks.
        return AtLimitEdit {
            action: Some("block"),
            index: 0,
            exists: false,
            defaults: true,
        };
    };
    if let Some(index) = rules.iter().rposition(|rule| rule.at_percent == 100) {
        return AtLimitEdit {
            action: Some(word(rules[index].action)),
            index,
            exists: true,
            defaults: false,
        };
    }
    AtLimitEdit {
        action: evaluate_alerts(rules, 1.0, 1.0).map(word),
        index: rules.len(),
        exists: false,
        defaults: false,
    }
}

#[cfg(tp3)]
#[cfg(test)]
#[path = "costs_settings_tests.rs"]
mod tests;
