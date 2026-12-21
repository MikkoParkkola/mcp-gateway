// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! The at-the-limit edit, from literal rule lists: no file and no gateway.

use super::{AtLimitEdit, at_limit_edit};
use crate::cost_accounting::config::{AlertAction, AlertRule, CostGovernanceConfig};
use crate::cost_accounting::enforcer::evaluate_alerts;
use crate::gateway::ui::costs_standing::warn_at_percent;
use AlertAction::{Block, Log, Notify};

fn rule(at_percent: u32, action: AlertAction) -> AlertRule {
    AlertRule { at_percent, action }
}

const fn edit(
    action: Option<&'static str>,
    index: usize,
    exists: bool,
    defaults: bool,
) -> AtLimitEdit {
    AtLimitEdit {
        action,
        index,
        exists,
        defaults,
    }
}

/// The written lists r2 judges, each with its expected edit.
fn cases() -> Vec<(&'static str, Option<Vec<AlertRule>>, AtLimitEdit)> {
    vec![
        ("no alerts key", None, edit(Some("block"), 0, false, true)),
        (
            "50 log, 80 notify, 100 block",
            Some(vec![rule(50, Log), rule(80, Notify), rule(100, Block)]),
            edit(Some("block"), 2, true, false),
        ),
        (
            "100 notify, 100 block",
            Some(vec![rule(100, Notify), rule(100, Block)]),
            edit(Some("block"), 1, true, false),
        ),
        (
            "80 notify",
            Some(vec![rule(80, Notify)]),
            edit(Some("notify"), 1, false, false),
        ),
        (
            "100 log",
            Some(vec![rule(100, Log)]),
            edit(Some("log"), 0, true, false),
        ),
        ("empty", Some(vec![]), edit(None, 0, false, false)),
        // The file's order is the list's order; nothing sorts it.
        (
            "100 block, 50 log, 80 notify (unsorted)",
            Some(vec![rule(100, Block), rule(50, Log), rule(80, Notify)]),
            edit(Some("block"), 0, true, false),
        ),
        (
            "100 notify, 50 log, 100 block (two rules at 100, apart)",
            Some(vec![rule(100, Notify), rule(50, Log), rule(100, Block)]),
            edit(Some("block"), 2, true, false),
        ),
        // Only the settings field bounds at_percent to 0-100 (ui_fields.rs:135); a hand-written
        // file may hold more, and the limit is then reached before that rule is.
        (
            "80 notify, 150 block (above 100, written by hand)",
            Some(vec![rule(80, Notify), rule(150, Block)]),
            edit(Some("notify"), 2, false, false),
        ),
    ]
}

#[test]
fn r2_at_limit_edit_table() {
    for (label, written, want) in cases() {
        assert_eq!(at_limit_edit(written.as_deref()), want, "{label}");
    }
}

/// The read's word for what happens at the limit is the enforcer's own answer
/// at exactly the limit, under the rules the gateway would run.
#[test]
fn r3_the_read_agrees_with_the_enforcer() {
    let defaults = CostGovernanceConfig::default().alerts;
    for (label, written, _) in cases() {
        let running = written.clone().unwrap_or_else(|| defaults.clone());
        let enforcer = evaluate_alerts(&running, 1.0, 1.0).map(|action| match action {
            Block => "block",
            Notify => "notify",
            Log => "log",
        });
        assert_eq!(
            at_limit_edit(written.as_deref()).action,
            enforcer,
            "{label}"
        );
    }
}

/// The rules a save leaves when the admin picks `choice`, as the tab stages
/// them from the edit: the rule's action, a new rule at 100 %, or the three
/// default rules with the last one's action replaced.
fn saved(written: Option<Vec<AlertRule>>, choice: AlertAction) -> Vec<AlertRule> {
    let got = at_limit_edit(written.as_deref());
    let mut rules = written.unwrap_or_default();
    if got.defaults {
        return vec![rule(50, Log), rule(80, Notify), rule(100, choice)];
    }
    if got.exists {
        rules[got.index].action = choice;
    } else {
        rules.push(rule(100, choice));
    }
    rules
}

/// The tab's save can move the percent the overview and the Costs list warn
/// at; the shared threshold reads the saved rules.
#[test]
fn r8_the_warning_threshold_after_each_save_shape() {
    let threshold =
        |written: Option<Vec<AlertRule>>, choice| warn_at_percent(&saved(written, choice));
    assert_eq!(threshold(None, Notify), 80.0);
    assert_eq!(threshold(None, Block), 80.0);
    assert_eq!(threshold(Some(vec![rule(100, Block)]), Notify), 100.0);
    assert_eq!(threshold(Some(vec![rule(100, Notify)]), Block), 80.0);
    assert_eq!(
        threshold(
            Some(vec![rule(50, Log), rule(80, Notify), rule(100, Block)]),
            Notify
        ),
        80.0
    );
    // A list with no rule at 100 % gains one, and its choice counts.
    assert_eq!(threshold(Some(vec![rule(50, Log)]), Notify), 100.0);
    // An empty list is the append shape (r2): its new rule at 100 % notifies.
    assert_eq!(threshold(Some(vec![]), Notify), 100.0);
    // Several Notify rules out of order: the lowest, not the first, is the threshold.
    assert_eq!(
        threshold(
            Some(vec![rule(100, Notify), rule(60, Notify), rule(80, Notify)]),
            Notify
        ),
        60.0
    );
    // A Notify rule below 80 is the threshold, whatever the limit's rule becomes.
    assert_eq!(
        threshold(Some(vec![rule(60, Notify), rule(100, Block)]), Block),
        60.0
    );
}
