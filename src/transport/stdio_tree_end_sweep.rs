// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//
//! The sweep's side of a tree's ending: what the descendant sweep knows, copied into the ending K reads.

use std::sync::Mutex;

use rustix::process::Pid;

use super::super::sweep::{Identity, PidfdBudget, ProcessTable, Sweep, SweepReport};
use super::{Member, TreeEnd};

impl Member {
    /// A member the sweep knows, by identity; `None` for a pid no `Pid` can hold.
    pub(in crate::transport::stdio) fn of(who: Identity) -> Option<Self> {
        let pid = Pid::from_raw(i32::try_from(who.pid).ok()?)?;
        Some(Self {
            pid,
            start_time: who.start,
        })
    }
}

/// The sweep's run, then every member it knows copied into `end`, those only its freeze loop found included:
/// the last verified view, which K reaches through the identity gate. The unrecorded mark is the caller's: only
/// it knows whether the leader anchored the tree.
pub(in crate::transport::stdio) fn run_sweep_into(
    sweep: &mut Sweep,
    table: &mut dyn ProcessTable,
    budget: &PidfdBudget,
    end: Option<&Mutex<TreeEnd>>,
) -> SweepReport {
    let report = sweep.run(table, budget);
    if let Some(end) = end {
        let members = sweep.members().filter_map(Member::of).collect();
        let mut end = end
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        end.members = members;
    }
    report
}
