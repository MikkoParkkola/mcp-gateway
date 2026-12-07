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

/// Whether a members view was taken while the leader anchored its tree (running, so its descendants were still
/// attached to it): only such a view may clear the unrecorded mark.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(in crate::transport::stdio) enum View {
    Anchored,
    Unanchored,
}

/// The one path a members view takes into an ending: the members stored and, for an anchored view, the
/// unrecorded mark cleared, in one hold.
pub(in crate::transport::stdio) fn store_members(end: &Mutex<TreeEnd>, sweep: &Sweep, view: View) {
    let members = sweep.members().filter_map(Member::of).collect();
    let mut end = end
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    end.members = members;
    if view == View::Anchored {
        end.unrecorded = false;
    }
}

/// The sweep's run, then every member it knows stored into `end`, those only its freeze loop found included:
/// the last verified view, which K reaches through the identity gate. `view` says whether the leader anchored the
/// tree when the run began.
pub(in crate::transport::stdio) fn run_sweep_into(
    sweep: &mut Sweep,
    table: &mut dyn ProcessTable,
    budget: &PidfdBudget,
    end: Option<&Mutex<TreeEnd>>,
    view: View,
) -> SweepReport {
    let report = sweep.run(table, budget);
    if let Some(end) = end {
        store_members(end, sweep, view);
    }
    report
}
