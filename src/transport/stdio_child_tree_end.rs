// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//
//! A tree's share of the stop's kill at its return: the ending its handover
//! publishes under the stop deadline, the members and SIGTERM time copied into
//! it, and the reap and the first-escalation kill taken under its lock, so the
//! stop and the reaper never both send that kill and the stop never signals a
//! reaped leader.

use std::process::ExitStatus;
use std::sync::{Arc, Mutex, PoisonError};

use super::super::reaper::StopDeadline;
use super::super::tree_end::{Admission, EndState, TreeEnd};
use super::{ChildTree, Ending, native_child};

impl ChildTree {
    /// A handover's first action, before any snapshot: publish this tree's
    /// ending under `deadline`, once. Once the stop's return has read the list,
    /// the tree is killed on its own first step, before its sweep; once it has
    /// taken its final copy, nothing will look again, so the gated kill goes
    /// out here, on the handing thread, before any other work.
    pub(in crate::transport::stdio) fn publish_to(&mut self, deadline: &Arc<StopDeadline>) {
        let (Some(pid), None) = (self.pid, self.end.as_ref()) else {
            return;
        };
        let (end, admission, snapshot_until) = deadline.publish(pid);
        // A return snapshot is armed: until one taken while the leader anchors the tree stores its members, none
        // is on record, so any pass that runs meanwhile names the leader `unvisited`.
        if admission == Admission::Open && snapshot_until.is_some() {
            Self::locked(&end).unrecorded = true;
        }
        self.end = Some(end);
        self.published_by = Some(Arc::clone(deadline));
        match admission {
            Admission::Open => self.snapshot_until = snapshot_until,
            Admission::Finalized => {
                self.kill_first = true;
                self.ending = Ending::Now;
            }
            Admission::Closed => {
                self.kill_first = true;
                self.ending = Ending::Now;
                self.start_kill();
            }
        }
    }

    /// [`Self::publish_to`] under the deadline this tree's ending was set
    /// with, for a handover that did not publish before its snapshot.
    pub(in crate::transport::stdio) fn publish_under_own_deadline(&mut self) {
        if let Some(deadline) = self.stop_deadline.clone() {
            self.publish_to(&deadline);
        }
    }

    /// The handover's first step has run: it is no longer in flight.
    pub(in crate::transport::stdio) fn first_step_ran(&mut self) {
        if let (Some(deadline), Some(end)) = (self.published_by.take(), self.end.as_ref()) {
            deadline.landed(end);
        }
    }

    /// A handover's first step at the stop's return, on the stop's thread
    /// before K: a snapshot while the return's shared bound lasts, its members
    /// copied into the ending, and nothing else. No freeze and no kill: K
    /// kills the group and the recorded members, and the reaper's later steps
    /// run the sweep. Past the bound the tree is published only; its ending
    /// stays marked unrecorded (set at publish), so R names it.
    pub(super) fn first_step_at_return(
        &mut self,
        until: std::time::Instant,
        now: std::time::Instant,
    ) {
        if now < until {
            self.sweep_snapshot(until - now);
        }
    }

    /// Whether this tree is killed before its sweep, on its first step.
    pub(super) fn kills_first(&self) -> bool {
        self.kill_first
    }

    /// Test-only: the leader's pid, as the seams key it.
    #[cfg(test)]
    pub(in crate::transport::stdio) fn leader_for_test(&self) -> Option<rustix::process::Pid> {
        self.pid
    }

    /// The ending's lock, a poisoned one included: an ending is plain data.
    fn locked(end: &Mutex<TreeEnd>) -> std::sync::MutexGuard<'_, TreeEnd> {
        end.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// The tree is being dropped: an ending still Pending (its last kill did not land) becomes Released under its
    /// lock, before the child handle goes, since the pid may name another process once it is reaped elsewhere.
    pub(super) fn release_end(&self) {
        if let Some(end) = self.end.as_ref() {
            let mut end = Self::locked(end);
            if end.state == EndState::Pending {
                end.state = EndState::Released;
            }
        }
    }

    /// Record that this tree's kill came under a minimum phase after its
    /// SIGTERM.
    pub(super) fn mark_hurried(&self) {
        if let Some(end) = self.end.as_ref() {
            Self::locked(end).hurried = true;
        }
    }

    /// Copy the sweep's members, by identity, into the ending: the newest
    /// verified view, which the stop's kill may reach through the identity gate.
    /// The unrecorded mark is cleared in the same hold, and only for a view
    /// taken while the leader anchored the tree: once it has exited, its
    /// descendants are reparented and an empty view says nothing of them.
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    pub(super) fn publish_members(&self, sweep: &super::super::sweep::Sweep, view: View) {
        let Some(end) = self.end.as_ref() else {
            return;
        };
        let members = sweep
            .members()
            .filter_map(super::super::tree_end::Member::of)
            .collect();
        let mut end = Self::locked(end);
        end.members = members;
        if view == View::Anchored {
            end.unrecorded = false;
        }
    }

    /// The first-escalation group kill, under the ending's lock: sent only
    /// while nothing has been sent or reaped, and recorded as sent once it
    /// landed. One the stop already sent closes the gate here, with no second.
    pub(super) fn kill_under_end(&mut self) {
        let Some(end) = self.end.clone() else {
            self.send_group_signal();
            return;
        };
        let mut end = Self::locked(&end);
        match end.state {
            EndState::Pending => {
                #[cfg(test)]
                super::super::tree_end::seam::here(
                    super::super::tree_end::seam::At::StartKillBeforeSend,
                    self.pid,
                );
                self.send_group_signal();
                if self.signals_closed {
                    end.state = EndState::Signalled;
                }
            }
            EndState::Signalled | EndState::Reaped | EndState::Released => {
                self.signals_closed = true;
            }
        }
    }

    /// The reap, under the ending's lock: `Reaped` is stored before the lock
    /// goes, so the stop never signals a leader this step collected.
    pub(super) fn reap_under_end(&mut self) -> Option<ExitStatus> {
        let end = self.end.clone();
        let mut end = end.as_deref().map(Self::locked);
        #[cfg(test)]
        if end.is_some() {
            super::super::tree_end::seam::here(
                super::super::tree_end::seam::At::BeforeReap,
                self.pid,
            );
        }
        let status =
            native_child(&mut *self.wrapper).and_then(|child| child.try_wait().ok().flatten());
        if status.is_some()
            && let Some(end) = end.as_mut()
        {
            end.state = EndState::Reaped;
        }
        status
    }
}

/// Whether a members view was taken while the leader anchored its tree (running, so its descendants were still
/// attached to it): only such a view may clear the unrecorded mark.
#[cfg(any(target_os = "linux", target_os = "macos"))]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum View {
    Anchored,
    Unanchored,
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
impl View {
    /// The view a leader in `state` anchors.
    pub(super) fn of(state: super::Leader) -> Self {
        if state == super::Leader::Running {
            Self::Anchored
        } else {
            Self::Unanchored
        }
    }
}
