// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//
//! The stop deadline's part in the kill at the stop's return.
#[cfg(unix)]
use super::super::tree_end;
use super::StopDeadline;

/// Test-only: one pass of a return, as its lists by name with raw pids.
#[cfg(all(test, unix))]
pub(crate) type PassLists = Vec<(&'static str, Vec<i32>)>;

impl StopDeadline {
    /// Publish a handover's ending, and learn, in the same hold, how far the stop's return has got and the
    /// return's shared snapshot bound, if it has one.
    #[cfg(unix)]
    pub(in crate::transport::stdio) fn publish(
        &self,
        pid: rustix::process::Pid,
    ) -> (
        std::sync::Arc<std::sync::Mutex<tree_end::TreeEnd>>,
        tree_end::Admission,
        Option<std::time::Instant>,
    ) {
        let mut published = self.published.lock();
        let (end, admission) = published.publish(pid);
        (end, admission, published.snapshot_until())
    }

    /// The stop's return begins under `deadline`: the deadline moves to now, so every wait is cut, and the
    /// handovers the stop's retire makes from here on snapshot their trees, all of them within one budget,
    /// and leave the freeze and the kills to K and the reaper.
    pub(crate) fn begin_return(&self, deadline: tokio::time::Instant) {
        #[cfg(unix)]
        self.published
            .lock()
            .begin_return(Self::snapshot_until(deadline).into_std());
        #[cfg(not(unix))]
        let _ = deadline;
        self.move_earlier(std::time::Instant::now());
    }

    /// The end of the snapshots at the return: one minimum phase, the first share of the final reserve, past the
    /// return point. K and the final pass keep one share each after it, so the snapshots never eat their time.
    #[cfg(unix)]
    fn snapshot_until(deadline: tokio::time::Instant) -> tokio::time::Instant {
        Self::return_at(deadline) + super::MIN_PHASE
    }

    /// A published handover has run its first step.
    #[cfg(unix)]
    pub(in crate::transport::stdio) fn landed(
        &self,
        end: &std::sync::Arc<std::sync::Mutex<tree_end::TreeEnd>>,
    ) {
        self.published.lock().landed(end);
    }

    /// When a stop under `deadline` begins its return: `FINAL_RESERVE` before
    /// it on Unix, kept for the kill at the return out of the stage's own
    /// budget; at the deadline elsewhere, where a tree's Job ends it.
    pub(crate) fn return_at(deadline: tokio::time::Instant) -> tokio::time::Instant {
        #[cfg(unix)]
        {
            deadline
                .checked_sub(tree_end::FINAL_RESERVE)
                .unwrap_or(deadline)
        }
        #[cfg(not(unix))]
        {
            deadline
        }
    }

    /// The kill at the stop's return, run from `deadline - FINAL_RESERVE`: see
    /// `tree_end::end_at_return`. Never waits past `deadline`.
    #[cfg(unix)]
    pub(crate) async fn end_at_return(&self, deadline: tokio::time::Instant) {
        let report = tree_end::end_at_return(&self.published, deadline).await;
        #[cfg(test)]
        {
            *self.last_report.lock() = Some(report);
        }
        #[cfg(not(test))]
        let _ = report;
    }

    /// Test-only: whether the return's kill has read the published list.
    #[cfg(all(test, unix))]
    pub(crate) fn returning_for_test(&self) -> bool {
        self.published.lock().is_returning()
    }

    /// Test-only: the key the return's own seam is armed by.
    #[cfg(all(test, unix))]
    pub(crate) fn seam_key_for_test(&self) -> usize {
        tree_end::seam::key_of(&self.published)
    }

    /// Test-only: the last return's reports, K's, the final pass's and R as settled,
    /// each as its lists by name with raw pids, so a row can tell which pass
    /// sent a kill and what R names.
    #[cfg(all(test, unix))]
    pub(crate) fn last_return_for_test(&self) -> Option<[PassLists; 3]> {
        self.last_report.lock().as_ref().map(|passes| {
            passes.each_ref().map(|pass| {
                pass.fields()
                    .iter()
                    .map(|(name, pids)| {
                        let raw = pids.iter().map(|pid| pid.as_raw_nonzero().get()).collect();
                        (*name, raw)
                    })
                    .collect()
            })
        })
    }
}
