// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! Capability-approval detail carried by a governance audit record: the
//! typed facts of one approval into the capability lock, on both its events.
//!
//! An approval writes two records that share an `operation_id`: the intent,
//! before the lock is written, and the outcome after. An intent with no
//! outcome means the outcome is unknown; the lock file is the ground truth.
//! The record's `reason` is for people; everything code reads back lives here.

use serde::{Deserialize, Serialize};

/// Which of an approval's two events a record is.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum ApprovalStage {
    /// Written before the lock is touched.
    Intent,
    /// The lock was replaced.
    Committed,
    /// The write was refused or failed; the lock is as it was.
    Failed,
}

/// An entry the lock held, or holds, for a file.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[non_exhaustive]
pub struct LockEntryRecord {
    /// SHA-256 of the approved bytes.
    pub sha256: String,
    /// The capability name the entry reserves.
    pub name: String,
}

/// The typed facts of one capability approval.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[non_exhaustive]
pub struct CapabilityApprovalRecord {
    /// Shared by the approval's intent and outcome records.
    pub operation_id: String,
    /// Which event this is.
    pub stage: ApprovalStage,
    /// The capability root as configured: the lock's first key.
    pub root: String,
    /// The path below the root: the lock's second key.
    pub relative: String,
    /// The entry the approval writes.
    pub entry: LockEntryRecord,
    /// The entry the lock held at this key before, which a rollback restores;
    /// `None` when there was none (a rollback removes the entry).
    pub prior_entry: Option<LockEntryRecord>,
    /// SHA-256 of the lock the approval was shown and checked against.
    pub prior_lock_digest: String,
    /// SHA-256 of the lock the approval wrote; set on `Committed` only. A
    /// rollback is bound to it: a later change of the lock refuses it.
    pub committed_lock_digest: Option<String>,
}

impl CapabilityApprovalRecord {
    /// An intent record: nothing is written yet.
    #[must_use]
    pub fn intent(
        operation_id: String,
        root: String,
        relative: String,
        entry: LockEntryRecord,
        prior_entry: Option<LockEntryRecord>,
        prior_lock_digest: String,
    ) -> Self {
        Self {
            operation_id,
            stage: ApprovalStage::Intent,
            root,
            relative,
            entry,
            prior_entry,
            prior_lock_digest,
            committed_lock_digest: None,
        }
    }

    /// This record as its outcome: committed with the written lock's digest,
    /// or failed (`None`).
    #[must_use]
    pub fn outcome(&self, committed_lock_digest: Option<String>) -> Self {
        Self {
            stage: if committed_lock_digest.is_some() {
                ApprovalStage::Committed
            } else {
                ApprovalStage::Failed
            },
            committed_lock_digest,
            ..self.clone()
        }
    }
}
