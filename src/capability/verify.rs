// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! The verifier: what a capability file is judged against once a lock is in
//! force. Approval (the bytes against the lock) and admission (whether the
//! approved or unapproved file can be served) are two separate results.

/// What the lock says about one file.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Verdict {
    /// Listed, and the bytes read match the approved digest.
    Approved,
    /// Listed, and the bytes read differ from the approved digest.
    Mismatch,
    /// Unlisted, and its name is a name some lock entry reserves.
    Shadowing,
    /// Unlisted, with a name no entry reserves.
    Unapproved,
}

/// Whether the file could be served, after the checks that follow the verdict.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Admission {
    Admitted,
    /// Not served, and why.
    Rejected(String),
}

/// What judging one file's bytes against the lock produced: the finding, and
/// the definition when it may be served.
pub(crate) struct Judged {
    pub(crate) finding: Option<Finding>,
    pub(crate) definition: Option<super::CapabilityDefinition>,
}

/// Judge the bytes of one file, read once, against `lock`. The digest and the
/// parse are both of `bytes`: nothing here reads the file again.
pub(crate) fn judge(
    _lock: &super::lock::Lock,
    _root: &str,
    _relative: &str,
    _path: &str,
    _bytes: &[u8],
) -> Judged {
    Judged {
        finding: None,
        definition: None,
    }
}

/// The startup summary: each file counted once by its final outcome.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct Counts {
    /// Approved and admitted.
    pub(crate) approved: usize,
    /// Unapproved and served.
    pub(crate) unapproved: usize,
    /// Refused: changed since approval.
    pub(crate) mismatch: usize,
    /// Refused: carries a reserved name.
    pub(crate) shadowing: usize,
    /// Approved, but not admitted.
    pub(crate) not_loadable: usize,
}

impl Counts {
    /// Count `findings`.
    pub(crate) fn of(_findings: &[Finding]) -> Self {
        Self::default()
    }

    /// Whether every file is approved and admitted: the summary logs at INFO
    /// only then.
    pub(crate) fn clean(&self) -> bool {
        false
    }
}

/// One file's result: where it sits, what it is called, and both results.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Finding {
    /// The root exactly as configured: the lock's first key.
    pub(crate) root: String,
    /// The path below the root: the lock's second key.
    pub(crate) relative: String,
    /// The configured root joined with the relative path.
    pub(crate) path: String,
    /// The lock's name for a Mismatch, the parsed name otherwise.
    pub(crate) name: String,
    pub(crate) verdict: Verdict,
    pub(crate) admission: Admission,
}
