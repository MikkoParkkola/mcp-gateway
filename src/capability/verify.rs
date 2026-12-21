// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! The verifier: what a capability file is judged against once a lock is in
//! force. Approval (the bytes against the lock) and admission (whether the
//! approved or unapproved file can be served) are two separate results.

use std::path::Path;

use super::lock::Lock;
use super::parser::{PinCheck, parse_text};
use super::{CapabilityDefinition, IssueLog, refuse_unloadable};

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
pub(crate) fn judge(lock: &Lock, root: &str, relative: &str, path: &str, bytes: &[u8]) -> Judged {
    let digest = crate::hashing::sha256_hex(bytes);
    let at = |name: String, verdict, admission| Finding {
        root: root.to_owned(),
        relative: relative.to_owned(),
        path: path.to_owned(),
        digest: digest.clone(),
        name,
        verdict,
        admission,
        content: None,
    };
    let Some(entry) = lock.get(root, relative) else {
        return judge_unlisted(lock, path, bytes, at);
    };
    // Decided by the digest alone, before any parse: changed bytes never
    // reach the parser.
    if entry.sha256 != digest {
        let admission = Admission::Rejected("changed since approval".to_owned());
        let mut finding = at(entry.name.clone(), Verdict::Mismatch, admission);
        // The bytes the changed item will summarise, kept with the finding so
        // the list reads no file: bounded by the walk's own bound on what it
        // holds, and only for a file that differs.
        finding.content = Some(bytes.to_vec());
        return Judged {
            finding: Some(finding),
            definition: None,
        };
    }
    let rejected = |why: String| Judged {
        finding: Some(at(
            entry.name.clone(),
            Verdict::Approved,
            Admission::Rejected(why),
        )),
        definition: None,
    };
    let mut definition = match parse_bytes(bytes, path) {
        Ok(definition) => definition,
        Err(why) => return rejected(why),
    };
    if definition.name != entry.name {
        return rejected(format!(
            "its name `{}` differs from the lock's `{}`",
            definition.name, entry.name
        ));
    }
    // Approval first, then the structural checks: a refusal there is an
    // admission result and must not see an approved file as unpinned.
    super::parser::set_verified(&mut definition);
    if let Err(why) = refuse_unloadable(&definition, Path::new(path), IssueLog::EachIssue) {
        return rejected(why.to_string());
    }
    Judged {
        finding: Some(at(
            entry.name.clone(),
            Verdict::Approved,
            Admission::Admitted,
        )),
        definition: Some(definition),
    }
}

/// An unlisted file: parsed (its name decides), then shadowing or unapproved.
/// One that does not parse is a plain load failure, not a finding.
fn judge_unlisted(
    lock: &Lock,
    path: &str,
    bytes: &[u8],
    at: impl Fn(String, Verdict, Admission) -> Finding,
) -> Judged {
    let Ok(definition) = parse_bytes(bytes, path) else {
        return Judged {
            finding: None,
            definition: None,
        };
    };
    let name = definition.name.clone();
    if lock.has_name(&name) {
        let admission = Admission::Rejected(format!("shadows the approved capability `{name}`"));
        return Judged {
            finding: Some(at(name, Verdict::Shadowing, admission)),
            definition: None,
        };
    }
    if let Err(why) = refuse_unloadable(&definition, Path::new(path), IssueLog::EachIssue) {
        let admission = Admission::Rejected(why.to_string());
        return Judged {
            finding: Some(at(name, Verdict::Unapproved, admission)),
            definition: None,
        };
    }
    // Logged by the loader, once per load: a re-check by the To-do surface
    // would otherwise repeat it on every poll.
    Judged {
        finding: Some(at(name, Verdict::Unapproved, Admission::Admitted)),
        definition: Some(definition),
    }
}

/// The name `bytes` parse to as a capability (the in-file pin inert), or why
/// not: what an approval writes as the lock entry's name.
#[cfg(feature = "webui")]
pub(crate) fn parsed_name(bytes: &[u8], path: &str) -> Result<String, String> {
    parse_bytes(bytes, path).map(|definition| definition.name)
}

/// The definition `bytes` parse to, the in-file pin inert, or why not.
fn parse_bytes(bytes: &[u8], path: &str) -> Result<CapabilityDefinition, String> {
    let text = std::str::from_utf8(bytes).map_err(|e| format!("not UTF-8: {e}"))?;
    parse_text(text, Path::new(path), PinCheck::Ignored).map_err(|e| e.to_string())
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
    pub(crate) fn of(findings: &[Finding]) -> Self {
        let mut counts = Self::default();
        for finding in findings {
            match (finding.verdict, &finding.admission) {
                (Verdict::Approved, Admission::Admitted) => counts.approved += 1,
                (Verdict::Unapproved, Admission::Admitted) => counts.unapproved += 1,
                (Verdict::Mismatch, _) => counts.mismatch += 1,
                (Verdict::Shadowing, _) => counts.shadowing += 1,
                (Verdict::Approved | Verdict::Unapproved, Admission::Rejected(_)) => {
                    counts.not_loadable += 1;
                }
            }
        }
        counts
    }

    /// Whether every file is approved and admitted: the summary logs at INFO
    /// only then.
    pub(crate) fn clean(&self) -> bool {
        self.unapproved == 0 && self.mismatch == 0 && self.shadowing == 0 && self.not_loadable == 0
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
    /// SHA-256 of the bytes judged: what an approval of this file would pin.
    pub(crate) digest: String,
    /// The lock's name for a Mismatch, the parsed name otherwise.
    pub(crate) name: String,
    pub(crate) verdict: Verdict,
    pub(crate) admission: Admission,
    /// The bytes judged, kept only for a Mismatch (a file that differs from
    /// its approval), so a list can summarise them without reading the file
    /// again. `None` for every other finding.
    pub(crate) content: Option<Vec<u8>>,
}
