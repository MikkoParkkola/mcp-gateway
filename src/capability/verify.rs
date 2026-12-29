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

/// The lock's part of admitting a file at (`root`, `relative`) whose bytes
/// digest to `sha256` and parse to `name`: its verdict, and why it is refused
/// when the lock refuses it. One decision for a load and for an accept's
/// sweep, so the two cannot drift; the structural checks stay with the load.
pub(crate) fn lock_admits(
    lock: &Lock,
    (root, relative): (&str, &str),
    sha256: &str,
    name: &str,
) -> (Verdict, Result<(), String>) {
    match lock.get(root, relative) {
        Some(entry) if entry.sha256 != sha256 => {
            (Verdict::Mismatch, Err("changed since approval".to_owned()))
        }
        Some(entry) if entry.name != name => {
            let listed = &entry.name;
            let why = format!("its name `{name}` differs from the lock's `{listed}`");
            (Verdict::Approved, Err(why))
        }
        Some(_) => (Verdict::Approved, Ok(())),
        None if lock.has_name(name) => (
            Verdict::Shadowing,
            Err(format!("shadows the approved capability `{name}`")),
        ),
        None => (Verdict::Unapproved, Ok(())),
    }
}

/// Judge the bytes of one file, read once, against `lock`. The digest and the
/// parse are both of `bytes`: nothing here reads the file again.
pub(crate) fn judge(lock: &Lock, root: &str, relative: &str, path: &str, bytes: &[u8]) -> Judged {
    let digest = crate::hashing::sha256_hex(bytes);
    // The digest of the entry that judges this file, empty for an unlisted one.
    let expected = lock
        .get(root, relative)
        .map(|entry| entry.sha256.clone())
        .unwrap_or_default();
    let at = |name: String, verdict, admission| Finding {
        root: root.to_owned(),
        relative: relative.to_owned(),
        path: path.to_owned(),
        digest: digest.clone(),
        expected: expected.clone(),
        name,
        verdict,
        admission,
    };
    let Some(entry) = lock.get(root, relative) else {
        return judge_unlisted(lock, (root, relative, &digest), path, bytes, at);
    };
    // Decided by the digest alone, before any parse: changed bytes never
    // reach the parser.
    if entry.sha256 != digest {
        let admission = Admission::Rejected("changed since approval".to_owned());
        return Judged {
            finding: Some(at(entry.name.clone(), Verdict::Mismatch, admission)),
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
    if let (_, Err(why)) = lock_admits(lock, (root, relative), &digest, &definition.name) {
        return rejected(why);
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
/// One that does not parse is unapproved and rejected, with no name.
fn judge_unlisted(
    lock: &Lock,
    (root, relative, digest): (&str, &str, &str),
    path: &str,
    bytes: &[u8],
    at: impl Fn(String, Verdict, Admission) -> Finding,
) -> Judged {
    let definition = match parse_bytes(bytes, path) {
        Ok(definition) => definition,
        Err(why) => {
            let rejected = Admission::Rejected(why);
            return Judged {
                finding: Some(at(String::new(), Verdict::Unapproved, rejected)),
                definition: None,
            };
        }
    };
    let name = definition.name.clone();
    if let (verdict, Err(why)) = lock_admits(lock, (root, relative), digest, &name) {
        return Judged {
            finding: Some(at(name, verdict, Admission::Rejected(why))),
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
    /// SHA-256 the lock approved this file at: empty for a file it does not
    /// list. Kept with the finding so a record made from it names the entry
    /// that judged it, not the lock in force when it was stored.
    pub(crate) expected: String,
    /// The lock's name for a file it lists, the parsed name otherwise: empty
    /// for an unlisted file that does not parse.
    pub(crate) name: String,
    pub(crate) verdict: Verdict,
    pub(crate) admission: Admission,
}
