// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! The macOS startup probe (ADR-027 SBX.5): one canary in a folder the
//! product's own protected list covers, one real run of the helper under the
//! run profile reading it, and the judging of what came back. Previews are
//! available only if the target ran and its read was refused with EPERM;
//! "not found" never counts as confined.
//!
//! Dark: only a test door runs it until the macOS flip wires it into
//! `os::probe`. The check that the kernel can kill by identity (promised on
//! macOS 15 or later; the function lookup decides) joins it at the flip.

use crate::preview_sandbox::Refusal;
use crate::preview_sandbox::helper_args::escape_controls;

/// The shell the probe runs inside the sandbox: a line proving it started,
/// then the shell becomes `cat` reading the canary, so the helper's exit
/// status is the read's own and a kill on timeout hits the reader itself.
pub(super) const READER: &str = r#"echo started; exec /bin/cat "$1""#;

/// What one probe run gave back.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Answer {
    /// The exit code of the helper, which became the reader; `None` when it
    /// ended by a signal.
    pub(super) status: Option<i32>,
    pub(super) stdout: String,
    pub(super) stderr: String,
}

/// The refusal for a probe step, its detail escaped onto one line.
fn refused(what: &str, detail: &str) -> Refusal {
    let detail = escape_controls(detail.trim());
    if detail.is_empty() {
        Refusal::Step(format!("the probe ({what})"))
    } else {
        Refusal::Step(format!("the probe ({what}: {detail})"))
    }
}

/// Whether `answer`, the run that read `canary`, shows a sandbox that
/// confines: the reader started, ended normally with a non-zero status, and
/// said exactly `cat: <canary>: Operation not permitted`. Lines are compared
/// whole: the canary's path is on the line, so a word found anywhere in it
/// proves nothing.
///
/// # Errors
///
/// The refusal every command preview answers, naming what went wrong.
pub(super) fn judge(answer: &Answer, canary: &str) -> Result<(), Refusal> {
    let out: Vec<&str> = answer.stdout.lines().collect();
    let err: Vec<&str> = answer.stderr.lines().collect();
    // The helper's own refusal comes before the hand-over, on its own line.
    if let Some(step) = err
        .iter()
        .find_map(|l| l.strip_prefix("preview-sandbox: refused at "))
    {
        return Err(Refusal::Step(escape_controls(step)));
    }
    if out.first() != Some(&"started") {
        let said = err.first().map_or_else(
            || format!("no words, exit status {:?}", answer.status),
            |line| (*line).to_owned(),
        );
        return Err(refused("its target never started", &said));
    }
    match answer.status {
        None => return Err(refused("its reader was ended by a signal", "")),
        Some(0) => {
            return Err(refused(
                "it could read the canary: the sandbox does not confine",
                "",
            ));
        }
        Some(_) => {}
    }
    let denied = format!("cat: {canary}: Operation not permitted");
    let missing = format!("cat: {canary}: No such file or directory");
    if err.contains(&missing.as_str()) {
        return Err(refused(
            "its canary was not found, which proves nothing",
            "",
        ));
    }
    if err.contains(&denied.as_str()) {
        Ok(())
    } else {
        Err(refused(
            "its read failed for another reason",
            err.first().copied().unwrap_or(""),
        ))
    }
}

/// The protected list as the helper takes it: each path resolved, since the
/// profile matches resolved text. A path with no entry at all is left out
/// (nothing there to read now; the limit is in ADR-027). One whose entry
/// exists but does not resolve (a dangling or looping link, a folder it
/// cannot search) refuses, never drops out of the list.
///
/// # Errors
///
/// A path that cannot be resolved for any reason but its absence, or one
/// that is not UTF-8.
pub(super) fn resolve_protected(paths: &[std::path::PathBuf]) -> Result<Vec<String>, Refusal> {
    let mut resolved = Vec::new();
    for path in paths {
        match std::fs::canonicalize(path) {
            Ok(real) => {
                let text = real.to_str().ok_or_else(|| {
                    Refusal::Step("the probe (a protected path that is not UTF-8)".into())
                })?;
                resolved.push(text.to_owned());
            }
            // Absent only when not even the entry itself is there: a link
            // whose target is missing still names a path someone made, and
            // an entry the probe may not look at (a folder above it it cannot
            // search) is not known to be absent.
            Err(e)
                if e.kind() == std::io::ErrorKind::NotFound
                    && std::fs::symlink_metadata(path)
                        .is_err_and(|e| e.kind() == std::io::ErrorKind::NotFound) => {}
            Err(e) => {
                return Err(refused(
                    "a protected path that cannot be resolved",
                    &e.to_string(),
                ));
            }
        }
    }
    Ok(resolved)
}

/// The plan's process count for a gateway whose own soft limit is `limit`:
/// the limit minus the shared headroom, so the helper's limit (count plus
/// headroom) equals the gateway's own. A limit the plan cannot carry (none,
/// not above the headroom, or past the plan's largest count) refuses by
/// name: no other value is put in its place.
///
/// # Errors
///
/// That limit, named.
pub(super) fn plan_processes(limit: Option<u64>) -> Result<u64, Refusal> {
    use crate::preview_sandbox::helper_args::PROCESS_HEADROOM;
    match limit {
        Some(n) if n > PROCESS_HEADROOM && n - PROCESS_HEADROOM <= super::plan::MAX_PROCESSES => {
            Ok(n - PROCESS_HEADROOM)
        }
        other => Err(refused(
            "a process limit the plan cannot carry",
            &other.map_or_else(|| "unlimited".to_owned(), |n| n.to_string()),
        )),
    }
}

#[cfg(tp1)]
#[cfg(test)]
#[path = "probe_tests.rs"]
mod tests;
