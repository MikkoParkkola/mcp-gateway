// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! The F2-T2 descriptor scan, shared by the run-phase row (an integration
//! test, which includes this file by path) and the after-a-fetch row (the
//! lib's fetch rows): the script a preview's target runs, and the check of
//! what it printed.

/// Lists the target's own descriptors (a complete listing, or no
/// `self-listed`), then tries the helper's (PID 1), which must stay closed.
/// `ls` is absolute: after a fetch the run's PATH holds only node's directory
/// and the install's bin, and a missing `ls` would print `helper-closed`.
/// The listing keeps its own stderr: a redirect inside the probed process
/// would replace descriptor 2 before `ls` lists it, hiding a socket there.
/// A link `ls` cannot read still fails the scan, as `ls` then exits non-zero
/// and no `self-listed` follows.
pub(crate) const FD_SCAN: &str = concat!(
    "/bin/ls -l /proc/self/fd/ && echo self-listed; ",
    "/bin/ls /proc/1/fd >/dev/null 2>&1 || echo helper-closed; ",
    "echo done"
);

/// Why `out`, the target's stdout from [`FD_SCAN`], fails the scan; empty
/// when it passes: the target's listing completed, shows the three standard
/// descriptors resolved and nothing unresolved, holds no socket, and the
/// helper's table stayed closed.
pub(crate) fn fd_scan_problems(out: &str) -> Vec<String> {
    let mut problems = Vec::new();
    for marker in ["self-listed", "helper-closed", "done"] {
        if !out.lines().any(|line| line.trim_end() == marker) {
            problems.push(format!("no {marker} line"));
        }
    }
    for fd in ["0", "1", "2"] {
        if !out.contains(&format!(" {fd} -> ")) {
            problems.push(format!("descriptor {fd} not listed"));
        }
    }
    if out.contains("socket:") {
        problems.push("a socket is reachable".into());
    }
    // `ls -l` reports a link it could not resolve as "cannot read ...".
    if out.contains("cannot") {
        problems.push("a descriptor was not resolved".into());
    }
    problems
}
