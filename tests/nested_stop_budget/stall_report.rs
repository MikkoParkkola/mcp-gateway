// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! What a nested-chain row prints when it saw a leaf never start, so a leaf that
//! never ran can be told from one that ran and was never answered.

use std::path::Path;

/// For each leaf, whether its call marker and its pid file exist (the leaf writes
/// the pid file as it starts) and when each was written, then every process of the
/// chain as `ps` sees it (pid, parent, group, state, age), so a leaf's absence,
/// its stopped or sleeping state and its age show in the failure itself. Each
/// file's time is an offset from the oldest of them: the wall clock is not read,
/// and the spread (a leaf that started late) is what tells a late start from one
/// that hung.
pub(super) fn start_state(root: &Path, outer: u32, leaves: &[&str]) -> String {
    use std::fmt::Write as _;
    let modified = |path: &Path| {
        std::fs::metadata(path)
            .and_then(|meta| meta.modified())
            .ok()
    };
    let files: Vec<_> = leaves
        .iter()
        .flat_map(|name| {
            [
                root.join(format!("called-{name}")),
                root.join(format!("leaf-{name}.pid")),
            ]
        })
        .collect();
    let oldest = files.iter().filter_map(|path| modified(path)).min();
    let at = |path: &Path| {
        modified(path)
            .zip(oldest)
            .and_then(|(at, oldest)| at.duration_since(oldest).ok())
            .map_or_else(
                || "none".to_owned(),
                |d| format!("+{:.1}s", d.as_secs_f64()),
            )
    };
    let mut report = String::new();
    for name in leaves {
        let marker = root.join(format!("called-{name}"));
        let pid_file = root.join(format!("leaf-{name}.pid"));
        let pid = std::fs::read_to_string(&pid_file)
            .map_or_else(|_| "absent".to_owned(), |text| text.trim().to_owned());
        let _ = writeln!(
            report,
            "{name}: call marker {} ({}), pid file {pid} ({})",
            marker.exists(),
            at(&marker),
            at(&pid_file)
        );
    }
    report.push_str("--- this chain's processes (pid ppid pgid stat etime command) ---\n");
    // Wide output (`-ww`): the command column is otherwise cut to the terminal's width.
    match std::process::Command::new("ps")
        .args(["-axww", "-o", "pid,ppid,pgid,stat,etime,command"])
        .output()
    {
        Ok(out) if out.status.success() => {
            let table = String::from_utf8_lossy(&out.stdout);
            let rows: Vec<(u32, u32, &str)> = table
                .lines()
                .skip(1)
                .filter_map(|line| {
                    let mut fields = line.split_whitespace();
                    let pid = fields.next()?.parse().ok()?;
                    let parent = fields.next()?.parse().ok()?;
                    Some((pid, parent, line))
                })
                .collect();
            // The outer and everything below it by parent, to a fixed point.
            let mut chain = vec![outer];
            while let Some(&(pid, _, _)) = rows
                .iter()
                .find(|(pid, parent, _)| chain.contains(parent) && !chain.contains(pid))
            {
                chain.push(pid);
            }
            for (pid, _, line) in &rows {
                if chain.contains(pid) {
                    report.push_str(line);
                    report.push('\n');
                }
            }
        }
        Ok(out) => {
            let _ = writeln!(
                report,
                "ps failed ({}): {}",
                out.status,
                String::from_utf8_lossy(&out.stderr)
            );
        }
        Err(error) => {
            let _ = writeln!(report, "ps could not run: {error}");
        }
    }
    report
}

/// The report names each leaf's marker and pid file and lists the chain's root by
/// pid: here this very process stands for the outer, so the table must hold its
/// own row (a `ps` that failed or was cut short would not).
#[test]
fn the_start_state_lists_each_leaf_and_the_chain_root() {
    let temp = tempfile::tempdir().expect("temp root");
    std::fs::write(temp.path().join("called-leaf_a"), b"").expect("marker");
    let me = std::process::id().to_string();
    let report = start_state(temp.path(), std::process::id(), &["leaf_a", "leaf_b"]);
    assert!(report.contains("leaf_a: call marker true"), "{report}");
    assert!(
        report.contains("leaf_b: call marker false") && report.contains("pid file absent"),
        "{report}"
    );
    assert!(
        report
            .lines()
            .any(|line| line.split_whitespace().next() == Some(me.as_str())),
        "{report}"
    );
}
