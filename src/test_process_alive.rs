// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! Test support: whether a pid still runs, on each platform, and a bounded
//! wait for it to go. Moved unchanged from cli_run_tests so the discovery
//! cache's kill rows use the same check.

/// Whether `pid` names a running process.
#[cfg(unix)]
pub(crate) fn alive(pid: u32) -> bool {
    std::process::Command::new("kill")
        .args(["-0", &pid.to_string()])
        .stderr(std::process::Stdio::null())
        .status()
        .unwrap()
        .success()
}

/// Whether `pid` names a running process.
#[cfg(windows)]
pub(crate) fn alive(pid: u32) -> bool {
    let out = std::process::Command::new("tasklist")
        .args(["/FI", &format!("PID eq {pid}"), "/NH", "/FO", "CSV"])
        .output()
        .unwrap();
    // A failed query is not evidence that the process is gone.
    assert!(out.status.success(), "tasklist failed: {out:?}");
    let pid = pid.to_string();
    String::from_utf8_lossy(&out.stdout)
        .lines()
        .any(|row| row.split(',').nth(1).map(|f| f.trim_matches('"')) == Some(pid.as_str()))
}

/// Whether `pid` is gone within five seconds.
pub(crate) async fn gone_within_five_seconds(pid: u32) -> bool {
    for _ in 0..50 {
        if !alive(pid) {
            return true;
        }
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    }
    false
}
