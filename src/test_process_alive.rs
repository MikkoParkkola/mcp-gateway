// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! Test support: whether a pid still runs, on each platform, and a bounded
//! wait for it to go. Moved from `cli_run_tests`, code unchanged (one doc note
//! added), so the discovery cache's kill rows use the same check.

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

/// Whether `pid` is gone within five seconds. The sleeps follow tokio's
/// clock: on a paused clock they pass at once, so a `start_paused` caller
/// resumes real time first (as P7 does), or it gets no real wait at all.
pub(crate) async fn gone_within_five_seconds(pid: u32) -> bool {
    for _ in 0..50 {
        if !alive(pid) {
            return true;
        }
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    }
    false
}
