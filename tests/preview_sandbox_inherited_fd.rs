// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! Descriptors the gateway holds without close-on-exec, as when it is started
//! from make, an editor or a terminal multiplexer, never reach the preview:
//! the helper closes them first, and the preview runs (ADR-027, Linux step 1).
//!
//! Its own test binary: the planted descriptors would reach every process any
//! concurrent test in the same binary starts. The one other test, the
//! home-routing row, holds the same lock ([`ALONE`]), so the two never overlap.
#![cfg(target_os = "linux")]

#[path = "common/private_home.rs"]
#[macro_use]
mod private_home;

#[path = "common/gateway_bin.rs"]
mod gateway_bin;

use std::collections::BTreeSet;
use std::os::fd::OwnedFd;
use std::path::{Path, PathBuf};
use std::time::Duration;

use mcp_gateway::preview_sandbox::{
    Refusal, Started, Target, probe_with_helper, start_preview_with_helper,
};
use tokio::io::AsyncReadExt as _;

/// The two tests here never overlap: the descriptors the preview row plants
/// on purpose would reach the child the routing row starts. Each holds this
/// lock for its whole run; tokio's, as the preview row holds it across awaits.
static ALONE: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

/// Low, one-digit, two-digit and high numbers: the first free one from each.
const PLANT_FROM: [i32; 4] = [4, 9, 12, 101];

/// Whether `answer` is the host refusing the namespaces, the one answer that
/// may skip, and never where the sandbox is required.
fn host_refused(answer: &Result<(), Refusal>) -> bool {
    let refused = match answer {
        Err(Refusal::AppArmorRestricted | Refusal::UserNamespacesDisabled | Refusal::Container) => {
            true
        }
        Err(Refusal::Step(step)) => step.starts_with("starting the namespaces"),
        _ => false,
    };
    if refused {
        assert!(
            std::env::var_os("PREVIEW_SANDBOX_REQUIRED").is_none(),
            "the sandbox is required here but refused: {answer:?}"
        );
    }
    refused
}

#[tokio::test]
async fn inherited_descriptors_are_closed_and_the_preview_runs() {
    require_private_home!();
    let _alone = ALONE.lock().await;
    let file = tempfile::tempfile().unwrap();
    let planted: Vec<OwnedFd> = PLANT_FROM
        .iter()
        .map(|&from| {
            let fd = rustix::io::fcntl_dupfd_cloexec(&file, from).unwrap();
            rustix::io::fcntl_setfd(&fd, rustix::io::FdFlags::empty()).unwrap();
            fd
        })
        .collect();
    let gateway = Path::new(gateway_bin::path());
    let probed = probe_with_helper(gateway).await;
    if host_refused(&probed) {
        return;
    }
    assert_eq!(probed, Ok(()), "the probe with {planted:?} inherited");
    let target = Target {
        program: PathBuf::from("/bin/ls"),
        args: vec!["-l".into(), "/proc/self/fd".into()],
    };
    let deadline = tokio::time::Instant::now() + Duration::from_secs(60);
    let Started {
        stdin,
        stdout: mut out,
        stderr: mut err,
        mut preview,
        ..
    } = start_preview_with_helper(gateway, &target, &[], deadline, None, None)
        .await
        .unwrap_or_else(|refusal| panic!("the probe passed, then the start refused: {refusal}"));
    drop(stdin);
    let (mut stdout, mut stderr) = (Vec::new(), Vec::new());
    let (a, b) = tokio::join!(out.read_to_end(&mut stdout), err.read_to_end(&mut stderr));
    a.and(b).expect("the preview's output");
    let status = preview.wait().await.expect("the preview's status");
    drop(planted);
    let listing = String::from_utf8_lossy(&stdout);
    let report = format!("{listing}{}", String::from_utf8_lossy(&stderr));
    assert!(status.success(), "{status:?}: {report}");
    // Each entry is `... <number> -> <what it points at>`. Exactly one more
    // than 0 to 2 is allowed: the listing's own, pointing at a
    // `/proc/<pid>/fd` directory, whatever its number.
    let entries: Vec<(&str, &str)> = listing
        .lines()
        .filter_map(|line| line.split_once(" -> "))
        .filter_map(|(entry, points_at)| Some((entry.split_whitespace().last()?, points_at)))
        .collect();
    let own = |points_at: &str| points_at.starts_with("/proc/") && points_at.ends_with("/fd");
    let seen: BTreeSet<&str> = entries
        .iter()
        .filter(|(_, points_at)| !own(points_at))
        .map(|(number, _)| *number)
        .collect();
    assert_eq!(seen, BTreeSet::from(["0", "1", "2"]), "{report}");
    assert_eq!(
        entries
            .iter()
            .filter(|(_, points_at)| own(points_at))
            .count(),
        1,
        "{report}"
    );
}

/// T3-T5: this binary's gateway home routes to the test-home override.
#[test]
fn private_home_routes_to_the_override() {
    let _alone = ALONE.blocking_lock();
    private_home::assert_routes_to_the_override(
        module_path!(),
        "private_home_routes_to_the_override",
    );
}
