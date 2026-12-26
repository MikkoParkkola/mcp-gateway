// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! The macOS startup probe through the shipped binary (ADR-027 SBX.5): the
//! real run answers available, and each way it must not is refused by name.
//! The probe resolves the gateway's data folder in this process, so every
//! row runs under the private test home.
#![cfg(target_os = "macos")]

#[path = "common/private_home.rs"]
#[macro_use]
mod private_home;

#[path = "common/gateway_bin.rs"]
mod gateway_bin;

use std::path::Path;

use mcp_gateway::preview_sandbox::{CanaryPlace, Launcher, Refusal, probe_macos_with_helper};

async fn probe(launcher: Launcher, place: CanaryPlace) -> Result<(), Refusal> {
    let gateway = Path::new(gateway_bin::path());
    probe_macos_with_helper(gateway, launcher, place, &[]).await
}

/// S1: the canary in the data folder is refused with EPERM: available. What
/// this cannot prove: the run profile denies by default, so outside the
/// probe's home the canary is unreadable with or without its protected
/// entry, and there is no place both readable by default and in the data
/// folder. That the product's list reaches the plan is the lib row
/// `p10_the_probes_protected_list_is_the_products_own`.
#[tokio::test]
async fn s1_the_real_probe_answers_available() {
    require_private_home!();
    let got = probe(Launcher::AtItsPath, CanaryPlace::DataDir).await;
    assert_eq!(got, Ok(()));
}

/// S5: the call the web UI's route makes reaches that same run, kill check
/// included. Kills "macOS still answers unsupported".
#[tokio::test]
async fn s5_the_products_own_question_is_answered_yes() {
    require_private_home!();
    let gateway = Path::new(gateway_bin::path());
    let got = mcp_gateway::preview_sandbox::probe_with_helper(gateway).await;
    assert_eq!(got, Ok(()));
}

/// S2: with the launcher missing, the probe names the missing tool.
#[tokio::test]
async fn s2_a_missing_sandbox_exec_is_named() {
    require_private_home!();
    let got = probe(Launcher::Missing, CanaryPlace::DataDir).await;
    assert_eq!(got, Err(Refusal::MissingTool("/usr/bin/sandbox-exec")));
}

/// S3: a canary the profile lets the target read (inside the probe's own
/// home) is read, and the probe refuses: the sandbox does not confine.
#[tokio::test]
async fn s3_a_read_that_works_refuses_every_preview() {
    require_private_home!();
    let got = probe(Launcher::AtItsPath, CanaryPlace::ProbeHome).await;
    let Err(Refusal::Step(step)) = &got else {
        panic!("{got:?}");
    };
    assert!(step.contains("the sandbox does not confine"), "{step}");
}

/// S4: descriptors the gateway inherited without close-on-exec, of one, two
/// and three digits, never reach the helper through the probe's start step:
/// the probe still answers available. Started without that step, the same
/// helper refuses them, naming each of those three among them.
#[tokio::test]
async fn s4_stray_descriptors_never_reach_the_helper() {
    require_private_home!();
    use std::os::fd::{AsFd as _, AsRawFd};
    let mut stray = Vec::new();
    while stray
        .last()
        .is_none_or(|f: &std::fs::File| f.as_raw_fd() < 100)
    {
        let file = std::fs::File::open("/dev/null").unwrap();
        rustix::io::fcntl_setfd(file.as_fd(), rustix::io::FdFlags::empty()).unwrap();
        stray.push(file);
    }
    let numbers: Vec<i32> = stray.iter().map(AsRawFd::as_raw_fd).collect();
    let pick = |range: std::ops::Range<i32>| numbers.iter().copied().find(|n| range.contains(n));
    // Two and three digits are this row's own; one digit may already be
    // taken by what the test harness hands down (`cargo test` on macOS holds
    // 4, 5 and 9), which is just as stray, so any one-digit entry counts.
    let named: Vec<i32> = [pick(10..100), pick(100..1000)]
        .into_iter()
        .map(|n| n.expect("two and three digits"))
        .collect();
    let got = probe(Launcher::AtItsPath, CanaryPlace::DataDir).await;
    assert_eq!(got, Ok(()));

    let dir = tempfile::tempdir().unwrap();
    let base = std::fs::canonicalize(dir.path()).unwrap();
    let (home, kept) = (base.join("home"), base.join("kept"));
    std::fs::create_dir_all(&home).unwrap();
    std::fs::create_dir_all(&kept).unwrap();
    let plan = serde_json::json!({
        "target": ["/usr/bin/true"],
        "env": [["PATH", "/usr/bin:/bin"]],
        "mark": "s4",
        "profile": {"home": home, "protected": [kept]},
        "cpu": 5,
        "processes": 100,
    });
    let gateway_home = base.join("gateway");
    let out = gateway_bin::command(&gateway_home, gateway_bin::Inherit::Nothing)
        .arg("__preview-sandbox")
        .arg(plan.to_string())
        .output()
        .unwrap();
    let said = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(97), "{said}");
    let listed = said
        .split_once("inherited: [")
        .and_then(|(_, rest)| rest.split_once(']'))
        .map(|(list, _)| list.split(", ").map(str::to_owned).collect::<Vec<_>>());
    let listed = listed.unwrap_or_else(|| panic!("no descriptor list: {said}"));
    for number in named {
        let shown = number.to_string();
        assert!(listed.contains(&shown), "{number} not among {listed:?}");
    }
    let one_digit = listed.iter().any(|n| n.len() == 1);
    assert!(one_digit, "no one-digit descriptor among {listed:?}");
    drop(stray);
}
