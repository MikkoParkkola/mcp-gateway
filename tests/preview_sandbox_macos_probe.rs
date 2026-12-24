// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! The macOS startup probe through the shipped binary (ADR-027 SBX.5): the
//! real run answers available, and each way it must not is refused by name.
//! The probe resolves the gateway's data folder in this process, so every
//! row runs under the private test home, which puts that folder outside
//! `/Users`: there only the product's protected list can deny the canary.
#![cfg(target_os = "macos")]

#[path = "common/private_home.rs"]
#[macro_use]
mod private_home;

#[path = "common/gateway_bin.rs"]
mod gateway_bin;

use std::path::Path;

use mcp_gateway::preview_sandbox::{CanaryPlace, Refusal, probe_macos_with_helper};

const SANDBOX_EXEC: &str = "/usr/bin/sandbox-exec";

async fn probe(sandbox_exec: &str, place: CanaryPlace) -> Result<(), Refusal> {
    let gateway = Path::new(gateway_bin::path());
    probe_macos_with_helper(gateway, Path::new(sandbox_exec), place).await
}

/// S1: the canary in the data folder, hidden only by the product's own list,
/// is refused with EPERM: available.
#[tokio::test]
async fn s1_the_real_probe_answers_available() {
    require_private_home!();
    assert_eq!(probe(SANDBOX_EXEC, CanaryPlace::DataDir).await, Ok(()));
}

/// S2: with no launcher where the probe looks, it names the missing tool.
#[tokio::test]
async fn s2_a_missing_sandbox_exec_is_named() {
    require_private_home!();
    let got = probe("/no/such/sandbox-exec", CanaryPlace::DataDir).await;
    assert_eq!(got, Err(Refusal::MissingTool("/usr/bin/sandbox-exec")));
}

/// S4: descriptors the gateway inherited without close-on-exec, one of them
/// two digits long, never reach the helper through the probe's start step:
/// the probe still answers available. Started without that step, the same
/// helper refuses them.
#[tokio::test]
async fn s4_stray_descriptors_never_reach_the_helper() {
    require_private_home!();
    use std::os::fd::{AsFd as _, AsRawFd as _};
    let mut stray = Vec::new();
    while stray
        .last()
        .is_none_or(|f: &std::fs::File| f.as_raw_fd() < 12)
    {
        let file = std::fs::File::open("/dev/null").unwrap();
        rustix::io::fcntl_setfd(file.as_fd(), rustix::io::FdFlags::empty()).unwrap();
        stray.push(file);
    }
    assert_eq!(probe(SANDBOX_EXEC, CanaryPlace::DataDir).await, Ok(()));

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
    assert!(
        said.contains("checking descriptors (inherited: ["),
        "{said}"
    );
    drop(stray);
}

/// S3: a canary the profile lets the target read (inside the probe's own
/// home) is read, and the probe refuses: the sandbox does not confine.
#[tokio::test]
async fn s3_a_read_that_works_refuses_every_preview() {
    require_private_home!();
    let got = probe(SANDBOX_EXEC, CanaryPlace::ProbeHome).await;
    let Err(Refusal::Step(step)) = &got else {
        panic!("{got:?}");
    };
    assert!(step.contains("the sandbox does not confine"), "{step}");
}
