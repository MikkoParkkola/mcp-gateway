// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! R31 through the route of a running gateway: when the sandbox refuses a
//! package because of its npm lock, the 422 the user sees holds nothing of
//! that lock. The gateway's `PATH` starts with a fake npm in the sudo-made
//! bind (readable inside the sandbox); its install step writes a lock that
//! names a package `x y<b>`, and both halves of that name must stay out of
//! the answer.
//!
//! What makes the absence mean something:
//! - r31-pre: the same carrier with a passing lock answers 200, listing a
//!   tool only the fake npm's installed program serves, so the gateway ran
//!   this npm, not one of the host's.
//! - In the slot rows the fake npm fails its own install step unless the
//!   lock it just wrote holds the canary, and r31-hook shows that failure
//!   comes back as the install step, not the lock check. So a refusal at the
//!   lock check means the lock the sandbox checked held the canary.
//! - The lib's unit row checks each slot's lock is refused by its own
//!   branch, from the same texts (`test_lock_canaries.rs`).

use std::ffi::OsString;
use std::path::Path;

use serde_json::{Value, json};

use super::lock_canaries::{CANARIES, SLOTS};
use super::npm_shim::{self, LOCK};
use super::{FIXTURE, Gateway, SudoDir, gateway_bin, sandbox_runs, sudo_dir, write_config};

/// The one tool the installed program serves.
const SERVED: &str = "r31-shim-served";
/// The start of every lock-check refusal; the fetch's elapsed time follows.
const AT_LOCK_CHECK: &str = "the command preview sandbox failed at the fetch's lock check (";
const AT_INSTALL: &str = "the command preview sandbox failed at the fetch's npm install (";
const TAIL: &str = " ms into the fetch step); the server can still be added without a preview";

/// Fails the install step unless the lock it just wrote names the canary.
const CANARY_IN_LOCK: &str = r#"if [ "$step" = install ]; then
  grep -qF 'x y<b>' "$pkg/package-lock.json" || exit 7
fi"#;

/// A sudo-made bind holding a fake npm and a hidden config folder, and a
/// gateway whose `PATH` finds that npm first.
struct Rig {
    _bind: SudoDir,
    gateway: Gateway,
    _home: tempfile::TempDir,
}

async fn rig(lock: &str, hook: &str) -> Option<Rig> {
    if !sandbox_runs(Path::new(gateway_bin::path())).await {
        return None;
    }
    let bind = sudo_dir()?;
    let hidden = bind.path().join("hidden");
    std::fs::create_dir(&hidden).expect("a folder for the r31 config");
    let yaml = hidden.join("r31.yaml");
    write_config(&yaml);
    // The installed program: the route fixture, its first tool renamed.
    let program = format!(
        "#!/bin/sh\nPATH=/usr/bin:/bin\n{}",
        FIXTURE
            .replace("@CANARY@", "/nonexistent-r31-canary")
            .replace("@CONTROL@", "/nonexistent-r31-control")
            .replace(r#""name":"canary""#, &format!(r#""name":"{SERVED}""#))
    );
    let bin = npm_shim::build(&bind.path().join("npm"), lock, hook, &program);
    let mut path = OsString::from(&bin);
    path.push(":/usr/bin:/bin");
    let home = tempfile::tempdir().expect("a home for the r31 gateway");
    let gateway = Gateway::start_on(home.path(), &yaml, Some(&path)).await;
    Some(Rig {
        _bind: bind,
        gateway,
        _home: home,
    })
}

/// A confirmed `npx mcp-shim` preview with the fake npm writing `lock`: the
/// status and the body, or `None` where this host skips.
async fn shim_preview(lock: &str, hook: &str) -> Option<(u16, Value)> {
    let rig = rig(lock, hook).await?;
    let answer = rig
        .gateway
        .confirmed(&json!({"name": "r31", "command": "npx mcp-shim"}))
        .await;
    rig.gateway.stop().await;
    Some(answer)
}

/// The elapsed milliseconds in a refusal that starts with `head`, or a panic
/// naming the body.
fn millis(body: &Value, head: &str) -> u64 {
    let error = body["error"].as_str().unwrap_or_default();
    error
        .strip_prefix(head)
        .and_then(|rest| rest.strip_suffix(TAIL))
        .and_then(|ms| ms.parse().ok())
        .unwrap_or_else(|| panic!("not a refusal at {head:?}: {body}"))
}

/// R31-pre, the carrier: with a passing lock the preview answers 200 listing
/// the one tool the fake npm installed, so the gateway's `PATH` reached it.
#[tokio::test]
async fn r31_pre_the_fake_npm_on_the_gateways_path_is_the_one_run() {
    require_private_home!();
    let Some((status, listed)) = shim_preview(LOCK, "").await else {
        return;
    };
    assert_eq!(status, 200, "{listed}");
    let mut names: Vec<&str> = listed["tools"]
        .as_array()
        .expect("tools")
        .iter()
        .filter_map(|t| t["name"].as_str())
        .collect();
    names.sort_unstable();
    assert_eq!(names, ["control", SERVED], "{listed}");
}

/// R31-hook, the hook's positive control: on a lock without the canary the
/// fake npm fails its install step, and the answer names that step.
#[tokio::test]
async fn r31_hook_a_lock_without_the_canary_fails_at_npm_install() {
    require_private_home!();
    let Some((status, body)) = shim_preview(LOCK, CANARY_IN_LOCK).await else {
        return;
    };
    assert_eq!(status, 422, "{body}");
    millis(&body, AT_INSTALL);
}

/// One slot: 422 at the lock check, and neither half of the canary name
/// anywhere in the body.
async fn slot_row(name: &str) {
    let slot = SLOTS.iter().find(|s| s.name == name).expect("a slot");
    let Some((status, body)) = shim_preview(slot.lock, CANARY_IN_LOCK).await else {
        return;
    };
    assert_eq!(status, 422, "{name}: {body}");
    // The step named, not the rest of the sentence: r31-body pins that, so a
    // red proof that changes the wording fails one slot row, not all four.
    let error = body["error"].as_str().unwrap_or_default();
    assert!(
        error.starts_with(AT_LOCK_CHECK.trim_end_matches(" (")),
        "{name}: {body}"
    );
    let text = body.to_string();
    for canary in CANARIES {
        assert!(!text.contains(canary), "{name}: {canary:?} leaked: {text}");
    }
}

#[tokio::test]
async fn r31_key_the_lock_entrys_name_stays_out_of_the_422() {
    require_private_home!();
    slot_row("key").await;
}

#[tokio::test]
async fn r31_peer_a_peers_name_stays_out_of_the_422() {
    require_private_home!();
    slot_row("peer").await;
}

#[tokio::test]
async fn r31_dep_range_a_dependencys_name_stays_out_of_the_422() {
    require_private_home!();
    slot_row("dep-range").await;
}

#[tokio::test]
async fn r31_dep_missing_a_missing_dependencys_name_stays_out_of_the_422() {
    require_private_home!();
    slot_row("dep-missing").await;
}

/// R31-body: the whole answer for one slot, spelled out once. Only the
/// elapsed milliseconds vary.
#[tokio::test]
async fn r31_body_the_lock_refusal_is_the_gateways_own_words() {
    require_private_home!();
    let Some((status, body)) = shim_preview(SLOTS[0].lock, CANARY_IN_LOCK).await else {
        return;
    };
    assert_eq!(status, 422, "{body}");
    let ms = millis(&body, AT_LOCK_CHECK);
    assert_eq!(
        body,
        json!({"error": format!("{AT_LOCK_CHECK}{ms}{TAIL}")}),
        "{body}"
    );
}
