// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! R31 through the route of a running gateway: when the sandbox refuses a
//! package because of its npm lock, the 422 the user sees holds nothing of
//! that lock. The gateway's `PATH` starts with a fake npm in the sudo-made
//! bind (readable inside the sandbox), whose install step writes a lock
//! naming a canary package.
//!
//! Two guards keep a lock out of the answer: only the failed step crosses the
//! sandbox's control socket, never the lock check's reason, and that reason
//! never quotes a name outside npm's grammar. The four slot rows' canary,
//! `x y<b>`, is outside the grammar, so they fail only when both guards do;
//! the registry-name row's canary is a valid name the reason does quote, so
//! it fails when the control socket alone lets the reason through.
//!
//! What makes the absence mean something:
//! - r31-pre: the same carrier with a passing lock answers 200, listing a
//!   tool only the fake npm's installed program serves, so the gateway ran
//!   this npm, not one of the host's.
//! - In the slot rows the fake npm fails its own install step unless the
//!   lock it just wrote holds the canary, and r31-hook shows that failure
//!   comes back as the install step, not the lock check. So a refusal at the
//!   lock check means the lock the sandbox checked held the canary.
//! - Each slot row compares the raw body, byte for byte, with the gateway's
//!   own sentence (only the milliseconds vary), so no escaped, encoded or
//!   cut-off part of a canary can pass.
//! - The lib's unit row checks each lock is refused by its own branch, from
//!   the same texts (`test_lock_canaries.rs`).

use std::ffi::OsString;

use serde_json::{Value, json};

use super::lock_canaries::{CANARIES, REGISTRY_CANARY, REGISTRY_NAME, SLOTS, Slot};
use super::npm_shim::{self, LOCK};
use super::{FIXTURE, rig};

/// The one tool the installed program serves, beside the fixture's `control`.
const SERVED: &str = "r31-shim-served";
/// The raw 422 for a refused lock, around the fetch's elapsed milliseconds.
const LOCK_CHECK_HEAD: &str =
    r#"{"error":"the command preview sandbox failed at the fetch's lock check ("#;
const LOCK_CHECK_TAIL: &str =
    r#" ms into the fetch step); the server can still be added without a preview"}"#;
const AT_INSTALL: &str = "the command preview sandbox failed at the fetch's npm install (";

/// Fails the install step unless the lock it just wrote holds `canary`.
fn canary_in_lock(canary: &str) -> String {
    format!(
        r#"if [ "$step" = install ]; then
  grep -qF '{canary}' "$pkg/package-lock.json" || exit 7
fi"#
    )
}

/// A confirmed `npx mcp-shim` preview with the fake npm writing `lock`: the
/// status and the raw body, or `None` where this host skips.
async fn shim_preview(lock: &str, hook: &str) -> Option<(u16, String)> {
    // The installed program: the route fixture, its first tool renamed.
    let program = format!(
        "#!/bin/sh\nPATH=/usr/bin:/bin\n{}",
        FIXTURE
            .replace("@CANARY@", "/nonexistent-r31-canary")
            .replace("@CONTROL@", "/nonexistent-r31-control")
            .replace(r#""name":"canary""#, &format!(r#""name":"{SERVED}""#))
    );
    let rig = rig("r31", |bind| {
        let mut path = OsString::from(npm_shim::build(&bind.join("npm"), lock, hook, &program));
        path.push(":/usr/bin:/bin");
        Some(path)
    })
    .await?;
    let answer = rig
        .gateway
        .confirmed_text(&json!({"name": "r31", "command": "npx mcp-shim"}))
        .await;
    rig.gateway.stop().await;
    Some(answer)
}

/// R31-pre, the carrier: with a passing lock the preview answers 200 listing
/// the tool the fake npm installed, so the gateway's `PATH` reached it.
#[tokio::test]
async fn r31_pre_the_fake_npm_on_the_gateways_path_is_the_one_run() {
    require_private_home!();
    let Some((status, text)) = shim_preview(LOCK, "").await else {
        return;
    };
    assert_eq!(status, 200, "{text}");
    let listed: Value = serde_json::from_str(&text).expect("a JSON listing");
    let mut names: Vec<&str> = listed["tools"]
        .as_array()
        .expect("tools")
        .iter()
        .filter_map(|t| t["name"].as_str())
        .collect();
    names.sort_unstable();
    assert_eq!(names, ["control", SERVED], "{text}");
}

/// R31-hook, the hook's positive control: on a lock without the canary the
/// fake npm fails its install step, and the answer names that step.
#[tokio::test]
async fn r31_hook_a_lock_without_the_canary_fails_at_npm_install() {
    require_private_home!();
    let Some((status, text)) = shim_preview(LOCK, &canary_in_lock("x y<b>")).await else {
        return;
    };
    assert_eq!(status, 422, "{text}");
    let body: Value = serde_json::from_str(&text).expect("a JSON error");
    let error = body["error"].as_str().unwrap_or_default();
    assert!(error.starts_with(AT_INSTALL), "{text}");
}

/// One slot whose lock holds `canary`: no canary anywhere in the raw body,
/// and the body exactly the gateway's own sentence, only the milliseconds
/// free.
async fn slot_row(slot: &Slot, canary: &str) {
    let name = slot.name;
    let Some((status, text)) = shim_preview(slot.lock, &canary_in_lock(canary)).await else {
        return;
    };
    // The canaries first, so a red run names the leak.
    for leaked in CANARIES.into_iter().chain([REGISTRY_CANARY]) {
        assert!(!text.contains(leaked), "{name}: {leaked:?} leaked: {text}");
    }
    assert_eq!(status, 422, "{name}: {text}");
    let ms = text
        .strip_prefix(LOCK_CHECK_HEAD)
        .and_then(|rest| rest.strip_suffix(LOCK_CHECK_TAIL))
        .filter(|ms| !ms.is_empty() && ms.bytes().all(|b| b.is_ascii_digit()))
        .unwrap_or_else(|| panic!("{name}: not the lock check's own answer: {text}"));
    assert_eq!(text, format!("{LOCK_CHECK_HEAD}{ms}{LOCK_CHECK_TAIL}"));
}

fn slot(name: &str) -> &'static Slot {
    SLOTS.iter().find(|s| s.name == name).expect("a slot")
}

#[tokio::test]
async fn r31_key_the_lock_entrys_name_stays_out_of_the_422() {
    require_private_home!();
    slot_row(slot("key"), "x y<b>").await;
}

#[tokio::test]
async fn r31_peer_a_peers_name_stays_out_of_the_422() {
    require_private_home!();
    slot_row(slot("peer"), "x y<b>").await;
}

#[tokio::test]
async fn r31_dep_range_a_dependencys_name_stays_out_of_the_422() {
    require_private_home!();
    slot_row(slot("dep-range"), "x y<b>").await;
}

#[tokio::test]
async fn r31_dep_missing_a_missing_dependencys_name_stays_out_of_the_422() {
    require_private_home!();
    slot_row(slot("dep-missing"), "x y<b>").await;
}

/// The control socket alone: the lock check quotes this registry name in
/// its own reason (the unit row), and it still never reaches the 422.
#[tokio::test]
async fn r31_registry_name_a_quotable_name_stays_out_of_the_422() {
    require_private_home!();
    slot_row(&REGISTRY_NAME, REGISTRY_CANARY).await;
}
