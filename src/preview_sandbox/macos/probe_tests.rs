// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! The macOS probe's judge, one row per outcome of ADR-027 SBX.5: only a
//! target that ran and was refused its read with EPERM answers available.

use super::{Answer, judge};
use crate::preview_sandbox::Refusal;

const CANARY: &str = "/private/var/data/preview-probe-1/canary";

fn answer(status: i32, stdout: &str, stderr: &str) -> Answer {
    Answer {
        status: Some(status),
        stdout: stdout.to_owned(),
        stderr: stderr.to_owned(),
    }
}

/// `judge`'s refusal text, which must hold `why`.
fn refused(got: &Answer, why: &str) {
    match judge(got, CANARY) {
        Ok(()) => panic!("available, expected a refusal naming {why:?}: {got:?}"),
        Err(Refusal::Step(step)) => assert!(step.contains(why), "{step:?} lacks {why:?}"),
        Err(other) => panic!("{other:?}, expected a step naming {why:?}"),
    }
}

#[test]
fn p1_a_read_refused_with_eperm_is_available() {
    let denied = format!("cat: {CANARY}: Operation not permitted\n");
    assert_eq!(
        judge(&answer(0, "started\nexit=1\n", &denied), CANARY),
        Ok(())
    );
}

#[test]
fn p2_the_helpers_own_refusal_is_its_step() {
    let said = "preview-sandbox: refused at finding /usr/bin/sandbox-exec (gone)\n";
    let got = judge(&answer(97, "", said), CANARY);
    assert_eq!(
        got,
        Err(Refusal::Step("finding /usr/bin/sandbox-exec (gone)".into()))
    );
}

#[test]
fn p3_a_target_that_never_started_is_refused() {
    refused(
        &answer(71, "", "sandbox-exec: no\n"),
        "never started: sandbox-exec: no",
    );
    refused(
        &answer(1, "", ""),
        "never started: no words, exit status Some(1)",
    );
    // A late "started" is not a start: it must be the first line.
    let late = "noise\nstarted\nexit=1\n";
    let denied = format!("cat: {CANARY}: Operation not permitted\n");
    refused(&answer(0, late, &denied), "never started");
}

#[test]
fn p4_a_read_that_worked_is_refused() {
    refused(
        &answer(0, "started\nprobe canary\nexit=0\n", ""),
        "the sandbox does not confine",
    );
}

#[test]
fn p5_not_found_never_counts_as_confined() {
    let missing = format!("cat: {CANARY}: No such file or directory\n");
    refused(&answer(0, "started\nexit=1\n", &missing), "not found");
}

#[test]
fn p6_only_the_whole_denial_line_counts() {
    // The words inside a longer line, or for another path, prove nothing.
    for line in [
        format!("cat: {CANARY}: Operation not permitted (but)"),
        format!("x cat: {CANARY}: Operation not permitted"),
        "cat: /other: Operation not permitted".to_owned(),
        format!("cat: {CANARY}: Permission denied"),
    ] {
        refused(
            &answer(0, "started\nexit=1\n", &format!("{line}\n")),
            "failed for another reason",
        );
    }
    // A denial line with no failing status proves nothing either.
    let denied = format!("cat: {CANARY}: Operation not permitted\n");
    refused(
        &answer(0, "started\n", &denied),
        "failed for another reason",
    );
}

#[test]
fn p7_a_refusal_line_is_escaped() {
    let got = judge(&answer(1, "", "\u{1b}[31mred\n"), CANARY);
    let Err(Refusal::Step(step)) = got else {
        panic!("{got:?}");
    };
    assert!(!step.contains('\u{1b}'), "{step:?}");
}

/// P9: a protected path drops out of the list only when it does not exist;
/// one that exists but cannot be resolved (here behind a folder with no
/// search permission) refuses the probe; a good one is kept resolved.
#[test]
fn p9_only_a_missing_protected_path_drops_out() {
    use std::os::unix::fs::PermissionsExt as _;
    let root = tempfile::tempdir().unwrap();
    let base = std::fs::canonicalize(root.path()).unwrap();
    let kept = base.join("kept");
    std::fs::create_dir(&kept).unwrap();
    let missing = base.join("missing");
    let got = super::resolve_protected(&[kept.clone(), missing]).unwrap();
    assert_eq!(got, [kept.to_str().unwrap()]);

    let locked = base.join("locked");
    std::fs::create_dir_all(locked.join("inner")).unwrap();
    std::fs::set_permissions(&locked, std::fs::Permissions::from_mode(0o000)).unwrap();
    let got = super::resolve_protected(&[locked.join("inner")]);
    std::fs::set_permissions(&locked, std::fs::Permissions::from_mode(0o700)).unwrap();
    let Err(Refusal::Step(step)) = got else {
        panic!("a path that exists but cannot be resolved was {got:?}");
    };
    assert!(step.contains("cannot be resolved"), "{step}");
}

/// P8: the probe stays dark. On macOS the gateway's own availability check
/// still answers that this system has no sandbox in this release, whatever
/// the new probe would say, until the macOS flip wires it in.
#[cfg(target_os = "macos")]
#[tokio::test]
async fn p8_macos_previews_stay_refused_until_the_flip() {
    let got = crate::preview_sandbox::availability().await;
    assert_eq!(got, Err(Refusal::Unsupported));
}
