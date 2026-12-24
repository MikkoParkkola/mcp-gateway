// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! The macOS probe's judge, one row per outcome of ADR-027 SBX.5: only a
//! reader that started, ended normally with a non-zero status and was
//! refused its read with EPERM answers available.

use super::{Answer, judge, plan_processes, resolve_protected};
use crate::preview_sandbox::Refusal;

const CANARY: &str = "/private/var/data/preview-probe-1/canary";

fn answer(status: Option<i32>, stdout: &str, stderr: &str) -> Answer {
    Answer {
        status,
        stdout: stdout.to_owned(),
        stderr: stderr.to_owned(),
    }
}

fn denied() -> String {
    format!("cat: {CANARY}: Operation not permitted\n")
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
    let got = judge(&answer(Some(1), "started\n", &denied()), CANARY);
    assert_eq!(got, Ok(()));
}

#[test]
fn p2_the_helpers_own_refusal_is_its_step() {
    let said = "preview-sandbox: refused at finding /usr/bin/sandbox-exec (gone)\n";
    let got = judge(&answer(Some(97), "", said), CANARY);
    assert_eq!(
        got,
        Err(Refusal::Step("finding /usr/bin/sandbox-exec (gone)".into()))
    );
}

#[test]
fn p3_a_target_that_never_started_is_refused() {
    let no = "sandbox-exec: no\n";
    refused(&answer(Some(71), "", no), "never started: sandbox-exec: no");
    let silent = "never started: no words, exit status Some(1)";
    refused(&answer(Some(1), "", ""), silent);
    // A late "started" is not a start: it must be the first line.
    refused(
        &answer(Some(1), "noise\nstarted\n", &denied()),
        "never started",
    );
}

#[test]
fn p4_a_read_that_worked_is_refused() {
    let read = answer(Some(0), "started\nprobe canary\n", "");
    refused(&read, "the sandbox does not confine");
    // Status 0 wins over any words: the denial line with a clean exit.
    refused(&answer(Some(0), "started\n", &denied()), "does not confine");
}

#[test]
fn p5_not_found_never_counts_as_confined() {
    let missing = format!("cat: {CANARY}: No such file or directory\n");
    refused(&answer(Some(1), "started\n", &missing), "not found");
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
        let got = answer(Some(1), "started\n", &format!("{line}\n"));
        refused(&got, "failed for another reason");
    }
    // A reader ended by a signal proves nothing, whatever it said.
    refused(&answer(None, "started\n", &denied()), "ended by a signal");
}

#[test]
fn p7_a_refusal_line_is_escaped() {
    let said = "preview-sandbox: refused at a\u{1b}[31mb\n";
    let got = judge(&answer(Some(97), "", said), CANARY);
    assert_eq!(got, Err(Refusal::Step("a\\u{1b}[31mb".into())));
    let got = judge(&answer(Some(1), "", "\u{1b}[31mred\n"), CANARY);
    let Err(Refusal::Step(step)) = got else {
        panic!("{got:?}");
    };
    assert!(!step.contains('\u{1b}'), "{step:?}");
}

/// P9: a protected path drops out of the list only when not even its entry
/// exists; a looping link and a dangling link exist and refuse; a good one
/// is kept resolved.
#[test]
fn p9_only_a_missing_protected_path_drops_out() {
    use std::os::unix::fs::PermissionsExt as _;
    let root = tempfile::tempdir().unwrap();
    let base = std::fs::canonicalize(root.path()).unwrap();
    let kept = base.join("kept");
    std::fs::create_dir(&kept).unwrap();
    let got = resolve_protected(&[kept.clone(), base.join("missing")]).unwrap();
    assert_eq!(got, [kept.to_str().unwrap()]);

    let (one, two) = (base.join("one"), base.join("two"));
    std::os::unix::fs::symlink(&two, &one).unwrap();
    std::os::unix::fs::symlink(&one, &two).unwrap();
    let dangling = base.join("dangling");
    std::os::unix::fs::symlink(base.join("nowhere"), &dangling).unwrap();
    for path in [one, dangling] {
        let got = resolve_protected(std::slice::from_ref(&path));
        let Err(Refusal::Step(step)) = &got else {
            panic!("{} was {got:?}", path.display());
        };
        assert!(step.contains("cannot be resolved"), "{step}");
    }

    // An entry behind a folder the probe may not search is not known to be
    // absent: it refuses too.
    let locked = base.join("locked");
    std::fs::create_dir_all(locked.join("inner")).unwrap();
    std::fs::set_permissions(&locked, std::fs::Permissions::from_mode(0o000)).unwrap();
    let got = resolve_protected(&[locked.join("inner"), locked.join("missing")]);
    std::fs::set_permissions(&locked, std::fs::Permissions::from_mode(0o700)).unwrap();
    let Err(Refusal::Step(step)) = &got else {
        panic!("behind a locked folder: {got:?}");
    };
    assert!(step.contains("cannot be resolved"), "{step}");
}

/// P12: a folder name already taken (left by a crash, or planted) never
/// switches the probe off: the next try takes a new name, and the taken
/// entry is neither used nor removed; only names taken every time refuse.
#[cfg(target_os = "macos")]
#[test]
fn p12_a_taken_folder_name_takes_the_next() {
    use super::super::probe_run::{Made, fresh_folder};
    let root = tempfile::tempdir().unwrap();
    let base = std::fs::canonicalize(root.path()).unwrap();
    let taken = base.join("probe-taken");
    std::fs::create_dir(&taken).unwrap();
    std::fs::write(taken.join("keep"), b"not the probe's").unwrap();
    let mut names = ["taken", "free"].into_iter().map(str::to_owned);
    let mut made = Made(Vec::new());
    let got = fresh_folder(&base, "probe", || names.next().unwrap(), &mut made).unwrap();
    assert_eq!(got, base.join("probe-free"));
    assert_eq!(made.0, [base.join("probe-free")]);
    drop(made);
    assert!(taken.join("keep").exists(), "the taken folder was touched");
    assert!(
        !base.join("probe-free").exists(),
        "the probe's own folder stayed"
    );

    let mut made = Made(Vec::new());
    let always = fresh_folder(&base, "probe", || "taken".to_owned(), &mut made);
    let Err(Refusal::Step(step)) = always else {
        panic!("{always:?}");
    };
    assert!(step.contains("fresh names in a row were taken"), "{step}");
    assert!(made.0.is_empty());
}

/// P11: the plan's process count is the gateway's own limit minus the
/// headroom; a limit the plan cannot carry refuses by name.
#[test]
fn p11_a_process_limit_the_plan_cannot_carry_refuses() {
    assert_eq!(plan_processes(Some(2666)), Ok(2410));
    assert_eq!(plan_processes(Some(1_000_256)), Ok(1_000_000));
    for limit in [None, Some(256), Some(10), Some(1_000_257)] {
        let Err(Refusal::Step(step)) = plan_processes(limit) else {
            panic!("{limit:?} was carried");
        };
        assert!(
            step.contains("a process limit the plan cannot carry"),
            "{step}"
        );
    }
}

/// P10: the probe's protected list is the product's own: the gateway's data
/// folder (macOS has no config-folder lookup) and the route's extra folder,
/// resolved.
#[cfg(target_os = "macos")]
#[test]
fn p10_the_probes_protected_list_is_the_products_own() {
    use crate::preview_sandbox::own_paths::gateway_own_paths;
    let extra = tempfile::tempdir().unwrap();
    let extra = [std::fs::canonicalize(extra.path()).unwrap()];
    let got = super::super::probe_run::protected_list(&extra).unwrap();
    let want: Vec<String> = gateway_own_paths(&extra)
        .iter()
        .filter_map(|p| std::fs::canonicalize(p).ok())
        .map(|p| p.to_str().unwrap().to_owned())
        .collect();
    assert_eq!(got, want);
    // The data folder is in the list whenever it exists (this row makes
    // nothing in the gateway's own folders).
    let data = crate::config_persistence::gateway_data_dir();
    if let Ok(data) = std::fs::canonicalize(&data) {
        assert!(got.contains(&data.to_str().unwrap().to_owned()), "{got:?}");
    }
    assert!(
        got.contains(&extra[0].to_str().unwrap().to_owned()),
        "{got:?}"
    );
    assert!(gateway_own_paths(&[]).contains(&crate::config_persistence::gateway_data_dir()));
}

/// P13: the plan the probe really runs: the reader on the canary, the given
/// home, untranslated words, and a protected list holding the gateway's data
/// folder and the route's extra folder. The data folder is made here, as the
/// probe makes it, under the private test home, and removed again if this
/// row made it and it is still empty (another row may use it meanwhile).
#[cfg(target_os = "macos")]
#[test]
fn p13_the_probes_plan_holds_the_data_folder_and_the_extra_path() {
    let data = crate::config_persistence::gateway_data_dir();
    let made = !data.exists();
    std::fs::create_dir_all(&data).unwrap();
    let canonical = std::fs::canonicalize(&data).unwrap();
    let extra = tempfile::tempdir().unwrap();
    let extra = [std::fs::canonicalize(extra.path()).unwrap()];
    let plan = super::super::probe_run::probe_plan("/the/canary", "/the/home".into(), &extra, "id");
    if made {
        // Not recursive: a folder another row has written into stays.
        let _ = std::fs::remove_dir(&data);
    }
    let plan = plan.unwrap();
    let data = canonical;
    let reader = super::super::probe_run::READER;
    assert_eq!(plan.target, ["/bin/sh", "-c", reader, "sh", "/the/canary"]);
    assert_eq!(plan.profile.home, "/the/home");
    assert!(
        plan.env.contains(&("LC_ALL".into(), "C".into())),
        "{:?}",
        plan.env
    );
    let protected = &plan.profile.protected;
    assert!(
        protected.contains(&data.to_str().unwrap().to_owned()),
        "{protected:?}"
    );
    assert!(
        protected.contains(&extra[0].to_str().unwrap().to_owned()),
        "{protected:?}"
    );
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
