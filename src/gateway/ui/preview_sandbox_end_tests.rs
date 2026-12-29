// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! What the command preview route says about the processes an end killed or
//! found and did not kill: by pid only, and nothing where there are none.

use super::*;
use crate::preview_sandbox::preview::{Ended, GroupKill};

/// The answer to an end that reported in time and was not clean: it names no
/// time limit, since none passed.
const UNCLEAN_TEXT: &str = "the preview's end could not be confirmed";

/// One run of F1, which lists its tools, whose end reports `ended`.
async fn run_ending(ended: Ended) -> Response {
    run_f1_ending(&[], ended).await
}

/// One run of F1 with `knobs` whose end reports `ended`.
async fn run_f1_ending(knobs: &[(&str, &str)], ended: Ended) -> Response {
    seam::end_as(ended);
    run_f1(knobs).await.1
}

/// A running F1 that leads its own process group, as a macOS preview does;
/// the row gets the bare child and builds its own preview around it. It stays
/// when its input ends: the route closes that just before its kill, and a
/// group that emptied by itself is rightly not named as killed.
#[cfg(target_os = "macos")]
fn leading_f1() -> (Server, tokio::process::Child) {
    use std::process::Stdio;
    let home = tempfile::tempdir().expect("a folder for F1");
    let script = home.path().join("f1.sh");
    std::fs::write(&script, format!("{F1}\nexec sleep 300\n")).expect("F1's script");
    let child = tokio::process::Command::new("sh")
        .arg(&script)
        .env("RECORD", home.path().join("record"))
        .current_dir(home.path())
        .process_group(0)
        .kill_on_drop(true)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("F1 starts");
    (Server(home), child)
}

/// F1 dying before it answers, as a server killed for its memory does.
const DIES: &[(&str, &str)] = &[("ON_INIT", "kill")];

/// The kill of group 122, taken or not.
fn group(killed: bool) -> GroupKill {
    GroupKill { pid: 122, killed }
}

/// A clean end names the group it killed and the processes outside it.
#[tokio::test(flavor = "current_thread")]
async fn a_clean_end_names_the_processes_it_killed() {
    let response = run_ending(Ended {
        clean: true,
        group: Some(group(true)),
        killed: vec![123, 124],
        ..Ended::default()
    })
    .await;
    let (status, body) = opened(response).await;
    assert_eq!(status, 200, "body {body}");
    assert_eq!(body["preview"]["teardown"]["group"], json!(122));
    assert_eq!(body["preview"]["teardown"]["killed"], json!([123, 124]));
}

/// A real end with nothing to name, which is every Linux end, answers
/// exactly these members and no more; only the two measured times vary. The
/// one difference from before the pids: `preview.stopped`, always true and
/// read by nobody, is no longer there.
#[tokio::test(flavor = "current_thread")]
async fn an_end_with_nothing_to_name_adds_nothing_to_the_answer() {
    let (_server, response) = run_f1(&[]).await;
    let (status, mut body) = opened(response).await;
    assert_eq!(status, 200, "body {body}");
    for measured in ["/preview/elapsed_ms", "/preview/teardown/ms"] {
        let time = body.pointer_mut(measured).expect("a measured time");
        assert!(time.is_u64(), "{measured}: {time}");
        *time = json!(0);
    }
    assert_eq!(
        body,
        json!({
            "preview": {
                "transport": "stdio",
                "url": null,
                "package": null,
                "truncated": false,
                "elapsed_ms": 0,
                "isolation": {
                    "os": "linux",
                    "readable": ["/usr", "/etc/ssl"],
                    "hidden": ["/etc/shadow"],
                    "writable": ["/home/preview"],
                    "network": {"fetch": "registry.npmjs.org", "run": "none"},
                    "cleanup": "process namespace killed",
                    "memory": "a hard limit: no process of the preview can map more than 4 GiB (RLIMIT_AS)",
                },
                "teardown": {"ms": 0},
            },
            "tools": [],
            "withheld_tools": [],
        })
    );
}

/// An end that is not clean names, apart, what was killed and what was found
/// and not killed, the preview's group included. The kills' own end is open
/// only when the scan did not settle.
#[tokio::test(flavor = "current_thread")]
async fn an_unclean_end_names_what_it_killed_and_what_it_did_not() {
    let response = run_ending(Ended {
        group: Some(group(true)),
        killed: vec![123, 125],
        left: vec![124],
        unsettled: true,
        ..Ended::default()
    })
    .await;
    answered(
        response,
        500,
        &format!(
            "{UNCLEAN_TEXT}; process group 122 killed; \
             processes killed, end not confirmed: 123, 125; processes found, not killed: 124; \
             other processes may be left"
        ),
    )
    .await;
    let response = run_ending(Ended {
        group: Some(group(true)),
        killed: vec![123, 125],
        ..Ended::default()
    })
    .await;
    answered(
        response,
        500,
        &format!("{UNCLEAN_TEXT}; process group 122 killed; processes killed: 123, 125"),
    )
    .await;
    let response = run_ending(Ended {
        group: Some(group(false)),
        ..Ended::default()
    })
    .await;
    answered(
        response,
        500,
        &format!("{UNCLEAN_TEXT}; process group 122 not killed"),
    )
    .await;
}

/// A scan that could not look at every process, and has nobody to name, says
/// that rather than nothing: silence would read as nobody left.
#[tokio::test(flavor = "current_thread")]
async fn a_scan_that_names_nobody_but_did_not_settle_says_so() {
    let response = run_ending(Ended {
        group: Some(group(true)),
        unsettled: true,
        ..Ended::default()
    })
    .await;
    answered(
        response,
        500,
        &format!(
            "{UNCLEAN_TEXT}; process group 122 killed; \
             it is not known which processes are left"
        ),
    )
    .await;
}

/// A clean end after the memory watchdog killed the preview.
fn over_memory() -> Ended {
    Ended {
        clean: true,
        cause: Some("its processes together passed 4 GiB"),
        ..Ended::default()
    }
}

/// A preview its memory watchdog killed before it answered says so, with the
/// status and the shape of any server that died before it answered.
#[tokio::test(flavor = "current_thread")]
async fn a_preview_killed_for_its_memory_says_why() {
    let response = run_f1_ending(DIES, over_memory()).await;
    let exited = PreviewFailure::Exited(None).status().as_u16();
    assert_eq!(exited, 502, "premise: how a Linux server that dies answers");
    answered(
        response,
        exited,
        "the preview was killed: its processes together passed 4 GiB",
    )
    .await;
}

/// Kills "the reason hides the pids": a preview killed for its memory before
/// it answered still names what its end killed, after the reason.
#[tokio::test(flavor = "current_thread")]
async fn a_preview_killed_for_its_memory_names_what_its_end_killed() {
    let ended = Ended {
        group: Some(group(true)),
        killed: vec![123, 125],
        ..over_memory()
    };
    answered(
        run_f1_ending(DIES, ended).await,
        502,
        "the preview was killed: its processes together passed 4 GiB; \
         process group 122 killed; processes killed: 123, 125",
    )
    .await;
}

/// A listing finished before the watchdog's kill stands, as it does when a
/// server exits just after its listing (`r5p`), and the answer still gives
/// the kill's reason.
#[tokio::test(flavor = "current_thread")]
async fn a_listing_finished_before_the_memory_kill_answers_200_with_the_reason() {
    seam::end_as(over_memory());
    let (_server, response) = run_f1(&[("TOOLS", &two_tools())]).await;
    let (status, body) = opened(response).await;
    assert_eq!(status, 200, "body {body}");
    assert_eq!(body["tools"].as_array().map(Vec::len), Some(2));
    assert_eq!(
        body["preview"]["teardown"]["cause"],
        json!("its processes together passed 4 GiB")
    );
}

/// No answer about an end calls a process "stopped" or "gone", in a member's
/// name or in a text: the words claim more than a macOS end knows.
#[tokio::test(flavor = "current_thread")]
async fn no_answer_about_an_end_says_stopped_or_gone() {
    let named = Ended {
        clean: true,
        group: Some(group(true)),
        killed: vec![123],
        ..Ended::default()
    };
    let unmeasured = Ended {
        cause: Some("its memory could not be measured"),
        ..named.clone()
    };
    let unclean = Ended {
        clean: false,
        left: vec![124],
        ..unmeasured.clone()
    };
    let unknown = Ended {
        unsettled: true,
        home_unconfirmed: true,
        ..Ended::default()
    };
    for (dies, ended) in [
        (false, named),
        (true, unmeasured),
        (false, unclean),
        (false, unknown),
    ] {
        let shown = format!("{ended:?}");
        let knobs = if dies { DIES } else { &[] };
        let (_, body) = opened(run_f1_ending(knobs, ended).await).await;
        let body = body.to_string();
        for word in ["stopped", "gone"] {
            assert!(!body.contains(word), "{word:?} after {shown}: {body}");
        }
    }
}

/// Kills "a slow detach hides the pids": the group kill and the scan are done
/// before the home image is detached, so an answer given while the detach
/// still runs names them, and says only the home's cleanup is open. The
/// detach is waited for, not killed: it finishes later and frees the slot.
#[cfg(target_os = "macos")]
#[tokio::test(flavor = "current_thread")]
#[expect(
    clippy::await_holding_lock,
    reason = "one real image at a time, until the row ends; the row's runtime runs nothing else"
)]
async fn a_detach_past_the_limit_still_names_the_processes() {
    use crate::preview_sandbox::macos_launch::{held_detach_preview, real_tool_rows};
    let _serial = real_tool_rows();
    let (_server, mut child) = leading_f1();
    let leader = child.id().expect("a running leader");
    let (stdin, stdout, stderr) = (child.stdin.take(), child.stdout.take(), child.stderr.take());
    let (preview, home, let_go, _temp) = held_detach_preview(child);
    seam::script(Scripted::started(Started {
        stdin: stdin.expect("piped"),
        stdout: stdout.expect("piped"),
        stderr: stderr.expect("piped"),
        isolation: isolation(),
        preview,
    }));
    let key = fresh_key();
    let response = confirmed(key, None).await;
    let attached = home.exists();
    let busy = Busy::for_key(key).is_none();
    std::fs::write(&let_go, "").expect("the detach is let go");
    let freed = freed_within(key, Duration::from_secs(60)).await;
    let left = home.exists();
    assert!(attached, "premise: the answer came before the detach");
    assert!(busy, "the slot stays taken until the detach is done");
    assert!(freed, "the detach finished and freed the slot");
    assert!(!left, "the home is detached and removed");
    let overdue = PreviewFailure::TeardownOverdue;
    answered(
        response,
        overdue.status().as_u16(),
        &format!(
            "{overdue}; process group {leader} killed; \
             processes killed: 124; \
             the cleanup of its home image was not confirmed. \
             Restart the gateway; its next preview tries to clear it."
        ),
    )
    .await;
}

/// The answer to a macOS preview whose end was clean and told so, but whose
/// reaper `hold` keeps from confirming it: 500 with `sentence`, then what the
/// end told. Its listing had finished.
#[cfg(target_os = "macos")]
#[expect(
    clippy::await_holding_lock,
    reason = "one real image at a time, until the answer is in; the row's runtime runs nothing else"
)]
async fn told_and_not_confirmed(hold: impl FnOnce(), sentence: &str) {
    use crate::preview_sandbox::macos_launch::{clean_preview, real_tool_rows};
    let _serial = real_tool_rows();
    let (_server, mut child) = leading_f1();
    let leader = child.id().expect("a running leader");
    let (stdin, stdout, stderr) = (child.stdin.take(), child.stdout.take(), child.stderr.take());
    let (preview, _temp) = clean_preview(child);
    seam::script(Scripted::started(Started {
        stdin: stdin.expect("piped"),
        stdout: stdout.expect("piped"),
        stderr: stderr.expect("piped"),
        isolation: isolation(),
        preview,
    }));
    hold();
    let said = format!("{sentence}; process group {leader} killed; processes killed: 124");
    answered(confirmed(fresh_key(), None).await, 500, &said).await;
}

/// Kills "a clean word stands in for a reap past the limit": the end told it
/// was clean, and the reaper had not answered when the limit passed.
#[cfg(target_os = "macos")]
#[tokio::test(flavor = "current_thread")]
async fn a_clean_end_whose_reap_passes_the_limit_answers_500() {
    let past = super::super::TEARDOWN + Duration::from_secs(1);
    let overdue = PreviewFailure::TeardownOverdue.to_string();
    told_and_not_confirmed(|| seam::delay_reap_paused(past), &overdue).await;
}

/// Kills "a clean word stands in for a reaper that panicked".
#[cfg(target_os = "macos")]
#[tokio::test(flavor = "current_thread")]
async fn a_clean_end_whose_reaper_panics_answers_500() {
    told_and_not_confirmed(seam::panic_after_reap, UNCLEAN_TEXT).await;
}

/// Kills "a home that cannot be made is refused without the reason": the real
/// `hdiutil` fails, and the answer is 422 with its own last words.
#[cfg(target_os = "macos")]
#[tokio::test(flavor = "current_thread")]
#[expect(
    clippy::await_holding_lock,
    reason = "one real image at a time, until the answer is in; the row's runtime runs nothing else"
)]
async fn a_failed_image_create_answers_422_with_the_tools_reason() {
    use crate::preview_sandbox::macos_launch::{failed_create, real_tool_rows};
    let _serial = real_tool_rows();
    let refusal = failed_create();
    seam::script(Scripted::refused_after(Duration::ZERO, refusal));
    let (status, body) = opened(confirmed(fresh_key(), None).await).await;
    assert_eq!(status, 422, "{body}");
    let said = body["error"].as_str().expect("an error text");
    let why = "creating the preview home image (hdiutil: create failed - File exists)";
    assert!(said.contains(why), "{said}");
}

/// A macOS preview whose memory watchdog reports `Survived` answers 500 with
/// the watchdog's reason, and its home stays attached.
#[cfg(target_os = "macos")]
#[tokio::test(flavor = "current_thread")]
#[expect(
    clippy::await_holding_lock,
    reason = "one real image at a time, until the row ends; the row's runtime runs nothing else"
)]
async fn a_surviving_watchdog_answers_500_and_keeps_the_home() {
    use crate::preview_sandbox::macos_launch::{
        detach_kept, over_bound, real_tool_rows, survived_preview,
    };
    let _serial = real_tool_rows();
    let (_server, mut child) = leading_f1();
    let leader = child.id().expect("a running leader");
    let (stdin, stdout, stderr) = (child.stdin.take(), child.stdout.take(), child.stderr.take());
    let (preview, home, _temp) = survived_preview(child);
    seam::script(Scripted::started(Started {
        stdin: stdin.expect("piped"),
        stdout: stdout.expect("piped"),
        stderr: stderr.expect("piped"),
        isolation: isolation(),
        preview,
    }));
    assert!(home.exists(), "premise: the home is attached");
    let key = fresh_key();
    let response = confirmed(key, None).await;
    let kept = home.exists();
    if kept {
        detach_kept(&home);
    }
    assert!(kept, "the home is kept attached");
    let (status, body) = opened(response).await;
    assert_eq!(status, 500);
    let said = body["error"].as_str().expect("an error text").to_owned();
    let group = format!("process group {leader} killed");
    let parts: Vec<&str> = said.split("; ").collect();
    let want = [
        UNCLEAN_TEXT,
        over_bound(),
        group.as_str(),
        "it is not known which processes are left",
        "the cleanup of its home image was not confirmed. Restart the gateway",
        "its next preview tries to clear it.",
    ];
    assert_eq!(parts, want);
    assert!(Busy::for_key(key).is_none(), "Busy stays taken");
}
