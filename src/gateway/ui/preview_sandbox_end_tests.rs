// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! What the command preview route says about the processes an end killed or
//! could not confirm ended: by pid only, and nothing where there are none.

use super::*;
use crate::preview_sandbox::preview::Ended;

/// One run of F1 whose end reports `ended`.
async fn run_ending(ended: Ended) -> Response {
    let (_server, started) = f1(&[]);
    seam::script(Scripted::started(started));
    seam::end_as(ended);
    confirmed(fresh_key(), None).await
}

/// A clean end that killed processes outside the preview's group names them.
#[tokio::test(flavor = "current_thread")]
async fn a_clean_end_names_the_processes_it_killed() {
    let response = run_ending(Ended {
        clean: true,
        killed: vec![123, 124],
        ..Ended::default()
    })
    .await;
    let (status, body) = opened(response).await;
    assert_eq!(status, 200, "body {body}");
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

/// An end that is not clean names the processes that were killed or not
/// confirmed ended, and claims no more about them than that.
#[tokio::test(flavor = "current_thread")]
async fn an_unclean_end_names_the_processes_it_could_not_confirm() {
    let response = run_ending(Ended {
        left: vec![123, 124],
        ..Ended::default()
    })
    .await;
    answered(
        response,
        500,
        "the preview did not finish tearing down within 5 s; \
         processes killed or not confirmed ended: 123, 124",
    )
    .await;
}

/// A preview its memory watchdog killed says so, instead of the exit or the
/// listing the route saw.
#[tokio::test(flavor = "current_thread")]
async fn a_preview_killed_for_its_memory_says_why() {
    let response = run_ending(Ended {
        clean: true,
        cause: Some("its processes together passed 4 GiB"),
        ..Ended::default()
    })
    .await;
    answered(
        response,
        502,
        "the preview was killed: its processes together passed 4 GiB",
    )
    .await;
}

/// No answer about an end calls a process "stopped" or "gone", in a member's
/// name or in a text: the words claim more than a macOS end knows.
#[tokio::test(flavor = "current_thread")]
async fn no_answer_about_an_end_says_stopped_or_gone() {
    let named = Ended {
        clean: true,
        killed: vec![123],
        ..Ended::default()
    };
    let over_memory = Ended {
        cause: Some("its memory could not be measured"),
        ..named.clone()
    };
    let unclean = Ended {
        clean: false,
        left: vec![124],
        ..over_memory.clone()
    };
    for ended in [named, over_memory, unclean] {
        let shown = format!("{ended:?}");
        let (_, body) = opened(run_ending(ended).await).await;
        let body = body.to_string();
        for word in ["stopped", "gone"] {
            assert!(!body.contains(word), "{word:?} after {shown}: {body}");
        }
    }
}

/// A macOS preview whose memory watchdog reports `Survived` answers 500 with
/// the watchdog's reason, and its home stays attached.
#[cfg(target_os = "macos")]
#[tokio::test(flavor = "current_thread")]
async fn a_surviving_watchdog_answers_500_and_keeps_the_home() {
    use crate::preview_sandbox::macos_launch::{detach_kept, survived_preview};
    let (_server, mut child) = f1_child(&[]);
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
    answered(
        response,
        500,
        "the preview did not finish tearing down within 5 s; \
         its processes together passed 4 GiB",
    )
    .await;
    assert!(Busy::for_key(key).is_none(), "Busy stays taken");
}
