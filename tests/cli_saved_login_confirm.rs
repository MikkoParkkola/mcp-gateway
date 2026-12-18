// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! Confirmation rows: a typed remote command that changes something, sent to
//! the saved login's gateway because no destination was named, asks first;
//! with no terminal and no `--yes` it is refused with the usage exit and sends
//! nothing. Through the built binary (standard input is not a terminal);
//! Linux only. Rows marked (G) pass on today's code.
//!
//! Not here: answering at a real prompt (needs a terminal; see
//! `cli_saved_login_prompt.rs`).
#![cfg(all(target_os = "linux", feature = "webui"))]

#[path = "common/saved_login_dest.rs"]
mod dest;
#[path = "common/gateway_bin.rs"]
mod gateway_bin;

use dest::{Gw, Home, bearer};

/// One change form: argv, the words the question must name (command, target),
/// and whether `--yes` sends exactly one request (a preview or an import
/// describes first).
struct Change {
    argv: Vec<String>,
    names: &'static [&'static str],
    one_request: bool,
}

fn changes(home: &Home) -> Vec<Change> {
    let yaml = home.write("w.yaml", "name: w\n");
    let c = |argv: &[&str], names: &'static [&'static str], one_request: bool| Change {
        argv: argv.iter().map(|s| (*s).to_owned()).collect(),
        names,
        one_request,
    };
    let with = |argv: &[&str]| {
        let mut v: Vec<String> = argv.iter().map(|s| (*s).to_owned()).collect();
        v.push(yaml.clone());
        v
    };
    vec![
        c(
            &["backends", "update", "tavily", "--enabled", "false"],
            &["update", "tavily"],
            true,
        ),
        c(
            &["backends", "revive", "tavily"],
            &["revive", "tavily"],
            true,
        ),
        c(
            &[
                "backends",
                "preview",
                "tavily",
                "--url",
                "http://127.0.0.1:9/",
            ],
            &["preview", "tavily"],
            false,
        ),
        c(
            &[
                "discovery",
                "adopt",
                "find1",
                "--source",
                "gateway",
                "--revision",
                "r1",
            ],
            &["adopt", "find1"],
            true,
        ),
        c(&["config", "reload"], &["reload"], true),
        Change {
            argv: with(&["cap", "remote", "create", "w", "--file"]),
            names: &["create", "w"],
            one_request: true,
        },
        Change {
            argv: {
                let mut v = with(&["cap", "remote", "update", "w", "--file"]);
                v.extend(["--if-match".to_owned(), "r1".to_owned()]);
                v
            },
            names: &["update", "w"],
            one_request: true,
        },
        c(
            &["cap", "remote", "remove", "w", "--if-match", "r1"],
            &["remove", "w"],
            true,
        ),
        c(
            &["cap", "import", "http://127.0.0.1:9/spec.yaml"],
            &["import"],
            false,
        ),
        c(
            &["cap", "import", "--preview", "http://127.0.0.1:9/spec.yaml"],
            &["import"],
            false,
        ),
        Change {
            argv: with(&["cap", "import", "--file"]),
            names: &["import"],
            one_request: false,
        },
    ]
}

/// Rows 3, 5 and 12: every change form, no terminal, no `--yes`: exit 2, the
/// question names the saved gateway, the command and its target, `--yes` is
/// the way on, and no request was sent anywhere.
#[test]
fn a_change_without_a_terminal_is_refused_before_any_request() {
    let (saved, listener) = (Gw::ok(), Gw::ok());
    let home = Home::new(&listener);
    home.login(&saved);
    for change in changes(&home) {
        let args: Vec<&str> = change.argv.iter().map(String::as_str).collect();
        let out = home.run(&args, &[]);
        let argv = &change.argv;
        assert_eq!(out.code, Some(2), "{argv:?}: usage exit; {}", out.stderr);
        assert!(
            out.stderr.contains(&saved.base),
            "{argv:?}: names the gateway: {}",
            out.stderr
        );
        assert!(
            out.stderr.contains("--yes"),
            "{argv:?}: says --yes: {}",
            out.stderr
        );
        for word in change.names {
            assert!(
                out.stderr.contains(word),
                "{argv:?}: names {word:?}: {}",
                out.stderr
            );
        }
        assert!(
            saved.requests().is_empty(),
            "{argv:?}: the saved gateway was asked"
        );
        assert!(
            listener.requests().is_empty(),
            "{argv:?}: the listener was asked"
        );
    }
}

/// Row 4: `--yes` answers the question, and the change goes once to the saved
/// gateway with the saved key.
#[test]
fn yes_sends_the_change_to_the_saved_gateway() {
    let (saved, listener) = (Gw::ok(), Gw::ok());
    let home = Home::new(&listener);
    home.login(&saved);
    for change in changes(&home) {
        saved.clear();
        let mut argv = change.argv.clone();
        argv.push("--yes".to_owned());
        let args: Vec<&str> = argv.iter().map(String::as_str).collect();
        let out = home.run(&args, &[]);
        let seen = saved.requests();
        if change.one_request {
            assert_eq!(seen.len(), 1, "{argv:?}: one request; {}", out.stderr);
        } else {
            assert!(!seen.is_empty(), "{argv:?}: a request; {}", out.stderr);
        }
        assert!(
            seen.iter().all(|r| r.auth == bearer()),
            "{argv:?}: the saved key"
        );
        assert!(
            listener.requests().is_empty(),
            "{argv:?}: the listener was asked"
        );
    }
}

/// Row 15 (G): when the destination is the config listener (no saved login),
/// a change keeps today's behaviour: it is sent, with no new question.
#[test]
fn a_change_to_the_listener_asks_nothing_new() {
    let listener = Gw::ok();
    let home = Home::new(&listener);
    let out = home.run(
        &["config", "reload"],
        &[("MCP_GATEWAY_TOKEN", "env-token-3")],
    );
    let seen = listener.requests();
    assert_eq!(seen.len(), 1, "sent once: {}", out.stderr);
    assert_eq!(seen[0].auth, "Bearer env-token-3");
    assert!(!out.stderr.contains("--yes"), "no question: {}", out.stderr);
}
