// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! Confirmation rows: a typed remote command that changes something, sent to
//! the saved login's gateway because no destination was named, asks first;
//! with no terminal and no `--yes` it is refused with the usage exit and sends
//! nothing. Through the built binary (standard input is not a terminal);
//! Linux only. Rows marked (G) pass on today's code.
//!
//! Not here: answering at a real prompt (needs a terminal; see
//! `cli_saved_login_prompt.rs`). Each table collects every failing form, so
//! the first red run shows all of them.
#![cfg(all(target_os = "linux", feature = "webui"))]

#[path = "common/saved_login_dest.rs"]
mod dest;
#[path = "common/gateway_bin.rs"]
mod gateway_bin;

use dest::{Gw, Home, Reply, bearer};

/// One change form: argv, what the question must name (command and target),
/// the verb and path it sends, and how many requests `--yes` sends (a backend
/// preview describes first, then runs).
pub struct Change {
    pub argv: Vec<String>,
    pub names: Vec<String>,
    pub path: &'static str,
    pub method: &'static str,
    pub count: usize,
}

/// A saved gateway that answers a preview's describe step the way a gateway
/// does (a confirmation and a description), and everything else signed-in.
pub fn saved_gateway() -> Gw {
    Gw::start(|r| {
        if r.path.starts_with("/ui/api/previews") {
            Reply::Json(r#"{"confirm":"c1","preview":"would run tavily"}"#.to_owned())
        } else {
            Reply::Json(dest::SIGNED_IN.to_owned())
        }
    })
}

/// The change forms; `target` is a recording gateway whose URL the preview and
/// import forms carry, which the command itself must never contact.
pub fn changes(home: &Home, target: &Gw) -> Vec<Change> {
    let yaml = home.write("weather.yaml", "name: weather\n");
    let spec = format!("{}/spec.yaml", target.base);
    let url = format!("{}/", target.base);
    // `one` is true for a form that sends one request; false only for the
    // backend preview, which describes and then runs.
    let c = |argv: &[&str], names: &[&str], path: &'static str, one: bool| Change {
        argv: argv.iter().map(|s| (*s).to_owned()).collect(),
        names: names.iter().map(|s| (*s).to_owned()).collect(),
        path,
        method: match argv {
            ["backends", "update", ..] => "PATCH",
            ["cap", "remote", "update", ..] => "PUT",
            ["cap", "remote", "remove", ..] => "DELETE",
            ["discovery", "list", ..] => "GET",
            _ => "POST",
        },
        count: if one { 1 } else { 2 },
    };
    vec![
        c(
            &["backends", "update", "tavily", "--enabled", "false"],
            &["update", "tavily"],
            "/ui/api/backends/tavily",
            true,
        ),
        c(
            &["backends", "revive", "tavily"],
            &["revive", "tavily"],
            "/ui/api/backends/tavily/revive",
            true,
        ),
        c(
            &["backends", "preview", "tavily", "--url", &url],
            &["preview", "tavily", &url],
            "/ui/api/previews",
            false,
        ),
        c(
            &["discovery", "list", "--source", "gateway"],
            &["discovery", "list"],
            "/ui/api/discovery",
            true,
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
            "/ui/api/discovery/adopt",
            true,
        ),
        c(&["config", "reload"], &["reload"], "/ui/api/reload", true),
        c(
            &["cap", "remote", "create", "weather", "--file", &yaml],
            &["create", "weather"],
            "/ui/api/capabilities",
            true,
        ),
        c(
            &[
                "cap",
                "remote",
                "update",
                "weather",
                "--file",
                &yaml,
                "--if-match",
                "r1",
            ],
            &["update", "weather"],
            "/ui/api/capabilities/weather",
            true,
        ),
        c(
            &["cap", "remote", "remove", "weather", "--if-match", "r1"],
            &["remove", "weather"],
            "/ui/api/capabilities/weather",
            true,
        ),
        c(
            &["cap", "import", &spec, "--digest", "abc123"],
            &["import", &spec],
            "/ui/api/import/openapi",
            true,
        ),
        c(
            &["cap", "import", "--preview", &spec],
            &["import", &spec],
            "/ui/api/import/openapi/preview",
            true,
        ),
        c(
            &["cap", "import", "--file", &yaml],
            &["import", &yaml],
            "/ui/api/import/openapi",
            true,
        ),
    ]
}

fn words(change: &Change, extra: &[&str]) -> Vec<String> {
    change
        .argv
        .iter()
        .cloned()
        .chain(extra.iter().map(|s| (*s).to_owned()))
        .collect()
}

/// Rows 3, 5 and 12: every change form, no terminal, no `--yes`: exit 2, the
/// question names the saved gateway, the command and its target, `--yes` is
/// the way on, and no request was sent anywhere, to the URL the form carries
/// included.
#[test]
fn a_change_without_a_terminal_is_refused_before_any_request() {
    let (saved, listener, target) = (Gw::ok(), Gw::ok(), Gw::ok());
    let home = Home::new(&listener);
    home.login(&saved);
    let mut failed = Vec::new();
    for change in changes(&home, &target) {
        for gw in [&saved, &listener, &target] {
            gw.clear();
        }
        let argv = words(&change, &[]);
        let args: Vec<&str> = argv.iter().map(String::as_str).collect();
        let out = home.run(&args, &[]);
        let mut why = Vec::new();
        if out.code != Some(2) {
            why.push(format!("exit {:?}, not 2", out.code));
        }
        for must in [saved.base.as_str(), "--yes"]
            .into_iter()
            .chain(change.names.iter().map(String::as_str))
        {
            if !out.stderr.contains(must) {
                why.push(format!("stderr does not name {must:?}"));
            }
        }
        for (who, gw) in [
            ("saved", &saved),
            ("listener", &listener),
            ("target", &target),
        ] {
            for r in gw.requests() {
                why.push(format!("the {who} gateway got {} {}", r.method, r.path));
            }
        }
        if !why.is_empty() {
            failed.push(format!("{argv:?}: {why:?}; stderr: {}", out.stderr));
        }
    }
    assert!(failed.is_empty(), "{}", failed.join("\n"));
}

/// Row 4: `--yes` answers the question, and the change goes to the saved
/// gateway, at its own endpoint, with the saved key; the URL a form carries
/// is never contacted by the command.
#[test]
fn yes_sends_the_change_to_the_saved_gateway() {
    let (saved, listener, target) = (saved_gateway(), Gw::ok(), Gw::ok());
    let home = Home::new(&listener);
    home.login(&saved);
    let mut failed = Vec::new();
    for change in changes(&home, &target) {
        for gw in [&saved, &listener, &target] {
            gw.clear();
        }
        let argv = words(&change, &["--yes"]);
        let args: Vec<&str> = argv.iter().map(String::as_str).collect();
        let out = home.run(&args, &[]);
        let seen = saved.requests();
        let mut why = Vec::new();
        let got: Vec<String> = seen
            .iter()
            .map(|r| format!("{} {}", r.method, r.path))
            .collect();
        if seen.len() != change.count {
            why.push(format!(
                "{} requests, wanted {}: {got:?}",
                seen.len(),
                change.count
            ));
        }
        // The first request is the form's own verb and exact path; a preview
        // then runs: the same endpoint again, carrying the confirmation the
        // describe step returned.
        if !dest::sent(&seen[..seen.len().min(1)], change.method, change.path) {
            why.push(format!(
                "first request is not {} {}",
                change.method, change.path
            ));
        }
        if change.count == 2 && !seen.get(1).is_some_and(|r| r.body.contains("c1")) {
            why.push("the run does not carry the confirmation".to_owned());
        }
        if seen.iter().any(|r| r.auth != bearer()) {
            why.push("a request without the saved key".to_owned());
        }
        for r in listener.requests().iter().chain(target.requests().iter()) {
            why.push(format!(
                "the listener or carried URL got {} {}",
                r.method, r.path
            ));
        }
        if !why.is_empty() {
            failed.push(format!("{argv:?}: {why:?}; stderr: {}", out.stderr));
        }
    }
    assert!(failed.is_empty(), "{}", failed.join("\n"));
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
