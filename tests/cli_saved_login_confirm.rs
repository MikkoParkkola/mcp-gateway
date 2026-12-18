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

use dest::{Gw, Home, bearer};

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

/// The change forms; `target` is a recording gateway whose URL the preview and
/// import forms carry, which the command itself must never contact.
#[allow(clippy::too_many_lines, reason = "one table: a row per change form")]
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
            &["preview", "tavily", &target.base],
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
            &["import", &target.base],
            "/ui/api/import/openapi",
            true,
        ),
        c(
            &["cap", "import", "--preview", &spec],
            &["import", &target.base],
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
        let refs: Vec<&str> = argv.iter().map(String::as_str).collect();
        let out = home.run(&refs, &[]);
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
        // Only the origin of a carried URL is named, never its path.
        if out.stderr.contains("spec.yaml") {
            why.push("the path of a carried URL is shown".to_owned());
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
    let (saved, listener, target) = (dest::previewing(), Gw::ok(), Gw::ok());
    let home = Home::new(&listener);
    home.login(&saved);
    let mut failed = Vec::new();
    for change in changes(&home, &target) {
        for gw in [&saved, &listener, &target] {
            gw.clear();
        }
        let argv = words(&change, &["--yes"]);
        let refs: Vec<&str> = argv.iter().map(String::as_str).collect();
        let out = home.run(&refs, &[]);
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
        if change.count == 2
            && let Err(why_not) = dest::preview_sequence(&seen)
        {
            why.push(format!("the preview run: {why_not}"));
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
