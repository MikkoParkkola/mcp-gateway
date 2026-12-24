// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! A new user's first look at the web UI: on a gateway with an empty config, every read the new UI's built pages
//! make gets a good answer.
//!
//! The pages are drawn in the browser, so an answer for `/ui/<page>` proves nothing on its own. The test reads the
//! UI's own sources instead: the sidebar (`NAV` in `src/gateway/ui/shell/shell.js`), the screen script that registers
//! each page together with the scripts it imports, and every `/ui/api/...` text those scripts and the shell hand to
//! `api(...)`. It then asks a real gateway for each one and expects a 2xx. A page or a read added later is covered
//! with no edit here, and a built page whose scripts name no read fails.
//!
//! Out of its sight: a script error in the browser (the fixture specs under `ui-tests/` draw the pages), the pages
//! of one object such as `/ui/servers/<name>` (an empty gateway has none), writes (named in [`SKIPPED`]), and paths
//! a helper puts together instead of passing them to `api(...)` as text.

#![cfg(unix)]

#[path = "common/gateway_bin.rs"]
mod gateway_bin;

use std::collections::BTreeSet;
use std::path::Path;

const TOKEN: &str = "first-look-admin";
const SHELL_DIR: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/src/gateway/ui/shell");

/// Paths the scripts name that this test does not ask for, each with why. Every entry must still be named by some
/// script, so the list cannot outlive what it excuses.
const SKIPPED: [(&str, &str); 3] = [
    (
        "/ui/api/reload",
        "a write: the Gateway page's reload POSTs it",
    ),
    (
        "/ui/api/tools/call",
        "a write: the Tools page's try POSTs it",
    ),
    (
        "/ui/api/activity/",
        "one call's record by id; an empty gateway has no calls",
    ),
];

/// What a trailing `name=` query parameter is given (the Tools page looks up one receipt).
const QUERY_VALUE: &str = "none";

fn shell_file(name: &str) -> String {
    let path = Path::new(SHELL_DIR).join(name);
    std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()))
}

/// The page ids in the sidebar's `export const NAV = [ ... ];`, an id written in `+`-joined pieces read whole.
fn sidebar_ids(shell: &str) -> Vec<String> {
    let from = shell
        .find("export const NAV = [")
        .expect("shell.js exports NAV");
    let table = &shell[from..];
    let table = &table[..table.find("];").expect("the end of NAV")];
    let mut ids = Vec::new();
    for row in table.lines().map(str::trim) {
        let Some((first, _)) = row.strip_prefix('[').and_then(|r| r.split_once(',')) else {
            continue;
        };
        ids.push(
            first
                .split('+')
                .map(|p| p.trim().trim_matches('\''))
                .collect(),
        );
    }
    ids
}

/// The script that registers page `id`, when the page is built.
fn registering_script(id: &str) -> Option<String> {
    let call = format!("register('{id}'");
    let mut scripts: Vec<String> = std::fs::read_dir(SHELL_DIR)
        .expect("read the shell folder")
        .flatten()
        .map(|entry| entry.file_name().to_string_lossy().into_owned())
        .filter(|name| name.ends_with(".js") && name != "shell.js")
        .collect();
    scripts.sort();
    scripts
        .into_iter()
        .find(|name| shell_file(name).contains(&call))
}

/// The text of `name` and of each shell script it imports, `shell.js` aside (its reads belong to every page).
fn with_imports(name: &str) -> Vec<String> {
    let own = shell_file(name);
    let mut texts = Vec::new();
    for line in own.lines().filter(|l| l.starts_with("import ")) {
        let imported = line
            .split_once("from '/ui/assets/")
            .and_then(|(_, rest)| rest.split_once('\''))
            .map(|(file, _)| file);
        if let Some(file) = imported.filter(|f| *f != "shell.js") {
            texts.push(shell_file(file));
        }
    }
    texts.push(own);
    texts
}

/// Each `/ui/api/` path a script hands to `api(` as a '…' or `…` literal. A template ends at its first `${`; then a
/// trailing `?` goes, a trailing `name=` gets [`QUERY_VALUE`], and a trailing `/` stays, for [`SKIPPED`] to name.
fn read_paths(script: &str) -> BTreeSet<String> {
    let mut paths = BTreeSet::new();
    for (at, _) in script.match_indices("api(") {
        let after = &script[at + "api(".len()..];
        let Some(quote) = after.chars().next().filter(|c| matches!(c, '\'' | '`')) else {
            continue;
        };
        let Some(literal) = after[1..]
            .split(quote)
            .next()
            .filter(|l| l.starts_with("/ui/api/"))
        else {
            continue;
        };
        let mut path = literal.split("${").next().unwrap_or_default().to_owned();
        if path.ends_with('?') {
            path.pop();
        } else if path.ends_with('=') {
            path.push_str(QUERY_VALUE);
        }
        paths.insert(path);
    }
    paths
}

/// The readers alone, on hand-written text: each literal form, the template cut, the parameter, the skip shape, and
/// an id in pieces.
#[test]
fn the_readers_take_each_form_the_scripts_use() {
    let script = "const a = await api('/ui/api/tools');\n\
                  ctx.api(`/ui/api/activity?${query}`, { signal });\n\
                  ctx.api(`/ui/api/activity?q=${encodeURIComponent(r)}`);\n\
                  ctx.api(`/ui/api/activity/${id}`);\n\
                  fetch('/ui/api/stream');\n\
                  api(computed);\n";
    let paths: Vec<String> = read_paths(script).into_iter().collect();
    assert_eq!(
        paths,
        [
            "/ui/api/activity",
            "/ui/api/activity/",
            "/ui/api/activity?q=none",
            "/ui/api/tools"
        ]
    );
    let nav = "export const NAV = [\n  ['overview', 'Overview'],\n  ['to' + 'do', 'To do'],\n];\n";
    assert_eq!(sidebar_ids(nav), ["overview", "todo"]);
}

#[tokio::test]
async fn an_empty_gateway_answers_every_read_of_the_new_ui() {
    let shell = shell_file("shell.js");
    let ids = sidebar_ids(&shell);
    assert!(ids.len() >= 5, "the sidebar reads as {ids:?}");
    let mut wanted = read_paths(&shell);
    let mut built = 0;
    for id in &ids {
        let Some(script) = registering_script(id) else {
            continue; // not built: the page itself says so, and makes no read
        };
        built += 1;
        let reads: BTreeSet<String> = with_imports(&script)
            .iter()
            .flat_map(|t| read_paths(t))
            .collect();
        assert!(
            !reads.is_empty(),
            "the built page {id} ({script}) names no /ui/api read"
        );
        wanted.extend(reads);
    }
    assert!(built > 0, "no page in the sidebar is built: {ids:?}");
    for (path, why) in SKIPPED {
        assert!(
            wanted.remove(path),
            "{path} is skipped ({why}), but no script names it now"
        );
    }
    if let Some(open) = wanted.iter().find(|p| p.ends_with('/')) {
        panic!("{open} takes a value: give it one here or name it in SKIPPED");
    }

    let folder = tempfile::tempdir().expect("a folder for the gateway");
    let config = format!(
        "server:\n  host: 127.0.0.1\n  port: {}\nauth:\n  enabled: true\n  bearer_token: {TOKEN}\n",
        gateway_bin::ANY_PORT
    );
    let (mut gateway, port) = gateway_bin::serve(folder.path(), &config).await;

    let http = reqwest::Client::new();
    let mut refused = Vec::new();
    for path in &wanted {
        let answer = http
            .get(format!("http://127.0.0.1:{port}{path}"))
            .bearer_auth(TOKEN)
            .send()
            .await
            .unwrap_or_else(|e| panic!("GET {path}: {e}"));
        if !answer.status().is_success() {
            let status = answer.status();
            let body: String = answer
                .text()
                .await
                .unwrap_or_default()
                .chars()
                .take(200)
                .collect();
            refused.push(format!("{path}: {status} {body}"));
        }
    }
    gateway.owning(folder);
    gateway.stop().await;
    assert!(
        refused.is_empty(),
        "reads of the new UI an empty gateway does not answer: {refused:#?}"
    );
}
