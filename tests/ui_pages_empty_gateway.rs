// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! What someone meets on first opening the new web UI: a freshly configured gateway gives a JSON answer to each
//! read the UI's files name.
//!
//! Every text file the shell serves (`src/gateway/ui/shell`, listed from the folder) is searched for `/ui/api/`, in
//! code and comments alike. An occurrence is a write when a verb other than GET stands just before it, or when
//! `method: '<VERB>'` is on its line or the next; writes are not sent. Every other occurrence is a GET that is asked
//! once on a real gateway, unless [`NOT_ASKED`] names it with a reason; a named entry that no file holds any more
//! fails.
//!
//! Not seen here: whether a page draws its answer without a script error (the specs under `ui-tests/` render the
//! pages), and reads that need an object an empty gateway does not have.

#![cfg(unix)]

#[path = "common/gateway_bin.rs"]
mod gateway_bin;

use std::collections::BTreeSet;
use std::time::Duration;

const TOKEN: &str = "first-look-admin";
const SHELL_DIR: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/src/gateway/ui/shell");

const PREFIX: &str = "/ui/api/";
/// Each request's own bound; a read that takes longer fails with its path.
const PER_REQUEST: Duration = Duration::from_secs(30);
const WRITES: [&str; 4] = ["POST", "PUT", "PATCH", "DELETE"];

/// GETs the files name that are not asked, by method and path, each with why. A comment that names a new path
/// lands here too, or is asked.
const NOT_ASKED: [(&str, &str, &str); 6] = [
    ("GET", "/ui/api/", "the api() helper's own prefix check"),
    ("GET", "/ui/api/stream", "the live event stream never ends"),
    ("GET", "/ui/api/reload", "a comment saying Gateway posts it"),
    ("GET", "/ui/api/activity/", "one call by id; none exist yet"),
    (
        "GET",
        "/ui/api/backends/",
        "one server by name; none exist yet",
    ),
    (
        "GET",
        "/ui/api/settings/secrets/unused/",
        "one entry, to delete",
    ),
];

/// Reads the page always sends with a query that the files build at run time, with one fixed value each. The
/// Activity counts need a window, as the page's own `from` and `to` (UTC seconds).
const FIXED_QUERY: [(&str, &str); 1] = [(
    "/ui/api/activity/counts",
    "from=2026-01-01T00:00:00Z&to=2026-01-02T00:00:00Z",
)];

/// `?<query>` from [`FIXED_QUERY`] for `path`, or nothing.
fn fixed_query(path: &str) -> String {
    FIXED_QUERY
        .iter()
        .find(|(p, _)| *p == path)
        .map(|(_, query)| format!("?{query}"))
        .unwrap_or_default()
}

/// The value an open query parameter (`name=${...}`) is given.
fn query_value(path: &str) -> &'static str {
    if path.ends_with("metric=") {
        "calls"
    } else {
        "none"
    }
}

/// One `/ui/api/` occurrence: file and line, the method it goes with, and its path as it would be asked.
struct Occurrence {
    place: String,
    method: &'static str,
    path: String,
}

/// Every occurrence in every file under the shell folder. Fonts (`.woff2`) are passed over by their extension; any
/// other file that cannot be read as text fails the test.
fn occurrences() -> Vec<Occurrence> {
    let mut files = Vec::new();
    let mut folders = vec![std::path::PathBuf::from(SHELL_DIR)];
    while let Some(folder) = folders.pop() {
        for entry in std::fs::read_dir(&folder)
            .expect("list a shell folder")
            .flatten()
        {
            let path = entry.path();
            if path.is_dir() {
                folders.push(path);
            } else if path.extension().is_none_or(|ext| ext != "woff2") {
                files.push(path);
            }
        }
    }
    files.sort();
    let mut found = Vec::new();
    for file in files {
        let name = file
            .strip_prefix(SHELL_DIR)
            .unwrap_or(&file)
            .display()
            .to_string();
        let text = std::fs::read_to_string(&file).unwrap_or_else(|e| panic!("read {name}: {e}"));
        let lines: Vec<&str> = text.lines().collect();
        for (n, line) in lines.iter().enumerate() {
            let near = [*line, lines.get(n + 1).copied().unwrap_or_default()];
            for (at, _) in line.match_indices(PREFIX) {
                let rest = &line[at..];
                let stop = rest
                    .find(['\'', '"', '`', '$', ')', ',', ' '])
                    .unwrap_or(rest.len());
                let mut path = rest[..stop].trim_end_matches('.').to_owned();
                if path.ends_with('?') {
                    path.pop();
                } else if path.ends_with('=') {
                    path.push_str(query_value(&path));
                }
                let lead = line[..at].trim_end();
                let method = WRITES
                    .into_iter()
                    .find(|verb| {
                        let named = format!("method: '{verb}'");
                        lead.ends_with(verb) || near.iter().any(|l| l.contains(&named))
                    })
                    .unwrap_or("GET");
                let place = format!("src/gateway/ui/shell/{name}:{}", n + 1);
                found.push(Occurrence {
                    place,
                    method,
                    path,
                });
            }
        }
    }
    found
}

#[tokio::test]
async fn an_empty_gateway_answers_every_read_of_the_new_ui() {
    let all = occurrences();
    let mut wanted = std::collections::BTreeMap::new();
    let (mut writes, mut skipped, mut named) = (0, 0, BTreeSet::new());
    for o in &all {
        if o.method != "GET" {
            writes += 1;
        } else if let Some(entry) = NOT_ASKED
            .iter()
            .find(|(m, p, _)| *m == o.method && *p == o.path)
        {
            skipped += 1;
            named.insert(entry.1);
        } else if o.path.ends_with('/') || o.path.contains('{') {
            panic!(
                "{}: {} {} needs an object an empty gateway lacks; add it to NOT_ASKED with a reason",
                o.place, o.method, o.path
            );
        } else {
            wanted
                .entry(o.path.clone())
                .or_insert_with(|| o.place.clone());
        }
    }
    for (method, path, why) in NOT_ASKED {
        assert!(
            named.contains(path),
            "{method} {path} is in NOT_ASKED ({why}), but no file names it now"
        );
    }
    assert!(wanted.len() >= 5, "only {wanted:?} would be asked");
    eprintln!(
        "asking {} reads; {writes} writes and {skipped} named occurrences are not sent",
        wanted.len()
    );

    let folder = tempfile::tempdir().expect("a folder for the gateway");
    let config = format!(
        "server:\n  host: 127.0.0.1\n  port: {}\nauth:\n  enabled: true\n  bearer_token: {TOKEN}\n",
        gateway_bin::ANY_PORT
    );
    let (gateway, port) = gateway_bin::serve(folder, &config).await;

    let http = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(PER_REQUEST)
        .build()
        .expect("an HTTP client");
    let mut refused = Vec::new();
    for (path, place) in &wanted {
        let answer = http
            .get(format!(
                "http://127.0.0.1:{port}{path}{}",
                fixed_query(path)
            ))
            .bearer_auth(TOKEN)
            .send()
            .await;
        let answer = match answer {
            Ok(answer) => answer,
            Err(e) => {
                refused.push(format!("GET {path} (named at {place}): no answer: {e}"));
                continue;
            }
        };
        let status = answer.status();
        let text = answer.text().await.unwrap_or_default();
        let is_json = status == reqwest::StatusCode::NO_CONTENT
            || serde_json::from_str::<serde_json::Value>(&text).is_ok();
        if !status.is_success() || !is_json {
            let head: String = text.chars().take(200).collect();
            refused.push(format!("GET {path} (named at {place}): {status} {head}"));
        }
    }
    gateway.stop().await;
    assert!(
        refused.is_empty(),
        "an empty gateway gives these reads no JSON answer; if one is a comment or no read, \
         add it to NOT_ASKED with a reason: {refused:#?}"
    );
}
