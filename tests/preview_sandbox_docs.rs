// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! The command preview sandbox's documents: SECURITY.md names every refused
//! host and every limit, and the upgrading guide points at its `AppArmor` step
//! (rows R38 and R39 of the preview route's test plan). Presence only: whether
//! the words are true is the review's (S2). `upgrading_fragments.py check`,
//! the rest of R39, is its own CI step.

#[path = "common/upgrading_entry.rs"]
mod upgrading_entry;

use std::path::Path;

fn doc(file: &str) -> String {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    std::fs::read_to_string(root.join(file))
        .unwrap_or_else(|e| panic!("{file}: {e}"))
        .replace("\r\n", "\n")
}

/// The text from `heading` up to the next heading of the same or a higher level.
fn section<'a>(text: &'a str, heading: &str) -> &'a str {
    let start = text
        .find(&format!("\n{heading}\n"))
        .unwrap_or_else(|| panic!("no heading {heading:?}"));
    let level = heading.split(' ').next().unwrap_or_default();
    let body = &text[start + heading.len() + 2..];
    let end = body
        .match_indices('\n')
        .map(|(at, _)| at + 1)
        .find(|&at| {
            let hashes = body[at..].split(' ').next().unwrap_or_default();
            !hashes.is_empty() && hashes.chars().all(|c| c == '#') && hashes.len() <= level.len()
        })
        .unwrap_or(body.len());
    &body[..end]
}

const APPARMOR_HEADING: &str = "#### The AppArmor step on Ubuntu";
const APPARMOR_ANCHOR: &str = "SECURITY.md#the-apparmor-step-on-ubuntu";

/// R38: the section names each refused host and each limit.
#[test]
fn r38_security_names_every_refused_host_and_limit() {
    let security = doc("SECURITY.md");
    let sandbox = section(&security, "### Command preview sandbox");
    for host in [
        "User namespaces off",
        "Ubuntu 24.04 and later",
        "Containers",
        "STIG-hardened RHEL",
        "Windows",
        "macOS",
    ] {
        assert!(sandbox.contains(host), "refused host {host:?} missing");
    }
    for limit in [
        "30 seconds",
        "1 GiB",
        "256 MiB",
        "4 MiB",
        "8 MiB",
        "without install scripts",
        "without source builds",
        "nothing persists",
        "deleted when the",
    ] {
        assert!(sandbox.contains(limit), "limit {limit:?} missing");
    }
    assert!(
        sandbox.contains(APPARMOR_HEADING),
        "the AppArmor step is a heading inside the section"
    );
}

/// R39: the fragment names each system's sandbox and the refused hosts and
/// links the `AppArmor` step by its heading's anchor; the previews surface row
/// says it.
#[test]
fn r39_upgrading_points_at_the_sandbox_and_its_apparmor_step() {
    let fragment = upgrading_entry::entry("Command-server previews run in a sandbox");
    // Joined to one line, so a rewrap of the entry does not fail the row.
    let joined = fragment.split_whitespace().collect::<Vec<_>>().join(" ");
    for sandbox in [
        "previews run inside a sandbox on Linux and macOS",
        "on Linux fresh namespaces, a private read-only root and no capabilities",
        "on macOS a Seatbelt profile that denies everything it does not name",
    ] {
        assert!(joined.contains(sandbox), "{sandbox:?} missing");
    }
    // The hosts are checked in the body's list, not the front matter's summary,
    // so a dropped bullet fails even though the summary still names the host.
    let start = fragment
        .find("Refused hosts:")
        .expect("the refused hosts list");
    let end = fragment[start..]
        .find("What you keep:")
        .map_or(fragment.len(), |at| start + at);
    let refused = &fragment[start..end];
    for host in [
        "user namespaces turned off",
        "Ubuntu 24.04 and later",
        "containers",
        "hardened RHEL",
        "Windows",
        "macOS",
    ] {
        assert!(refused.contains(host), "refused host {host:?} missing");
    }
    assert!(
        fragment.contains(&format!("](../{APPARMOR_ANCHOR})")),
        "no Markdown link to the AppArmor step"
    );
    assert!(
        fragment.contains("256 MiB"),
        "the fragment omits the /tmp limit"
    );
    let security = doc("SECURITY.md");
    assert!(
        security.contains(&format!("\n{APPARMOR_HEADING}\n")),
        "the anchor's heading is gone from SECURITY.md"
    );
    let guide = doc("docs/UPGRADING-4.0.md");
    let row = guide
        .lines()
        .find(|line| line.starts_with("| `/ui/api/previews` |"))
        .expect("the previews surface row");
    assert!(
        row.contains("command servers preview inside the sandbox"),
        "{row}"
    );
}
