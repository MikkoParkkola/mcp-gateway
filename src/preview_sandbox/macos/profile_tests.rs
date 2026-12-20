// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! Rows for the Seatbelt profile text: quoting (R-a1), rule order and
//! network (R-a2), injection staying one literal (R-a3) and the source row
//! that keeps every path behind `quote` (R-a4). Pure text: every OS.

use std::ffi::OsStr;
use std::os::unix::ffi::OsStrExt as _;
use std::path::{Path, PathBuf};

use super::{ProfileInputs, Reach, build, quote};
use crate::preview_sandbox::Refusal;

/// The refusal `quote` gives for a path in `role`.
fn refused(role: &str) -> Result<String, Refusal> {
    Err(Refusal::Step(format!(
        "writing the {role} path into the sandbox profile"
    )))
}

/// Kills "a character is left unescaped", "the two escapes run as two
/// passes" (a path holding both comes out wrong) and every missing refusal.
#[test]
fn r_a1_quote_escapes_or_refuses() {
    let table: [(&[u8], Result<String, Refusal>); 9] = [
        (b"/a/b", Ok(r#""/a/b""#.to_owned())),
        (br#"/a"b"#, Ok(r#""/a\"b""#.to_owned())),
        (br"/a\b", Ok(r#""/a\\b""#.to_owned())),
        (br#"/a\"b"#, Ok(r#""/a\\\"b""#.to_owned())),
        (b"/a\nb", refused("home")),
        (b"/a\rb", refused("home")),
        (b"/a\0b", refused("home")),
        (b"a/b", refused("home")),
        (b"/a\xffb", refused("home")),
    ];
    for (bytes, want) in table {
        let path = Path::new(OsStr::from_bytes(bytes));
        assert_eq!(quote(path, "home"), want, "{}", path.display());
    }
}

/// A run profile for home `/h` with one protected path `/p`.
fn run_profile() -> super::Profile {
    let protected = [PathBuf::from("/p")];
    build(&ProfileInputs {
        home: Path::new("/h"),
        protected: &protected,
        reach: Reach::Nothing,
    })
    .expect("run profile")
}

/// The index of the one line equal to `line`.
fn at(text: &str, line: &str) -> usize {
    let found: Vec<usize> = text
        .lines()
        .enumerate()
        .filter(|(_, l)| *l == line)
        .map(|(i, _)| i)
        .collect();
    assert_eq!(found.len(), 1, "{line:?} once in:\n{text}");
    found[0]
}

/// Kills "a protected deny placed before the home allow" (the home allow
/// would reopen it), "the system denies before the baseline", "the
/// security-service lookup denies dropped" and "the run profile gets a
/// network rule"; the fetch profile has exactly the one outbound rule to the
/// proxy.
#[test]
fn r_a2_rules_come_in_the_adr_order() {
    let text = run_profile().text;
    let order = [
        "(version 1)",
        "(deny default)",
        "(allow process-fork)",
        "(allow process-exec)",
        "(allow signal (target same-sandbox))",
        r#"(allow file-read* (literal "/"))"#,
        r#"(allow file-read* (subpath "/usr"))"#,
        r#"(allow file-read* file-write* (literal "/dev/null"))"#,
        r#"(allow file-read* (literal "/dev/urandom"))"#,
        r#"(allow file-read* (literal "/private/var/select/sh"))"#,
        r#"(deny mach-lookup (global-name-prefix "com.apple.securityd"))"#,
        r#"(deny mach-lookup (global-name "com.apple.SecurityServer"))"#,
        r#"(deny file-read* file-write* (subpath "/usr/local"))"#,
        r#"(deny file-read* file-write* (subpath "/Users"))"#,
        r#"(deny file-read* file-write* (subpath "/System/Volumes"))"#,
        r#"(allow file-read* file-write* (subpath "/h"))"#,
        r#"(deny file-read* file-write* (subpath "/p"))"#,
    ];
    let places: Vec<usize> = order.iter().map(|line| at(&text, line)).collect();
    assert!(places.is_sorted(), "{places:?} in:\n{text}");
    let last_file_rule = text.lines().rposition(|l| l.contains("file-"));
    assert_eq!(last_file_rule, Some(places[order.len() - 1]), "{text}");
    assert!(!text.contains("network"), "{text}");

    let protected = [PathBuf::from("/p")];
    let fetch = build(&ProfileInputs {
        home: Path::new("/h"),
        protected: &protected,
        reach: Reach::Proxy { port: 8080 },
    })
    .expect("fetch profile")
    .text;
    let network: Vec<&str> = fetch.lines().filter(|l| l.contains("network")).collect();
    assert_eq!(
        network,
        [r#"(allow network-outbound (remote tcp "localhost:8080"))"#]
    );
}

/// Kills "the root reported as a readable tree" and "the home or a
/// protected path left out of the report": the report is built from the
/// same values the text enforces.
#[test]
fn r_a2_report_matches_the_rules() {
    let profile = run_profile();
    assert_eq!(profile.listed_only, ["/"]);
    assert!(!profile.readable.iter().any(|p| p == "/"), "{profile:?}");
    for tree in ["/usr", "/bin", "/System", "/Library/Frameworks"] {
        assert!(profile.readable.iter().any(|p| p == tree), "{profile:?}");
    }
    assert_eq!(profile.writable, ["/dev/null", "/dev/zero", "/h"]);
    assert_eq!(
        profile.hidden,
        ["/usr/local", "/Users", "/System/Volumes", "/p"]
    );
}

/// Kills "a builder writes a path without `quote`": a home and a protected
/// path that try to close the filter and add a rule stay one literal each,
/// and a whole-root subpath is refused, never written.
#[test]
fn r_a3_a_path_cannot_add_a_rule() {
    let protected = [PathBuf::from(r#"/p")(allow default)("#)];
    let text = build(&ProfileInputs {
        home: Path::new(r#"/h")(allow network*)("#),
        protected: &protected,
        reach: Reach::Nothing,
    })
    .expect("profile")
    .text;
    at(
        &text,
        r#"(allow file-read* file-write* (subpath "/h\")(allow network*)(\""))"#,
    );
    at(
        &text,
        r#"(deny file-read* file-write* (subpath "/p\")(allow default)(\""))"#,
    );
    assert!(
        !text.lines().any(|l| l.starts_with("(allow default")),
        "{text}"
    );
    assert!(!text.contains("network-"), "{text}");

    let root = [PathBuf::from("/")];
    let whole = build(&ProfileInputs {
        home: Path::new("/h"),
        protected: &root,
        reach: Reach::Nothing,
    });
    assert_eq!(
        whole.map(|p| p.text),
        Err(Refusal::Step(
            "writing the whole root as a protected tree into the sandbox profile".to_owned()
        ))
    );
}

/// Kills "profile.rs builds a filter by hand": its source writes no
/// opening of a quoted subpath or literal filter; only `quote` adds quotes.
#[test]
fn r_a4_paths_reach_the_profile_only_through_quote() {
    let source = include_str!("profile.rs");
    for opening in [r#"(subpath ""#, r#"(literal ""#, r#"(subpath \""#, r#"(literal \""#] {
        assert!(!source.contains(opening), "profile.rs holds {opening}");
    }
}
