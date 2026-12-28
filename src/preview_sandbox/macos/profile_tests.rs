// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! Rows for the Seatbelt profile text: quoting (R-a1), rule order and
//! network (R-a2), injection staying one literal (R-a3) and the source row
//! that keeps every path behind `quote` (R-a4). Pure text: every unix test
//! build that includes test part 1, Linux CI included.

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

/// Kills "a non-normal spelling reaches the profile": Seatbelt compares the
/// text, so `/a/../b` or `/a//b` would name a path the rule does not mean.
/// Every `.`, `..` or empty component is refused wherever it sits, while a
/// name that merely holds dots is an ordinary name. The trailing `..` case
/// is `/a/b/..`, not `/a/..`: the shipped-reads pin resolves this file's
/// literals against the crate root, and on Windows `a/..` names the root.
#[test]
fn r_a1_quote_refuses_a_path_that_is_not_normal() {
    for bad in [
        "/a/./b", "/a/../b", "/a/.", "/a/b/..", "/./a", "/../a", "/a//b", "/a/", "//home", "//",
    ] {
        assert_eq!(quote(Path::new(bad), "home"), refused("home"), "{bad}");
    }
    for good in ["/a/.b", "/a/b.", "/a/..b", "/a/b..", "/a/...", "/"] {
        assert_eq!(
            quote(Path::new(good), "home"),
            Ok(format!("\"{good}\"")),
            "{good}"
        );
    }
}

/// A run profile for home `/h` with one protected path `/p`.
fn run_profile() -> super::Profile {
    let protected = [PathBuf::from("/p")];
    build(&ProfileInputs {
        home: Path::new("/h"),
        protected: &protected,
        reach: Reach::Nothing,
        trust: None,
        node: None,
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

/// Kills any rule moved, dropped or added: "a protected deny placed before
/// the home allow" (the home allow would reopen it), "a system allow after
/// the system denies", "the security-service lookup denies dropped", "the
/// home's mode, flag, ACL and owner denies dropped, or placed before the home allow
/// that would reopen them" and "the run profile gets a network rule". The
/// run profile is this list, whole and in order; the fetch profile is the
/// same list plus the one proxy rule.
#[test]
fn r_a2_rules_come_in_the_adr_order() {
    let run = [
        "(version 1)",
        "(deny default)",
        "(allow process-fork)",
        "(allow process-exec)",
        "(allow signal (target same-sandbox))",
        r#"(allow sysctl-read (sysctl-name "hw.pagesize_compat"))"#,
        r#"(allow sysctl-read (sysctl-name "kern.ostype"))"#,
        r#"(allow sysctl-read (sysctl-name "kern.osrelease"))"#,
        r#"(allow sysctl-read (sysctl-name "kern.version"))"#,
        r#"(allow sysctl-read (sysctl-name "kern.hostname"))"#,
        r#"(allow sysctl-read (sysctl-name "hw.machine"))"#,
        r#"(allow file-read* (literal "/"))"#,
        r#"(allow file-read* (subpath "/usr"))"#,
        r#"(allow file-read* (subpath "/bin"))"#,
        r#"(allow file-read* (subpath "/System"))"#,
        r#"(allow file-read* (subpath "/Library/Frameworks"))"#,
        r#"(allow file-read* file-write* (literal "/dev/null"))"#,
        r#"(allow file-read* file-write* (literal "/dev/zero"))"#,
        r#"(allow file-read* (literal "/dev/urandom"))"#,
        r#"(allow file-read* (literal "/private/var/select/sh"))"#,
        r#"(deny mach-lookup (global-name-prefix "com.apple.securityd"))"#,
        r#"(deny mach-lookup (global-name "com.apple.SecurityServer"))"#,
        r#"(deny file-read* file-write* (subpath "/usr/local"))"#,
        r#"(deny file-read* file-write* (subpath "/Users"))"#,
        r#"(deny file-read* file-write* (subpath "/System/Volumes"))"#,
        r#"(allow file-read* file-write* (subpath "/h"))"#,
        r#"(deny file-write-mode (literal "/h"))"#,
        r#"(deny file-write-flags (literal "/h"))"#,
        r#"(deny file-write-acl (literal "/h"))"#,
        r#"(deny file-write-owner (literal "/h"))"#,
        r#"(deny file-read* file-write* (subpath "/p"))"#,
    ];
    let text = run_profile().text;
    assert_eq!(text.lines().collect::<Vec<_>>(), run);
    assert!(text.ends_with(")\n"), "{text:?}");

    let protected = [PathBuf::from("/p")];
    let fetch = build(&ProfileInputs {
        home: Path::new("/h"),
        protected: &protected,
        reach: Reach::Proxy { port: 8080 },
        trust: None,
        node: None,
    })
    .expect("fetch profile")
    .text;
    let proxy = r#"(allow network-outbound (remote tcp "localhost:8080"))"#;
    let mut want = run.to_vec();
    want.push(proxy);
    assert_eq!(fetch.lines().collect::<Vec<_>>(), want);
}

/// Kills "the root reported as a readable tree" and "the home or a
/// protected path left out of the report": the report is built from the
/// same values the text enforces.
#[test]
fn r_a2_report_matches_the_rules() {
    let profile = run_profile();
    assert_eq!(profile.listed_only, ["/"]);
    assert_eq!(
        profile.readable,
        [
            "/usr",
            "/bin",
            "/System",
            "/Library/Frameworks",
            "/dev/urandom",
            "/private/var/select/sh"
        ]
    );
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
        trust: None,
        node: None,
    })
    .expect("profile")
    .text;
    at(
        &text,
        r#"(allow file-read* file-write* (subpath "/h\")(allow network*)("))"#,
    );
    at(
        &text,
        r#"(deny file-read* file-write* (subpath "/p\")(allow default)("))"#,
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
        trust: None,
        node: None,
    });
    assert_eq!(
        whole.map(|p| p.text),
        Err(Refusal::Step(
            "writing the whole root as a protected tree into the sandbox profile".to_owned()
        ))
    );
}

/// Kills "profile.rs builds a filter by hand", whether as a literal or
/// through interpolation: a path filter's opening appears exactly once in
/// its source, inside the helper that calls `quote`, and no quote character
/// is written next to an opening anywhere.
#[test]
fn r_a4_paths_reach_the_profile_only_through_quote() {
    let source = include_str!("profile.rs");
    for (opening, helper) in [("(subpath ", "fn subpath("), ("(literal ", "fn literal(")] {
        assert_eq!(
            source.matches(opening).count(),
            1,
            "{opening} in profile.rs"
        );
        let body = &source[source.find(helper).expect(helper)..];
        let body = &body[..body.find("\n}\n").expect("helper end")];
        assert!(
            body.contains(opening) && body.contains("quote("),
            "{helper}"
        );
    }
    for opening in [
        r#"(subpath ""#,
        r#"(literal ""#,
        r#"(subpath \""#,
        r#"(literal \""#,
    ] {
        assert!(!source.contains(opening), "profile.rs holds {opening}");
    }
}

/// Kills "the trust folder is writable" and "its deny comes before the
/// home allow" (which would reopen it): the deny follows the home allow,
/// the protected denies still come last, and the folder is reported
/// readable. Kills "a deeper folder is taken": only a direct child of the
/// home is, since a parent between the two is writable and could be renamed
/// away with a planted folder put in its place.
#[test]
fn the_trust_folder_is_denied_writes_after_the_home_allow() {
    let protected = [PathBuf::from("/p")];
    let trust = Path::new("/h/.trust");
    let profile = build(&ProfileInputs {
        home: Path::new("/h"),
        protected: &protected,
        reach: Reach::Nothing,
        trust: Some(trust),
        node: None,
    })
    .expect("profile");
    let deny = at(&profile.text, r#"(deny file-write* (subpath "/h/.trust"))"#);
    let home = at(
        &profile.text,
        r#"(allow file-read* file-write* (subpath "/h"))"#,
    );
    let last = at(
        &profile.text,
        r#"(deny file-read* file-write* (subpath "/p"))"#,
    );
    assert!(
        home < deny && deny < last,
        "home {home}, trust {deny}, protected {last}"
    );
    assert!(profile.readable.iter().any(|p| p == "/h/.trust"));
    assert!(!profile.writable.iter().any(|p| p == "/h/.trust"));
    for outside in ["/h", "/elsewhere/.trust", "/hh/.trust", "/h/a/.trust"] {
        let refused = build(&ProfileInputs {
            home: Path::new("/h"),
            protected: &protected,
            reach: Reach::Nothing,
            trust: Some(Path::new(outside)),
            node: None,
        })
        .map(|_| ())
        .expect_err(outside);
        assert_eq!(
            refused,
            Refusal::Step(
                "building the profile (the trust folder is not a direct child of the home)"
                    .to_owned()
            ),
            "{outside}"
        );
    }
}
