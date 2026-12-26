// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! Rows for the node layouts' profile text (ADR-027): each layout's exact
//! rules and their place, the ancestors stat only and reported, and the six
//! sysctl reads by name. Pure text: every unix test build with test part 1.

use std::path::{Path, PathBuf};

use super::super::node::{Node, classify};
use super::{Profile, ProfileInputs, Reach, build};

/// The run profile for home `home`, protected `/p`, with `node`'s layout.
fn with_node(node: &str, home: &str) -> Profile {
    let found: Node = classify(Path::new(node), Path::new("/Users/u")).expect(node);
    let protected = [PathBuf::from("/p")];
    build(&ProfileInputs {
        home: Path::new(home),
        protected: &protected,
        reach: Reach::Nothing,
        trust: None,
        node: Some(&found),
    })
    .expect("profile")
}

/// The lines between the last system deny and the home allow: the node's
/// rules and the home's ancestors.
fn between(text: &str) -> Vec<&str> {
    let lines: Vec<&str> = text.lines().collect();
    let start = lines
        .iter()
        .position(|l| *l == r#"(deny file-read* file-write* (subpath "/System/Volumes"))"#)
        .expect("system deny");
    let end = lines
        .iter()
        .position(|l| l.starts_with("(allow file-read* file-write* (subpath \"/h"))
        .expect("home allow");
    lines[start + 1..end].to_vec()
}

fn meta(path: &str) -> String {
    format!(r#"(allow file-read-metadata (literal "{path}"))"#)
}

const OPENSSL: &str =
    r#"(allow file-read* (regex #"^/opt/homebrew/etc/openssl@[0-9.]+/openssl\.cnf$"))"#;

/// npm's own configuration file, of any installed npm: one rule for every
/// layout.
const NPMRC: &str = r#"(deny file-read* file-write* (regex #"/node_modules/npm/npmrc$"))"#;

/// A global npm configuration file in a Homebrew keg's own `etc`, which the
/// store allow would open.
const KEG_NPMRC: &str =
    r#"(deny file-read* file-write* (regex #"^/opt/homebrew/Cellar/[^/]+/[^/]+/etc/npmrc$"))"#;

/// The deny of the file that `package`'s `npmrc` really is, on a machine
/// where a link leads there (a CI runner whose npm is a versioned keg's).
fn linked_npmrc(package: &str) -> Option<String> {
    let named = Path::new(package).join("npmrc");
    let real = std::fs::canonicalize(&named).ok()?;
    let rule = format!(
        r#"(deny file-read* file-write* (subpath "{}"))"#,
        real.display()
    );
    (real != named).then_some(rule)
}

/// Kills m-store-etc (the etc/var deny dropped, or placed before the store
/// allow), "a keg's own npmrc stays readable", m-npm-wide (all of
/// `node_modules`), m-regex-wide (a pattern over etc, or the regex before the
/// deny it reopens) and m-no-ancestors.
#[test]
fn homebrew_gets_the_store_npm_and_one_openssl_file() {
    let profile = with_node("/opt/homebrew/Cellar/node/9.8.7/bin/node", "/h");
    let mut want = vec![
        r#"(allow file-read* (subpath "/opt/homebrew/Cellar"))"#.to_owned(),
        meta("/opt"),
        meta("/opt/homebrew"),
        r#"(allow file-read* (subpath "/opt/homebrew/opt"))"#.to_owned(),
        r#"(allow file-read* (subpath "/opt/homebrew/lib/node_modules/npm"))"#.to_owned(),
        meta("/opt/homebrew/lib"),
        meta("/opt/homebrew/lib/node_modules"),
        r#"(deny file-read* file-write* (subpath "/opt/homebrew/etc"))"#.to_owned(),
        r#"(deny file-read* file-write* (subpath "/opt/homebrew/var"))"#.to_owned(),
    ];
    want.extend(linked_npmrc("/opt/homebrew/lib/node_modules/npm"));
    want.extend([NPMRC, KEG_NPMRC, OPENSSL].map(ToOwned::to_owned));
    assert_eq!(between(&profile.text), want);
    assert_eq!(
        profile.stat_only,
        [
            "/opt",
            "/opt/homebrew",
            "/opt/homebrew/lib",
            "/opt/homebrew/lib/node_modules"
        ]
    );
    // The report names the one reopened file, not the denied tree.
    let opened = "/opt/homebrew/etc/openssl@<version>/openssl.cnf";
    assert!(
        profile.readable.iter().any(|r| r == opened),
        "{:?}",
        profile.readable
    );
    assert!(profile.hidden.iter().any(|h| h == "/opt/homebrew/etc"));
    let keg = "/opt/homebrew/Cellar/<formula>/<version>/etc/npmrc";
    assert!(profile.hidden.iter().any(|h| h == keg));
}

/// Kills "an ancestor the table already reads is reported as stat only": the
/// installer's `/usr` is readable, `/usr/local` is not.
#[test]
fn an_ancestor_the_table_reads_is_not_stat_only() {
    let profile = with_node("/usr/local/bin/node", "/h");
    assert!(
        !profile.stat_only.iter().any(|s| s == "/usr"),
        "{:?}",
        profile.stat_only
    );
    assert!(profile.stat_only.iter().any(|s| s == "/usr/local"));
}

/// Kills m-nvm-tree (the whole version tree, which holds every global
/// package): node's file and npm's package only, less npm's own `npmrc`.
#[test]
fn nvm_gets_nodes_file_and_npm_only() {
    let tree = "/Users/u/.nvm/versions/node/v9.8.7";
    let profile = with_node(&format!("{tree}/bin/node"), "/h");
    let mut want = vec![format!(
        r#"(allow file-read* (subpath "{tree}/lib/node_modules/npm"))"#
    )];
    let ancestors = [
        "/Users".to_owned(),
        "/Users/u".to_owned(),
        "/Users/u/.nvm".to_owned(),
        "/Users/u/.nvm/versions".to_owned(),
        "/Users/u/.nvm/versions/node".to_owned(),
        tree.to_owned(),
        format!("{tree}/lib"),
        format!("{tree}/lib/node_modules"),
    ];
    want.extend(ancestors.iter().map(|a| meta(a)));
    want.push(format!(r#"(allow file-read* (literal "{tree}/bin/node"))"#));
    want.push(meta(&format!("{tree}/bin")));
    want.push(NPMRC.to_owned());
    assert_eq!(between(&profile.text), want);
    assert!(!profile.text.contains("openssl"), "no openssl rule");
}

/// Kills m-pkg-dir (/usr/local/bin as a tree): the installer's node file and
/// npm's package only.
#[test]
fn the_installer_gets_nodes_file_and_npm_only() {
    let profile = with_node("/usr/local/bin/node", "/h");
    let mut want = vec![
        r#"(allow file-read* (subpath "/usr/local/lib/node_modules/npm"))"#.to_owned(),
        meta("/usr/local"),
        meta("/usr/local/lib"),
        meta("/usr/local/lib/node_modules"),
        r#"(allow file-read* (literal "/usr/local/bin/node"))"#.to_owned(),
        meta("/usr/local/bin"),
    ];
    want.extend(linked_npmrc("/usr/local/lib/node_modules/npm"));
    want.push(NPMRC.to_owned());
    assert_eq!(between(&profile.text), want);
}

/// Kills "the home's ancestors missing or not stat only": node resolves real
/// paths through each, and dies on the first it cannot stat.
#[test]
fn the_homes_ancestors_are_stat_only_and_reported() {
    let protected = [PathBuf::from("/p")];
    let profile = build(&ProfileInputs {
        home: Path::new("/a/b/h"),
        protected: &protected,
        reach: Reach::Nothing,
        trust: None,
        node: None,
    })
    .expect("profile");
    let lines: Vec<&str> = profile.text.lines().collect();
    let home = lines
        .iter()
        .position(|l| *l == r#"(allow file-read* file-write* (subpath "/a/b/h"))"#)
        .expect("home allow");
    let (a, ab) = (meta("/a"), meta("/a/b"));
    assert_eq!(lines[home - 2..home], [a.as_str(), ab.as_str()]);
    assert_eq!(profile.stat_only, ["/a", "/a/b"]);
}

/// Kills m-sysctl-class (a sysctl rule without names) and any seventh read.
#[test]
fn sysctl_reads_are_the_six_names_only() {
    let profile = with_node("/usr/local/bin/node", "/h");
    let sysctl: Vec<&str> = profile
        .text
        .lines()
        .filter(|l| l.contains("sysctl"))
        .collect();
    let names = [
        "hw.pagesize_compat",
        "kern.ostype",
        "kern.osrelease",
        "kern.version",
        "kern.hostname",
        "hw.machine",
    ];
    let want: Vec<String> = names
        .iter()
        .map(|n| format!(r#"(allow sysctl-read (sysctl-name "{n}"))"#))
        .collect();
    assert_eq!(sysctl, want);
}
