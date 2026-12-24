// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! The Seatbelt profile text a macOS preview runs under (ADR-027): deny by
//! default, then rules in an order where the last match wins, so the
//! gateway's own paths are denied after everything that could reopen them.
//! Every path reaches the text through [`quote`] alone.

use std::path::{Path, PathBuf};

use crate::preview_sandbox::Refusal;

/// Where a phase may connect.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Reach {
    /// The run phase: no network rule at all, so everything is denied.
    Nothing,
    /// The fetch phase: only the gateway's proxy on this loopback port.
    Proxy { port: u16 },
}

/// What a profile is built from. The caller owns two guarantees the text
/// cannot check: `home` and every `protected` path are canonical (no `.`,
/// `..` or symlink), and `home` lies strictly under the gateway's
/// preview-home root; the macOS launch checks both before it builds.
#[derive(Debug)]
pub(super) struct ProfileInputs<'a> {
    pub(super) home: &'a Path,
    pub(super) protected: &'a [PathBuf],
    pub(super) reach: Reach,
    /// The folder in `home` that holds a fetch's trust files (the CA bundle
    /// and the empty npmrc files): a direct child of `home`, canonical like
    /// it. Every phase may read it and none may write it, as the fetch's
    /// second step trusts what is there. `None` when nothing is fetched.
    pub(super) trust: Option<&'a Path>,
}

/// A profile's text and the values it enforces, for the `Isolation` report.
/// Each list holds the paths of its own rules: `writable` paths are readable
/// too; `listed_only` holds entries whose listing alone can be read (the
/// root). In `hidden`, the system denies win over `readable`, but the home
/// rule comes after them and wins over them; the protected denies come last
/// and win over everything, the home included.
#[derive(Debug, Default)]
pub(super) struct Profile {
    pub(super) text: String,
    pub(super) readable: Vec<String>,
    pub(super) listed_only: Vec<String>,
    pub(super) writable: Vec<String>,
    pub(super) hidden: Vec<String>,
}

/// What a system path in [`TABLE`] is to the profile.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Label {
    /// A tree readable with everything under it.
    AllowRead,
    /// One entry readable, nothing under it (for `/`, only its listing).
    AllowLiteral,
    /// One device readable and writable.
    AllowLiteralWrite,
    /// A tree neither readable nor writable, even where an allow above
    /// covers it.
    Deny,
}

/// Every system path the profiles name, by role: the one table the text and
/// the report are built from (measured on macOS 27.0.1: without the root
/// literal no process starts, and `/bin/sh` reads the shell selector link).
pub(super) const TABLE: [(Label, &str); 12] = [
    (Label::AllowLiteral, "/"),
    (Label::AllowRead, "/usr"),
    (Label::AllowRead, "/bin"),
    (Label::AllowRead, "/System"),
    (Label::AllowRead, "/Library/Frameworks"),
    (Label::AllowLiteralWrite, "/dev/null"),
    (Label::AllowLiteralWrite, "/dev/zero"),
    (Label::AllowLiteral, "/dev/urandom"),
    (Label::AllowLiteral, "/private/var/select/sh"),
    // The data volume's own spelling of /Users and /usr/local sits under
    // /System/Volumes, which the /System allow would otherwise reopen.
    (Label::Deny, "/usr/local"),
    (Label::Deny, "/Users"),
    (Label::Deny, "/System/Volumes"),
];

/// `path` as a profile string literal: `\` written `\\` and `"` written
/// `\"`, in one pass so neither rule's output feeds the other. `role` names
/// the path in the refusal, never its bytes. Seatbelt compares the text, so
/// only a normal spelling is written: a `.`, `..` or empty component (a
/// doubled or trailing `/`) would name a path the rule does not mean.
///
/// # Errors
///
/// A path that is relative, not UTF-8, holds a newline, a carriage return
/// or a NUL, or has a `.`, `..` or empty component.
pub(super) fn quote(path: &Path, role: &str) -> Result<String, Refusal> {
    let refused = || Refusal::Step(format!("writing the {role} path into the sandbox profile"));
    let text = path.to_str().ok_or_else(refused)?;
    let Some(rest) = text.strip_prefix('/') else {
        return Err(refused());
    };
    let not_normal = !rest.is_empty() && rest.split('/').any(|c| matches!(c, "" | "." | ".."));
    if not_normal || text.contains(['\n', '\r', '\0']) {
        return Err(refused());
    }
    let mut out = String::with_capacity(text.len() + 2);
    out.push('"');
    for c in text.chars() {
        if matches!(c, '\\' | '"') {
            out.push('\\');
        }
        out.push(c);
    }
    out.push('"');
    Ok(out)
}

/// A tree filter. The whole root is never one: the root is allowed only as
/// its own entry, so a subpath of `/` would open every file.
fn subpath(path: &Path, role: &str) -> Result<String, Refusal> {
    if path == Path::new("/") {
        return Err(Refusal::Step(format!(
            "writing the whole root as a {role} tree into the sandbox profile"
        )));
    }
    Ok(format!("(subpath {})", quote(path, role)?))
}

/// A one-entry filter.
fn literal(path: &Path, role: &str) -> Result<String, Refusal> {
    Ok(format!("(literal {})", quote(path, role)?))
}

/// The profile for `inputs`, in ADR-027's order (the last matching rule
/// wins): deny by default; processes; the system baseline; the
/// security-service denies; the system denies; the home, then the lock on
/// the home's own mode, flags, ACL and owner; the protected denies last; then the
/// network rule of the fetch phase alone.
///
/// # Errors
///
/// A path `quote` refuses, or a whole-root tree.
pub(super) fn build(inputs: &ProfileInputs<'_>) -> Result<Profile, Refusal> {
    let mut profile = Profile::default();
    let mut lines: Vec<String> = [
        "(version 1)",
        "(deny default)",
        "(allow process-fork)",
        "(allow process-exec)",
        "(allow signal (target same-sandbox))",
    ]
    .map(ToOwned::to_owned)
    .into();
    for (label, path) in TABLE {
        let at = Path::new(path);
        match label {
            Label::AllowRead => {
                lines.push(format!("(allow file-read* {})", subpath(at, "system")?));
                profile.readable.push(path.to_owned());
            }
            Label::AllowLiteral => {
                lines.push(format!("(allow file-read* {})", literal(at, "system")?));
                if path == "/" {
                    profile.listed_only.push(path.to_owned());
                } else {
                    profile.readable.push(path.to_owned());
                }
            }
            Label::AllowLiteralWrite => {
                let rule = literal(at, "system")?;
                lines.push(format!("(allow file-read* file-write* {rule})"));
                profile.writable.push(path.to_owned());
            }
            Label::Deny => {}
        }
    }
    // After every mach-lookup allow, so none can shadow them (there is none
    // today).
    lines.push(r#"(deny mach-lookup (global-name-prefix "com.apple.securityd"))"#.into());
    lines.push(r#"(deny mach-lookup (global-name "com.apple.SecurityServer"))"#.into());
    for (label, path) in TABLE {
        if label == Label::Deny {
            let rule = subpath(Path::new(path), "system")?;
            lines.push(format!("(deny file-read* file-write* {rule})"));
            profile.hidden.push(path.to_owned());
        }
    }
    let home = subpath(inputs.home, "home")?;
    lines.push(format!("(allow file-read* file-write* {home})"));
    // After the home allow, which would reopen them: the home itself keeps
    // its mode and flags, so a mount point left unwritable stays so if its
    // image goes away mid-preview (measured on macOS 27.2.1: chmod and
    // chflags on it are refused, writes inside still work).
    let home_entry = literal(inputs.home, "home")?;
    lines.push(format!("(deny file-write-mode {home_entry})"));
    lines.push(format!("(deny file-write-flags {home_entry})"));
    // Nor its ACL: a raw acl_set_file on the home entry, with the
    // qualifier already in hand, passes the mode and flags denies (measured
    // on macOS 27.2: allowed without this rule, EPERM with it).
    lines.push(format!("(deny file-write-acl {home_entry})"));
    // Nor its owner or group: a chgrp to another of the user's groups, by
    // number, passes every rule above (measured on macOS 27.2: allowed
    // without this rule, EPERM with it; the same call outside works).
    lines.push(format!("(deny file-write-owner {home_entry})"));
    profile.writable.push(inputs.home.display().to_string());
    if let Some(trust) = inputs.trust {
        // A direct child only: a folder between the two is writable, so a
        // package could rename it away and plant its own trust files there.
        if trust.parent() != Some(inputs.home) {
            return Err(Refusal::Step(
                "building the profile (the trust folder is not a direct child of the home)"
                    .to_owned(),
            ));
        }
        // After the home allow, which would reopen it to writes.
        let rule = subpath(trust, "trust")?;
        lines.push(format!("(deny file-write* {rule})"));
        profile.readable.push(trust.display().to_string());
    }
    for path in inputs.protected {
        let rule = subpath(path, "protected")?;
        lines.push(format!("(deny file-read* file-write* {rule})"));
        profile.hidden.push(path.display().to_string());
    }
    if let Reach::Proxy { port } = inputs.reach {
        // A u16 written as decimal digits: nothing else reaches the rule.
        lines.push(format!(
            r#"(allow network-outbound (remote tcp "localhost:{port}"))"#
        ));
    }
    let mut text = lines.join("\n");
    text.push('\n');
    profile.text = text;
    Ok(profile)
}

#[cfg(tp1)]
#[cfg(test)]
#[path = "profile_tests.rs"]
mod tests;

#[cfg(tp1)]
#[cfg(all(test, target_os = "macos"))]
#[path = "profile_mac_tests.rs"]
mod mac_tests;
