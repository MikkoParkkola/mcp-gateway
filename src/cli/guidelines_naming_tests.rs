// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! N rows' checker: one flag's shape, judged against the table.

use super::*;

#[path = "guidelines_naming_table_tests.rs"]
mod table;

// ── N rows: one meaning per flag name (CLIUX.19) ──────────────────────────────

/// What N1 reads from clap for one flag on one leaf.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Signature {
    short: Option<char>,
    takes_value: bool,
    value_name: Option<String>,
    repeated: bool,
    required: bool,
    env: Option<String>,
    possible: Vec<String>,
}

fn signature(arg: &clap::Arg) -> Signature {
    Signature {
        short: arg.get_short(),
        takes_value: arg.get_action().takes_values(),
        value_name: arg
            .get_value_names()
            .and_then(|n| n.first())
            .map(ToString::to_string),
        repeated: matches!(
            arg.get_action(),
            clap::ArgAction::Append | clap::ArgAction::Count
        ),
        required: arg.is_required_set(),
        env: arg.get_env().map(|e| e.to_string_lossy().into_owned()),
        possible: arg
            .get_possible_values()
            .iter()
            .map(|v| v.get_name().to_owned())
            .collect(),
    }
}

/// Every visible leaf's long flags: (long name, leaf path, signature, help first line, default). A global argument
/// counts once, at the command that defines it; aliases count as their primary flag.
fn leaf_flags(root: &clap::Command) -> Vec<(String, String, Signature, String, Option<String>)> {
    let mut commands = Vec::new();
    walk_visible(root, &mut Vec::new(), &mut commands);
    let mut out = Vec::new();
    // (id, path) of each global already counted; the walk is preorder, so the first sighting is the definer and
    // every later one under it is an inherited copy.
    let mut globals: Vec<(clap::Id, String)> = Vec::new();
    for (path, cmd) in commands {
        let branch = cmd.has_subcommands() && !path.is_empty();
        for arg in cmd.get_arguments() {
            let Some(long) = arg.get_long() else { continue };
            if arg.is_hide_set() || long == "help" || long == "version" {
                continue;
            }
            if arg.is_global_set() {
                let inherited = globals.iter().any(|(id, at)| {
                    id == arg.get_id()
                        && (at.is_empty() || path == *at || path.starts_with(&format!("{at} ")))
                });
                if inherited {
                    continue;
                }
                globals.push((arg.get_id().clone(), path.clone()));
            } else if branch {
                continue;
            }
            let help = arg.get_help().map(ToString::to_string).unwrap_or_default();
            let first = help.lines().next().unwrap_or_default().to_owned();
            let default = arg
                .get_default_values()
                .first()
                .map(|v| v.to_string_lossy().into_owned());
            out.push((
                format!("--{long}"),
                path.clone(),
                signature(arg),
                first,
                default,
            ));
        }
    }
    out
}

/// The ruled meaning and signature of a flag name used on two or more leaves.
#[derive(Clone, Copy)]
struct Ruled {
    long: &'static str,
    meaning: &'static str,
    signature: fn() -> Signature,
}

/// A leaf whose use of a shared flag means something else, until the ticket that ends it.
#[derive(Clone, Copy)]
struct Exception {
    long: &'static str,
    leaf: &'static str,
    meaning: &'static str,
    ticket: &'static str,
}

/// N1's checker: for every flag on two or more leaves, a ruled entry (or an exception for that leaf), the same
/// signature on every leaf, the ruled meaning as each leaf's help first line, and the leaf's literal default. A short
/// letter reused for two long names is a finding, and so is an exception that names no ruling date and no ticket, or
/// that the tree no longer shows. Findings name the flag, the leaf, the field and both values.
fn flag_problems(
    observed: &[(String, String, Signature, String, Option<String>)],
    ruled: &[Ruled],
    exceptions: &[Exception],
    defaults: &[(&str, &str, Option<&str>)],
) -> Vec<String> {
    use std::collections::BTreeMap;
    type Row = (String, String, Signature, String, Option<String>);
    let mut by_flag: BTreeMap<&str, Vec<&Row>> = BTreeMap::new();
    for row in observed {
        by_flag.entry(row.0.as_str()).or_default().push(row);
    }
    let mut problems = Vec::new();
    let mut shorts: BTreeMap<char, std::collections::BTreeSet<&str>> = BTreeMap::new();
    for row in observed {
        if let Some(c) = row.2.short {
            shorts.entry(c).or_default().insert(row.0.as_str());
        }
    }
    for (c, longs) in &shorts {
        if longs.len() > 1 {
            problems.push(format!("-{c}: one short letter for {longs:?}"));
        }
    }
    for e in exceptions {
        if !names_ruling_or_ticket(e.ticket) {
            problems.push(format!(
                "{} on `{}`: an exception names no ruling date and no ticket",
                e.long, e.leaf
            ));
        }
        if !observed.iter().any(|r| r.0 == e.long && r.1 == e.leaf) {
            problems.push(format!(
                "{} on `{}`: an exception the tree no longer shows",
                e.long, e.leaf
            ));
        }
    }
    for (flag, rows) in &by_flag {
        let exception_leaves: Vec<&Exception> =
            exceptions.iter().filter(|e| e.long == *flag).collect();
        if rows.len() < 2 && exception_leaves.is_empty() {
            continue;
        }
        let rule = ruled.iter().find(|r| r.long == *flag);
        let leaves: Vec<&str> = rows.iter().map(|r| r.1.as_str()).collect();
        for (_, leaf, sig, first, default) in rows.iter().map(|r| (&r.0, &r.1, &r.2, &r.3, &r.4)) {
            // Every leaf's default is pinned, an exception leaf's too: an exception excuses only its help line and
            // signature.
            let want = defaults
                .iter()
                .find(|(f, l, _)| f == flag && l == leaf)
                .map(|(_, _, d)| *d);
            if want != Some(default.as_deref()) {
                problems.push(format!(
                    "{flag} on `{leaf}`: default {default:?}, ruled {want:?}"
                ));
            }
            if let Some(e) = exception_leaves.iter().find(|e| e.leaf == leaf) {
                if first != e.meaning {
                    problems.push(format!(
                        "{flag} on `{leaf}`: help `{first}`, exception says `{}`",
                        e.meaning
                    ));
                }
                continue;
            }
            let Some(rule) = rule else {
                problems.push(format!("{flag}: no entry (leaves {leaves:?})"));
                break;
            };
            let expected = (rule.signature)();
            if *sig != expected {
                problems.push(format!(
                    "{flag} on `{leaf}`: signature {sig:?}, ruled {expected:?}"
                ));
            }
            if first != rule.meaning {
                problems.push(format!(
                    "{flag} on `{leaf}`: help `{first}`, ruled `{}`",
                    rule.meaning
                ));
            }
        }
    }
    problems
}

/// Whether an exception's note names its ruling date (`ruled ` then a date like 2026-11-19) or the ticket that ends
/// it (a key of capitals, a dash and a number, e.g. `ABC-12`).
fn names_ruling_or_ticket(note: &str) -> bool {
    let dated = note.match_indices("ruled ").any(|(i, m)| {
        note.as_bytes()
            .get(i + m.len()..i + m.len() + 10)
            .is_some_and(|d| {
                d.iter().enumerate().all(|(k, b)| {
                    if k == 4 || k == 7 {
                        *b == b'-'
                    } else {
                        b.is_ascii_digit()
                    }
                })
            })
    });
    let ticket = note
        .split(|c: char| !(c.is_ascii_alphanumeric() || c == '-'))
        .any(|w| {
            w.split_once('-').is_some_and(|(key, n)| {
                !key.is_empty()
                    && key.bytes().all(|b| b.is_ascii_uppercase())
                    && !n.is_empty()
                    && n.bytes().all(|b| b.is_ascii_digit())
            })
        });
    dated || ticket
}
