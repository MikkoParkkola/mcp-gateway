// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! Every leaf command's output class (design D7), and the remote leaves on the shared error shape.
//!
//! Two families of named lists each partition the leaf commands, keyed by the full command path as
//! typed. The output classes: `JSON_CAPABLE`, `JSON_DEFAULT`, `PASSTHROUGH` (the gateway's body as sent), `PENDING_JSON` (empty; a new data command without a JSON form goes there), `ACTION`, `SCRIPT`. The safety lists: `CONFIRMS`, `CONFIRMS_ON_SAVED_LOGIN`, `PREVIEWS`, `CONFIRMS_AND_PREVIEWS`, `NEITHER`. `REMOTE_ON_SHARED_ERRORS` is a plain list, not a family: the local-errors behaviour table
//! (tests/cli_local_errors.rs) checks every other leaf. A row walks the real clap
//! tree and fails on a leaf missing from a family, a leaf in two lists of one family, a list naming no command, or a
//! class its arguments contradict, so a new command cannot ship off the output contract unnoticed.

/// Leaves with a JSON form: a `json` flag, or a `format` argument that accepts `json`.
pub(crate) const JSON_CAPABLE: &[&str] = &[
    "api",
    "audit verify",
    "auth status",
    "cap discover",
    "cap list",
    "cap registry-list",
    "cap search",
    "cap test",
    "cap validate",
    "dashboard-link",
    "doctor",
    "get",
    "hash-key",
    "identity grants grant",
    "identity grants list",
    "identity grants revoke",
    "import apply",
    "import preview",
    "kubernetes apply-plan",
    "kubernetes controller",
    "kubernetes plan",
    "list",
    "migrate",
    "provenance verify",
    "ranking eval",
    "skills list",
    "skills search",
    "skills show",
    "stats",
    "tool inspect",
    "tool invoke",
    "tool list",
    "trust generate",
    "trust inspect",
    "trust lab evaluate",
    "trust validate",
    "validate",
];
/// Leaves whose stdout is JSON with no flag; their errors stay human text on stderr (design D10).
pub(crate) const JSON_DEFAULT: &[&str] = &[
    "audit lookup-email",
    "audit show",
    "backends preview",
    "backends revive",
    "backends update",
    "cap remote create",
    "cap remote list",
    "cap remote remove",
    "cap remote update",
    "cap remote validate",
    "config reload",
    "config show",
    "discovery adopt",
    "discovery list",
    "events dead-letters",
    "provenance public-key",
    "registry search",
    #[cfg(feature = "runtime-substrate")]
    "runtime compile",
    "undo list",
    "undo plan",
    "undo run",
];
/// Leaves whose stdout is the gateway's response body exactly as sent, in
/// whatever form the route answers (`cap remote show`: the capability's YAML);
/// errors are human text on stderr as for every leaf.
pub(crate) const PASSTHROUGH: &[&str] = &["cap remote show"];
/// Leaves that print data with no JSON form yet: none, since every data command has one (`MIK-9764.JSONF.2`).
pub(crate) const PENDING_JSON: &[&str] = &[];
/// Leaves that act and print status only.
pub(crate) const ACTION: &[&str] = &[
    "accounts init-store",
    "accounts migrate-credentials",
    "add",
    "cap import",
    "cap import-url",
    "cap install",
    "cap pin",
    "init",
    "login",
    "logout",
    "remove",
    "serve",
    "setup export",
    "setup wizard",
    "skills generate",
    "skills import",
    "skills remove",
    "tls init-ca",
    "tls issue-client",
    "tls issue-server",
    "upgrade",
];
/// Leaves that print a script.
pub(crate) const SCRIPT: &[&str] = &["tool completions"];
/// The remote leaves, which keep the remote error shape; the behaviour table subtracts them.
pub(crate) const REMOTE_ON_SHARED_ERRORS: &[&str] = &[
    "api",
    "audit lookup-email",
    "auth status",
    "backends preview",
    "backends revive",
    "backends update",
    "cap remote create",
    "cap remote list",
    "cap remote remove",
    "cap remote show",
    "cap remote update",
    "cap remote validate",
    "config reload",
    "config show",
    "dashboard-link",
    "discovery adopt",
    "discovery list",
    "events dead-letters",
    "registry search",
    "undo list",
    "undo plan",
    "undo run",
];
/// `JSON_CAPABLE` leaves whose `format` is free text (no declared values): each is classed JSON-capable only because
/// a row runs it with `--format json` and parses its stdout (the lead, 2026-11-17: no inference).
pub(crate) const FORMAT_RUN_PROVEN: &[&str] = &["cap discover"];

/// The safety family: which leaves ask before they change something (`yes`), which can show the change without
/// making it (`dry_run`), which do both, and which do neither. A leaf in a confirming list must have a `yes`
/// argument and no other leaf may; a leaf in a previewing list must have a `dry_run` argument and no other leaf may.
/// `CONFIRMS` leaves ask on every path: `skills remove`, and `backends preview`, which asks after its describe step.
pub(crate) const CONFIRMS: &[&str] = &["backends preview", "skills remove"];

/// Leaves with a `yes` argument that ask only when the request goes to the saved login's gateway, that is, when no
/// gateway is named (no `--gateway`, no `MCP_GATEWAY_URL`) and a login is saved. With a named gateway, or with the
/// config listener when nothing is saved, they send as they always did and ask nothing; `cap import` asks only in
/// its gateway forms (`--preview`, `--file`, `--digest`, `--select`), never in its plain local form.
pub(crate) const CONFIRMS_ON_SAVED_LOGIN: &[&str] = &[
    "backends revive",
    "backends update",
    "cap import",
    "cap remote create",
    "cap remote remove",
    "cap remote update",
    "config reload",
    "discovery adopt",
    "discovery list",
    "undo run",
];

/// Leaves with a `dry_run` argument and no question.
pub(crate) const PREVIEWS: &[&str] = &[
    "add",
    "cap discover",
    "cap import-url",
    "setup export",
    "skills generate",
    "upgrade",
];

/// Leaves that both ask and preview: the config writers that ask before they change something.
pub(crate) const CONFIRMS_AND_PREVIEWS: &[&str] = &["migrate", "remove", "setup wizard"];

/// Every other leaf: it neither asks nor previews.
pub(crate) const NEITHER: &[&str] = &[
    "accounts init-store",
    "accounts migrate-credentials",
    "api",
    "audit lookup-email",
    "audit show",
    "audit verify",
    "auth status",
    "cap install",
    "cap list",
    "cap pin",
    "cap registry-list",
    "cap remote list",
    "cap remote show",
    "cap remote validate",
    "cap search",
    "cap test",
    "cap validate",
    "config show",
    "dashboard-link",
    "doctor",
    "events dead-letters",
    "get",
    "hash-key",
    "identity grants grant",
    "identity grants list",
    "identity grants revoke",
    "import apply",
    "import preview",
    "init",
    "kubernetes apply-plan",
    "kubernetes controller",
    "kubernetes plan",
    "list",
    "login",
    "logout",
    "provenance public-key",
    "provenance verify",
    "ranking eval",
    "registry search",
    #[cfg(feature = "runtime-substrate")]
    "runtime compile",
    "serve",
    "skills import",
    "skills list",
    "skills search",
    "skills show",
    "stats",
    "tls init-ca",
    "tls issue-client",
    "tls issue-server",
    "tool completions",
    "tool inspect",
    "tool invoke",
    "tool list",
    "trust generate",
    "trust inspect",
    "trust lab evaluate",
    "trust validate",
    "undo list",
    "undo plan",
    "validate",
];

/// One family: named lists that must partition the leaves.
pub(crate) struct Family<'a> {
    pub(crate) name: &'a str,
    pub(crate) lists: &'a [(&'a str, &'a [&'a str])],
}

/// The families checked against the real tree: the output classes, and the safety lists.
pub(crate) fn families() -> [Family<'static>; 2] {
    [
        Family {
            name: "classes",
            lists: &[
                ("JSON_CAPABLE", JSON_CAPABLE),
                ("JSON_DEFAULT", JSON_DEFAULT),
                ("PASSTHROUGH", PASSTHROUGH),
                ("PENDING_JSON", PENDING_JSON),
                ("ACTION", ACTION),
                ("SCRIPT", SCRIPT),
            ],
        },
        Family {
            name: "safety",
            lists: &[
                ("CONFIRMS", CONFIRMS),
                ("CONFIRMS_ON_SAVED_LOGIN", CONFIRMS_ON_SAVED_LOGIN),
                ("PREVIEWS", PREVIEWS),
                ("CONFIRMS_AND_PREVIEWS", CONFIRMS_AND_PREVIEWS),
                ("NEITHER", NEITHER),
            ],
        },
    ]
}

/// Every leaf of `root` by its full path ("events dead-letters"), skipping clap's generated `help` nodes. `root`
/// is built first, so the generated nodes exist and can be skipped by name.
pub(crate) fn leaf_paths(root: &clap::Command) -> Vec<(String, clap::Command)> {
    fn walk(command: &clap::Command, prefix: &str, out: &mut Vec<(String, clap::Command)>) {
        let subs: Vec<&clap::Command> = command
            .get_subcommands()
            .filter(|sub| sub.get_name() != "help")
            .collect();
        if subs.is_empty() {
            out.push((prefix.to_string(), command.clone()));
            return;
        }
        for sub in subs {
            let path = if prefix.is_empty() {
                sub.get_name().to_string()
            } else {
                format!("{prefix} {}", sub.get_name())
            };
            walk(sub, &path, out);
        }
    }
    let mut root = root.clone();
    root.build();
    let mut out = Vec::new();
    walk(&root, "", &mut out);
    out.sort_by(|a, b| a.0.cmp(&b.0));
    out
}

/// Every defect of `families` against `root`'s leaves, sorted; `Ok` when there is none. A family's lists must
/// partition the leaves; a class must match its leaf's arguments: `JSON_CAPABLE` needs a `json` flag or a `format`
/// accepting `json` (a free-text `format` only when `format_run_proven` names the leaf), and `PENDING_JSON`,
/// `JSON_DEFAULT` and `PASSTHROUGH` must have neither; and a safety list must match its leaf's `yes` and `dry_run`
/// arguments (`CONFIRMS` and `CONFIRMS_ON_SAVED_LOGIN`
/// has `yes` and no `dry_run`, `PREVIEWS` the reverse, `CONFIRMS_AND_PREVIEWS` both, `NEITHER` neither).
pub(crate) fn check(
    root: &clap::Command,
    families: &[Family<'_>],
    format_run_proven: &[&str],
) -> Result<(), Vec<String>> {
    let leaves = leaf_paths(root);
    let mut defects = Vec::new();
    for family in families {
        let name = family.name;
        for (path, _) in &leaves {
            let homes: Vec<&str> = family
                .lists
                .iter()
                .filter(|(_, members)| members.contains(&path.as_str()))
                .map(|(list, _)| *list)
                .collect();
            match homes.as_slice() {
                [] => defects.push(format!("{name}: {path} is in no list")),
                [_] => {}
                [first, second, ..] => {
                    defects.push(format!("{name}: {path} is in both {first} and {second}"));
                }
            }
        }
        for (list, members) in family.lists {
            for member in *members {
                if !leaves.iter().any(|(path, _)| path == member) {
                    defects.push(format!(
                        "{name}: {list} names {member}, which is not a command"
                    ));
                }
            }
        }
        for (list, members) in family.lists {
            for (path, leaf) in leaves
                .iter()
                .filter(|(path, _)| members.contains(&path.as_str()))
            {
                let json = leaf
                    .get_arguments()
                    .any(|arg| arg.get_id() == "json" || arg.get_long() == Some("json"));
                let format = leaf
                    .get_arguments()
                    .find(|arg| arg.get_long() == Some("format"));
                let has = |id: &str| leaf.get_arguments().any(|arg| arg.get_id() == id);
                // The safety lists: whether a leaf asks (`yes`) and whether it previews (`dry_run`) must match its list.
                let (asks, previews) = match *list {
                    "CONFIRMS" | "CONFIRMS_ON_SAVED_LOGIN" => (Some(true), Some(false)),
                    "PREVIEWS" => (Some(false), Some(true)),
                    "CONFIRMS_AND_PREVIEWS" => (Some(true), Some(true)),
                    "NEITHER" => (Some(false), Some(false)),
                    _ => (None, None),
                };
                for (want, id) in [(asks, "yes"), (previews, "dry_run")] {
                    match (want, has(id)) {
                        (Some(true), false) => {
                            defects.push(format!("{list}: {path} has no {id} argument"));
                        }
                        (Some(false), true) => {
                            defects.push(format!("{list}: {path} has a {id} argument"));
                        }
                        _ => {}
                    }
                }
                match *list {
                    "JSON_CAPABLE" if json => {}
                    "JSON_CAPABLE" => match format.map(clap::Arg::get_possible_values) {
                        None => {
                            defects.push(format!("{list}: {path} has no json or format argument"));
                        }
                        Some(values) if values.is_empty() => {
                            if !format_run_proven.contains(&path.as_str()) {
                                defects.push(format!(
                                    "{list}: {path} has a free-text format argument with no row proving json"
                                ));
                            }
                        }
                        Some(values) => {
                            if !values.iter().any(|value| value.get_name() == "json") {
                                defects.push(format!(
                                    "{list}: {path} has a format argument without the value json"
                                ));
                            }
                        }
                    },
                    "PENDING_JSON" | "JSON_DEFAULT" | "PASSTHROUGH" => {
                        if json {
                            defects.push(format!("{list}: {path} has a json argument"));
                        }
                        if format.is_some() {
                            defects.push(format!("{list}: {path} has a format argument"));
                        }
                    }
                    _ => {}
                }
            }
        }
    }
    defects.sort();
    if defects.is_empty() {
        Ok(())
    } else {
        Err(defects)
    }
}

#[cfg(tp1)]
#[cfg(test)]
#[path = "command_classes_tests.rs"]
mod tests;

#[cfg(tp1)]
#[cfg(test)]
#[path = "raw_exit_scan_tests.rs"]
mod raw_exit_scan_tests;

#[cfg(tp1)]
#[cfg(all(test, feature = "webui"))]
#[path = "passthrough_class_tests.rs"]
mod passthrough_class_tests;
