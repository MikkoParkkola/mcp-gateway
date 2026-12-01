// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! C4 rows: only safe values are offered, and left-out ones are named.

use super::*;

// The help's command substitution names its own file: the refused value `$(touch canary)` must reach no script, and
// a help string holding that same text would make the substring check below unpassable.
const HOSTILE_HELP: &str =
    "say 'hi' $(touch help_canary) a\\'b ~x *y \u{2018}a\u{2019} \u{201a}b\u{201b} \\`";
const SAFE: [&str; 6] = ["good_cap", "café", "x.y-z", "_private", "9", "2fa_check"];
const REFUSED: [&str; 14] = [
    "a b",
    "a'b",
    "a\"b",
    "$(touch canary)",
    "a`b",
    "a;b",
    "a\\b",
    "a\u{2019}b",
    "-dash",
    ".dot",
    "a\tb",
    "a\nb",
    "a\u{1b}b",
    "a\u{7f}b",
];

/// The C4 tree: `tool invoke` with a positional carrying the safe and refused values, and a `--note` flag whose help
/// is the hostile text.
fn c4_tree() -> clap::Command {
    let values: Vec<&'static str> = SAFE.iter().chain(REFUSED.iter()).copied().collect();
    clap::Command::new("mcp-gateway").subcommand(
        clap::Command::new("tool").about("Tools").subcommand(
            clap::Command::new("invoke")
                .about("Invoke a tool")
                .arg(
                    clap::Arg::new("tool")
                        .value_parser(clap::builder::PossibleValuesParser::new(values)),
                )
                .arg(
                    clap::Arg::new("note")
                        .long("note")
                        .action(clap::ArgAction::SetTrue)
                        .help(HOSTILE_HELP),
                ),
        ),
    )
}

/// C4: only safe values are offered, refused ones are returned in order, and display text is escaped per shell.
#[test]
fn only_safe_values_are_offered_and_display_text_is_escaped() {
    for value in SAFE {
        assert!(completion_safe(value), "{value:?} is safe");
    }
    for value in REFUSED {
        assert!(!completion_safe(value), "{value:?} is refused");
    }
    let fish = generate(CompletionShell::Fish, c4_tree());
    assert_eq!(fish.left_out, REFUSED.map(str::to_owned).to_vec());
    assert!(
        fish.script
            .contains("printf '%s\\n' 'good_cap' 'café' 'x.y-z' '_private' '9' '2fa_check'\n"),
        "the printer offers exactly the safe values: {}",
        fish.script
    );
    let fish_help = HOSTILE_HELP.replace('\\', "\\\\").replace('\'', "\\'");
    assert!(
        fish.script.contains(&format!("-l note -d '{fish_help}'")),
        "{}",
        fish.script
    );
    let pwsh = generate(CompletionShell::Powershell, c4_tree());
    assert_eq!(pwsh.left_out, REFUSED.map(str::to_owned).to_vec());
    let entries = pwsh_table(&pwsh.script);
    let offered: Vec<(String, String)> = entries
        .iter()
        .filter(|e| e[0] == "mcp-gateway;tool;invoke" && e.get(1).is_some_and(|k| k == "pos"))
        .map(|e| (e[3].clone(), e[4].clone()))
        .collect();
    let want: Vec<(String, String)> = SAFE
        .iter()
        .map(|v| {
            (
                (*v).to_owned(),
                if v.starts_with(|c: char| c.is_ascii_digit()) {
                    format!("'{v}'")
                } else {
                    (*v).to_owned()
                },
            )
        })
        .collect();
    assert_eq!(offered, want);
    // The five PowerShell quote characters (' and the four single curly quotes) doubled, written out rather than
    // computed with is_pwsh_quote, so the oracle does not share the classifier it checks.
    let doubled = "say ''hi'' $(touch help_canary) a\\''b ~x *y \u{2018}\u{2018}a\u{2019}\u{2019} \
                   \u{201a}\u{201a}b\u{201b}\u{201b} \\`";
    assert!(
        pwsh.script.contains(&format!("'{doubled}'")),
        "{}",
        pwsh.script
    );
    // Every refused value with a character no generated line holds innocently is absent from both scripts; a tab or
    // newline inside a value is held out by the exact offered lists above.
    for script in [&fish.script, &pwsh.script] {
        for value in REFUSED.iter().filter(|v| !v.contains(['\t', '\n'])) {
            assert!(!script.contains(value), "{value:?} reached a script");
        }
    }
}

/// C4b: the print step names each left-out value on stderr in `{:?}` form, with no raw control byte, and the scripts
/// never write to stderr.
#[test]
fn left_out_values_are_named_escaped_on_stderr() {
    let tree = || {
        clap::Command::new("mcp-gateway").subcommand(clap::Command::new("tool").subcommand(
            clap::Command::new("invoke").arg(clap::Arg::new("tool").value_parser(
                clap::builder::PossibleValuesParser::new(["good_cap", "a\u{1b}b\nc", "d\u{7f}e"]),
            )),
        ))
    };
    for shell in [CompletionShell::Fish, CompletionShell::Powershell] {
        let generated = generate(shell, tree());
        let (mut out, mut err) = (Vec::new(), Vec::new());
        super::write_completions(&generated, &mut out, &mut err).expect("write");
        let out = String::from_utf8(out).expect("utf-8");
        assert!(out.contains("good_cap"), "{shell:?}");
        assert!(
            !out.contains("a\u{1b}b") && !out.contains("d\u{7f}e"),
            "{shell:?}"
        );
        let text = String::from_utf8(err.clone()).expect("utf-8");
        assert!(
            text.contains(r#""a\u{1b}b\nc""#) && text.contains(r#""d\u{7f}e""#),
            "{shell:?}: {text}"
        );
        assert!(
            err.iter()
                .all(|b| *b == b'\n' || (*b >= 0x20 && *b != 0x7f)),
            "{shell:?}: raw control byte"
        );
        for write in [
            ">&2",
            "Write-Error",
            "Write-Warning",
            "Write-Host",
            "[Console]::Error",
        ] {
            assert!(
                !out.contains(write),
                "{shell:?}: the script writes to stderr ({write})"
            );
        }
    }
}

/// The arguments C8 refuses: more than one value per occurrence, hyphen-led values, trailing variadic positionals.
fn unmodelled(root: &clap::Command, allowed: &[(&str, &str)]) -> Vec<String> {
    let mut found = Vec::new();
    let mut stack = vec![(String::new(), root.clone())];
    while let Some((path, cmd)) = stack.pop() {
        for arg in cmd.get_arguments().filter(|a| !a.is_hide_set()) {
            let multi = arg.get_num_args().is_some_and(|n| n.max_values() > 1);
            let shape = multi
                || arg.is_allow_hyphen_values_set()
                || arg.is_trailing_var_arg_set()
                || arg.is_last_set();
            let id = arg.get_id().as_str();
            if shape && !allowed.iter().any(|(p, a)| *p == path && *a == id) {
                found.push(format!("`{path}` {id}"));
            }
        }
        for sub in cmd
            .get_subcommands()
            .filter(|c| !c.is_hide_set() && c.get_name() != "help")
        {
            let p = if path.is_empty() {
                sub.get_name().to_owned()
            } else {
                format!("{path} {}", sub.get_name())
            };
            stack.push((p, sub.clone()));
        }
    }
    found
}

/// C8: no visible argument takes a shape the walker does not model, apart from three opaque variadic tails.
#[test]
fn no_argument_takes_an_unmodelled_shape() {
    let allowed = [
        ("validate", "paths"),
        ("add", "trailing_command"),
        ("tool invoke", "kv_args"),
    ];
    let mut root = <crate::cli::Cli as clap::CommandFactory>::command();
    root.build();
    let mut names = std::collections::BTreeSet::new();
    let mut stack = vec![root.clone()];
    while let Some(cmd) = stack.pop() {
        names.extend(
            cmd.get_arguments()
                .filter_map(|a| a.get_long().map(|l| format!("--{l}"))),
        );
        stack.extend(cmd.get_subcommands().cloned());
    }
    for named in ["--config", "--log-level", "--format", "--scope"] {
        assert!(names.contains(named), "the traversal read {named}");
    }
    for (path, id) in allowed {
        let mut node = root.clone();
        for word in path.split(' ') {
            node = node.find_subcommand(word).expect(path).clone();
        }
        let arg = node
            .get_arguments()
            .find(|a| a.get_id().as_str() == id)
            .unwrap_or_else(|| panic!("{path} {id}"));
        assert!(
            arg.get_possible_values().is_empty(),
            "{path} {id} has no closed list"
        );
        assert!(
            arg.is_positional()
                && arg
                    .get_num_args()
                    .is_some_and(|n| n.max_values() == usize::MAX),
            "{path} {id} is still a variadic positional, the one shape the exemption covers"
        );
    }
    assert_eq!(unmodelled(&root, &allowed), Vec::<String>::new());
    let mut synthetic = clap::Command::new("mcp-gateway").subcommand(
        clap::Command::new("s")
            .arg(clap::Arg::new("multi").long("multi").num_args(2))
            .arg(
                clap::Arg::new("hyphen")
                    .long("hyphen")
                    .allow_hyphen_values(true),
            )
            .arg(clap::Arg::new("tail").num_args(1..).trailing_var_arg(true)),
    );
    synthetic.build();
    let mut got = unmodelled(&synthetic, &[]);
    got.sort();
    assert_eq!(got, ["`s` hyphen", "`s` multi", "`s` tail"]);
}
