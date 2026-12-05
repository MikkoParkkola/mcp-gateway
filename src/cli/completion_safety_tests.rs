// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! C4 rows: only safe values are offered, and left-out ones are named.

use super::*;

// C1a/C1b/C2 content rows read per context, kept in this file only because completion_tests.rs is at the size limit.
use std::collections::BTreeSet;

/// Bash's branch body for the command at `path` (the root when empty), up to its closing `;;`.
fn bash_branch<'a>(bash: &'a str, path: &str) -> &'a str {
    let label = if path.is_empty() {
        // The root's arm label comes from the `",$1")` arm, whose next line sets it as `cmd="..."`.
        let arm = bash.split(",$1\")").nth(1).expect("bash root arm");
        let set = arm.split("cmd=\"").nth(1).expect("bash root cmd");
        set[..set.find('"').expect("cmd quote")].to_owned()
    } else {
        format!("mcp__gateway__subcmd__{}", path.replace(' ', "__subcmd__"))
    };
    let arm = format!("        {label})\n");
    let start = bash
        .find(&arm)
        .unwrap_or_else(|| panic!("bash arm {label}"))
        + arm.len();
    let tail = &bash[start..];
    &tail[..tail.find("\n            ;;\n").unwrap_or(tail.len())]
}

/// The command names zsh lists for `path` (the root when empty): the `'name:about'` lines of that context's
/// `_commands` function, or none when its list is the one-line `commands=()`.
fn zsh_names(zsh: &str, path: &str) -> BTreeSet<String> {
    let context = path
        .split_whitespace()
        .fold(String::new(), |c, w| c + "__subcmd__" + w);
    let head = format!("_mcp-gateway{context}_commands() {{\n    local commands; commands=(");
    let start = zsh
        .find(&head)
        .unwrap_or_else(|| panic!("zsh context {path:?}"))
        + head.len();
    let list = &zsh[start..];
    if list.starts_with(')') {
        return BTreeSet::new();
    }
    list[..list.find("\n    )").expect("zsh list end")]
        .lines()
        .filter_map(|l| l.strip_prefix('\''))
        .map(|l| l[..l.find(':').expect("name:about")].to_owned())
        .collect()
}

/// C1a (zsh): each named context lists exactly its commands, the shell argument offers exactly the five shells, and
/// every visible command's option block carries both global branches.
#[test]
fn zsh_carries_each_context_exactly() {
    let zsh = script(CompletionShell::Zsh);
    let mut built = <crate::cli::Cli as clap::CommandFactory>::command();
    built.build();
    let top: BTreeSet<String> = built
        .get_subcommands()
        .filter(|c| !c.is_hide_set())
        .map(|c| c.get_name().to_owned())
        .collect();
    assert_eq!(top.len(), 25, "visible top level: {top:?}");
    assert_eq!(zsh_names(&zsh, ""), top, "zsh root");
    let set = |names: &[&str]| {
        names
            .iter()
            .map(|n| (*n).to_owned())
            .collect::<BTreeSet<_>>()
    };
    assert_eq!(
        zsh_names(&zsh, "tool"),
        set(&["completions", "help", "inspect", "invoke", "list"])
    );
    assert_eq!(
        zsh_names(&zsh, "identity grants"),
        set(&["grant", "help", "list", "revoke"])
    );
    for leaf in ["tool invoke", "tool inspect", "tool completions"] {
        assert_eq!(zsh_names(&zsh, leaf), BTreeSet::new(), "zsh {leaf}");
    }
    let shells = zsh
        .split("':shell -- Target shell:((")
        .nth(1)
        .and_then(|r| r.split("))'").next())
        .expect("zsh shell values");
    let shells: BTreeSet<String> = shells
        .lines()
        .map(|l| l[..l.find("\\:").expect("value\\:help")].to_owned())
        .collect();
    assert_eq!(
        shells,
        set(&["bash", "zsh", "fish", "powershell", "elvish"])
    );
    let blocks: Vec<&str> = zsh
        .split("_arguments \"${_arguments_options[@]}\" :")
        .skip(1)
        .map(|b| &b[..b.find("&& ret=0").unwrap_or(b.len())])
        .collect();
    let with_level: Vec<&&str> = blocks
        .iter()
        .filter(|b| b.contains("'--log-level=["))
        .collect();
    for block in &with_level {
        assert!(
            block.contains("'--config=["),
            "zsh block without --config: {block}"
        );
    }
    assert_eq!(
        with_level.len(),
        visible_commands().len(),
        "zsh --log-level blocks"
    );
}

/// One fish single-quoted text from just after its opening quote, `\\` and `\'` read back: (text, rest after it).
fn fish_quoted(s: &str) -> (String, &str) {
    let mut text = String::new();
    let mut chars = s.char_indices();
    while let Some((i, c)) = chars.next() {
        match c {
            '\\' => text.push(chars.next().expect("escaped char").1),
            '\'' => return (text, &s[i + 1..]),
            _ => text.push(c),
        }
    }
    panic!("unclosed fish quote: {s}");
}

/// C1b (lines): fish's `complete` lines and PowerShell's rows carry, both ways, exactly the tree's
/// `(path, short, long, help)` per visible flag and `(path, name, about)` per visible subcommand.
#[test]
fn fish_and_powershell_lines_carry_short_and_help() {
    let text =
        |s: Option<&clap::builder::StyledStr>| s.map_or_else(String::new, ToString::to_string);
    let mut flags = BTreeSet::new();
    let mut subs = BTreeSet::new();
    // The oracle is the full command tree (C1a's source), never the copy the generators read, so a flag, short or
    // help line the copy loses shows here as a missing line.
    for (path, cmd) in visible_commands() {
        let path = path.join(" ");
        for arg in cmd.get_arguments().filter(|a| !a.is_hide_set()) {
            if let Some(long) = arg.get_long() {
                let short = arg.get_short().map_or_else(String::new, String::from);
                flags.insert((
                    path.clone(),
                    short,
                    format!("--{long}"),
                    text(arg.get_help()),
                ));
            }
        }
        for sub in cmd.get_subcommands().filter(|s| !s.is_hide_set()) {
            subs.insert((
                path.clone(),
                sub.get_name().to_owned(),
                text(sub.get_about()),
            ));
        }
    }
    assert!(flags.contains(&(
        String::new(),
        "p".into(),
        "--port".into(),
        "Port the gateway listens on (overrides config file)".into()
    )));
    let fish = script(CompletionShell::Fish);
    let (mut fish_flags, mut fish_subs) = (BTreeSet::new(), BTreeSet::new());
    for line in fish.lines() {
        if let Some(rest) = line.strip_prefix("complete -c mcp-gateway -n \"__fish_mcp_gateway_at ")
        {
            let (path, rest) = rest.split_once("\" ").expect("fish condition");
            let (short, rest) = match rest.strip_prefix("-s ") {
                Some(r) => (r[..1].to_owned(), &r[2..]),
                None => (String::new(), rest),
            };
            let rest = rest.strip_prefix("-l ").expect("fish -l");
            let (long, rest) = rest.split_once(" -d '").expect("fish -d");
            let help = fish_quoted(rest).0;
            fish_flags.insert((path.trim().to_owned(), short, format!("--{long}"), help));
        } else if let Some(rest) =
            line.strip_prefix("complete -c mcp-gateway -f -n \"__fish_mcp_gateway_sub ")
        {
            let (at, rest) = rest.split_once("\" -a '").expect("fish -a");
            if rest.starts_with('(') {
                continue;
            }
            let (name, rest) = fish_quoted(rest);
            let about = fish_quoted(rest.strip_prefix(" -d '").expect("fish sub -d")).0;
            let path = at.strip_suffix('0').expect("fish sub at").trim().to_owned();
            fish_subs.insert((path, name, about));
        }
    }
    assert_eq!(fish_flags, flags, "fish flag lines");
    assert_eq!(fish_subs, subs, "fish subcommand lines");
    let rows = pwsh_table(&script(CompletionShell::Powershell));
    let plain = |p: &str| {
        p.strip_prefix("mcp-gateway")
            .unwrap_or(p)
            .trim_start_matches(';')
            .replace(';', " ")
    };
    let helps: std::collections::BTreeMap<(String, String), String> = rows
        .iter()
        .filter(|r| r.len() == 5 && r[1] == "help")
        .map(|r| ((plain(&r[0]), r[2].clone()), r[3].clone()))
        .collect();
    let pwsh_flags: BTreeSet<_> = rows
        .iter()
        .filter(|r| r.len() == 5 && r[1] == "flag")
        .map(|r| {
            let (path, long) = (plain(&r[0]), r[2].clone());
            let help = helps
                .get(&(path.clone(), long.clone()))
                .cloned()
                .expect("pwsh help row");
            (path, r[3].trim_start_matches('-').to_owned(), long, help)
        })
        .collect();
    assert_eq!(
        helps.len(),
        pwsh_flags.len(),
        "one PowerShell help row per flag"
    );
    assert_eq!(pwsh_flags, flags, "PowerShell flag and help rows");
    let pwsh_subs: BTreeSet<_> = rows
        .iter()
        .filter(|r| r.len() == 5 && r[1] == "sub")
        .map(|r| (plain(&r[0]), r[2].clone(), r[3].clone()))
        .collect();
    assert_eq!(pwsh_subs, subs, "PowerShell subcommand rows");
}

#[test]
fn no_hidden_short_or_descendant_reaches_a_script() {
    let mut root = <crate::cli::Cli as clap::CommandFactory>::command();
    root.build();
    let mut hidden = Vec::new();
    let mut todo = vec![(String::new(), root)];
    while let Some((path, cmd)) = todo.pop() {
        for arg in cmd.get_arguments().filter(|a| a.is_hide_set()) {
            if let Some(c) = arg.get_short() {
                hidden.push((path.clone(), c, arg.is_global_set()));
            }
        }
        for sub in cmd
            .get_subcommands()
            .filter(|s| !s.is_hide_set() && s.get_name() != "help")
        {
            todo.push((
                format!("{path} {}", sub.get_name()).trim().to_owned(),
                sub.clone(),
            ));
        }
    }
    assert!(
        hidden
            .iter()
            .any(|(p, c, _)| p == "tool invoke" && *c == 'C'),
        "hidden -C on tool invoke: {hidden:?}"
    );
    let visible: Vec<String> = visible_commands()
        .into_iter()
        .map(|(p, _)| p.join(" "))
        .collect();
    let visible_shorts: BTreeSet<char> = visible_commands()
        .iter()
        .flat_map(|(_, cmd)| {
            cmd.get_arguments()
                .filter(|a| !a.is_hide_set())
                .filter_map(clap::Arg::get_short)
                .collect::<Vec<_>>()
        })
        .collect();
    let bash = script(CompletionShell::Bash);
    let zsh = script(CompletionShell::Zsh);
    let fish = fish_table(&script(CompletionShell::Fish));
    let pwsh = pwsh_table(&script(CompletionShell::Powershell));
    for (path, c, global) in &hidden {
        let flag = format!("-{c}");
        let here: Vec<&String> = visible.iter().filter(|p| *global || *p == path).collect();
        for p in &here {
            assert!(
                !bash_flags(&bash, p).contains(&flag),
                "bash offers hidden {flag} at `{p}`"
            );
            assert!(
                !fish
                    .iter()
                    .any(|e| e.1 == "short" && e.2 == flag && e.0 == **p),
                "fish {flag} at `{p}`"
            );
            assert!(
                !pwsh.iter().any(|e| e.len() == 5
                    && e[1] == "flag"
                    && e[3] == flag
                    && e[0] == pwsh_path(p)),
                "pwsh {flag} at `{p}`"
            );
        }
        if !visible_shorts.contains(c) {
            assert!(
                !zsh.contains(&format!("'{flag}[")) && !zsh.contains(&format!("'{flag}+[")),
                "zsh {flag}"
            );
        }
    }
    let (commands, _) = hidden_items();
    for command in &commands {
        let joined = command.replace(' ', "__subcmd__");
        assert!(
            !bash.contains(&format!("mcp__gateway__subcmd__{joined}__subcmd__")),
            "bash under {command}"
        );
        assert!(
            !zsh.contains(&format!("__subcmd__{joined}__subcmd__")),
            "zsh under {command}"
        );
    }
}

/// The flag words (`-x`, `--long`) bash's branch for `path` offers.
fn bash_flags(bash: &str, path: &str) -> BTreeSet<String> {
    let opts = bash_branch(bash, path)
        .lines()
        .find_map(|l| l.trim().strip_prefix("opts=\""))
        .unwrap_or_default();
    opts.trim_end_matches('"')
        .split_whitespace()
        .filter(|w| w.starts_with('-'))
        .map(str::to_owned)
        .collect()
}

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
    // Every refused value, all fourteen, is absent from both scripts (neither generated script holds a tab, nor a line
    // ending in `a` before one starting with `b`, so the tab and newline values are checked like the rest).
    for script in [&fish.script, &pwsh.script] {
        for value in REFUSED {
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

/// C4c: a tool name from a backend that `completion_safe` refuses reaches no shell's script, whichever generator
/// writes it; `left_out` names it once (it is a value of both `tool invoke` and `tool inspect`), and a good name stays
/// in every shell that completes values (all but elvish).
#[test]
fn a_hostile_tool_name_reaches_no_script() {
    let hostile = "a'b $(touch canary)";
    let names = vec!["good_cap".to_owned(), hostile.to_owned()];
    for shell in [
        CompletionShell::Bash,
        CompletionShell::Zsh,
        CompletionShell::Fish,
        CompletionShell::Powershell,
        CompletionShell::Elvish,
    ] {
        let generated = generate(shell, completion_tree(&names));
        assert!(
            !generated.script.contains("touch canary"),
            "{shell:?} carries the hostile name"
        );
        assert_eq!(generated.left_out, [hostile.to_owned()], "{shell:?}");
        // clap_complete's elvish script completes no values, so it carries no tool name at all.
        if shell != CompletionShell::Elvish {
            assert!(generated.script.contains("good_cap"), "{shell:?}");
        }
    }
}

/// C2b: the hidden `-C/--capabilities` on `tool invoke` is a skip row in fish's and PowerShell's tables (so
/// `tool invoke -C ./caps g<TAB>` still completes the tool name), never a flag, short, help or value row.
#[test]
fn a_hidden_value_flag_is_skipped_not_offered() {
    let fish = fish_table(&script(CompletionShell::Fish));
    for word in ["--capabilities", "-C"] {
        assert!(
            fish.iter()
                .any(|e| e.0 == "tool invoke" && e.1 == "skip" && e.2 == word && e.3.is_empty()),
            "fish skip row {word}"
        );
    }
    assert!(!fish.iter().any(|e| e.0 == "tool invoke"
        && e.1 != "skip"
        && (e.2 == "-C" || e.3 == "--capabilities")));
    let pwsh = pwsh_table(&script(CompletionShell::Powershell));
    let at = |e: &Vec<String>| e[0] == "mcp-gateway;tool;invoke" && e[2] == "--capabilities";
    let kinds: Vec<&str> = pwsh
        .iter()
        .filter(|e| at(e))
        .map(|e| e[1].as_str())
        .collect();
    assert_eq!(kinds, ["skip"]);
    assert!(
        pwsh.iter()
            .any(|e| at(e) && e[3] == "-C" && e[4] == "required")
    );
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
    let mut synthetic = clap::Command::new("mcp-gateway")
        .subcommand(
            clap::Command::new("s")
                .arg(clap::Arg::new("multi").long("multi").num_args(2))
                .arg(
                    clap::Arg::new("hyphen")
                        .long("hyphen")
                        .allow_hyphen_values(true),
                )
                .arg(clap::Arg::new("tail").num_args(1..).trailing_var_arg(true)),
        )
        // Two levels down, so the walker must descend past the first subcommand to name it.
        .subcommand(clap::Command::new("t").subcommand(
            clap::Command::new("n").arg(clap::Arg::new("deep").long("deep").num_args(2)),
        ));
    synthetic.build();
    let mut got = unmodelled(&synthetic, &[]);
    got.sort();
    assert_eq!(got, ["`s` hyphen", "`s` multi", "`s` tail", "`t n` deep"]);
}

/// C2c: the hidden aliases of a value flag (`--url` and `-u`, old spellings of `events dead-letters --gateway`) are
/// skip rows in fish's and PowerShell's tables, so the walkers step over the value given after one.
#[test]
fn a_hidden_alias_of_a_value_flag_is_skipped() {
    let fish = fish_table(&script(CompletionShell::Fish));
    let pwsh = pwsh_table(&script(CompletionShell::Powershell));
    for word in ["--url", "-u"] {
        assert!(
            fish.iter()
                .any(|e| e.0 == "events dead-letters" && e.1 == "skip" && e.2 == word),
            "fish skip row {word}"
        );
        assert!(
            pwsh.iter()
                .any(|e| e[0] == "mcp-gateway;events;dead-letters"
                    && e[1] == "skip"
                    && e[2] == word),
            "PowerShell skip row {word}"
        );
    }
}

/// C0b: bash is `clap_complete`'s output for the copy without hidden args, byte for byte, with one rewrite: the
/// clap-rs/clap#6421 arm labels. The rewrite still has work to do in the pinned `clap_complete`; once it has none, the
/// upstream fix has shipped and the workaround goes.
#[test]
fn bash_is_clap_completes_own_with_the_label_rewrite() {
    let mut tree = crate::cli::completion::without_hidden_args(&completion_tree(&[]));
    let mut raw = Vec::new();
    clap_complete::generate(
        clap_complete::Shell::Bash,
        &mut tree,
        "mcp-gateway",
        &mut raw,
    );
    let raw = String::from_utf8(raw).expect("utf-8");
    let (fixed, count) = crate::cli::completion::bash_arm_labels_fixed(&raw, "mcp-gateway");
    assert!(
        count > 0,
        "clap_complete no longer writes the clap-rs/clap#6421 labels: remove bash_arm_labels_fixed and this row"
    );
    assert!(
        !fixed.contains("mcp__subcmd__gateway"),
        "a label kept the wrong form"
    );
    assert_eq!(
        generate(CompletionShell::Bash, completion_tree(&[])).script,
        fixed
    );
}

/// C0c: the #6421 rewrite touches arm labels only. A tool name spelled like a wrong label (valid loader characters)
/// reaches bash's `tool invoke` word list unchanged.
#[test]
fn the_bash_label_rewrite_leaves_a_lookalike_tool_name() {
    let name = "mcp__subcmd__gateway__subcmd__demo";
    let bash = generate(CompletionShell::Bash, completion_tree(&[name.to_owned()])).script;
    assert!(bash.contains(name), "the rewrite renamed the tool {name}");
}
