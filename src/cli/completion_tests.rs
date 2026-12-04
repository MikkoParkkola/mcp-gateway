// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! Completion rows (MIK-9681.CLIUX.20; completions r2-final): bash and zsh are `clap_complete`'s own output, fish and
//! PowerShell come from this module's generator, and only values `completion_safe` accepts are offered there.
#![expect(clippy::too_many_lines, reason = "exact-set rows")]

use super::{CompletionShell, completion_safe, completion_tree, generate};
// The C4 rows name the writer as `super::write_completions`, from one level down.
use super::write_completions;

const TOOLS: [&str; 2] = ["good_cap", "other_cap"];

fn tools() -> Vec<String> {
    TOOLS.iter().map(|s| (*s).to_owned()).collect()
}

fn script(shell: CompletionShell) -> String {
    generate(shell, completion_tree(&tools())).script
}

/// What bash offers for the command at `path` (empty for the root): the words of that case's `opts` that are neither
/// a flag nor a positional's `[NAME]`/`<NAME>` placeholder.
fn bash_words(bash: &str, path: &str) -> std::collections::BTreeSet<String> {
    // The root's label is the one the script assigns for the program's own word (`",$1")` sets `cmd="..."`); a
    // subcommand's is the path joined with `__subcmd__`.
    let label = if path.is_empty() {
        let after = &bash[bash.find(",$1\")").expect("the bash root branch")..];
        let start = after.find("cmd=\"").expect("the root cmd") + "cmd=\"".len();
        after[start..start + after[start..].find('"').expect("closing quote")].to_owned()
    } else {
        std::iter::once("mcp__subcmd__gateway")
            .chain(path.split_whitespace())
            .collect::<Vec<_>>()
            .join("__subcmd__")
    };
    let head = format!("        {label})\n");
    let at = bash
        .find(&head)
        .unwrap_or_else(|| panic!("no bash case {label}"));
    let rest = &bash[at + head.len()..];
    rest[..rest.find("\n            ;;\n").unwrap_or(rest.len())]
        .lines()
        .find_map(|l| l.trim().strip_prefix("opts=\""))
        .unwrap_or_default()
        .trim_end_matches('"')
        .split_whitespace()
        .filter(|w| !w.starts_with(['-', '[', '<']))
        .map(str::to_owned)
        .collect()
}

/// C0: bash, zsh and elvish are `clap_complete`'s own output for the copy without hidden args, byte for byte.
#[test]
fn bash_and_zsh_are_clap_completes_own() {
    for (shell, clap_shell) in [
        (CompletionShell::Bash, clap_complete::Shell::Bash),
        (CompletionShell::Zsh, clap_complete::Shell::Zsh),
        (CompletionShell::Elvish, clap_complete::Shell::Elvish),
    ] {
        let mut tree = super::without_hidden_args(&completion_tree(&tools()));
        let mut want = Vec::new();
        clap_complete::generate(clap_shell, &mut tree, "mcp-gateway", &mut want);
        assert!(!want.is_empty(), "{shell:?}");
        assert_eq!(
            script(shell),
            String::from_utf8(want).expect("utf-8"),
            "{shell:?}"
        );
    }
}

/// C1a: the values bash and zsh carry, each in its own context (fragments copied from `clap_complete`'s output).
#[test]
fn bash_and_zsh_carry_the_closed_lists() {
    let bash = script(CompletionShell::Bash);
    for (leaf, want) in [
        ("tool invoke", &TOOLS[..]),
        ("tool inspect", &TOOLS[..]),
        (
            "tool",
            &["completions", "help", "inspect", "invoke", "list"][..],
        ),
        ("identity grants", &["grant", "help", "list", "revoke"][..]),
        (
            "tool completions",
            &["bash", "elvish", "fish", "powershell", "zsh"][..],
        ),
    ] {
        let want: std::collections::BTreeSet<String> =
            want.iter().map(|w| (*w).to_owned()).collect();
        assert_eq!(bash_words(&bash, leaf), want, "{leaf}");
    }
    let grant = &bash[bash
        .find("        mcp__subcmd__gateway__subcmd__identity__subcmd__grants__subcmd__grant)\n")
        .expect("the bash grant case")..];
    let grant = &grant[..grant.find("\n            ;;\n").unwrap_or(grant.len())];
    assert!(
        grant.contains("--grant-id") && grant.contains("--scope"),
        "{grant}"
    );
    assert!(
        grant.contains(r#"compgen -W "read execute any""#),
        "{grant}"
    );
    // The root's oracle is the built tree, not the frozen row's written-out list (lead 2026-12-02): its 25 visible
    // top-level names, clap's `help` included, equal the root case's command words in both directions.
    let mut built = <crate::cli::Cli as clap::CommandFactory>::command();
    built.build();
    let top: std::collections::BTreeSet<String> = built
        .get_subcommands()
        .filter(|c| !c.is_hide_set())
        .map(|c| c.get_name().to_owned())
        .collect();
    assert_eq!(top.len(), 25, "the visible top-level commands: {top:?}");
    for member in ["serve", "tls", "tool", "identity", "help"] {
        assert!(
            top.contains(member),
            "{member} is a visible top-level command"
        );
    }
    assert_eq!(bash_words(&bash, ""), top, "bash root commands");
    assert!(bash_words(&bash, "cap").contains("list"));
    // Every visible command's context (clap's generated help subtree carries no global options) has both branches.
    let contexts = visible_commands().len();
    let lines: Vec<&str> = bash.lines().map(str::trim).collect();
    for (head, holds) in [
        (
            "--log-level)",
            r#"COMPREPLY=($(compgen -W "trace debug info warn error" -- "${cur}"))"#,
        ),
        ("--config)", "compopt -o filenames"),
    ] {
        let found = (0..lines.len())
            .filter(|&i| {
                lines[i] == head
                    && lines[i + 1..]
                        .iter()
                        .take_while(|l| **l != ";;")
                        .any(|l| l.contains(holds))
            })
            .count();
        assert_eq!(found, contexts, "bash {head} branches");
    }
    let zsh = script(CompletionShell::Zsh);
    // clap_complete's zsh positional spec is `'<cardinality>:<id> -- <help>:<values>'`.
    for leaf in ["invoke", "inspect"] {
        assert!(
            zsh.contains(&format!(
                "':tool -- Tool name to {leaf}:(good_cap other_cap)'"
            )),
            "zsh tool values for {leaf}"
        );
    }
    // The option spec is `'--long=[help]:<value name>:<values>'`; the value name is clap's, the values are the rule.
    let spec = |long: &str| -> String {
        zsh.lines()
            .map(str::trim)
            .find(|l| l.starts_with(&format!("'--{long}=[")))
            .unwrap_or_else(|| panic!("no zsh spec for --{long}"))
            .to_owned()
    };
    let log_level = spec("log-level");
    assert!(
        log_level
            .starts_with("'--log-level=[Minimum log level\\: trace, debug, info, warn, or error]:")
            && log_level.contains(":(trace debug info warn error)'"),
        "zsh log-level values: {log_level}"
    );
    let config = spec("config");
    assert!(
        config.starts_with("'--config=[Path to the gateway configuration file (YAML)]:")
            && config.contains(":_files'"),
        "zsh file hint: {config}"
    );
    // Values that carry their own help come out in clap_complete's described form: `((value\:"help"` with one value
    // per line up to `))'` (zsh.rs value_completion), not the plain `(a b c)` list.
    let scope = zsh
        .split("'--scope=[")
        .nth(1)
        .and_then(|rest| rest.split("))'").next())
        .expect("no zsh spec for --scope");
    for value in ["read", "execute", "any"] {
        assert!(
            scope.contains(&format!("{value}\\:\"")),
            "zsh scope value {value}: {scope}"
        );
    }
}

/// C3a: the loader's name rule refuses a hostile capability name: the directory load leaves the file out, and the
/// rule itself (`validate_capability`, which the directory load runs on each parsed file) refuses it with the rule's
/// error (a guard: the rule exists today; its red proof is the mutant with the rule removed).
#[tokio::test]
async fn the_loader_refuses_a_hostile_tool_name() {
    let dir = tempfile::tempdir().expect("dir");
    let cap = |name: &str| {
        format!(
            "name: \"{name}\"\ndescription: A capability\nschema:\n  input:\n    type: object\nproviders:\n  primary:\n    \
             service: rest\n    config:\n      base_url: https://example.invalid\n      path: /x\n      method: GET\n"
        )
    };
    std::fs::write(dir.path().join("good.yaml"), cap("good_cap")).expect("write");
    let bad = dir.path().join("bad.yaml");
    std::fs::write(&bad, cap("bad'$(touch x) cap")).expect("write");
    let loaded =
        crate::capability::CapabilityLoader::load_directory(dir.path().to_str().expect("utf-8"))
            .await
            .expect("directory");
    let names: Vec<&str> = loaded.iter().map(|c| c.name.as_str()).collect();
    assert_eq!(names, ["good_cap"]);
    let parsed = crate::capability::parse_capability_file(&bad)
        .await
        .expect("the file parses; the name rule is checked after parsing");
    let err =
        crate::capability::validate_capability(&parsed).expect_err("the hostile name is refused");
    assert!(
        err.to_string()
            .contains("must contain only alphanumeric characters and underscores"),
        "{err}"
    );
}

/// C7: every real value passes the generators' own predicate: every possible value in the tree, the lists the
/// completion copy adds, and the loader's capability-name characters one by one.
#[test]
fn every_real_value_is_completion_safe() {
    let mut values = std::collections::BTreeSet::new();
    let mut root = <crate::cli::Cli as clap::CommandFactory>::command();
    root.build();
    let mut stack = vec![root];
    while let Some(cmd) = stack.pop() {
        for arg in cmd.get_arguments().filter(|a| !a.is_hide_set()) {
            for v in arg.get_possible_values() {
                values.insert(v.get_name().to_owned());
            }
        }
        stack.extend(cmd.get_subcommands().filter(|c| !c.is_hide_set()).cloned());
    }
    for named in [
        "json",
        "table",
        "plain",
        "local",
        "minimal",
        "read",
        "execute",
        "any",
        "claude-code",
        "oci-mcp-package",
    ] {
        assert!(values.contains(named), "the tree read lacks {named}");
    }
    values.extend(
        [
            "trace",
            "debug",
            "info",
            "warn",
            "error",
            "bash",
            "zsh",
            "fish",
            "powershell",
            "elvish",
        ]
        .map(str::to_owned),
    );
    let refused: Vec<&String> = values.iter().filter(|v| !completion_safe(v)).collect();
    assert_eq!(refused, Vec::<&String>::new());
    let loader_accepts = |name: &str| {
        let yaml = format!(
            "name: \"{name}\"\ndescription: A capability\nschema:\n  input:\n    type: object\nproviders:\n  primary:\n    \
             service: rest\n    config:\n      base_url: https://example.invalid\n      path: /x\n      method: GET\n"
        );
        crate::capability::parse_capability(&yaml)
            .is_ok_and(|cap| crate::capability::validate_capability(&cap).is_ok())
    };
    let letters = ('a'..='z')
        .chain('A'..='Z')
        .chain('0'..='9')
        .chain(['_', 'é', 'λ', 'ж', '字', '٣']);
    for c in letters {
        for name in [c.to_string(), format!("a{c}")] {
            assert!(loader_accepts(&name), "{name}: the loader refuses it");
            assert!(
                completion_safe(&name),
                "{name}: the loader accepts it, the predicate must too"
            );
        }
    }
    for wider in ["a-b", "a.b"] {
        assert!(!loader_accepts(wider), "{wider}: the loader accepts it");
        assert!(
            completion_safe(wider),
            "{wider}: the predicate is wider than the loader"
        );
    }
    let source = include_str!("completion.rs");
    assert!(
        source.matches("completion_safe(").count() >= 2,
        "the strip pass calls the predicate"
    );
}

/// The fish table's entries: `(path, kind, name, extra)` from the one `printf` in `__fish_mcp_gateway_table`.
fn fish_table(script: &str) -> Vec<(String, String, String, String)> {
    let Some(start) = script.find("function __fish_mcp_gateway_table") else {
        return Vec::new();
    };
    let end = script[start..]
        .find("\nend")
        .map_or(script.len(), |e| start + e);
    script[start..end]
        .split('\'')
        .skip(1)
        .step_by(2)
        .filter(|entry| entry.matches('|').count() == 3)
        .map(|entry| {
            let f: Vec<&str> = entry.split('|').collect();
            (
                f[0].to_owned(),
                f[1].to_owned(),
                f[2].to_owned(),
                f[3].to_owned(),
            )
        })
        .collect()
}

fn is_pwsh_quote(c: char) -> bool {
    matches!(c, '\'' | '\u{2018}' | '\u{2019}' | '\u{201a}' | '\u{201b}')
}

/// The PowerShell table's entries, each `@('<path>', '<kind>', ...)` line split into its unquoted fields (two quote
/// characters of the five read as one).
fn pwsh_table(script: &str) -> Vec<Vec<String>> {
    script
        .lines()
        .filter_map(|l| {
            l.trim()
                .strip_prefix("@(")
                .and_then(|r| r.strip_suffix(')'))
        })
        .filter(|inner| inner.starts_with("'mcp-gateway"))
        .map(|inner| {
            let mut fields = Vec::new();
            let mut cur = String::new();
            let mut quoted = false;
            let mut chars = inner.chars().peekable();
            while let Some(c) = chars.next() {
                if is_pwsh_quote(c) && quoted && chars.peek().copied().is_some_and(is_pwsh_quote) {
                    cur.push(c);
                    chars.next();
                } else if is_pwsh_quote(c) {
                    quoted = !quoted;
                } else if c == ',' && !quoted {
                    fields.push(std::mem::take(&mut cur));
                } else if quoted {
                    cur.push(c);
                }
            }
            fields.push(cur);
            fields
        })
        .collect()
}

/// The visible tree, read independently of the completion copy: `(path words, command)` for every visible command,
/// not descending into clap's generated `help` subcommands.
fn visible_commands() -> Vec<(Vec<String>, clap::Command)> {
    let mut root = <crate::cli::Cli as clap::CommandFactory>::command();
    root.build();
    let mut out = Vec::new();
    let mut stack = vec![(Vec::new(), root)];
    while let Some((path, cmd)) = stack.pop() {
        for sub in cmd
            .get_subcommands()
            .filter(|c| !c.is_hide_set() && c.get_name() != "help")
        {
            let mut p = path.clone();
            p.push(sub.get_name().to_owned());
            stack.push((p, sub.clone()));
        }
        out.push((path, cmd));
    }
    out
}

/// How an argument takes a value, in the tables' words.
fn value_kind(arg: &clap::Arg) -> &'static str {
    if !arg.get_action().takes_values() {
        "switch"
    } else if arg.get_num_args().is_some_and(|n| n.min_values() == 0) {
        "optional"
    } else {
        "required"
    }
}

fn pwsh_path(p: &str) -> String {
    if p.is_empty() {
        "mcp-gateway".to_owned()
    } else {
        format!("mcp-gateway;{}", p.replace(' ', ";"))
    }
}

/// C1b: fish and PowerShell carry the tree's commands, flags and closed lists; fish's table and lines, its printer
/// and PowerShell's table each match the tree on their own, with named members.
#[test]
fn fish_and_powershell_carry_the_tree() {
    use std::collections::BTreeSet;
    let fish = script(CompletionShell::Fish);
    let pwsh = script(CompletionShell::Powershell);
    let mut subs = BTreeSet::new();
    let mut flags = BTreeSet::new();
    for (path, cmd) in visible_commands() {
        let p = path.join(" ");
        for sub in cmd.get_subcommands().filter(|c| !c.is_hide_set()) {
            subs.insert((p.clone(), sub.get_name().to_owned()));
        }
        for arg in cmd.get_arguments().filter(|a| !a.is_hide_set()) {
            if let Some(long) = arg.get_long() {
                flags.insert((p.clone(), format!("--{long}"), value_kind(arg).to_owned()));
            }
        }
    }
    assert!(
        subs.contains(&("identity grants".to_owned(), "grant".to_owned())),
        "the tree read"
    );
    assert!(flags.contains(&(
        "identity grants grant".to_owned(),
        "--grant-id".to_owned(),
        "required".to_owned()
    )));
    let table = fish_table(&fish);
    let fish_subs: BTreeSet<_> = table
        .iter()
        .filter(|e| e.1 == "sub")
        .map(|e| (e.0.clone(), e.2.clone()))
        .collect();
    let fish_flags: BTreeSet<_> = table
        .iter()
        .filter(|e| e.1 == "flag")
        .map(|e| (e.0.clone(), e.2.clone(), e.3.clone()))
        .collect();
    assert_eq!(fish_subs, subs, "fish table subcommands");
    assert_eq!(fish_flags, flags, "fish table flags");
    for (p, name) in &subs {
        let at = if p.is_empty() {
            "0".to_owned()
        } else {
            format!("{p} 0")
        };
        let head = format!(
            "complete -c mcp-gateway -f -n \"__fish_mcp_gateway_at {at}\" -a '{name}' -d '"
        );
        assert!(fish.contains(&head), "fish line for {p:?} {name}");
    }
    assert!(fish.contains(
        "complete -c mcp-gateway -f -n \"__fish_mcp_gateway_at tool invoke 0\" -a '(__fish_mcp_gateway_values tool invoke 0)'"
    ));
    assert!(
        fish.contains("printf '%s\\n' 'read' 'execute' 'any'"),
        "fish printer for --scope"
    );
    let entries = pwsh_table(&pwsh);
    let pwsh_subs: BTreeSet<_> = entries
        .iter()
        .filter(|e| e.get(1).is_some_and(|k| k == "sub"))
        .map(|e| (e[0].clone(), e[2].clone()))
        .collect();
    let want_subs: BTreeSet<_> = subs
        .iter()
        .map(|(p, n)| (pwsh_path(p), n.clone()))
        .collect();
    assert_eq!(pwsh_subs, want_subs, "PowerShell subcommands");
    let pwsh_flags: BTreeSet<_> = entries
        .iter()
        .filter(|e| e.get(1).is_some_and(|k| k == "flag") && e.len() == 5)
        .map(|e| (e[0].clone(), e[2].clone(), e[4].clone()))
        .collect();
    let want_flags: BTreeSet<_> = flags
        .iter()
        .map(|(p, f, k)| (pwsh_path(p), f.clone(), k.clone()))
        .collect();
    assert_eq!(pwsh_flags, want_flags, "PowerShell flags");
    // Value bindings, `(path, positional index or option, value)`: the closed lists read from the visible tree plus
    // the lists the completion copy adds (the five log levels at every path, the tool names, the four shells), equal
    // fish's printer cases and PowerShell's `pos`/`val` entries, each compared on its own.
    let mut bindings = BTreeSet::new();
    for (path, cmd) in visible_commands() {
        let p = path.join(" ");
        for (i, arg) in cmd
            .get_positionals()
            .filter(|a| !a.is_hide_set())
            .enumerate()
        {
            for v in arg
                .get_possible_values()
                .iter()
                .filter(|v| !v.is_hide_set())
            {
                bindings.insert((p.clone(), i.to_string(), v.get_name().to_owned()));
            }
        }
        for arg in cmd
            .get_arguments()
            .filter(|a| !a.is_hide_set() && !a.is_positional())
        {
            if let Some(long) = arg.get_long() {
                for v in arg
                    .get_possible_values()
                    .iter()
                    .filter(|v| !v.is_hide_set())
                {
                    bindings.insert((p.clone(), format!("--{long}"), v.get_name().to_owned()));
                }
            }
        }
        for v in ["trace", "debug", "info", "warn", "error"] {
            bindings.insert((p.clone(), "--log-level".to_owned(), v.to_owned()));
        }
    }
    for leaf in ["tool invoke", "tool inspect"] {
        for t in TOOLS {
            bindings.insert((leaf.to_owned(), "0".to_owned(), t.to_owned()));
        }
    }
    for s in ["bash", "zsh", "fish", "powershell", "elvish"] {
        bindings.insert(("tool completions".to_owned(), "0".to_owned(), s.to_owned()));
    }
    for member @ (p, k, v) in [
        ("tool invoke", "--format", "json"),
        ("tool invoke", "--format", "table"),
        ("tool invoke", "--format", "plain"),
        ("init", "--profile", "local"),
        ("init", "--profile", "minimal"),
    ] {
        let (p, k, v) = (p.to_owned(), k.to_owned(), v.to_owned());
        assert!(
            bindings.contains(&(p, k, v)),
            "the tree read holds {member:?}"
        );
    }
    let mut fish_bindings = BTreeSet::new();
    let mut lines = fish.lines().map(str::trim).peekable();
    while let Some(line) = lines.next() {
        let Some(at) = line
            .strip_prefix("case '")
            .and_then(|r| r.strip_suffix('\''))
        else {
            continue;
        };
        let Some(values) = lines.peek().and_then(|l| l.strip_prefix("printf '%s\\n' ")) else {
            continue;
        };
        let (path, key) = at.rsplit_once(' ').unwrap_or(("", at));
        for v in values.split(' ') {
            fish_bindings.insert((
                path.to_owned(),
                key.to_owned(),
                v.trim_matches('\'').to_owned(),
            ));
        }
    }
    assert_eq!(fish_bindings, bindings, "fish printer cases");
    let pwsh_bindings: BTreeSet<_> = entries
        .iter()
        .filter(|e| e.len() == 5 && (e[1] == "pos" || e[1] == "val"))
        .map(|e| {
            let path = e[0]
                .strip_prefix("mcp-gateway")
                .unwrap_or(&e[0])
                .trim_start_matches(';')
                .replace(';', " ");
            (path, e[2].clone(), e[3].clone())
        })
        .collect();
    assert_eq!(pwsh_bindings, bindings, "PowerShell value entries");
}

/// Every hidden command path and hidden argument of the full tree: `(path, long or command name, global)`.
fn hidden_items() -> (Vec<String>, Vec<(String, String, bool)>) {
    let mut root = <crate::cli::Cli as clap::CommandFactory>::command();
    root.build();
    let mut commands = Vec::new();
    let mut args = Vec::new();
    let mut stack = vec![(String::new(), root)];
    while let Some((path, cmd)) = stack.pop() {
        for arg in cmd.get_arguments().filter(|a| a.is_hide_set()) {
            if let Some(long) = arg.get_long() {
                args.push((path.clone(), format!("--{long}"), arg.is_global_set()));
            }
        }
        for sub in cmd.get_subcommands().filter(|c| c.get_name() != "help") {
            let p = if path.is_empty() {
                sub.get_name().to_owned()
            } else {
                format!("{path} {}", sub.get_name())
            };
            if sub.is_hide_set() {
                commands.push(p);
            } else {
                stack.push((p, sub.clone()));
            }
        }
    }
    (commands, args)
}

/// C2: no hidden command, argument or alias is ever offered, checked per context; the visible `cap list
/// --capabilities` stays. A hidden flag that takes a value appears in fish's and PowerShell's tables only as a `skip`
/// row, so the walkers step over its value; no completion line or offered row names it.
#[test]
fn no_hidden_item_reaches_a_script() {
    let (commands, args) = hidden_items();
    for sentinel in ["kubernetes", "ranking", "runtime", "trust"] {
        assert!(
            commands.iter().any(|c| c == sentinel),
            "hidden command {sentinel} in the tree"
        );
    }
    for (path, long) in [
        ("", "--log-format"),
        ("", "--host"),
        ("", "--no-meta-mcp"),
        ("", "--protocol-revision-window"),
        ("identity grants grant", "--subject-label"),
        ("tool completions", "--capabilities"),
    ] {
        assert!(
            args.iter().any(|(p, l, _)| p == path && l == long),
            "hidden {long} at `{path}` in the tree"
        );
    }
    let fish = fish_table(&script(CompletionShell::Fish));
    let pwsh = pwsh_table(&script(CompletionShell::Powershell));
    for hidden in &commands {
        let (parent, name) = hidden.rsplit_once(' ').unwrap_or(("", hidden));
        assert!(
            !fish
                .iter()
                .any(|e| e.1 == "sub" && e.0 == parent && e.2 == name),
            "fish offers {hidden}"
        );
        assert!(
            !fish
                .iter()
                .any(|e| e.0 == *hidden || e.0.starts_with(&format!("{hidden} "))),
            "fish context {hidden}"
        );
        assert!(
            !pwsh.iter().any(|e| e[0] == pwsh_path(hidden)
                || e[0].starts_with(&format!("{};", pwsh_path(hidden))))
        );
        assert!(!pwsh.iter().any(|e| e.get(1).is_some_and(|k| k == "sub")
            && e[0] == pwsh_path(parent)
            && e[2] == name));
    }
    for (path, long, global) in &args {
        let at = |p: &str| *global || p == path;
        assert!(
            !fish
                .iter()
                .any(|e| e.1 == "flag" && e.2 == *long && at(&e.0)),
            "fish {long} at `{path}`"
        );
        assert!(
            !pwsh.iter().any(|e| e.get(1).is_some_and(|k| k == "flag")
                && e[2] == *long
                && at(&e[0]
                    .replacen("mcp-gateway", "", 1)
                    .trim_start_matches(';')
                    .replace(';', " "))),
            "pwsh {long}"
        );
    }
    // The visible counterpart (A1): `cap search` has its own visible `--capabilities`, which stays.
    assert!(
        fish.iter()
            .any(|e| e.0 == "cap search" && e.1 == "flag" && e.2 == "--capabilities"),
        "visible --capabilities"
    );
    let bash = script(CompletionShell::Bash);
    for hidden in &commands {
        let label = format!(
            "mcp__subcmd__gateway__subcmd__{})",
            hidden.replace(' ', "__subcmd__")
        );
        assert!(!bash.contains(&label), "bash case for {hidden}");
    }
    let tokens = |s: &str| -> std::collections::BTreeSet<String> {
        s.split(|c: char| c.is_whitespace() || "\"'()[]=:".contains(c))
            .map(str::to_owned)
            .collect()
    };
    // A hidden long that no visible argument anywhere in the tree uses must reach no script at all, in every shell:
    // that covers the hidden locals (`--host`, `--no-meta-mcp`, `--protocol-revision-window`, `--subject-label`) in
    // every context at once. A hidden long that is also visible elsewhere (`--capabilities`) is held per context above.
    let visible_longs: std::collections::BTreeSet<String> = visible_commands()
        .iter()
        .flat_map(|(_, cmd)| {
            cmd.get_arguments()
                .filter(|a| !a.is_hide_set())
                .filter_map(|a| a.get_long().map(|l| format!("--{l}")))
                .collect::<Vec<_>>()
        })
        .collect();
    let all = [
        CompletionShell::Bash,
        CompletionShell::Zsh,
        CompletionShell::Fish,
        CompletionShell::Powershell,
        CompletionShell::Elvish,
    ];
    // Skip rows are the one place a hidden flag may be named; every other line of every script is checked.
    let offered = |shell| -> String {
        script(shell)
            .lines()
            .filter(|l| !l.contains("|skip|") && !l.contains("', 'skip', '"))
            .collect::<Vec<_>>()
            .join("\n")
    };
    for shell in all {
        let t = tokens(&offered(shell));
        for (path, long, _) in &args {
            if !visible_longs.contains(long) {
                assert!(
                    !t.contains(long),
                    "{shell:?} carries hidden {long} (`{path}`)"
                );
            }
        }
        assert!(
            !t.contains("--out"),
            "{shell:?} carries the hidden alias --out"
        );
    }
    // zsh: no hidden command is named as a command entry (`'name:about'`) or given its own context function.
    let zsh = script(CompletionShell::Zsh);
    for hidden in &commands {
        let name = hidden.rsplit(' ').next().unwrap_or(hidden);
        assert!(!zsh.contains(&format!("'{name}:")), "zsh offers {hidden}");
        assert!(
            !zsh.contains(&format!(
                "__subcmd__{}_commands",
                hidden.replace(' ', "__subcmd__")
            )),
            "zsh context for {hidden}"
        );
    }
    // bash: no hidden command's parent offers its name.
    for hidden in &commands {
        let (parent, name) = hidden.rsplit_once(' ').unwrap_or(("", hidden));
        assert!(
            !bash_words(&bash, parent).contains(name),
            "bash parent `{parent}` offers {hidden}"
        );
    }
}

/// C3b: through the command's own path (the `-C` directory resolved and loaded as `tool completions` does, then the
/// one generator), a clean directory's capability names are exactly the `tool invoke` values each shell offers.
#[tokio::test]
async fn the_tool_values_are_exactly_the_directory_names() {
    let dir = tempfile::tempdir().expect("dir");
    for name in TOOLS {
        std::fs::write(
            dir.path().join(format!("{name}.yaml")),
            format!(
                "name: {name}\ndescription: A capability\nschema:\n  input:\n    type: object\nproviders:\n  primary:\n    \
                 service: rest\n    config:\n      base_url: https://example.invalid\n      path: /x\n      method: GET\n"
            ),
        )
        .expect("write");
    }
    let dirs = crate::commands::capability_dirs::resolve(Some(dir.path().to_path_buf()), None)
        .unwrap_or_else(|_| panic!("the -C directory resolves"));
    let mut names: Vec<String> = crate::commands::capability_dirs::load(&dirs)
        .await
        .expect("load")
        .all()
        .iter()
        .map(|c| c.name.clone())
        .collect();
    names.sort();
    let tree = || completion_tree(&names);
    let bash = generate(CompletionShell::Bash, tree()).script;
    assert_eq!(
        bash_words(&bash, "tool invoke"),
        std::collections::BTreeSet::from(TOOLS.map(str::to_owned)),
        "bash tool invoke"
    );
    assert!(
        generate(CompletionShell::Zsh, tree())
            .script
            .contains("':tool -- Tool name to invoke:(good_cap other_cap)'")
    );
    assert!(generate(CompletionShell::Fish, tree()).script.contains(
        "            case 'tool invoke 0'\n                printf '%s\\n' 'good_cap' 'other_cap'\n"
    ));
    let pwsh = pwsh_table(&generate(CompletionShell::Powershell, tree()).script);
    let values: Vec<&str> = pwsh
        .iter()
        .filter(|e| e[0] == "mcp-gateway;tool;invoke" && e.get(1).is_some_and(|k| k == "pos"))
        .map(|e| e[3].as_str())
        .collect();
    assert_eq!(values, TOOLS);
}

#[path = "completion_safety_tests.rs"]
mod safety;
