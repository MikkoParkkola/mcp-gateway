// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! H rows: each command's help and examples (CLIUX.18).

use super::*;

/// What H1 checks on one command's two renders: an about text that both show, a usage line, an options section, and
/// in the long render an `Examples:` section with at least one `mcp-gateway ...` line.
fn help_problems(path: &str, cmd: &clap::Command) -> Vec<String> {
    let mut problems = Vec::new();
    let about = cmd.get_about().map(ToString::to_string).unwrap_or_default();
    if about.trim().is_empty() {
        problems.push(format!("`{path}`: no about text"));
    }
    let short = cmd.clone().render_help().to_string();
    let long = cmd.clone().render_long_help().to_string();
    // clap wraps a description at the help width: compare with runs of whitespace collapsed. Both renders must show the
    // about sentence itself, `--help` included, where clap prints `long_about` instead when a command has one.
    let flat = |s: &str| s.split_whitespace().collect::<Vec<_>>().join(" ");
    for (name, text) in [("-h", &short), ("--help", &long)] {
        if !about.trim().is_empty() && !flat(text).contains(&flat(&about)) {
            problems.push(format!("`{path}` {name}: the about sentence is not shown"));
        }
        if !text.lines().any(|l| l.starts_with("Usage: ")) {
            problems.push(format!("`{path}` {name}: no `Usage: ` line"));
        }
        if !text.lines().any(|l| l == "Options:") {
            problems.push(format!("`{path}` {name}: no `Options:` line"));
        }
    }
    if example_lines(&long).is_empty() {
        problems.push(format!(
            "`{path}` --help: no `Examples:` section with an `mcp-gateway` line"
        ));
    }
    problems
}

/// The `mcp-gateway ...` lines under `Examples:` in a long render, up to the next section heading (an unindented
/// line), blank lines between examples included.
fn example_lines(long: &str) -> Vec<String> {
    // clap wraps the examples at the help width: a line in the section that does not start a new `mcp-gateway`
    // command continues the one before it.
    let mut examples: Vec<String> = Vec::new();
    for line in long
        .lines()
        .skip_while(|l| l.trim() != "Examples:")
        .skip(1)
        .take_while(|l| l.trim().is_empty() || l.starts_with(' '))
        .map(str::trim)
        .filter(|l| !l.is_empty())
    {
        if line.starts_with("mcp-gateway ") {
            examples.push(line.to_owned());
        } else if let Some(open) = examples.last_mut() {
            open.push(' ');
            open.push_str(line);
        }
    }
    examples
}

/// H2 on one command: every example splits; at least one is actionable (not `--help`, `-h` or `--version` alone) and
/// parses to the command itself or, for a group, to one of its descendants.
fn example_problems(root: &clap::Command, path: &str, long: &str) -> Vec<String> {
    let mut problems = Vec::new();
    let mut actionable = false;
    for line in example_lines(long) {
        let Some(words) = shlex::split(&line) else {
            problems.push(format!("`{path}`: cannot split `{line}`"));
            continue;
        };
        let rest = &words[1..];
        if matches!(rest, [one] if one == "--help" || one == "-h" || one == "--version") {
            continue;
        }
        let Ok(matches) = root.clone().try_get_matches_from(&words) else {
            continue;
        };
        let mut walked = Vec::new();
        let mut at = &matches;
        while let Some((name, sub)) = at.subcommand() {
            walked.push(name.to_owned());
            at = sub;
        }
        let visited: Vec<&str> = if path.is_empty() {
            Vec::new()
        } else {
            path.split(' ').collect()
        };
        if walked.len() >= visited.len() && walked.iter().zip(&visited).all(|(m, v)| m == v) {
            actionable = true;
        }
    }
    if !actionable {
        problems.push(format!("`{path}`: no actionable example parses to it"));
    }
    problems
}

/// H4: `-h` on each command whose `--force` may rewrite the whole config says that comments and layout are lost, not
/// only `--help`.
#[test]
fn force_short_help_warns_of_the_rewrite() {
    let commands = all_commands();
    let flat = |s: &str| s.split_whitespace().collect::<Vec<_>>().join(" ");
    for path in ["add", "remove", "setup wizard", "cap discover"] {
        let (_, cmd) = commands
            .iter()
            .find(|(p, _)| p == path)
            .unwrap_or_else(|| panic!("`{path}` in the tree"));
        let short = flat(&cmd.clone().render_help().to_string());
        assert!(
            short.contains(
                "--force Overwrite what is already there; a full rewrite loses comments and layout"
            ),
            "`{path}` -h: {short}"
        );
    }
}

/// H1 (MIK-9681.CLIUX.18): every command, hidden ones included, has an about text, a usage line, an options section
/// and an examples section; the walk covers exactly the commands the surface doc lists, each once.
#[test]
fn every_command_has_help_with_examples() {
    let commands = all_commands();
    let visited: Vec<&str> = commands.iter().map(|(p, _)| p.as_str()).collect();
    let unique: std::collections::BTreeSet<String> =
        visited.iter().map(|p| (*p).to_owned()).collect();
    assert_eq!(unique.len(), visited.len(), "a command was visited twice");
    assert_eq!(
        unique,
        surface_paths(),
        "the walk and `## Surface: cli` disagree"
    );
    let problems: Vec<String> = commands
        .iter()
        .flat_map(|(p, c)| help_problems(p, c))
        .collect();
    assert_eq!(problems, Vec::<String>::new());
}

/// H1's negative proof: a command with no about text is reported.
#[test]
fn a_command_without_about_is_reported() {
    let mut cmd = clap::Command::new("bare").after_long_help("Examples:\n  mcp-gateway bare\n");
    cmd.build();
    assert!(help_problems("bare", &cmd).contains(&"`bare`: no about text".to_owned()));
}

/// H1's negative proof for `--help`: a `long_about` that leaves out the about sentence is reported there.
#[test]
fn a_long_about_without_the_about_sentence_is_reported() {
    let mut cmd = clap::Command::new("odd")
        .about("Say what odd does")
        .long_about("Something unrelated entirely")
        .after_long_help("Examples:\n  mcp-gateway odd\n");
    cmd.build();
    assert_eq!(
        help_problems("odd", &cmd),
        ["`odd` --help: the about sentence is not shown"]
    );
}

/// H2's reader goes past a blank line inside `Examples:`, so a malformed example after it is still checked.
#[test]
fn an_example_after_a_blank_line_is_read() {
    let lines =
        example_lines("Examples:\n  mcp-gateway a\n\n  mcp-gateway a 'open\n\nOptions:\n  -h\n");
    assert_eq!(lines, ["mcp-gateway a", "mcp-gateway a 'open"]);
}

/// H2 (MIK-9681.CLIUX.18): every command has an example that parses to it.
#[test]
fn every_command_has_an_actionable_example() {
    let root = built();
    let problems: Vec<String> = all_commands()
        .iter()
        .flat_map(|(p, c)| example_problems(&root, p, &c.clone().render_long_help().to_string()))
        .collect();
    assert_eq!(problems, Vec::<String>::new());
}

/// H2's checker on a synthetic tree, one fault per case.
#[test]
fn the_example_checker_names_each_fault() {
    let root = clap::Command::new("mcp-gateway")
        .subcommand(clap::Command::new("a").arg(clap::Arg::new("x")))
        .subcommand(clap::Command::new("b"));
    let check =
        |examples: &str| example_problems(&root, "a", &format!("Examples:\n  {examples}\n"));
    assert_eq!(
        check("mcp-gateway b"),
        ["`a`: no actionable example parses to it"]
    );
    assert_eq!(
        check("mcp-gateway --help"),
        ["`a`: no actionable example parses to it"]
    );
    assert_eq!(
        check(r#"mcp-gateway a '{"city": "Oulu"}'"#),
        Vec::<String>::new()
    );
    assert_eq!(
        check("mcp-gateway a 'open"),
        [
            "`a`: cannot split `mcp-gateway a 'open`",
            "`a`: no actionable example parses to it"
        ]
    );
    // An example clap wrapped onto a second (indented) line is read whole: alone, the first line is the case above.
    assert_eq!(check("mcp-gateway a 'open\n  end'"), Vec::<String>::new());
}

// H3 (a typo suggests only visible commands) runs against the real binary: tests/cli_output_rows.rs.
