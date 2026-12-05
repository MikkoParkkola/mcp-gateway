// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! Executed completions (MIK-9681.CLIUX.20; completions r2-final, rows C5 and C6): the generated fish and PowerShell
//! scripts loaded in the real shells. A host without fish or pwsh skips each row with that reason; in required mode
//! (`TESTS_REQUIRE_ALL=1`, set for every CI test shard) the same miss fails the row. The Linux int-a shard installs
//! fish and has pwsh.

#![cfg(target_os = "linux")]

#[path = "common/gateway_bin.rs"]
mod gateway_bin;
#[path = "common/required.rs"]
mod required;

use std::path::Path;
use std::process::Command;

const TOOLS: [&str; 2] = ["good_cap", "other_cap"];

/// The first of fish and pwsh this host cannot run, as a skip requirement.
fn missing_shell() -> Option<String> {
    ["fish", "pwsh"]
        .into_iter()
        .find(|shell| {
            !Command::new(shell)
                .arg("--version")
                .output()
                .is_ok_and(|out| {
                    // The version goes to the test log, so a failing row names the shell it ran on.
                    eprintln!("{shell}: {}", String::from_utf8_lossy(&out.stdout).trim());
                    out.status.success()
                })
        })
        .map(|shell| {
            format!("{shell} is not installed on this host (CI's int-a shard has fish and pwsh)")
        })
}

fn capability(dir: &Path, name: &str) {
    std::fs::write(
        dir.join(format!("{name}.yaml")),
        format!(
            "name: {name}\ndescription: A capability\nschema:\n  input:\n    type: object\nproviders:\n  primary:\n    \
             service: rest\n    config:\n      base_url: https://example.invalid\n      path: /x\n      method: GET\n"
        ),
    )
    .expect("capability");
}

/// The binary's script for `shell`, from a directory holding the two tool names.
fn generated(home: &Path, shell: &str) -> String {
    let caps = home.join("caps");
    std::fs::create_dir_all(&caps).expect("caps");
    for name in TOOLS {
        capability(&caps, name);
    }
    let out = gateway_bin::command(home, gateway_bin::Inherit::Nothing)
        .args(["tool", "completions", shell, "-C"])
        .arg(&caps)
        .output()
        .expect("run");
    assert_eq!(
        out.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8(out.stdout).expect("utf-8")
}

/// fish's candidates for `line`: the first field of each `complete -C` line; stderr must be empty.
fn fish(dir: &Path, script: &Path, line: &str) -> Vec<String> {
    let out = Command::new("fish")
        .current_dir(dir)
        .args(["--no-config", "-c"])
        .arg(format!(
            "source {}; and complete -C {}",
            script.display(),
            shell_words(line)
        ))
        .output()
        .expect("fish must be installed on this job");
    assert_eq!(
        String::from_utf8_lossy(&out.stderr),
        "",
        "fish stderr for {line:?}"
    );
    let mut got: Vec<String> = String::from_utf8_lossy(&out.stdout)
        .lines()
        .map(|l| l.split('\t').next().unwrap_or_default().to_owned())
        .collect();
    got.sort();
    got
}

/// PowerShell's completion texts for `line`; `register` false asks with no completer registered.
fn pwsh(dir: &Path, script: &Path, line: &str, register: bool) -> Vec<String> {
    let load = if register {
        format!(". '{}'; ", script.display())
    } else {
        String::new()
    };
    let quoted = line.replace('\'', "''");
    let out = Command::new("pwsh")
        .current_dir(dir)
        .args(["-NoProfile", "-NonInteractive", "-Command"])
        .arg(format!(
            "{load}(TabExpansion2 -inputScript '{quoted}' -cursorColumn {}).CompletionMatches | ForEach-Object {{ $_.CompletionText }}",
            line.chars().count()
        ))
        .output()
        .expect("pwsh must be on this job");
    assert_eq!(
        String::from_utf8_lossy(&out.stderr),
        "",
        "pwsh stderr for {line:?}"
    );
    let mut got: Vec<String> = String::from_utf8_lossy(&out.stdout)
        .lines()
        .map(str::to_owned)
        .collect();
    got.sort();
    got
}

fn shell_words(line: &str) -> String {
    format!("'{}'", line.replace('\\', "\\\\").replace('\'', "\\'"))
}

fn sorted(items: &[&str]) -> Vec<String> {
    let mut v: Vec<String> = items.iter().map(|s| (*s).to_owned()).collect();
    v.sort();
    v
}

/// C5's two generated scripts, and the folder (holding planted.yaml) the shells complete in.
struct Shells {
    _home: tempfile::TempDir,
    work: tempfile::TempDir,
    fish_script: std::path::PathBuf,
    pwsh_script: std::path::PathBuf,
}

/// Writes both scripts; `None` when a shell is missing, after `required` has skipped or failed the row.
fn shells() -> Option<Shells> {
    if let Some(missing) = missing_shell() {
        required::skip_or_fail(&missing);
        return None;
    }
    let (home, work) = (
        tempfile::tempdir().expect("home"),
        tempfile::tempdir().expect("work"),
    );
    std::fs::write(work.path().join("planted.yaml"), "x").expect("planted file");
    let fish_script = home.path().join("mcp-gateway.fish");
    let pwsh_script = home.path().join("mcp-gateway.ps1");
    for (script, shell) in [(&fish_script, "fish"), (&pwsh_script, "powershell")] {
        std::fs::write(script, generated(home.path(), shell)).expect("completion script");
    }
    Some(Shells {
        _home: home,
        work,
        fish_script,
        pwsh_script,
    })
}

/// Fish and PowerShell each offer exactly `want` for `line`.
fn both(s: &Shells, line: &str, want: &[&str]) {
    let fish_got = fish(s.work.path(), &s.fish_script, line);
    assert_eq!(fish_got, sorted(want), "fish: {line:?}");
    let pwsh_got = pwsh(s.work.path(), &s.pwsh_script, line, true);
    assert_eq!(pwsh_got, sorted(want), "pwsh: {line:?}");
}

/// C5b: the binary's bash script, loaded in bash and asked through the completer it registers, completes below the
/// root: `tool in` offers invoke and inspect, and `identity grants g` offers grant.
#[test]
fn bash_completes_below_the_root() {
    if !Command::new("bash")
        .arg("--version")
        .output()
        .is_ok_and(|out| out.status.success())
    {
        required::skip_or_fail("bash is not installed on this host");
        return;
    }
    let home = tempfile::tempdir().expect("home");
    let script = home.path().join("mcp-gateway.bash");
    std::fs::write(&script, generated(home.path(), "bash")).expect("bash script");
    for (words, want) in [
        (
            &["mcp-gateway", "tool", "in"][..],
            &["inspect", "invoke"][..],
        ),
        (
            &["mcp-gateway", "identity", "grants", "g"][..],
            &["grant"][..],
        ),
    ] {
        let cword = words.len() - 1;
        let body = format!(
            "source \"$1\"; f=$(complete -p mcp-gateway); f=${{f#*-F }}; f=${{f%% *}}; COMP_WORDS=({}); \
             COMP_CWORD={cword}; COMP_LINE='{}'; COMP_POINT=${{#COMP_LINE}}; \
             \"$f\" mcp-gateway '{}' '{}'; printf '%s\\n' \"${{COMPREPLY[@]}}\"",
            words.join(" "),
            words.join(" "),
            words[cword],
            words[cword - 1]
        );
        let out = Command::new("bash")
            .args(["--norc", "--noprofile", "-c", &body, "bash"])
            .arg(&script)
            .output()
            .expect("bash");
        let mut got: Vec<String> = String::from_utf8_lossy(&out.stdout)
            .lines()
            .filter(|l| !l.is_empty())
            .map(str::to_owned)
            .collect();
        got.sort();
        assert_eq!(got, sorted(want), "bash: {words:?}");
    }
}

/// The install line the module documents (`... | Out-String | Invoke-Expression` in `$PROFILE`) registers the same
/// completer as loading the file: the script's lines go through `Out-String`, as a native command's output does,
/// in an 80-column host, and the first word still completes to the two tools.
#[test]
fn the_documented_powershell_line_registers_the_completer() {
    let Some(s) = shells() else { return };
    let line = "mcp-gateway tool invoke ";
    let out = Command::new("pwsh")
        .current_dir(s.work.path())
        .args(["-NoProfile", "-NonInteractive", "-Command"])
        .arg(format!(
            "Get-Content '{}' | Out-String -Width 80 | Invoke-Expression; (TabExpansion2 -inputScript '{line}' \
             -cursorColumn {}).CompletionMatches | ForEach-Object {{ $_.CompletionText }}",
            s.pwsh_script.display(),
            line.len()
        ))
        .output()
        .expect("pwsh must be on this job");
    assert_eq!(String::from_utf8_lossy(&out.stderr), "", "pwsh stderr");
    assert!(out.status.success(), "{:?}", out.status);
    let mut got: Vec<String> = String::from_utf8_lossy(&out.stdout)
        .lines()
        .map(str::to_owned)
        .collect();
    got.sort();
    assert_eq!(got, sorted(&TOOLS));
}

/// C5: each command line gets exactly its expected candidates in fish and PowerShell.
#[test]
fn completions_bind_values_to_their_argument() {
    let Some(s) = shells() else { return };
    let both = |line: &str, want: &[&str]| both(&s, line, want);
    let (work, fish_script, pwsh_script) = (&s.work, s.fish_script.clone(), s.pwsh_script.clone());
    both("mcp-gateway tool invoke ", &TOOLS);
    both("mcp-gateway tool invoke g", &["good_cap"]);
    assert!(
        !fish(
            work.path(),
            &fish_script,
            "mcp-gateway tool invoke good_cap g"
        )
        .contains(&"good_cap".to_owned())
    );
    assert!(
        !pwsh(
            work.path(),
            &pwsh_script,
            "mcp-gateway tool invoke good_cap g",
            true
        )
        .contains(&"good_cap".to_owned())
    );
    both(
        "mcp-gateway tool invoke good_cap --log-level ",
        &["trace", "debug", "info", "warn", "error"],
    );
    both(
        "mcp-gateway tool invoke --log-level ",
        &["trace", "debug", "info", "warn", "error"],
    );
    both(
        "mcp-gateway identity grants grant --scope ",
        &["read", "execute", "any"],
    );
    both(
        "mcp-gateway identity grants --config grant ",
        &["list", "grant", "revoke", "help"],
    );
    both(
        "mcp-gateway tool --config invoke ",
        &["invoke", "list", "inspect", "completions", "help"],
    );
    both(
        "mcp-gateway tool --config=invoke ",
        &["invoke", "list", "inspect", "completions", "help"],
    );
    both(
        "mcp-gateway tool -cinvoke ",
        &["invoke", "list", "inspect", "completions", "help"],
    );
    both("mcp-gateway tool invoke --config planted.yaml ", &TOOLS);
    both("mcp-gateway init --profile ", &["local", "minimal"]);
    both(
        "mcp-gateway tool ",
        &["invoke", "list", "inspect", "completions", "help"],
    );
    // The hidden -C takes the next word, so `g` is still the tool name; after `--` a dash word is an operand.
    both("mcp-gateway tool invoke -C caps g", &["good_cap"]);
    both("mcp-gateway tool invoke -- -x g", &[]);
    assert_eq!(
        pwsh(
            work.path(),
            &pwsh_script,
            "mcp-gateway tool invoke -fj",
            true
        ),
        ["-fjson"],
        "PowerShell completes an attached short value"
    );
    assert_eq!(
        pwsh(
            work.path(),
            &pwsh_script,
            "mcp-gateway tool invoke -f=j",
            true
        ),
        ["-f=json"],
        "PowerShell completes a short value attached with `=`"
    );
    // After a finished `--` every word is an operand: no subcommand, flag or attached flag value is offered.
    both("mcp-gateway tool -- in", &[]);
    both("mcp-gateway tool invoke good_cap -- --f", &[]);
    both("mcp-gateway tool invoke -- -fj", &[]);
    // A value after a hidden alias of a value flag (`--url`, `-u` for `--gateway`) belongs to it, not to the action.
    both(
        "mcp-gateway events dead-letters --url https://gw.example l",
        &["list"],
    );
    both(
        "mcp-gateway events dead-letters -u https://gw.example l",
        &["list"],
    );
    // After `--` and after an attached short value, the tool-name slot is still open.
    for line in [
        "mcp-gateway tool invoke -- g",
        "mcp-gateway tool invoke -fjson g",
        "mcp-gateway tool invoke -f=json g",
    ] {
        both(line, &["good_cap"]);
    }
    config_paths_complete_from_the_working_folder(&s);
    flags_and_powershell_case_rules(&s);
}

/// C5: a `--config` value completes from the working folder in both shells, PowerShell by its own path completion.
fn config_paths_complete_from_the_working_folder(s: &Shells) {
    let (work, fish_script, pwsh_script) = (&s.work, s.fish_script.clone(), s.pwsh_script.clone());
    for line in [
        "mcp-gateway tool invoke --config ",
        "mcp-gateway tool invoke -c ",
    ] {
        assert_eq!(
            fish(work.path(), &fish_script, line),
            ["planted.yaml"],
            "fish: {line:?}"
        );
        let default = pwsh(work.path(), &pwsh_script, line, false);
        assert!(
            default.iter().any(|c| c.contains("planted.yaml")),
            "PowerShell's own path completion holds the planted file: {default:?}"
        );
        assert!(
            default
                .iter()
                .all(|c| !TOOLS.contains(&c.as_str()) && !c.starts_with('-')),
            "path completion holds no tool name and no flag: {default:?}"
        );
        assert_eq!(
            pwsh(work.path(), &pwsh_script, line, true),
            default,
            "pwsh: {line:?}"
        );
    }
    assert_eq!(
        fish(
            work.path(),
            &fish_script,
            "mcp-gateway tool invoke --config="
        ),
        ["--config=planted.yaml"]
    );
    assert_eq!(
        pwsh(
            work.path(),
            &pwsh_script,
            "mcp-gateway tool invoke --log-level=d",
            true
        ),
        ["--log-level=debug"]
    );
}

/// C5: after `--` exactly the command's flags are offered, and PowerShell matches a finished word exactly and refuses
/// wildcards.
fn flags_and_powershell_case_rules(s: &Shells) {
    let (work, fish_script, pwsh_script) = (&s.work, s.fish_script.clone(), s.pwsh_script.clone());
    for (line, path, members) in [
        (
            "mcp-gateway tool invoke good_cap --",
            &["tool", "invoke"][..],
            &["--format"][..],
        ),
        (
            "mcp-gateway tool completions bash --",
            &["tool", "completions"][..],
            &["--help"][..],
        ),
        (
            "mcp-gateway identity grants grant --",
            &["identity", "grants", "grant"][..],
            &["--grant-id", "--scope"][..],
        ),
        (
            "mcp-gateway init --with-examples --",
            &["init"][..],
            &["--profile"][..],
        ),
        (
            "mcp-gateway doctor --no-registry-check --",
            &["doctor"][..],
            &["--help"][..],
        ),
    ] {
        let (want, attached) = tree_flags(path);
        for member in members {
            assert!(
                want.contains(&(*member).to_owned()),
                "{path:?} has {member}: {want:?}"
            );
        }
        let mut fish_want: Vec<String> = want.iter().chain(&attached).cloned().collect();
        fish_want.sort();
        assert_eq!(
            fish(work.path(), &fish_script, line),
            fish_want,
            "fish: {line:?}"
        );
        assert_eq!(
            pwsh(work.path(), &pwsh_script, line, true),
            want,
            "pwsh: {line:?}"
        );
    }
    let subcommands = ["completions", "help", "inspect", "invoke", "list"];
    for upper in [
        fish(work.path(), &fish_script, "mcp-gateway TOOL "),
        pwsh(work.path(), &pwsh_script, "mcp-gateway TOOL ", true),
    ] {
        for name in subcommands {
            assert!(
                !upper.contains(&name.to_owned()),
                "a finished word matches exactly: {upper:?}"
            );
        }
    }
    assert_eq!(
        pwsh(work.path(), &pwsh_script, "mcp-gateway to", true),
        ["tool"]
    );
    assert!(!pwsh(work.path(), &pwsh_script, "mcp-gateway TO", true).contains(&"tool".to_owned()));
    assert_eq!(
        pwsh(work.path(), &pwsh_script, "mcp-gateway t", true),
        ["tls", "tool"]
    );
    assert!(pwsh(work.path(), &pwsh_script, "mcp-gateway t*", true).is_empty());
    let line = "mcp-gateway tool invoke --LOG-LEVEL ";
    for (shell, upper_flag) in [
        ("fish", fish(work.path(), &fish_script, line)),
        ("pwsh", pwsh(work.path(), &pwsh_script, line, true)),
    ] {
        assert_eq!(
            upper_flag,
            sorted(&TOOLS),
            "{shell}: an uppercase option name is a flag word, not a waiting option"
        );
    }
}

/// The long flags clap shows on the command at `path` once the tree is built (globals and `--help` included): the
/// exact set a `--` completion offers there.
fn tree_flags(path: &[&str]) -> (Vec<String>, Vec<String>) {
    use clap::CommandFactory;
    let mut root = mcp_gateway::cli::Cli::command();
    root.build();
    let mut at = &root;
    for name in path {
        at = at
            .find_subcommand(name)
            .unwrap_or_else(|| panic!("{name} in {path:?}"));
    }
    let mut flags: Vec<String> = at
        .get_arguments()
        .filter(|a| !a.is_hide_set())
        .filter_map(|a| a.get_long().map(|l| format!("--{l}")))
        .collect();
    flags.sort();
    flags.dedup();
    assert!(!flags.is_empty(), "{path:?} has flags");
    // fish also offers `--long=` for an optional-value option with a closed list (declared without `-r`, so fish
    // lets its value attach); PowerShell offers the names only.
    let attached: Vec<String> = at
        .get_arguments()
        .filter(|a| !a.is_hide_set() && a.get_action().takes_values())
        .filter(|a| {
            a.get_num_args().is_some_and(|n| n.min_values() == 0)
                && !a.get_possible_values().is_empty()
        })
        .filter_map(|a| a.get_long().map(|l| format!("--{l}=")))
        .collect();
    (flags, attached)
}

/// C5's red proof against `clap_complete`: its own fish and PowerShell scripts for the same tree get these cases wrong,
/// each in the named way (cases it gets right are not claimed).
#[test]
fn clap_completes_own_fish_and_powershell_get_the_named_cases_wrong() {
    if let Some(requirement) = missing_shell() {
        required::skip_or_fail(&requirement);
        return;
    }
    let home = tempfile::tempdir().expect("home");
    let work = tempfile::tempdir().expect("work");
    std::fs::write(work.path().join("planted.yaml"), "x").expect("planted");
    let tools: Vec<String> = TOOLS.iter().map(|s| (*s).to_owned()).collect();
    let clap_script = |shell: clap_complete::Shell, file: &str| {
        let mut tree = mcp_gateway::cli::completion::completion_tree(&tools);
        let mut out = Vec::new();
        clap_complete::generate(shell, &mut tree, "mcp-gateway", &mut out);
        let path = home.path().join(file);
        std::fs::write(&path, out).expect("script");
        path
    };
    let fish_script = clap_script(clap_complete::Shell::Fish, "clap.fish");
    let pwsh_script = clap_script(clap_complete::Shell::PowerShell, "clap.ps1");
    assert!(
        pwsh(
            work.path(),
            &pwsh_script,
            "mcp-gateway tool invoke good_cap --",
            true
        )
        .is_empty()
    );
    let values = pwsh(
        work.path(),
        &pwsh_script,
        "mcp-gateway tool invoke good_cap --log-level ",
        true,
    );
    let levels = ["trace", "debug", "info", "warn", "error"];
    assert!(
        !values.iter().any(|v| levels.contains(&v.as_str())),
        "no log-level value: {values:?}"
    );
    let config = pwsh(
        work.path(),
        &pwsh_script,
        "mcp-gateway tool invoke --config ",
        true,
    );
    assert!(
        config.contains(&"--format".to_owned()) && !config.iter().any(|w| w.contains("planted")),
        "clap_complete offers flags, not paths: {config:?}"
    );
    let names = fish(work.path(), &fish_script, "mcp-gateway tool invoke ");
    assert!(
        !names.contains(&"good_cap".to_owned()) && !names.contains(&"other_cap".to_owned()),
        "{names:?}"
    );
    let subs = fish(
        work.path(),
        &fish_script,
        "mcp-gateway tool --config invoke ",
    );
    assert!(
        !["invoke", "list", "inspect", "completions", "help"]
            .iter()
            .any(|s| subs.contains(&(*s).to_owned())),
        "clap_complete reads `invoke` as seen: {subs:?}"
    );
}

/// C6's hostile help text: quotes, a command substitution, a tilde, a glob and curly quotes.
const HELP: &str = "say 'hi' $(touch canary) a\\'b ~x *y \u{2018}a\u{2019} \u{201a}b\u{201b} \\`";

/// C6: hostile values never reach the shells, hostile help text shows as written, every inserted value is one literal
/// argument, and nothing runs.
#[test]
fn hostile_input_stays_inert() {
    use mcp_gateway::cli::completion::{CompletionShell, generate};
    if let Some(requirement) = missing_shell() {
        required::skip_or_fail(&requirement);
        return;
    }
    let safe = ["good_cap", "café", "x.y-z", "_private", "9", "2fa_check"];
    let refused = [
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
    let tree = || {
        let values: Vec<&'static str> = safe.iter().chain(refused.iter()).copied().collect();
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
                            .help(HELP),
                    ),
            ),
        )
    };
    let home = tempfile::tempdir().expect("home");
    let work = tempfile::tempdir().expect("work");
    let fish_gen = generate(CompletionShell::Fish, tree());
    let pwsh_gen = generate(CompletionShell::Powershell, tree());
    assert_eq!(fish_gen.left_out, refused.map(str::to_owned).to_vec());
    let fish_script = home.path().join("h.fish");
    std::fs::write(&fish_script, &fish_gen.script).expect("fish");
    let pwsh_script = home.path().join("h.ps1");
    std::fs::write(&pwsh_script, &pwsh_gen.script).expect("pwsh");
    let parse = Command::new("fish")
        .args(["--no-config", "-n"])
        .arg(&fish_script)
        .output()
        .expect("fish");
    clean(&parse, "fish parses the whole script");
    let mut want: Vec<String> = safe.map(str::to_owned).to_vec();
    want.sort();
    assert_eq!(
        fish(work.path(), &fish_script, "mcp-gateway tool invoke "),
        want
    );
    listed_and_described(&work, &fish_script, &pwsh_script, &want);
    for value in safe {
        one_word_in_both(&work, &fish_script, &pwsh_script, value);
    }
    nothing_ran(&work, &home);
}

/// C6: both shells list exactly the safe values, and show the hostile help text as written.
fn listed_and_described(
    work: &tempfile::TempDir,
    fish_script: &Path,
    pwsh_script: &Path,
    want: &[String],
) {
    let pwsh_list = Command::new("pwsh")
        .current_dir(work.path())
        .args(["-NoProfile", "-NonInteractive", "-Command"])
        .arg(format!(
            ". '{}'; (TabExpansion2 -inputScript 'mcp-gateway tool invoke ' -cursorColumn 24).CompletionMatches | ForEach-Object {{ $_.ListItemText }}",
            pwsh_script.display()
        ))
        .output()
        .expect("pwsh");
    clean(&pwsh_list, "pwsh list");
    let mut listed: Vec<String> = String::from_utf8_lossy(&pwsh_list.stdout)
        .lines()
        .map(str::to_owned)
        .collect();
    listed.sort();
    assert_eq!(listed, want);
    let fish_desc = Command::new("fish")
        .current_dir(work.path())
        .args(["--no-config", "-c"])
        .arg(format!(
            "source {}; and complete -C 'mcp-gateway tool invoke --n'",
            fish_script.display()
        ))
        .output()
        .expect("fish");
    clean(&fish_desc, "fish description");
    assert_eq!(
        String::from_utf8_lossy(&fish_desc.stdout).trim_end(),
        format!("--note\t{HELP}")
    );
    let pwsh_tip = Command::new("pwsh")
        .current_dir(work.path())
        .args(["-NoProfile", "-NonInteractive", "-Command"])
        .arg(format!(
            ". '{}'; (TabExpansion2 -inputScript 'mcp-gateway tool invoke --n' -cursorColumn 27).CompletionMatches | ForEach-Object {{ $_.ToolTip }}",
            pwsh_script.display()
        ))
        .output()
        .expect("pwsh");
    clean(&pwsh_tip, "pwsh tooltip");
    assert_eq!(String::from_utf8_lossy(&pwsh_tip.stdout).trim_end(), HELP);
}

/// C6: fish inserts a safe value as one literal word, PowerShell as one argument. Each inserted text is the one the
/// generated completer gives, run in `work`, the folder `nothing_ran` checks.
fn one_word_in_both(work: &tempfile::TempDir, fish_script: &Path, pwsh_script: &Path, value: &str) {
    let prefix = &value[..1];
    let line = format!("mcp-gateway tool invoke {prefix}");
    let escaped = Command::new("fish")
        .current_dir(work.path())
        .args(["--no-config", "-c"])
        .arg(format!(
            "source {}; and complete --escape -C {}",
            fish_script.display(),
            shell_words(&line)
        ))
        .output()
        .expect("fish");
    clean(&escaped, "fish complete --escape");
    let inserted = String::from_utf8_lossy(&escaped.stdout)
        .lines()
        .map(|l| l.split('\t').next().unwrap_or_default().to_owned())
        .find(|c| c.trim_matches('\'') == value || c == value)
        .unwrap_or_else(|| panic!("fish offers {value}"));
    let printed = Command::new("fish")
        .current_dir(work.path())
        .args(["--no-config", "-c"])
        .arg(format!("printf '%s\\n' {inserted}"))
        .output()
        .expect("fish");
    clean(&printed, "fish printf");
    assert_eq!(
        String::from_utf8_lossy(&printed.stdout),
        format!("{value}\n"),
        "fish inserts {value} as one word"
    );
    // A value led by a digit is offered single-quoted, every other one bare (C6: `'2fa_check'`).
    let want = if value.starts_with(|c: char| c.is_ascii_digit()) {
        format!("'{value}'")
    } else {
        value.to_owned()
    };
    let text = pwsh(work.path(), pwsh_script, &line, true)
        .into_iter()
        .find(|c| *c == want)
        .unwrap_or_else(|| panic!("PowerShell offers {value}"));
    let printed = Command::new("pwsh")
        .current_dir(work.path())
        .args(["-NoProfile", "-NonInteractive", "-Command"])
        .arg(format!("& {{ $args.Count; $args }} {text}"))
        .output()
        .expect("pwsh");
    clean(&printed, "pwsh argument printer");
    assert_eq!(
        String::from_utf8_lossy(&printed.stdout),
        format!("1\n{value}\n"),
        "pwsh inserts {value} as one argument"
    );
}

/// A shell run C6 reads succeeded and wrote nothing to stderr.
fn clean(out: &std::process::Output, what: &str) {
    assert!(out.status.success(), "{what}: {:?}", out.status);
    assert_eq!(String::from_utf8_lossy(&out.stderr), "", "{what} stderr");
}

/// C6's last check: no hostile value ran anything in either folder.
fn nothing_ran(work: &tempfile::TempDir, home: &tempfile::TempDir) {
    for dir in [work.path(), home.path()] {
        assert!(
            !dir.join("canary").exists(),
            "nothing ran in {}",
            dir.display()
        );
    }
}
