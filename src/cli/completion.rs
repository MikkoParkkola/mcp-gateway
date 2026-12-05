// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! Shell completions from the visible CLI tree and locally loaded capability names.
//!
//! Bash, Zsh and Elvish use `clap_complete`; Fish and PowerShell use the tables
//! and argument walkers here. Tool names are captured when the script is generated;
//! every shell gets only the values `completion_safe` accepts.
//!
//! # Installation
//!
//! ```text
//! mcp-gateway tool completions bash >> ~/.bashrc
//! mcp-gateway tool completions zsh > ~/.zsh/completions/_mcp-gateway
//! mcp-gateway tool completions fish > ~/.config/fish/completions/mcp-gateway.fish
//! ```
//!
//! In PowerShell, add this line to `$PROFILE`:
//! ```powershell
//! mcp-gateway tool completions powershell | Out-String | Invoke-Expression
//! ```

use std::fmt::Write as _;

use clap::{Arg, Command, builder::PossibleValuesParser};

/// The five supported shells, in the order offered by `tool completions`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, clap::ValueEnum)]
pub enum CompletionShell {
    /// bash, by `clap_complete`.
    Bash,
    /// zsh, by `clap_complete`.
    Zsh,
    /// fish, by the generator here.
    Fish,
    /// PowerShell, by the generator here.
    Powershell,
    /// elvish, by `clap_complete`.
    Elvish,
}

/// A generated script and the values refused by `completion_safe`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Generated {
    /// The script, as `tool completions` prints it.
    pub script: String,
    /// Refused values in encounter order, reported only at generation time.
    pub left_out: Vec<String>,
}

/// Whether a value is a single inert completion word in Fish and PowerShell.
#[must_use]
pub fn completion_safe(value: &str) -> bool {
    let mut chars = value.chars();
    chars
        .next()
        .is_some_and(|c| c.is_alphanumeric() || c == '_')
        && chars.all(|c| c.is_alphanumeric() || matches!(c, '_' | '.' | '-'))
}

/// A visible copy of the real CLI with closed lists and the configuration file hint.
#[must_use]
pub fn completion_tree(tool_names: &[String]) -> Command {
    let root = <crate::cli::Cli as clap::CommandFactory>::command();
    visible_command(&root, "", tool_names)
}

// This CLI invocation generates one script and exits. Clap without its `string`
// feature requires static names; keep these copies for that process lifetime.
fn completion_name(value: &str) -> &'static str {
    Box::leak(value.to_owned().into_boxed_str())
}

/// A fresh copy of `source` holding only what completion reads: names, help (short and long), how it takes values,
/// its value list and hint, and the shape flags clap checks when it builds the tree. Relations (`requires`,
/// `conflicts_with`,
/// groups) and visible aliases are left out: completion never uses them, and a relation may name a hidden argument this
/// copy removes. clap cannot clear a relation on a cloned argument, hence the rebuild.
fn completion_arg(source: &Arg) -> Arg {
    let mut arg = Arg::new(completion_name(source.get_id().as_str()))
        .action(source.get_action().clone())
        .value_parser(source.get_value_parser().clone())
        .value_hint(source.get_value_hint())
        .required(source.is_required_set())
        .global(source.is_global_set())
        .trailing_var_arg(source.is_trailing_var_arg_set())
        .last(source.is_last_set())
        .allow_hyphen_values(source.is_allow_hyphen_values_set());
    if let Some(long) = source.get_long() {
        arg = arg.long(completion_name(long));
    }
    if let Some(short) = source.get_short() {
        arg = arg.short(short);
    }
    // Hidden aliases too (a visible one would change what clap_complete offers): the fish and PowerShell walkers step
    // over the value given after an old spelling such as `--url`.
    let visible = source.get_visible_aliases().unwrap_or_default();
    for alias in source.get_all_aliases().unwrap_or_default() {
        if !visible.contains(&alias) {
            arg = arg.alias(completion_name(alias));
        }
    }
    let visible = source.get_visible_short_aliases().unwrap_or_default();
    for alias in source.get_all_short_aliases().unwrap_or_default() {
        if !visible.contains(&alias) {
            arg = arg.short_alias(alias);
        }
    }
    if let Some(help) = source.get_help() {
        arg = arg.help(help.clone());
    }
    // The long help too: clap words a command's generated `--help` line by whether any argument has one.
    if let Some(help) = source.get_long_help() {
        arg = arg.long_help(help.clone());
    }
    if let Some(range) = source.get_num_args() {
        arg = arg.num_args(range);
    }
    if let Some(names) = source.get_value_names() {
        arg = arg.value_names(names.iter().map(|name| completion_name(name.as_str())));
    }
    if let Some(index) = source.get_index() {
        arg = arg.index(index);
    }
    arg
}

fn visible_command(source: &Command, path: &str, tools: &[String]) -> Command {
    let mut command = Command::new(completion_name(source.get_name()));
    if let Some(about) = source.get_about() {
        command = command.about(about.clone());
    }
    if let Some(about) = source.get_long_about() {
        command = command.long_about(about.clone());
    }
    if let Some(version) = source.get_version().filter(|_| path.is_empty()) {
        command = command.version(completion_name(version));
    }
    // A hidden flag that takes a value stays, still hidden: the fish and PowerShell walkers must skip its value
    // (`-C ./caps`) without offering the flag.
    for arg in source
        .get_arguments()
        .filter(|arg| !arg.is_hide_set() || (!arg.is_positional() && value_kind(arg) == "required"))
    {
        let mut arg = completion_arg(arg).hide(arg.is_hide_set());
        if arg.get_long() == Some("config") {
            arg = arg.value_hint(clap::ValueHint::FilePath);
        } else if arg.get_long() == Some("log-level") {
            arg = arg.value_parser(["trace", "debug", "info", "warn", "error"]);
        } else if matches!(path, "tool invoke" | "tool inspect") && arg.get_id() == "tool" {
            arg = arg.value_parser(PossibleValuesParser::new(
                tools.iter().map(|name| completion_name(name)),
            ));
        }
        command = command.arg(arg);
    }
    for sub in source.get_subcommands().filter(|sub| !sub.is_hide_set()) {
        command = command.subcommand(visible_command(
            sub,
            &child_path(path, sub.get_name()),
            tools,
        ));
    }
    command
}

fn child_path(path: &str, name: &str) -> String {
    if path.is_empty() {
        name.to_owned()
    } else {
        format!("{path} {name}")
    }
}

/// Generate a script. Every shell's tree first loses the values `completion_safe` refuses; `left_out` names each
/// once, in encounter order.
#[must_use]
pub fn generate(shell: CompletionShell, tree: Command) -> Generated {
    let mut left_out = Vec::new();
    let mut tree = strip_refused(tree, &mut left_out);
    let clap_shell = match shell {
        CompletionShell::Bash => clap_complete::Shell::Bash,
        CompletionShell::Zsh => clap_complete::Shell::Zsh,
        CompletionShell::Elvish => clap_complete::Shell::Elvish,
        CompletionShell::Fish | CompletionShell::Powershell => {
            tree.build();
            let script = if shell == CompletionShell::Fish {
                generate_fish(&tree)
            } else {
                generate_powershell(&tree)
            };
            return Generated { script, left_out };
        }
    };
    let mut script = Vec::new();
    let mut tree = without_hidden_args(&tree);
    let bin = tree.get_name().to_owned();
    clap_complete::generate(clap_shell, &mut tree, bin.as_str(), &mut script);
    let mut script = String::from_utf8(script).expect("clap emits UTF-8");
    if shell == CompletionShell::Bash {
        script = bash_arm_labels_fixed(&script, &bin).0;
    }
    Generated {
        script,
        left_out,
    }
}

/// `source` rebuilt without its hidden arguments, at every depth. `clap_complete` offers a hidden argument in bash,
/// so the skip-only flags the fish and PowerShell walkers need are dropped before bash, zsh and elvish see the tree.
fn without_hidden_args(source: &Command) -> Command {
    let mut command = Command::new(completion_name(source.get_name()));
    if let Some(about) = source.get_about() {
        command = command.about(about.clone());
    }
    if let Some(about) = source.get_long_about() {
        command = command.long_about(about.clone());
    }
    if let Some(version) = source.get_version() {
        command = command.version(completion_name(version));
    }
    for arg in source.get_arguments().filter(|arg| !arg.is_hide_set()) {
        command = command.arg(arg.clone());
    }
    for sub in source.get_subcommands() {
        command = command.subcommand(without_hidden_args(sub));
    }
    command
}

/// `command` with every refused possible value removed, at every depth; hidden values are judged the same way.
fn strip_refused(mut command: Command, left_out: &mut Vec<String>) -> Command {
    let ids: Vec<String> = command
        .get_arguments()
        .map(|arg| arg.get_id().to_string())
        .collect();
    for id in ids {
        command = command.mut_arg(id, |arg| {
            let (kept, refused): (Vec<_>, Vec<_>) = arg
                .get_possible_values()
                .into_iter()
                .partition(|value| completion_safe(value.get_name()));
            if refused.is_empty() {
                return arg;
            }
            for value in refused {
                if !left_out.iter().any(|seen| seen == value.get_name()) {
                    left_out.push(value.get_name().to_owned());
                }
            }
            arg.value_parser(PossibleValuesParser::new(kept))
        });
    }
    let subs: Vec<String> = command
        .get_subcommands()
        .map(|sub| sub.get_name().to_owned())
        .collect();
    for name in subs {
        command = command.mut_subcommand(name, |sub| strip_refused(sub, left_out));
    }
    command
}

/// clap-rs/clap#6421: clap_complete's bash script escapes a hyphen in the bin name as `__subcmd__` in each subcommand
/// arm's label but as `__` in the word walk that picks the arm, so below the root no arm matches. This rewrites the
/// labels to the walk's form, both strings derived from `bin`; it returns the script and how many labels changed.
/// Remove it once a clap_complete release carries the upstream fix (clap-rs/clap#6549).
fn bash_arm_labels_fixed(script: &str, bin: &str) -> (String, usize) {
    let wrong = format!("{}__subcmd__", bin.replace('-', "__subcmd__"));
    let right = format!("{}__subcmd__", bin.replace('-', "__"));
    if wrong == right {
        return (script.to_owned(), 0);
    }
    // Case-label lines only (`<wrong><path>)`): a tool name spelled like a label stays as it is in its word list.
    let mut fixed = String::with_capacity(script.len());
    let mut count = 0;
    for line in script.split_inclusive('\n') {
        let label = line.trim().strip_prefix(wrong.as_str());
        if label.is_some_and(|rest| rest.ends_with(')') && !rest.contains(char::is_whitespace)) {
            fixed.push_str(&line.replacen(&wrong, &right, 1));
            count += 1;
        } else {
            fixed.push_str(line);
        }
    }
    (fixed, count)
}

fn value_kind(arg: &Arg) -> &'static str {
    if !arg.get_action().takes_values() {
        "switch"
    } else if arg.get_num_args().is_some_and(|n| n.min_values() == 0) {
        "optional"
    } else {
        "required"
    }
}

// Help is offered as a subcommand, but its generated descendants describe help
// topics rather than another invocation of the corresponding real command.
fn visit_commands(command: &Command, path: &str, visit: &mut impl FnMut(&Command, &str)) {
    visit(command, path);
    for sub in command
        .get_subcommands()
        .filter(|sub| !sub.is_hide_set() && sub.get_name() != "help")
    {
        visit_commands(sub, &child_path(path, sub.get_name()), visit);
    }
}

fn value_key(arg: &Arg) -> Option<String> {
    arg.get_long()
        .map(|long| format!("--{long}"))
        .or_else(|| arg.get_index().map(|index| (index - 1).to_string()))
}

/// The hidden aliases the completion copy keeps, as typed (`--url`, `-u`): words after which a walker skips a value.
fn hidden_alias_words(arg: &Arg) -> Vec<String> {
    let longs = arg.get_all_aliases().unwrap_or_default().into_iter();
    let shorts = arg.get_all_short_aliases().unwrap_or_default().into_iter();
    longs
        .map(|long| format!("--{long}"))
        .chain(shorts.map(|short| format!("-{short}")))
        .collect()
}

fn fish_display(value: &str) -> String {
    value.replace('\\', "\\\\").replace('\'', "\\'")
}

fn generate_fish(tree: &Command) -> String {
    let mut table = String::from("function __fish_mcp_gateway_table\n    printf '%s\\n'");
    let mut lines = String::from("complete -c mcp-gateway -e\n");
    let mut printer = String::from(
        "function __fish_mcp_gateway_values\n    set -l values (begin\n        switch (string join ' ' -- $argv)\n",
    );
    visit_commands(tree, "", &mut |command, path| {
        fish_commands(command, path, &mut table, &mut lines);
        for arg in command.get_arguments() {
            if arg.is_hide_set() {
                // Skip-only: the walker steps over this flag's value; no line offers the flag.
                let words = arg.get_long().map(|long| format!("--{long}")).into_iter();
                let words = words
                    .chain(arg.get_short().map(|short| format!("-{short}")))
                    .chain(hidden_alias_words(arg));
                for word in words {
                    let _ = write!(table, " \\\n        '{path}|skip|{word}|'");
                }
                continue;
            }
            let values: Vec<String> = arg
                .get_possible_values()
                .iter()
                .filter(|v| !v.is_hide_set())
                .map(|v| v.get_name().to_owned())
                .collect();
            fish_argument(arg, path, &values, &mut table, &mut lines);
            if value_kind(arg) == "required" {
                for word in hidden_alias_words(arg) {
                    let _ = write!(table, " \\\n        '{path}|skip|{word}|'");
                }
            }
            if let Some(key) = value_key(arg).filter(|_| !values.is_empty()) {
                let at = child_path(path, &key);
                let _ = write!(
                    printer,
                    "            case '{at}'\n                printf '%s\\n'"
                );
                for value in values {
                    let _ = write!(printer, " '{value}'");
                }
                printer.push('\n');
            }
        }
    });
    table.push_str("\nend\n\n");
    printer.push_str(FISH_PRINTER_END);
    format!("{table}{FISH_WALKER}{FISH_PREDICATE}{printer}{lines}")
}

fn fish_commands(command: &Command, path: &str, table: &mut String, lines: &mut String) {
    for sub in command.get_subcommands().filter(|sub| !sub.is_hide_set()) {
        let name = sub.get_name();
        let _ = write!(table, " \\\n        '{path}|sub|{name}|'");
        let at = child_path(path, "0");
        let about = fish_display(
            &sub.get_about()
                .map_or_else(String::new, ToString::to_string),
        );
        let _ = writeln!(
            lines,
            "complete -c mcp-gateway -f -n \"__fish_mcp_gateway_sub {at}\" -a '{name}' -d '{about}'"
        );
    }
}

fn fish_argument(arg: &Arg, path: &str, values: &[String], table: &mut String, lines: &mut String) {
    let Some(key) = value_key(arg) else {
        return;
    };
    let at = child_path(path, &key);
    if let Some(long) = arg.get_long() {
        let kind = value_kind(arg);
        let _ = write!(table, " \\\n        '{path}|flag|--{long}|{kind}'");
        let short = arg.get_short().map_or_else(String::new, |short| {
            let _ = write!(table, " \\\n        '{path}|short|-{short}|--{long}'");
            format!(" -s {short}")
        });
        let help = fish_display(&arg.get_help().map_or_else(String::new, ToString::to_string));
        let condition = child_path("__fish_mcp_gateway_at", path);
        let _ = write!(
            lines,
            "complete -c mcp-gateway -n \"{condition}\"{short} -l {long} -d '{help}'"
        );
        if kind == "required" {
            lines.push_str(" -r");
        }
        if !values.is_empty() {
            let _ = write!(lines, " -f -a '(__fish_mcp_gateway_values {at})'");
        } else if arg.get_value_hint() == clap::ValueHint::FilePath && long == "config" {
            lines.push_str(" -F");
        }
        lines.push('\n');
    } else if !values.is_empty() {
        let _ = writeln!(
            lines,
            "complete -c mcp-gateway -f -n \"__fish_mcp_gateway_at {at}\" -a '(__fish_mcp_gateway_values {at})'"
        );
    }
}

const FISH_WALKER: &str = r#"function __fish_mcp_gateway_walk
    set -g __fish_mcp_gateway_path ''
    set -g __fish_mcp_gateway_waiting ''
    set -g __fish_mcp_gateway_index 0
    set -g __fish_mcp_gateway_operands 0
    set -l table (__fish_mcp_gateway_table)
    set -l words (commandline -opc)
    for word in $words[2..-1]
        if test -n "$__fish_mcp_gateway_waiting"
            set -g __fish_mcp_gateway_waiting ''
            continue
        end
        set -l path "$__fish_mcp_gateway_path"
        if test $__fish_mcp_gateway_index -eq 0; and test $__fish_mcp_gateway_operands -eq 0; and contains -- "$path|sub|$word|" $table
            set -g __fish_mcp_gateway_path (string trim -- "$path $word")
            continue
        end
        if test $__fish_mcp_gateway_operands -eq 0; and test "$word" = --
            set -g __fish_mcp_gateway_operands 1
            continue
        end
        if test $__fish_mcp_gateway_operands -eq 0; and string match -q -- '-*' "$word"
            if string match -rq '^--[^=]+=' -- "$word"
                continue
            end
            if contains -- "$path|skip|$word|" $table
                set -g __fish_mcp_gateway_waiting "$word"
                continue
            end
            set -l option "$word"
            if test (string length -- "$word") -eq 2
                for entry in $table
                    set -l fields (string split '|' -- "$entry")
                    if test "$fields[1]" = "$path"; and test "$fields[2]" = short; and test "$fields[3]" = "$word"
                        set option "$fields[4]"
                        break
                    end
                end
            end
            if contains -- "$path|flag|$option|required" $table
                set -g __fish_mcp_gateway_waiting "$option"
            end
            continue
        end
        set -g __fish_mcp_gateway_index (math $__fish_mcp_gateway_index + 1)
    end
end

"#;

const FISH_PREDICATE: &str = r#"function __fish_mcp_gateway_at
    __fish_mcp_gateway_walk
    set -l index ''
    if test (count $argv) -gt 0; and string match -rq '^[0-9]+$' -- "$argv[-1]"
        set index "$argv[-1]"
        set -e argv[-1]
    end
    set -l path ''
    if test (count $argv) -gt 0
        set path (string join ' ' -- $argv)
    end
    test "$path" = "$__fish_mcp_gateway_path"; or return 1
    set -l word (commandline -ct)
    set -l first (string sub -l 1 -- "$word")
    if contains -- "$first" "'" '"'
        return 1
    end
    if test -n "$index"
        test -z "$__fish_mcp_gateway_waiting"; or return 1
        string match -q -- '-*' "$word"; and return 1
        test "$index" -eq $__fish_mcp_gateway_index
    else
        test $__fish_mcp_gateway_operands -eq 0; or return 1
        test -n "$__fish_mcp_gateway_waiting"; or string match -q -- '-*' "$word"
    end
end

function __fish_mcp_gateway_sub
    __fish_mcp_gateway_at $argv; and test $__fish_mcp_gateway_operands -eq 0
end

"#;

const FISH_PRINTER_END: &str = r#"        end
    end)
    set -l prefix (commandline -ct)
    set prefix (string replace -r '^--[^=]*=' '' -- "$prefix")
    set -l length (string length -- "$prefix")
    for value in $values
        if test "$length" -eq 0; or test (string sub -l "$length" -- "$value") = "$prefix"
            printf '%s\n' "$value"
        end
    end
end

"#;

fn powershell_literal(value: &str) -> String {
    let escaped: String = value
        .chars()
        .flat_map(|c| {
            let quote = matches!(c, '\'' | '\u{2018}' | '\u{2019}' | '\u{201a}' | '\u{201b}');
            std::iter::once(c).chain(quote.then_some(c))
        })
        .collect();
    format!("'{escaped}'")
}

fn powershell_row(table: &mut String, fields: [&str; 5]) {
    let fields = fields.map(powershell_literal).join(", ");
    // Unary comma preserves the row as an array instead of pipeline-unrolling
    // its fields. The inner literal stays on its own line for table readers.
    let _ = write!(table, "        ,@(\n            @({fields})\n        )\n");
}

fn generate_powershell(tree: &Command) -> String {
    let mut table = String::from(
        "using namespace System.Management.Automation\n\nRegister-ArgumentCompleter -Native -CommandName 'mcp-gateway' -ScriptBlock {\n    param($wordToComplete, $commandAst, $cursorPosition)\n    $table = @(\n",
    );
    visit_commands(tree, "", &mut |command, path| {
        let path = if path.is_empty() {
            "mcp-gateway".to_owned()
        } else {
            format!("mcp-gateway;{}", path.replace(' ', ";"))
        };
        for sub in command.get_subcommands().filter(|sub| !sub.is_hide_set()) {
            let about = sub
                .get_about()
                .map_or_else(String::new, ToString::to_string);
            powershell_row(&mut table, [&path, "sub", sub.get_name(), &about, ""]);
        }
        for arg in command.get_arguments() {
            powershell_argument(arg, &path, &mut table);
        }
    });
    table.push_str("    )\n");
    format!("{table}{POWERSHELL_HELPERS}{POWERSHELL_WALKER}{POWERSHELL_RESULTS}}}\n")
}

fn powershell_argument(arg: &Arg, path: &str, table: &mut String) {
    let Some(key) = value_key(arg) else {
        return;
    };
    if arg.get_long().is_some() {
        let short = arg
            .get_short()
            .map_or_else(String::new, |c| format!("-{c}"));
        if arg.is_hide_set() {
            // Skip-only: the walker steps over this flag's value; no row offers the flag.
            powershell_row(table, [path, "skip", &key, &short, value_kind(arg)]);
            for word in hidden_alias_words(arg) {
                powershell_row(table, [path, "skip", &word, "", value_kind(arg)]);
            }
            return;
        }
        let help = arg.get_help().map_or_else(String::new, ToString::to_string);
        powershell_row(table, [path, "flag", &key, &short, value_kind(arg)]);
        powershell_row(table, [path, "help", &key, &help, ""]);
        if value_kind(arg) == "required" {
            for word in hidden_alias_words(arg) {
                powershell_row(table, [path, "skip", &word, "", "required"]);
            }
        }
    } else if arg.is_hide_set() {
        return;
    }
    for value in arg
        .get_possible_values()
        .iter()
        .filter(|v| !v.is_hide_set())
    {
        let value = value.get_name();
        let text = if value.starts_with(|c: char| c.is_ascii_digit()) {
            format!("'{value}'")
        } else {
            value.to_owned()
        };
        let kind = if arg.get_long().is_some() {
            "val"
        } else {
            "pos"
        };
        powershell_row(table, [path, kind, &key, value, &text]);
    }
}

const POWERSHELL_HELPERS: &str = r"    function Equal-Ordinal($left, $right) {
        [string]::Equals($left, $right, [StringComparison]::Ordinal)
    }
    function Flag-At($path, $word) {
        foreach ($row in $table) {
            if ((Equal-Ordinal $row[0] $path) -and
                ((Equal-Ordinal $row[1] 'flag') -or (Equal-Ordinal $row[1] 'skip'))) {
                if ((Equal-Ordinal $row[2] $word) -or
                    ($word.Length -eq 2 -and (Equal-Ordinal $row[3] $word))) {
                    return ,$row
                }
            }
        }
    }
    function Help-At($path, $flag) {
        foreach ($row in $table) {
            if ((Equal-Ordinal $row[0] $path) -and (Equal-Ordinal $row[1] 'help') -and
                (Equal-Ordinal $row[2] $flag)) {
                if ($row[3].Length -gt 0) { return $row[3] }
            }
        }
        return $flag
    }
    function Offer($text, $list, $type, $tip) {
        if ($list.StartsWith($wordToComplete, [StringComparison]::Ordinal)) {
            if ([string]::IsNullOrEmpty($tip)) { $tip = $list }
            [CompletionResult]::new($text, $list, $type, $tip)
        }
    }
";

const POWERSHELL_WALKER: &str = r"    $path = 'mcp-gateway'
    $waiting = ''
    $index = 0
    $operands = $false
    $start = $cursorPosition - $wordToComplete.Length
    foreach ($element in $commandAst.CommandElements | Select-Object -Skip 1) {
        if ($element.Extent.EndOffset -gt $start) { break }
        $word = $element.Extent.Text
        if ($element -is [System.Management.Automation.Language.StringConstantExpressionAst]) {
            $word = $element.Value
        }
        if ($waiting.Length -gt 0) { $waiting = ''; continue }
        $subcommand = $false
        if ($index -eq 0 -and -not $operands) {
            foreach ($row in $table) {
                if ((Equal-Ordinal $row[0] $path) -and (Equal-Ordinal $row[1] 'sub') -and
                    (Equal-Ordinal $row[2] $word)) {
                    $subcommand = $true
                    break
                }
            }
        }
        if ($subcommand) { $path += ';' + $word; continue }
        if (-not $operands -and (Equal-Ordinal $word '--')) { $operands = $true; continue }
        if (-not $operands -and $word.StartsWith('-', [StringComparison]::Ordinal)) {
            if ($word.StartsWith('--', [StringComparison]::Ordinal) -and $word.Contains('=')) { continue }
            $flag = Flag-At $path $word
            if ($null -ne $flag -and (Equal-Ordinal $flag[4] 'required')) { $waiting = $flag[2] }
            continue
        }
        $index++
    }
";

const POWERSHELL_RESULTS: &str = r"    $attached = ''
    $option = $waiting
    if ($option.Length -eq 0 -and -not $operands -and $wordToComplete.StartsWith('--', [StringComparison]::Ordinal)) {
        $equals = $wordToComplete.IndexOf('=')
        if ($equals -ge 0) {
            $option = $wordToComplete.Substring(0, $equals)
            $attached = $option + '='
        }
    }
    # An attached short value (`-fjson`, `-f=json`): the two-character flag must take a value.
    if ($option.Length -eq 0 -and -not $operands -and $wordToComplete.Length -gt 2 -and
        $wordToComplete.StartsWith('-', [StringComparison]::Ordinal) -and
        -not $wordToComplete.StartsWith('--', [StringComparison]::Ordinal)) {
        $short = Flag-At $path $wordToComplete.Substring(0, 2)
        if ($null -ne $short -and (Equal-Ordinal $short[4] 'required')) {
            $option = $short[2]
            $attached = $wordToComplete.Substring(0, 2)
            if ($wordToComplete[2] -eq '=') { $attached += '=' }
        }
    }
    if ($option.Length -gt 0) {
        foreach ($row in $table) {
            if ((Equal-Ordinal $row[0] $path) -and (Equal-Ordinal $row[1] 'val') -and
                (Equal-Ordinal $row[2] $option)) {
                Offer ($attached + $row[4]) ($attached + $row[3]) 'ParameterValue' (Help-At $path $option)
            }
        }
        return
    }
    $flags = -not $operands -and $wordToComplete.StartsWith('-', [StringComparison]::Ordinal)
    foreach ($row in $table) {
        if (-not (Equal-Ordinal $row[0] $path)) { continue }
        if ($flags) {
            if (Equal-Ordinal $row[1] 'flag') {
                $tip = Help-At $path $row[2]
                Offer $row[2] $row[2] 'ParameterName' $tip
                if ($row[3].Length -gt 0) { Offer $row[3] $row[3] 'ParameterName' $tip }
            }
        } elseif ($index -eq 0 -and -not $operands -and (Equal-Ordinal $row[1] 'sub')) {
            Offer $row[2] $row[2] 'Command' $row[3]
        } elseif ((Equal-Ordinal $row[1] 'pos') -and (Equal-Ordinal $row[2] ([string]$index))) {
            Offer $row[4] $row[3] 'ParameterValue' $row[3]
        }
    }
";

/// Write the script, then name each refused value using Rust's escaped debug form.
///
/// # Errors
/// Returns the first stdout or stderr write error.
pub(crate) fn write_completions(
    generated: &Generated,
    stdout: &mut impl std::io::Write,
    stderr: &mut impl std::io::Write,
) -> std::io::Result<()> {
    stdout.write_all(generated.script.as_bytes())?;
    for value in &generated.left_out {
        writeln!(stderr, "left out of the completion script: {value:?}")?;
    }
    Ok(())
}

#[cfg(tp1)]
#[cfg(test)]
#[cfg(all(
    feature = "runtime-substrate",
    feature = "config-export",
    feature = "discovery"
))]
#[path = "completion_tests.rs"]
mod completion_tests;
