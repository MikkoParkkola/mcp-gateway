// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! N rows: the table read against the tree.

use super::*;

/// N1: one meaning per flag name across the visible leaves, against the ruled table and its dated exceptions. On failure it also prints what it observed for
/// every shared flag, so a reviewer can read the table against the tree.
#[test]
fn a_flag_name_means_one_thing_on_every_leaf() {
    let observed = leaf_flags(&built());
    let ruled = [RULED, cap_remote::RULED, provenance::RULED].concat();
    let exceptions = [EXCEPTIONS, cap_remote::EXCEPTIONS, provenance::EXCEPTIONS].concat();
    let mut defaults = [DEFAULTS, provenance::DEFAULTS].concat();
    defaults.extend(cap_remote::defaults());
    let problems = flag_problems(&observed, &ruled, &exceptions, &defaults);
    let mut counts: std::collections::BTreeMap<&str, usize> = std::collections::BTreeMap::new();
    for row in &observed {
        *counts.entry(row.0.as_str()).or_default() += 1;
    }
    let shared: std::collections::BTreeSet<&str> = counts
        .iter()
        .filter(|(_, n)| **n > 1)
        .map(|(f, _)| *f)
        .collect();
    let mut keys: std::collections::BTreeSet<&str> = ruled.iter().map(|r| r.long).collect();
    keys.extend(exceptions.iter().map(|e| e.long));
    let observed_dump: Vec<String> = observed
        .iter()
        .filter(|r| shared.contains(r.0.as_str()))
        .map(|r| format!("{} | {} | {:?} | {} | {:?}", r.0, r.1, r.2, r.3, r.4))
        .collect();
    assert_eq!(
        keys,
        shared,
        "the table's flags and the shared flags differ\n{}",
        observed_dump.join("\n")
    );
    assert_eq!(
        problems,
        Vec::<String>::new(),
        "\n{}",
        observed_dump.join("\n")
    );
}

/// A synthetic tree: one root with leaves `a` and `b`, each given `args`.
fn synthetic(
    a: Vec<clap::Arg>,
    b: Vec<clap::Arg>,
) -> Vec<(String, String, Signature, String, Option<String>)> {
    let mut root = clap::Command::new("mcp-gateway")
        .subcommand(clap::Command::new("a").args(a))
        .subcommand(clap::Command::new("b").args(b));
    root.build();
    leaf_flags(&root)
}

/// D3 attribution: a global defined on a branch counts once, at that branch, and not again on its leaves.
#[test]
fn a_branch_global_counts_once_at_its_branch() {
    let mut root = clap::Command::new("mcp-gateway").subcommand(
        clap::Command::new("b")
            .arg(clap::Arg::new("g").long("g").global(true))
            .subcommand(clap::Command::new("l1"))
            .subcommand(clap::Command::new("l2")),
    );
    root.build();
    let seen: Vec<(String, String)> = leaf_flags(&root).into_iter().map(|r| (r.0, r.1)).collect();
    assert_eq!(seen, [("--g".to_owned(), "b".to_owned())]);
}

fn plain_value() -> Signature {
    Signature {
        short: None,
        takes_value: true,
        value_name: Some("X".into()),
        repeated: false,
        required: false,
        env: None,
        possible: vec![],
    }
}

/// N2-N7: the checker names each fault on a synthetic tree, one fault per case; a clean tree gives nothing.
#[test]
fn the_flag_checker_names_each_fault() {
    let ruled = [Ruled {
        long: "--x",
        meaning: "The x.",
        signature: plain_value,
    }];
    let defaults = [("--x", "a", None), ("--x", "b", None)];
    let arg = |name: &'static str| {
        clap::Arg::new("x")
            .long("x")
            .value_name(name)
            .help("The x.")
    };
    // control
    assert_eq!(
        flag_problems(
            &synthetic(vec![arg("X")], vec![arg("X")]),
            &ruled,
            &[],
            &defaults
        ),
        Vec::<String>::new()
    );
    // N2: different value names
    assert_eq!(
        flag_problems(
            &synthetic(vec![arg("X")], vec![arg("Y")]),
            &ruled,
            &[],
            &defaults
        ),
        [format!(
            "--x on `b`: signature {:?}, ruled {:?}",
            Signature {
                value_name: Some("Y".into()),
                ..plain_value()
            },
            plain_value()
        )]
    );
    // N3: no entry
    assert_eq!(
        flag_problems(
            &synthetic(vec![arg("X")], vec![arg("X")]),
            &[],
            &[],
            &defaults
        ),
        [r#"--x: no entry (leaves ["a", "b"])"#.to_owned()]
    );
    // N4: one short letter for two long names
    let short = |long: &'static str| {
        clap::Arg::new(long)
            .long(long)
            .short('q')
            .action(clap::ArgAction::SetTrue)
            .help("Q.")
    };
    assert_eq!(
        flag_problems(
            &synthetic(vec![short("one")], vec![short("two")]),
            &[],
            &[],
            &[]
        ),
        [r#"-q: one short letter for {"--one", "--two"}"#.to_owned()]
    );
    let except = |leaf: &'static str, ticket: &'static str| Exception {
        long: "--x",
        leaf,
        meaning: "The x.",
        ticket,
    };
    let tree = synthetic(vec![arg("X")], vec![arg("X")]);
    // N6: an exception for a leaf the tree no longer shows
    assert_eq!(
        flag_problems(
            &tree,
            &ruled,
            &[except("c", "ruled 2026-11-19: kept")],
            &defaults
        ),
        ["--x on `c`: an exception the tree no longer shows".to_owned()]
    );
    // N7: an exception that names neither a ruling date nor a ticket
    assert_eq!(
        flag_problems(&tree, &ruled, &[except("b", "kept")], &defaults),
        ["--x on `b`: an exception names no ruling date and no ticket".to_owned()]
    );
    // N7b: a ruling date alone, or a ticket alone, is enough
    for ticket in ["ruled 2026-11-19: kept", "ends with ABC-12"] {
        assert_eq!(
            flag_problems(&tree, &ruled, &[except("b", ticket)], &defaults),
            Vec::<String>::new(),
            "{ticket}"
        );
    }
}

/// N5 (MIK-9681.CLIUX.19): tls `--out` becomes `--output`; `--out`, `--out=` and `-o` still parse to the same directory,
/// and help shows `--output` and no `--out` token.
#[test]
fn tls_output_keeps_out_as_a_hidden_alias() {
    let leaves: [&[&str]; 3] = [
        &["tls", "init-ca", "--cn", "x"],
        &[
            "tls",
            "issue-server",
            "--ca-cert",
            "a",
            "--ca-key",
            "b",
            "--cn",
            "x",
        ],
        &[
            "tls",
            "issue-client",
            "--ca-cert",
            "a",
            "--ca-key",
            "b",
            "--cn",
            "x",
        ],
    ];
    for leaf in leaves {
        for spelling in [
            &["--out", "D"][..],
            &["--out=D"],
            &["-o", "D"],
            &["--output", "D"],
        ] {
            let mut argv = vec!["mcp-gateway"];
            argv.extend_from_slice(leaf);
            argv.extend_from_slice(spelling);
            let matches = built()
                .try_get_matches_from(&argv)
                .unwrap_or_else(|e| panic!("{argv:?}: {e}"));
            let mut at = &matches;
            while let Some((_, sub)) = at.subcommand() {
                at = sub;
            }
            let dir = at
                .get_one::<std::path::PathBuf>("output")
                .map(|p| p.display().to_string());
            assert_eq!(dir.as_deref(), Some("D"), "{argv:?}");
        }
        let mut cmd = built();
        let mut node = &mut cmd;
        for name in &leaf[..2] {
            node = node.find_subcommand_mut(name).expect("leaf");
        }
        let arg = node
            .get_arguments()
            .find(|a| a.get_long() == Some("output"))
            .expect("--output");
        // clap answers Some([]) when every alias is hidden; the rule is that none is visible.
        assert_eq!(
            arg.get_visible_aliases().unwrap_or_default(),
            Vec::<&str>::new(),
            "{leaf:?}"
        );
        let help = node.clone().render_long_help().to_string();
        let tokens: Vec<&str> = help
            .split(|c: char| c.is_whitespace() || c == ',')
            .collect();
        assert!(tokens.contains(&"--output"), "{leaf:?}: {help}");
        assert!(
            !tokens
                .iter()
                .any(|t| *t == "--out" || t.starts_with("--out=")),
            "{leaf:?}: {help}"
        );
    }
}

/// N1 ruling (2026-11-19): `--prefix` keeps `-p` as a hidden short alias, so `-p` names `--port` alone in help. On
/// each import command `-p` still sets the prefix, and the long help shows `--prefix` without `-p`.
#[test]
fn prefix_keeps_p_as_a_hidden_alias() {
    let leaves: [(&str, &[&str]); 2] = [
        ("import", &["./openapi.yaml"]),
        ("import-url", &["https://api.example.com"]),
    ];
    let mut checked = Vec::new();
    for (leaf, positional) in leaves {
        // import-url exists only with the discovery feature.
        let Some(node) = built()
            .find_subcommand("cap")
            .and_then(|c| c.find_subcommand(leaf))
            .cloned()
        else {
            continue;
        };
        let mut argv = vec!["mcp-gateway", "cap", leaf];
        argv.extend_from_slice(positional);
        argv.extend_from_slice(&["-p", "stripe"]);
        let matches = built()
            .try_get_matches_from(&argv)
            .unwrap_or_else(|e| panic!("{argv:?}: {e}"));
        let (_, cap) = matches.subcommand().expect("cap");
        let (_, at) = cap.subcommand().expect("leaf");
        assert_eq!(
            at.get_one::<String>("prefix").map(String::as_str),
            Some("stripe"),
            "{argv:?}"
        );
        let help = node.clone().render_long_help().to_string();
        assert!(help.contains("--prefix"), "{leaf}: {help}");
        assert!(!help.contains("-p, --prefix"), "{leaf}: {help}");
        checked.push(leaf);
    }
    assert!(
        checked.contains(&"import"),
        "cap import is always built: {checked:?}"
    );
}
