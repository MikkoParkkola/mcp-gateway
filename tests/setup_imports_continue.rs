// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! What `setup wizard --yes` takes from Continue: only the plain case, `mcpServers` in `config.yaml` and JSON files
//! directly in `mcpServers/`. Everything else is named and left for the person to add by hand.
#![cfg(all(feature = "webui", feature = "config-export"))]

#[path = "common/dry_run.rs"]
mod dry_run;
#[path = "common/gateway_bin.rs"]
mod gateway_bin;

/// One wizard run over a fresh home holding `files` (a path under the home, then its text), with `vars` set for
/// the child; `{home}` in a value stands for the home's path. Gives back the home (kept alive), everything the run
/// printed, and the gateway config it wrote.
fn import(files: &[(&str, &str)], vars: &[(&str, &str)]) -> (tempfile::TempDir, String, String) {
    let home = tempfile::tempdir().expect("a home");
    for (place, text) in files {
        dry_run::write_owner_only(&home.path().join(place), text);
    }
    let home_text = home.path().to_str().expect("utf-8").to_owned();
    let values: Vec<String> = vars
        .iter()
        .map(|(_, v)| v.replace("{home}", &home_text))
        .collect();
    let vars: Vec<(&str, &str)> = vars
        .iter()
        .zip(&values)
        .map(|((k, _), v)| (*k, v.as_str()))
        .collect();
    let target = dry_run::config(home.path(), "");
    let target_text = target.to_str().expect("utf-8").to_owned();
    let run = dry_run::run_env(
        home.path(),
        &["setup", "wizard", "--yes", "--output", &target_text],
        &vars,
    );
    let printed = format!(
        "{}\n{}",
        dry_run::text(&run.stdout),
        dry_run::text(&run.stderr)
    );
    assert!(run.status.success(), "{printed}");
    let config = std::fs::read_to_string(&target).expect("the written config");
    (home, printed, config)
}

/// Whether the run imported the server `name`.
fn imported(printed: &str, name: &str) -> bool {
    printed.contains(&format!("  Added '{name}'"))
}

/// Whether one printed line holds all of `words`.
fn says(printed: &str, words: &[&str]) -> bool {
    printed
        .lines()
        .any(|line| words.iter().all(|w| line.contains(w)))
}

const YAML_HEAD: &str = "name: Local\nversion: 1.0.0\nschema: v1\n";

/// The plain case imports, from `config.yaml` and from a JSON file in `mcpServers/`; command servers without a
/// working folder get one line for the whole run about where the gateway starts them.
#[test]
fn plain_continue_servers_import() {
    let yaml = format!(
        "{YAML_HEAD}mcpServers:\n  - name: cz-one\n    command: uvx\n  - name: cz-two\n    type: stdio\n    command: uvx\n"
    );
    let json = r#"{"mcpServers": {"cz-node": {"command": "node", "args": ["a.js"]}, "cz-web": {"type": "sse", "url": "https://web.example.test/mcp"}}}"#;
    let (_home, printed, _) = import(
        &[
            (".continue/config.yaml", &yaml),
            (".continue/mcpServers/list.json", json),
        ],
        &[],
    );
    for name in ["cz-one", "cz-two", "cz-node", "cz-web"] {
        assert!(imported(&printed, name), "{name}: {printed}");
    }
    let about_folder = printed
        .lines()
        .filter(|line| line.contains("Continue") && line.contains("workspace"))
        .count();
    assert_eq!(about_folder, 1, "{printed}");
}

/// Files past the plain case are named and their servers stay out: a YAML block and a sub-folder in `mcpServers/`
/// and the old `config.json`. A JSON drop-in of another shape is named as not parsing.
#[test]
fn continue_files_past_the_plain_case_are_named() {
    let yaml = format!("{YAML_HEAD}mcpServers:\n  - name: cz-kept\n    command: npx\n");
    let block = format!("{YAML_HEAD}mcpServers:\n  - name: cz-block\n    command: npx\n");
    let (_home, printed, _) = import(
        &[
            (".continue/config.yaml", &yaml),
            (
                ".continue/config.json",
                r#"{"experimental": {"modelContextProtocolServers": [{"transport": {"type": "stdio", "command": "cz-old"}}]}}"#,
            ),
            (".continue/mcpServers/block.yaml", &block),
            (
                ".continue/mcpServers/deeper/one.json",
                r#"{"mcpServers": {"cz-deep": {"command": "npx"}}}"#,
            ),
            (".continue/mcpServers/lone.json", r#"{"command": "npx"}"#),
        ],
        &[],
    );
    assert!(imported(&printed, "cz-kept"), "{printed}");
    for gone in ["cz-old", "cz-block", "cz-deep"] {
        assert!(!printed.contains(gone), "{gone}: {printed}");
    }
    for file in ["config.json", "block.yaml", "deeper"] {
        assert!(says(&printed, &[file, "not read"]), "{file}: {printed}");
    }
    assert!(says(&printed, &["lone.json", "did not parse"]), "{printed}");
}

/// `CONTINUE_GLOBAL_DIR` inside the test home moves the folder; the one in `~/.continue` is then not read.
#[test]
fn the_continue_folder_variable_moves_the_folder() {
    let moved = format!("{YAML_HEAD}mcpServers:\n  - name: cz-moved\n    command: npx\n");
    let default = format!("{YAML_HEAD}mcpServers:\n  - name: cz-default\n    command: npx\n");
    let (_home, printed, _) = import(
        &[
            ("elsewhere/config.yaml", &moved),
            (".continue/config.yaml", &default),
        ],
        &[("CONTINUE_GLOBAL_DIR", "{home}/elsewhere")],
    );
    assert!(imported(&printed, "cz-moved"), "{printed}");
    assert!(!printed.contains("cz-default"), "{printed}");
}

/// Each entry beyond the plain keys is skipped with its reason: a relative folder, request options, a credential,
/// a template, `PATH` in its environment, a `type` that does not fit, an unknown key (whose own text is never
/// printed) and a hub block (whose `uses` value is never printed). The credential is nowhere in the output or the
/// written config.
#[test]
fn continue_entries_past_the_plain_keys_are_skipped() {
    const KEY: &str = "cz-api-key-canary-9876";
    let entries = [
        "  - name: cz-rel\n    command: npx\n    cwd: work\n",
        "  - name: cz-opts\n    url: https://o.example.test/mcp\n    requestOptions:\n      timeout: 5\n",
        &format!("  - name: cz-key\n    url: https://k.example.test/mcp\n    apiKey: {KEY}\n"),
        "  - name: cz-tpl\n    command: npx\n    env:\n      TOKEN: ${{ secrets.CZ }}\n",
        "  - name: cz-path\n    command: npx\n    env:\n      PATH: /opt/bin\n",
        "  - name: cz-kind\n    type: stdio\n    url: https://t.example.test/mcp\n",
        "  - name: cz-odd\n    command: npx\n    cz-secret-key-name: 1\n",
        "  - uses: someone/cz-hub-slug\n",
    ]
    .concat();
    let yaml = format!("{YAML_HEAD}mcpServers:\n{entries}");
    let (_home, printed, config) = import(&[(".continue/config.yaml", &yaml)], &[]);
    for (name, reason) in [
        ("cz-rel", "needs cwd"),
        ("cz-opts", "needs requestOptions"),
        ("cz-key", "needs apiKey"),
        ("cz-tpl", "a value holds a template or reference"),
        ("cz-path", "env sets PATH"),
        ("cz-kind", "needs type"),
        ("cz-odd", "needs an unknown field"),
    ] {
        assert!(!imported(&printed, name), "{name}: {printed}");
        // The reason leads its line; a field the conversion also refused may follow it.
        assert!(
            printed.contains(&format!("Skipped '{name}' ({reason}")),
            "{name}: {printed}"
        );
    }
    assert!(says(&printed, &["hub block", "config.yaml"]), "{printed}");
    for hidden in [KEY, "cz-secret-key-name", "cz-hub-slug"] {
        assert!(!printed.contains(hidden), "{hidden}: {printed}");
        assert!(!config.contains(hidden), "{hidden}: {config}");
    }
}

/// Request options at the top of `config.yaml` reach every URL server in Continue, so none is imported, from any
/// Continue file; command servers still are.
#[test]
fn top_level_request_options_stop_every_continue_url_server() {
    let yaml = format!(
        "{YAML_HEAD}requestOptions:\n  timeout: 5\nmcpServers:\n  - name: cz-url-a\n    url: https://a.example.test/mcp\n  - name: cz-cmd\n    command: npx\n"
    );
    let json = r#"{"mcpServers": {"cz-url-b": {"url": "https://b.example.test/mcp"}}}"#;
    let (_home, printed, _) = import(
        &[
            (".continue/config.yaml", &yaml),
            (".continue/mcpServers/more.json", json),
        ],
        &[],
    );
    assert!(imported(&printed, "cz-cmd"), "{printed}");
    for name in ["cz-url-a", "cz-url-b"] {
        assert!(!imported(&printed, name), "{name}: {printed}");
        assert!(
            says(&printed, &[&format!("Skipped '{name}'"), "requestOptions"]),
            "{name}: {printed}"
        );
    }
}

/// One name in two Continue files: neither is imported, and both files are named.
#[test]
fn one_continue_name_in_two_files_imports_neither() {
    let yaml = format!("{YAML_HEAD}mcpServers:\n  - name: cz-twin\n    command: npx\n");
    let json = r#"{"mcpServers": {"cz-twin": {"command": "node"}}}"#;
    let (_home, printed, config) = import(
        &[
            (".continue/config.yaml", &yaml),
            (".continue/mcpServers/twin.json", json),
        ],
        &[],
    );
    assert!(!imported(&printed, "cz-twin"), "{printed}");
    assert!(
        says(&printed, &["Skipped 'cz-twin'", "config.yaml", "twin.json"]),
        "{printed}"
    );
    assert!(!config.contains("cz-twin"), "{config}");
}
