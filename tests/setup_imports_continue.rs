// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! What `setup wizard --yes` takes from Continue: only the plain case, `mcpServers` in `config.yaml` and JSON files
//! directly in `mcpServers/`. Everything else is named and left for the person to add by hand.
#![cfg(all(feature = "webui", feature = "config-export"))]

#[path = "common/dry_run.rs"]
mod dry_run;
#[path = "common/gateway_bin.rs"]
mod gateway_bin;

use std::fmt::Write as _;

/// One wizard run over a fresh home holding `files` (a path under the home, then its text), with `vars` set for
/// the child; `{home}` in a value stands for the home's path. Gives back the home (kept alive), everything the run
/// printed, and the gateway config it wrote.
fn import(files: &[(&str, &str)], vars: &[(&str, &str)]) -> (tempfile::TempDir, String, String) {
    import_after(files, vars, |_| {})
}

/// [`import`], with `prepare` given the home after the files are written and before the run: for a file the text
/// list cannot make (one that may not be read, or a huge one).
fn import_after(
    files: &[(&str, &str)],
    vars: &[(&str, &str)],
    prepare: impl FnOnce(&std::path::Path),
) -> (tempfile::TempDir, String, String) {
    let home = tempfile::tempdir().expect("a home");
    for (place, text) in files {
        dry_run::write_owner_only(&home.path().join(place), text);
    }
    prepare(home.path());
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
/// working folder get one line for the whole run about where the gateway starts them. Both files keep their bytes
/// and modified times.
#[test]
fn plain_continue_servers_import() {
    let yaml = format!(
        "{YAML_HEAD}mcpServers:\n  - name: cz-one\n    command: uvx\n  - name: cz-two\n    type: stdio\n    command: uvx\n"
    );
    // An absolute script: a relative one names a file in Continue's workspace.
    let script = if cfg!(windows) {
        r"C:\\cz\\a.js"
    } else {
        "/opt/cz/a.js"
    };
    let json = format!(
        r#"{{"mcpServers": {{"cz-node": {{"command": "node", "args": ["{script}"]}}, "cz-web": {{"type": "sse", "url": "https://web.example.test/mcp"}}}}}}"#
    );
    // Both Continue files, byte for byte and with their modified times: the import only reads them.
    let state = |home: &std::path::Path| -> Vec<(Vec<u8>, std::time::SystemTime)> {
        [".continue/config.yaml", ".continue/mcpServers/list.json"]
            .iter()
            .map(|file| {
                let path = home.join(file);
                let modified = std::fs::metadata(&path).and_then(|m| m.modified());
                (
                    std::fs::read(&path).expect("bytes"),
                    modified.expect("mtime"),
                )
            })
            .collect()
    };
    let mut before = Vec::new();
    let (home, printed, _) = import_after(
        &[
            (".continue/config.yaml", &yaml),
            (".continue/mcpServers/list.json", &json),
        ],
        &[],
        |home| before = state(home),
    );
    assert_eq!(state(home.path()), before, "a Continue file changed");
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
    assert!(
        says(&printed, &["lone.json", "outside the plain case"]),
        "{printed}"
    );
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

/// A drop-in URL server to test the gate with, and the line its skip prints.
const URL_DROP_IN: (&str, &str) = (
    ".continue/mcpServers/web.json",
    r#"{"mcpServers": {"cz-gated": {"url": "https://g.example.test/mcp"}}}"#,
);

fn gated(printed: &str) -> bool {
    !imported(printed, "cz-gated") && says(printed, &["Skipped 'cz-gated'", "not read cleanly"])
}

/// The URL gate stays shut unless `config.yaml` is absent or read whole: one that does not parse as a mapping, one
/// past the size limit, and one that may not be opened all keep every Continue URL server out. Each is named in a
/// line of its own, and another client's server still imports in the same run.
#[test]
fn a_config_yaml_not_read_whole_keeps_continue_url_servers_out() {
    const CURSOR: (&str, &str) = (
        ".cursor/mcp.json",
        r#"{"mcpServers": {"cz-cursor": {"command": "npx"}}}"#,
    );
    // The line naming the file, not the skip line of a gated server.
    let named = |printed: &str| {
        printed.lines().any(|line| {
            !line.contains("Skipped") && line.contains("Continue") && line.contains("config.yaml")
        })
    };
    let broken = |printed: &str, case: &str| {
        assert!(gated(printed), "{case}: {printed}");
        assert!(named(printed), "{case}: {printed}");
        assert!(imported(printed, "cz-cursor"), "{case}: {printed}");
    };
    // Empty, or comments only, is not broken: the gate stays open.
    for empty in ["", "# nothing yet\n\n"] {
        let (_home, printed, _) = import(&[(".continue/config.yaml", empty), URL_DROP_IN], &[]);
        assert!(imported(&printed, "cz-gated"), "{empty:?}: {printed}");
    }
    let (_home, printed, _) = import(
        &[(".continue/config.yaml", "- a list\n"), URL_DROP_IN, CURSOR],
        &[],
    );
    broken(&printed, "wrong root");

    let huge = |home: &std::path::Path| {
        let file = std::fs::File::create(home.join(".continue/config.yaml")).expect("file");
        file.set_len(64 * 1024 * 1024 + 1).expect("size");
    };
    let (_home, printed, _) = import_after(&[URL_DROP_IN, CURSOR], &[], huge);
    broken(&printed, "too large");

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        let shut = |home: &std::path::Path| {
            let file = home.join(".continue/config.yaml");
            dry_run::write_owner_only(&file, "mcpServers: []\n");
            std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o000)).expect("mode");
        };
        // Root reads any file: the case holds only for an ordinary user.
        if std::fs::File::open("/etc/shadow").is_err() {
            let (_home, printed, _) = import_after(&[URL_DROP_IN, CURSOR], &[], shut);
            broken(&printed, "not allowed");
        }
    }
}

/// A name counts wherever it appears, even on an entry that becomes no server: the other entry with that name is
/// not imported either.
#[test]
fn a_dropped_entry_still_makes_a_name_twice() {
    let yaml = format!("{YAML_HEAD}mcpServers:\n  - name: cz-half\n    command: npx\n");
    let (_home, printed, _) = import(
        &[
            (".continue/config.yaml", &yaml),
            (
                ".continue/mcpServers/half.json",
                r#"{"mcpServers": {"cz-half": {"args": ["only-args"]}}}"#,
            ),
        ],
        &[],
    );
    assert!(!imported(&printed, "cz-half"), "{printed}");
    assert!(
        says(&printed, &["Skipped 'cz-half'", "config.yaml", "half.json"]),
        "{printed}"
    );
}

/// Without a folder of its own a command runs from Continue's open workspace: a relative program path or a `./`
/// argument is skipped; a bare program name imports.
#[test]
fn a_workspace_relative_command_is_skipped() {
    let yaml = format!(
        "{YAML_HEAD}mcpServers:\n  - name: cz-local\n    command: ./bin/serve\n  - name: cz-script\n    command: node\n    args:\n      - ../tools/run.js\n  - name: cz-bare\n    command: uvx\n"
    );
    let (_home, printed, _) = import(&[(".continue/config.yaml", &yaml)], &[]);
    for name in ["cz-local", "cz-script"] {
        assert!(!imported(&printed, name), "{name}: {printed}");
        assert!(
            printed.contains(&format!(
                "Skipped '{name}' (runs relative to the Continue workspace"
            )),
            "{name}: {printed}"
        );
    }
    assert!(imported(&printed, "cz-bare"), "{printed}");
}

/// Without a `cwd`, an argument that names the workspace or a file in it points into Continue's workspace, so the
/// server is skipped: `.` or `..`, one starting `./`, `../`, `.\` or `..\`, a relative path with a script or config
/// ending, and either as the part after `=`. A slash alone, a package (`@scope/...`) and a flag's absolute file
/// import.
#[test]
fn an_argument_naming_a_workspace_file_is_skipped() {
    let mut skipped: Vec<(String, String)> = [
        ("cz-dot", "./x"),
        ("cz-up", "../x"),
        ("cz-dot-back", r".\x"),
        ("cz-up-back", r"..\x"),
        ("cz-bare-js", "a.js"),
        ("cz-sub-js", "tools/run.js"),
        ("cz-flag-dot", "--config=./x.json"),
        ("cz-flag-file", "--config=conf.toml"),
        ("cz-here", "."),
        ("cz-parent", ".."),
        ("cz-root-here", "--root=."),
    ]
    .iter()
    .map(|(n, a)| (n.to_string(), a.to_string()))
    .collect();
    for ending in [
        "js", "mjs", "cjs", "ts", "mts", "py", "rb", "sh", "json", "yaml", "yml", "toml",
    ] {
        skipped.push((format!("cz-end-{ending}"), format!("dir/file.{ending}")));
    }
    // A flag's absolute file is judged by its value alone.
    let absolute_flag = if cfg!(windows) {
        r"--config=C:\mcp\config.json"
    } else {
        "--config=/opt/mcp/config.json"
    };
    let kept = [
        ("cz-scope", "@scope/server"),
        ("cz-scope-js", "@scope/server.js"),
        ("cz-slash", "mcp/github"),
        ("cz-image", "ghcr.io/x/y"),
        ("cz-model", "--model=org/name"),
        ("cz-flag-abs", absolute_flag),
    ];
    let mut yaml = format!("{YAML_HEAD}mcpServers:\n");
    let all = skipped
        .iter()
        .map(|(n, a)| (n.as_str(), a.as_str()))
        .chain(kept);
    for (name, arg) in all {
        // Single-quoted YAML keeps a backslash as written.
        write!(
            yaml,
            "  - name: {name}\n    command: node\n    args:\n      - '{arg}'\n"
        )
        .expect("a String takes any text");
    }
    let (_home, printed, _) = import(&[(".continue/config.yaml", &yaml)], &[]);
    for (name, _) in &skipped {
        assert!(!imported(&printed, name), "{name}: {printed}");
        assert!(
            printed.contains(&format!(
                "Skipped '{name}' (runs relative to the Continue workspace"
            )),
            "{name}: {printed}"
        );
    }
    for (name, _) in kept {
        assert!(imported(&printed, name), "{name}: {printed}");
    }
}

/// An entry with neither a usable command nor a url is not dropped without a word: a line names it. A name over
/// two lines stays on that one line, and the entry's values are not shown.
#[test]
fn an_entry_with_nothing_to_run_is_named() {
    let yaml = format!(
        "{YAML_HEAD}mcpServers:\n  - name: cz-nothing\n  - name: \"cz-two\\nlines\"\n    env:\n      CZ_KEY: cz-canary-value\n  - name: cz-bare\n    command: uvx\n"
    );
    let (_home, printed, _) = import(&[(".continue/config.yaml", &yaml)], &[]);
    assert!(!imported(&printed, "cz-nothing"), "{printed}");
    assert!(
        says(
            &printed,
            &["cz-nothing", "neither a usable command nor a url"]
        ),
        "{printed}"
    );
    assert!(
        says(
            &printed,
            &["cz-two", "lines", "neither a usable command nor a url"]
        ),
        "{printed}"
    );
    assert!(
        !printed.lines().any(|line| line.starts_with("lines")),
        "{printed}"
    );
    assert!(!printed.contains("cz-canary-value"), "{printed}");
    assert!(imported(&printed, "cz-bare"), "{printed}");
}

/// A drop-in with anything beside `mcpServers`, or with an entry that is not an object, is outside the plain case:
/// it is named, and nothing in it is imported.
#[test]
fn a_drop_in_with_more_than_its_servers_is_not_read() {
    let (_home, printed, _) = import(
        &[
            (
                ".continue/mcpServers/extra.json",
                r#"{"mcpServers": {"cz-extra": {"command": "npx"}}, "theme": "dark"}"#,
            ),
            (
                ".continue/mcpServers/mixed.json",
                r#"{"mcpServers": {"cz-mixed": {"command": "npx"}, "cz-odd": "npx"}}"#,
            ),
        ],
        &[],
    );
    for (name, file) in [("cz-extra", "extra.json"), ("cz-mixed", "mixed.json")] {
        assert!(!imported(&printed, name), "{name}: {printed}");
        assert!(
            says(&printed, &[file, "outside the plain case"]),
            "{file}: {printed}"
        );
    }
}
