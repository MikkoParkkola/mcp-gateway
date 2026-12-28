// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! MIK-8299.DOC.3: `examples/gateway-full.yaml` says "uncomment/modify
//! sections as needed", so every commented block in it must load when
//! uncommented. Unknown keys are a load error (MIK-7570.CONFIG.1), so a block
//! for a setting that does not exist turns into a gateway that refuses to
//! start.
//!
//! Each block is uncommented on its own: several are alternatives to an active
//! line (`warm_start: []`) or to each other (three `security:` blocks), and
//! uncommenting them together would be a duplicate key, not a test of either.
//! No block is skipped: one that needs a variable gets it from the test.

use std::fmt::Write as _;
use std::path::Path;

use mcp_gateway::config::Config;

const EXAMPLE: &str = include_str!("../examples/gateway-full.yaml");

/// One commented block: the line range it spans and its first key.
struct Block {
    lines: std::ops::Range<usize>,
    key: String,
}

/// `(indent, rest)` when `line` is `<indent># <rest>`: one space after `#`.
fn commented(line: &str) -> Option<(usize, &str)> {
    let indent = line.len() - line.trim_start().len();
    line[indent..].strip_prefix("# ").map(|rest| (indent, rest))
}

/// `rest` starts a YAML mapping key: `name:` at its own start.
fn key_of(rest: &str) -> Option<&str> {
    let (key, _) = rest.split_once(':')?;
    (!key.is_empty()
        && key
            .chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_' || c == '-'))
    .then_some(key)
}

/// Every commented block that starts with `# key:` and runs over the lines
/// below it that are commented at the same indent and indented deeper.
fn blocks(lines: &[&str]) -> Vec<Block> {
    let mut found = Vec::new();
    let mut i = 0;
    while i < lines.len() {
        let Some((indent, rest)) = commented(lines[i]) else {
            i += 1;
            continue;
        };
        let Some(key) = key_of(rest) else {
            i += 1;
            continue;
        };
        let start = i;
        i += 1;
        while let Some(line) = lines.get(i) {
            let Some(body) = line.get(indent..).and_then(|l| l.strip_prefix('#')) else {
                break;
            };
            if line[..indent].trim().is_empty() && body.starts_with("  ") {
                i += 1;
            } else {
                break;
            }
        }
        found.push(Block {
            lines: start..i,
            key: key.to_string(),
        });
    }
    found
}

/// `lines` with `block` uncommented and `~/` pointed at `home`, so the test
/// never reads the developer's own env file.
fn with_block(lines: &[&str], block: Option<&Block>, home: &Path) -> String {
    // Forward slashes: a Windows `\U` inside a double-quoted YAML path would
    // read as an escape sequence, and Windows accepts `/` as a separator.
    let home = format!("{}/", home.display().to_string().replace('\\', "/"));
    let mut out = String::new();
    for (n, line) in lines.iter().enumerate() {
        let line = match block {
            Some(b) if b.lines.contains(&n) => {
                let indent = line.len() - line.trim_start().len();
                let body = &line[indent..];
                let body = body
                    .strip_prefix("# ")
                    .or_else(|| body.strip_prefix('#'))
                    .unwrap_or(body);
                format!("{}{}", &line[..indent], body)
            }
            _ => (*line).to_string(),
        };
        out.push_str(&line.replace("~/", &home));
        out.push('\n');
    }
    out
}

/// Every variable `yaml` references as `${NAME}` or `env:NAME`.
fn referenced_vars(yaml: &str) -> Vec<String> {
    let mut names = Vec::new();
    for marker in ["${", "env:"] {
        for (at, _) in yaml.match_indices(marker) {
            let name: String = yaml[at + marker.len()..]
                .chars()
                .take_while(|c| c.is_ascii_uppercase() || c.is_ascii_digit() || *c == '_')
                .collect();
            if !name.is_empty() && !names.contains(&name) {
                names.push(name);
            }
        }
    }
    names
}

/// A value of the shape each referenced variable stands for: a key digest
/// for `*_SHA256`, any non-empty token otherwise.
fn stand_in(name: &str) -> String {
    if name.ends_with("SHA256") {
        // Distinct per name, in the leading bits the gateway compares: two
        // keys sharing them are refused as one principal.
        use std::hash::{Hash as _, Hasher as _};
        let mut hasher = std::collections::hash_map::DefaultHasher::new();
        name.hash(&mut hasher);
        format!("sha256:{}", format!("{:016x}", hasher.finish()).repeat(4))
    } else {
        "mik-8299-stand-in-0123456789abcdef".to_string()
    }
}

/// Load `yaml` from `dir`. A block that fails only because a variable it
/// names is unset is not a broken block: the variables come from the
/// example's own `env_files` entry (`~/.mcp-gateway/.env`, with `~` pointed
/// at `dir`), so the gateway's own env-file loading sets them.
fn load(yaml: &str, dir: &Path) -> Result<Config, String> {
    let env_dir = dir.join(".mcp-gateway");
    std::fs::create_dir_all(&env_dir).expect("env dir");
    let mut env = String::new();
    for name in referenced_vars(yaml) {
        writeln!(env, "{name}={}", stand_in(&name)).expect("a String takes the line");
    }
    mcp_gateway::gateway::test_helpers::write_owner_only(env_dir.join(".env"), &env)
        .expect("write env file");
    let path = dir.join("gateway.yaml");
    mcp_gateway::gateway::test_helpers::write_owner_only(&path, yaml).expect("write config");
    Config::load(Some(&path)).map_err(|e| e.to_string())
}

/// Set in the child that runs a test's body.
const CHILD: &str = "MIK_8299_ISOLATED";
/// Printed by the child once the body ran, so a filter matching no test fails.
const CHILD_OK: &str = "mik-8299: the isolated body ran";

/// Run the calling test in a child that inherits no `MCP_GATEWAY_*` override
/// and has a fresh home, so nothing from the developer's or the CI runner's
/// environment reaches `Config::load` (#3752 review). The config path is
/// explicit and the example's env-file paths point into the test's temp dir,
/// so those overrides are the environment's only way in. True in the child,
/// which runs the body; the parent returns false once the child has passed.
fn in_clean_child(test: &str) -> bool {
    in_clean_child_with(test, &[])
}

/// [`in_clean_child`], with `vars` set in the child.
fn in_clean_child_with(test: &str, vars: &[(String, String)]) -> bool {
    if std::env::var_os(CHILD).is_some() {
        return true;
    }
    let home = tempfile::tempdir().expect("child home");
    let mut child = std::process::Command::new(std::env::current_exe().expect("test executable"));
    child
        .args(["--exact", test, "--nocapture"])
        .env(CHILD, "1")
        .env("HOME", home.path()) // spawn-check: not the gateway: this test binary's fresh home
        .env("USERPROFILE", home.path()); // spawn-check: not the gateway: this test binary's fresh home
    for (key, _) in std::env::vars_os() {
        if key.to_string_lossy().starts_with("MCP_GATEWAY_") {
            child.env_remove(key);
        }
    }
    child.envs(vars.iter().map(|(k, v)| (k, v))); // spawn-check: not the gateway: this test binary, given the examples' stand-in variables
    let output = child.output().expect("run the isolated child");
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        output.status.success() && stdout.contains(CHILD_OK),
        "isolated `{test}` failed or ran no test:\n{stdout}\n{}",
        String::from_utf8_lossy(&output.stderr)
    );
    false
}

/// The `# key:` blocks the example carries, in file order. Pinned, so a
/// block-finder regression that drops one fails here instead of passing.
const EXPECTED_BLOCKS: &[&str] = &[
    "cleartext_http",
    "cluster_domain",
    "secrets",
    "bearer_token",
    "api_keys",
    "security",
    "warm_start",
    "surfaced_tools",
    "cost_governance",
    "security",
    "security",
    "tavily",
    "context7",
    "pieces",
    "gitmcp_mcp_gateway",
    "gitmcp_docs",
    "google-tasks",
];

#[test]
fn the_full_example_loads_as_shipped() {
    if !in_clean_child("the_full_example_loads_as_shipped") {
        return;
    }
    let dir = tempfile::tempdir().expect("tempdir");
    let lines: Vec<&str> = EXAMPLE.lines().collect();
    let config = load(&with_block(&lines, None, dir.path()), dir.path())
        .unwrap_or_else(|e| panic!("examples/gateway-full.yaml does not load as shipped: {e}"));
    assert!(
        config.backends.is_empty(),
        "every backend in the example is commented out: {:?}",
        config.backends.keys()
    );
    println!("{CHILD_OK}");
}

#[test]
fn every_commented_block_in_the_full_example_loads_when_uncommented() {
    if !in_clean_child("every_commented_block_in_the_full_example_loads_when_uncommented") {
        return;
    }
    let lines: Vec<&str> = EXAMPLE.lines().collect();
    let all = blocks(&lines);
    let keys: Vec<&str> = all.iter().map(|b| b.key.as_str()).collect();
    assert_eq!(
        keys, EXPECTED_BLOCKS,
        "the commented blocks found in the example"
    );
    let mut refused = Vec::new();
    for block in &all {
        let dir = tempfile::tempdir().expect("tempdir");
        if let Err(error) = load(&with_block(&lines, Some(block), dir.path()), dir.path()) {
            refused.push(format!(
                "`{}` (line {}): {error}",
                block.key,
                block.lines.start + 1
            ));
        }
    }
    assert!(
        refused.is_empty(),
        "examples/gateway-full.yaml has blocks that refuse to load when uncommented:\n{}",
        refused.join("\n")
    );
    println!("{CHILD_OK}");
}

/// Write `yaml` to a fresh `gateway.yaml` and load it, with no env file.
fn load_plain(yaml: &str) -> Result<Config, String> {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("gateway.yaml");
    mcp_gateway::gateway::test_helpers::write_owner_only(&path, yaml).expect("write config");
    Config::load(Some(&path)).map_err(|e| e.to_string())
}

#[test]
fn a_backends_section_with_only_comments_under_it_loads_as_none() {
    if !in_clean_child("a_backends_section_with_only_comments_under_it_loads_as_none") {
        return;
    }
    let config = load_plain("backends:\n  # tavily:\n  #   command: \"true\"\n")
        .unwrap_or_else(|e| panic!("an empty backends section is refused: {e}"));
    assert!(config.backends.is_empty());
    println!("{CHILD_OK}");
}

#[test]
fn a_backends_section_of_the_wrong_type_is_still_refused() {
    if !in_clean_child("a_backends_section_of_the_wrong_type_is_still_refused") {
        return;
    }
    for yaml in [
        "backends: [tavily]\n",
        "backends: tavily\n",
        "backends: 3\n",
    ] {
        assert!(
            load_plain(yaml).is_err(),
            "{yaml:?} loaded; only an empty section may read as none"
        );
    }
    println!("{CHILD_OK}");
}

/// YAML in `examples/` that is not a gateway config: a playbook and a
/// capability, read by their own loaders (as `c1_unrecognised_config_keys`).
const NOT_GATEWAY_CONFIGS: &[&str] = &["playbook-morning-briefing.yaml", "transform-example.yaml"];

/// The gateway configs the repository ships: every `examples/*.yaml` but
/// [`NOT_GATEWAY_CONFIGS`], and the root `gateway.example.yaml`.
fn shipped_examples() -> Vec<(String, String)> {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let mut found: Vec<(String, String)> = std::fs::read_dir(root.join("examples"))
        .expect("examples/")
        .map(|entry| entry.expect("entry").path())
        .filter(|path| path.extension().is_some_and(|ext| ext == "yaml"))
        .filter(|path| {
            let name = path.file_name().expect("name").to_string_lossy();
            !NOT_GATEWAY_CONFIGS.contains(&name.as_ref())
        })
        .map(|path| {
            let name = format!(
                "examples/{}",
                path.file_name().expect("name").to_string_lossy()
            );
            (name, std::fs::read_to_string(&path).expect("read example"))
        })
        .collect();
    let root_example = root.join("gateway.example.yaml");
    found.push((
        "gateway.example.yaml".to_string(),
        std::fs::read_to_string(root_example).expect("read gateway.example.yaml"),
    ));
    found.sort();
    found
}

/// MIK-8894.EXAMPLE.2: every shipped example config loads through the
/// gateway's own loader, from an owner-only copy, with each variable it
/// references set to a stand-in. A walkthrough that tells users to run one
/// must not hand them a config 4.0 refuses (`examples/token-exchange-live.yaml`
/// shipped `audiences: []`, which validation refuses).
#[test]
fn every_shipped_example_config_loads() {
    let examples = shipped_examples();
    let mut vars: Vec<(String, String)> = Vec::new();
    for (_, yaml) in &examples {
        for name in referenced_vars(yaml) {
            if !vars.iter().any(|(k, _)| *k == name) {
                let value = stand_in(&name);
                vars.push((name, value));
            }
        }
    }
    if !in_clean_child_with("every_shipped_example_config_loads", &vars) {
        return;
    }
    // Pinned, so an example added or lost without this test noticing fails.
    assert_eq!(
        examples.len(),
        9,
        "shipped examples: {:?}",
        examples.iter().map(|(n, _)| n).collect::<Vec<_>>()
    );
    let mut refused = Vec::new();
    for (name, yaml) in &examples {
        let dir = tempfile::tempdir().expect("tempdir");
        let home = format!("{}/", dir.path().display().to_string().replace('\\', "/"));
        let path = dir.path().join("gateway.yaml");
        mcp_gateway::gateway::test_helpers::write_owner_only(&path, yaml.replace("~/", &home))
            .expect("write config");
        if let Err(error) = Config::load(Some(&path)) {
            refused.push(format!("{name}: {error}"));
        }
    }
    assert!(
        refused.is_empty(),
        "shipped examples 4.0 refuses:\n{}",
        refused.join("\n")
    );
    println!("{CHILD_OK}");
}

/// The two sections `gateway.example.yaml` dropped when its feature switches became automatic: byte for byte as they stood, each only spelling its
/// feature's default off. Only a build with the cost-governance feature knows that section's key.
const DROPPED_PLAYBOOKS: &str =
    include_str!("fixtures/example_dropped_default_sections/playbooks.txt");
#[cfg(feature = "cost-governance")]
const DROPPED_COST_GOVERNANCE: &str =
    include_str!("fixtures/example_dropped_default_sections/cost_governance.txt");

fn root_example() -> String {
    std::fs::read_to_string(Path::new(env!("CARGO_MANIFEST_DIR")).join("gateway.example.yaml"))
        .expect("read gateway.example.yaml")
}

/// Each feature's public switch, the field a test outside the crate can read.
fn switches(config: &Config) -> Vec<(&'static str, Option<bool>)> {
    vec![
        ("playbooks", config.playbooks.enabled),
        ("events", config.events.enabled),
        ("control_plane.export", config.control_plane.export.enabled),
        #[cfg(feature = "cost-governance")]
        ("cost_governance", config.cost_governance.enabled),
    ]
}

/// E1: the shipped example turns no feature on. An absent or unconfigured section loads its switch as
/// `Some(false)`; a section that sets a presence key would load `None` (on by presence).
#[test]
fn the_shipped_example_switches_no_feature_on() {
    if !in_clean_child("the_shipped_example_switches_no_feature_on") {
        return;
    }
    let config =
        load_plain(&root_example()).unwrap_or_else(|e| panic!("gateway.example.yaml: {e}"));
    for (feature, switch) in switches(&config) {
        assert_eq!(
            switch,
            Some(false),
            "{feature} is not off in the shipped example"
        );
    }
    println!("{CHILD_OK}");
}

/// E2: dropping a section that only spelled the default changes nothing the loader produces: the shipped file
/// and the same file with the dropped sections put back load to the same `Config`.
#[test]
fn dropping_a_default_section_changes_nothing_loaded() {
    if !in_clean_child("dropping_a_default_section_changes_nothing_loaded") {
        return;
    }
    let shipped = root_example();
    let restored = [
        shipped.as_str(),
        DROPPED_PLAYBOOKS,
        #[cfg(feature = "cost-governance")]
        DROPPED_COST_GOVERNANCE,
    ]
    .concat();
    let now = load_plain(&shipped).unwrap_or_else(|e| panic!("the shipped example: {e}"));
    let before =
        load_plain(&restored).unwrap_or_else(|e| panic!("with the sections put back: {e}"));
    assert_eq!(switches(&now), switches(&before));
    assert_eq!(
        serde_json::to_value(&now).expect("serialise the shipped load"),
        serde_json::to_value(&before).expect("serialise the restored load"),
    );
    println!("{CHILD_OK}");
}
