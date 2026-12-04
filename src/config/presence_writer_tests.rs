// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! The writer rows (W1-W3b, W5, W8-W10, W12): a full rewrite keeps
//! each feature's switch as the file and the environment meant it. Each
//! rewrite row edits a field that is not a backend, so the in-place splice
//! cannot express it and the serialising fallback writes the file; the
//! comment it drops proves which writer ran.

use super::presence_switch_tests::quoted_path;
use crate::cli_support::SecretPlan;
use crate::config_persistence::{CommentLoss, ConfigPlan, plan_config};
use crate::gateway::test_helpers::write_owner_only;

use super::Config;

const COMMENT: &str = "# only an in-place edit keeps this line\n";

/// A written file, reloaded through the real loader.
struct After {
    text: String,
    config: Config,
    _scratch: tempfile::TempDir,
}

impl After {
    /// `section`'s `enabled` in the written file, if it spells one; a written
    /// `enabled` that is not a bool (`null` included) fails the row.
    fn written_switch(&self, section: &[&str]) -> Option<bool> {
        let tree: serde_json::Value = crate::yaml::from_str(&self.text).expect("the written YAML");
        let mut node = &tree;
        for key in section {
            node = node.get(*key)?;
        }
        node.get("enabled").map(|value| {
            value
                .as_bool()
                .unwrap_or_else(|| panic!("`enabled` is written as {value}:\n{}", self.text))
        })
    }
}

/// Writes `body` (`{dir}` is the scratch directory) under a comment, runs one
/// `Rewrite`-mode write that applies `edit`, and reloads the file.
fn rewrite(body: &str, edit: impl FnOnce(&mut Config, &str)) -> After {
    let scratch = tempfile::tempdir().expect("a scratch dir");
    let dir = scratch.path().display().to_string();
    let file = scratch.path().join("gateway.yaml");
    write_owner_only(
        &file,
        format!(
            "{COMMENT}{}",
            body.replace("{dir}", &quoted_path(scratch.path()))
        ),
    )
    .expect("file");
    plan_config(&file, CommentLoss::Rewrite, |config| {
        edit(config, &dir);
        Ok(SecretPlan::none())
    })
    .and_then(ConfigPlan::apply)
    .expect("the write");
    let text = std::fs::read_to_string(&file).expect("the written file");
    assert!(
        !text.contains("only an in-place edit"),
        "the row needs the serialising fallback, but the file was spliced:\n{text}"
    );
    let config = Config::load(Some(&file)).unwrap_or_else(|e| panic!("reloads: {e}\n{text}"));
    After {
        text,
        config,
        _scratch: scratch,
    }
}

/// The unrelated change every fallback row makes.
fn new_port(config: &mut Config, _dir: &str) {
    config.server.port = 18_421;
}

/// The four features' effective state, by name.
fn running(config: &Config) -> Vec<(&'static str, bool)> {
    vec![
        ("export", config.control_plane.export.is_enabled()),
        #[cfg(feature = "cost-governance")]
        ("cost_governance", config.cost_governance.is_enabled()),
        ("events", config.events.is_enabled()),
        ("playbooks", config.playbooks.is_enabled()),
    ]
}

#[test]
fn w1_a_full_rewrite_leaves_an_unwritten_switch_on() {
    let bodies = [
        (
            &["control_plane", "export"][..],
            "control_plane:\n  export:\n    sink_path: '{dir}/x.ndjson'\n",
        ),
        #[cfg(feature = "cost-governance")]
        (
            &["cost_governance"][..],
            "cost_governance:\n  budgets:\n    daily: 5.0\n",
        ),
        (&["events"][..], "events:\n  store_dir: '{dir}/events'\n"),
        (
            &["playbooks"][..],
            "playbooks:\n  directories: ['{dir}/books']\n",
        ),
    ];
    for (section, body) in bodies {
        let after = rewrite(body, new_port);
        assert_eq!(
            after.written_switch(section),
            None,
            "{section:?}:\n{}",
            after.text
        );
        let on = running(&after.config);
        let name = section.last().expect("a name");
        assert!(
            on.iter().any(|(n, is)| n == name && *is),
            "{name} off after the rewrite: {on:?}"
        );
    }
}

#[test]
fn w2_an_explicit_false_survives_a_rewrite() {
    let after = rewrite(
        "events:\n  enabled: false\n  store_dir: '{dir}/events'\n",
        new_port,
    );
    assert_eq!(
        after.written_switch(&["events"]),
        Some(false),
        "{}",
        after.text
    );
    assert!(!after.config.events.is_enabled());
}

#[test]
fn w3_a_typed_write_that_adds_a_section_is_written_off() {
    let after = rewrite("server:\n  port: 18420\n", |config, dir| {
        config.events.store_dir = format!("{dir}/events");
    });
    assert_eq!(
        after.written_switch(&["events"]),
        Some(false),
        "{}",
        after.text
    );
    assert!(!after.config.events.is_enabled());
}

#[test]
fn w3b_a_typed_write_that_adds_a_section_switched_on_is_written_on() {
    let after = rewrite("server:\n  port: 18420\n", |config, dir| {
        config.events.store_dir = format!("{dir}/events");
        config.events.enabled = Some(true);
    });
    assert_eq!(
        after.written_switch(&["events"]),
        Some(true),
        "{}",
        after.text
    );
    assert!(after.config.events.is_enabled());
}

#[test]
fn w8_a_full_rewrite_switches_no_unconfigured_feature_on() {
    let after = rewrite("server:\n  port: 18420\n", new_port);
    let on: Vec<_> = running(&after.config)
        .into_iter()
        .filter(|(_, is)| *is)
        .collect();
    assert!(
        on.is_empty(),
        "switched on by a rewrite: {on:?}\n{}",
        after.text
    );
}

#[test]
fn w9_a_section_without_its_key_stays_off_after_a_rewrite() {
    let after = rewrite("events:\n  max_outbox: 10\n", new_port);
    assert!(!after.config.events.is_enabled(), "{}", after.text);
}

#[test]
fn w10_an_environment_only_feature_survives_a_rewrite() {
    let scratch = tempfile::tempdir().expect("a scratch dir");
    let vars = scratch.path().join("vars.env");
    let store = scratch.path().join("events");
    // Quoted so a Windows path's backslashes are not read as escapes.
    write_owner_only(
        &vars,
        format!("MCP_GATEWAY_EVENTS__STORE_DIR='{}'\n", store.display()),
    )
    .expect("vars");
    let body = format!("env_files:\n  - '{}'\n", quoted_path(&vars));
    let after = rewrite(&body, new_port);
    assert_eq!(after.written_switch(&["events"]), None, "{}", after.text);
    assert!(
        after.config.events.is_enabled(),
        "events off after the rewrite:\n{}",
        after.text
    );
}

/// A file (under the comment) that names an env file holding `vars`, after one
/// write of `edit` in `mode`: the env-latch rows (E1-E4c).
struct EnvOnly {
    before: String,
    text: String,
    file: std::path::PathBuf,
    vars: std::path::PathBuf,
    _scratch: tempfile::TempDir,
}

impl EnvOnly {
    fn write(vars: &str, body: &str, mode: CommentLoss, edit: impl FnOnce(&mut Config)) -> Self {
        let scratch = tempfile::tempdir().expect("a scratch dir");
        let env = scratch.path().join("vars.env");
        write_owner_only(&env, vars).expect("vars");
        let file = scratch.path().join("gateway.yaml");
        let before = format!("{COMMENT}env_files:\n  - '{}'\n{body}", quoted_path(&env));
        write_owner_only(&file, &before).expect("file");
        plan_config(&file, mode, |config| {
            edit(config);
            Ok(SecretPlan::none())
        })
        .and_then(ConfigPlan::apply)
        .expect("the write");
        let text = std::fs::read_to_string(&file).expect("the written file");
        Self {
            before,
            text,
            file,
            vars: env,
            _scratch: scratch,
        }
    }

    /// The written file, reloaded with the env file as it is.
    fn load(&self) -> Config {
        Config::load(Some(&self.file)).unwrap_or_else(|e| panic!("reloads: {e}\n{}", self.text))
    }

    /// The written file, reloaded once the env file is emptied.
    fn load_without_vars(&self) -> Config {
        write_owner_only(&self.vars, "").expect("the variable is gone");
        self.load()
    }

    /// The file as it was before the write, loaded beside it with the env file as it is.
    fn load_before(&self) -> Config {
        let file = self.file.with_file_name("before.yaml");
        write_owner_only(&file, &self.before).expect("the original");
        Config::load(Some(&file)).unwrap_or_else(|e| panic!("the original loads: {e}"))
    }

    /// Whether the written text holds the dotted `key`.
    fn holds(&self, key: &str) -> bool {
        written_at(&self.text, key).is_some()
    }

    /// Asserts the written text holds none of `feature`'s presence keys and no
    /// switch for it; `case` names the row's case in the message.
    fn holds_nothing_of(&self, feature: &Feature, case: &str) {
        let switch = format!("{}.enabled", feature.section);
        for key in feature.keys.iter().copied().chain([switch.as_str()]) {
            assert!(!self.holds(key), "{case}: wrote {key}:\n{}", self.text);
        }
    }
}

/// The value the YAML `text` holds at the dotted `key`.
fn written_at(text: &str, key: &str) -> Option<serde_json::Value> {
    let tree: serde_json::Value = crate::yaml::from_str(text).expect("the written YAML");
    key.split('.')
        .try_fold(&tree, |node, part| node.get(part))
        .cloned()
}

/// One presence-switched feature, as the E rows name it: its section, its
/// presence keys, a variable that configures it alone, and its state.
struct Feature {
    name: &'static str,
    section: &'static str,
    keys: &'static [&'static str],
    var: &'static str,
    on: fn(&Config) -> bool,
}

const FEATURES: &[Feature] = &[
    Feature {
        name: "export",
        section: "control_plane.export",
        keys: &["control_plane.export.sink_path"],
        var: "MCP_GATEWAY_CONTROL_PLANE__EXPORT__SINK_PATH=/tmp/s.ndjson\n",
        on: |c| c.control_plane.export.is_enabled(),
    },
    #[cfg(feature = "cost-governance")]
    Feature {
        name: "cost_governance",
        section: "cost_governance",
        keys: &["cost_governance.budgets", "cost_governance.tool_costs"],
        var: "MCP_GATEWAY_COST_GOVERNANCE__BUDGETS__DAILY=5.0\n",
        on: |c| c.cost_governance.is_enabled(),
    },
    Feature {
        name: "events",
        section: "events",
        keys: &["events.sources", "events.store_dir"],
        var: "MCP_GATEWAY_EVENTS__STORE_DIR=/tmp/e\n",
        on: |c| c.events.is_enabled(),
    },
    Feature {
        name: "playbooks",
        section: "playbooks",
        keys: &["playbooks"],
        var: "MCP_GATEWAY_PLAYBOOKS__DIRECTORIES=[/tmp/books]\n",
        on: |c| c.playbooks.is_enabled(),
    },
];

/// E1 (env-latch erratum): a feature on only through the environment does not
/// latch on through a full rewrite: the rewrite adds none of its presence keys,
/// so once the variable is gone the file alone leaves it off.
#[test]
fn an_environment_only_feature_is_off_once_its_variable_is_gone() {
    for feature in FEATURES {
        let after = EnvOnly::write(feature.var, "", CommentLoss::Rewrite, |c| new_port(c, ""));
        let name = feature.name;
        assert!(
            !after.text.contains("only an in-place edit"),
            "{name}: spliced:\n{}",
            after.text
        );
        after.holds_nothing_of(feature, name);
        assert!(
            (feature.on)(&after.load()),
            "{name}: off with the variable kept:\n{}",
            after.text
        );
        assert!(
            !(feature.on)(&after.load_without_vars()),
            "{name}: latched on by the rewrite:\n{}",
            after.text
        );
    }
}

/// The feature whose presence keys include `key`.
fn feature_of(key: &str) -> &'static Feature {
    FEATURES
        .iter()
        .find(|f| f.keys.contains(&key))
        .expect("a presence key")
}

/// E2, one case per presence key: (the key, the file, the value the text must
/// hold). Each key appears twice: at a non-default value, and alone at exactly
/// its default written by hand (the literal defaults, not read from `Default`).
const FILE_KEYS: &[(&str, &str, &str)] = &[
    (
        "control_plane.export.sink_path",
        "control_plane:\n  export:\n    sink_path: x\n",
        r#""x""#,
    ),
    (
        "control_plane.export.sink_path",
        "control_plane:\n  export:\n    sink_path: '~/.mcp-gateway/export/siem.ndjson'\n",
        r#""~/.mcp-gateway/export/siem.ndjson""#,
    ),
    #[cfg(feature = "cost-governance")]
    (
        "cost_governance.budgets",
        "cost_governance:\n  budgets:\n    daily: 5.0\n",
        r#"{"daily":5.0,"per_tool":{},"per_key":{}}"#,
    ),
    #[cfg(feature = "cost-governance")]
    (
        "cost_governance.budgets",
        "cost_governance:\n  budgets:\n    daily: null\n    per_tool: {}\n    per_key: {}\n",
        r#"{"daily":null,"per_tool":{},"per_key":{}}"#,
    ),
    #[cfg(feature = "cost-governance")]
    (
        "cost_governance.tool_costs",
        "cost_governance:\n  tool_costs:\n    search: 0.5\n",
        r#"{"search":0.5}"#,
    ),
    #[cfg(feature = "cost-governance")]
    (
        "cost_governance.tool_costs",
        "cost_governance:\n  tool_costs: {}\n",
        "{}",
    ),
    (
        "events.sources",
        "events:\n  sources:\n    operational: true\n",
        r#"{"operational":true,"backend_notifications":true,"task_settled":true,"rest_watch":false,"schedule":false}"#,
    ),
    (
        "events.sources",
        "events:\n  sources:\n    operational: false\n    backend_notifications: true\n    task_settled: true\n    rest_watch: false\n    schedule: false\n",
        r#"{"operational":false,"backend_notifications":true,"task_settled":true,"rest_watch":false,"schedule":false}"#,
    ),
    ("events.store_dir", "events:\n  store_dir: x\n", r#""x""#),
    (
        "events.store_dir",
        "events:\n  store_dir: '~/.mcp-gateway/events'\n",
        r#""~/.mcp-gateway/events""#,
    ),
    (
        "playbooks",
        "playbooks:\n  directories: [x]\n",
        r#"{"directories":["x"]}"#,
    ),
    (
        "playbooks",
        "playbooks:\n  directories: [playbooks]\n",
        r#"{"directories":["playbooks"]}"#,
    ),
];

/// E2 (the twin): a presence key the file holds is written as it is, at its
/// default value too, and switches the feature on; the feature's other
/// presence key, which the file lacks, is not added.
#[test]
fn a_feature_the_file_configures_keeps_its_keys_through_a_rewrite() {
    for (key, body, value) in FILE_KEYS {
        let feature = feature_of(key);
        let (name, section) = (feature.name, feature.section.split('.').collect::<Vec<_>>());
        let after = rewrite(body, new_port);
        let want: serde_json::Value = serde_json::from_str(value).expect("a literal");
        assert_eq!(
            written_at(&after.text, key),
            Some(want),
            "{key}:\n{}",
            after.text
        );
        assert_eq!(
            after.written_switch(&section),
            None,
            "{key}:\n{}",
            after.text
        );
        assert!(
            is_on(&after.config, name),
            "{key}: {name} off after the rewrite:\n{}",
            after.text
        );
        for other in feature.keys.iter().filter(|k| *k != key) {
            assert_eq!(
                written_at(&after.text, other),
                None,
                "{key}: added {other}:\n{}",
                after.text
            );
        }
    }
}

/// E3 (case 4): a section that holds other settings but no presence key keeps
/// them, gains no presence key, and is off once the variable is gone.
#[test]
fn a_section_without_its_key_keeps_its_own_settings() {
    let after = EnvOnly::write(
        "MCP_GATEWAY_EVENTS__STORE_DIR=/tmp/e\n",
        "events:\n  max_outbox: 10\n",
        CommentLoss::Rewrite,
        |c| new_port(c, ""),
    );
    assert_eq!(
        written_at(&after.text, "events.max_outbox"),
        Some(serde_json::json!(10)),
        "{}",
        after.text
    );
    assert!(
        !after.holds("events.store_dir"),
        "added store_dir:\n{}",
        after.text
    );
    assert!(
        after.load().events.is_enabled(),
        "off with the variable kept:\n{}",
        after.text
    );
    assert!(
        !after.load_without_vars().events.is_enabled(),
        "latched on:\n{}",
        after.text
    );
}

/// E4 and E4b, one case per presence key, the feature configured alone by its
/// `FEATURES` variable: (the key, a typed write of a non-default value, the
/// value the text must then hold, a typed write of the key's default value).
type Assign = fn(&mut Config);
const TYPED_KEYS: &[(&str, Assign, &str, Assign)] = &[
    (
        "control_plane.export.sink_path",
        |c| c.control_plane.export.sink_path = "y".into(),
        r#""y""#,
        |c| c.control_plane.export.sink_path = "~/.mcp-gateway/export/siem.ndjson".into(),
    ),
    #[cfg(feature = "cost-governance")]
    (
        "cost_governance.budgets",
        |c| c.cost_governance.budgets.daily = Some(7.0),
        r#"{"daily":7.0,"per_tool":{},"per_key":{}}"#,
        |c| c.cost_governance.budgets.daily = None,
    ),
    #[cfg(feature = "cost-governance")]
    (
        "cost_governance.tool_costs",
        |c| {
            c.cost_governance.tool_costs.insert("search".into(), 0.5);
        },
        r#"{"search":0.5}"#,
        |c| c.cost_governance.tool_costs.clear(),
    ),
    (
        "events.sources",
        |c| c.events.sources.operational = true,
        r#"{"operational":true,"backend_notifications":true,"task_settled":true,"rest_watch":false,"schedule":false}"#,
        |c| c.events.sources.operational = false,
    ),
    (
        "events.store_dir",
        |c| c.events.store_dir = "y".into(),
        r#""y""#,
        |c| c.events.store_dir = "~/.mcp-gateway/events".into(),
    ),
    (
        "playbooks",
        |c| c.playbooks.directories = vec!["y".into()],
        r#"{"directories":["y"]}"#,
        |c| c.playbooks.directories = vec!["playbooks".into()],
    ),
];

fn is_on(config: &Config, name: &str) -> bool {
    running(config).iter().any(|(n, is)| *n == name && *is)
}

/// E4 (case 5): with the feature on only through the environment, a typed
/// write that sets a presence key to a non-default value is written, and keeps
/// the feature on once the variable is gone.
#[test]
fn a_typed_write_that_sets_a_presence_key_is_written() {
    for (key, set, value, _) in TYPED_KEYS {
        let (name, var) = (feature_of(key).name, feature_of(key).var);
        let after = EnvOnly::write(var, "", CommentLoss::Rewrite, |c| {
            new_port(c, "");
            set(c);
        });
        let want: serde_json::Value = serde_json::from_str(value).expect("a literal");
        assert_eq!(
            written_at(&after.text, key),
            Some(want),
            "{key}:\n{}",
            after.text
        );
        assert!(
            is_on(&after.load_without_vars(), name),
            "{key}: {name} off:\n{}",
            after.text
        );
    }
}

/// E4b (the declared unsupported case, pinned fail-closed): with the feature on
/// only through the environment, one write assigns a presence key its default
/// value and changes the port. The key is not written, and the feature is off
/// once the variable is gone.
#[test]
fn a_typed_write_of_a_default_value_writes_nothing() {
    for (key, _, _, reset) in TYPED_KEYS {
        let feature = feature_of(key);
        let name = feature.name;
        let after = EnvOnly::write(feature.var, "", CommentLoss::Rewrite, |c| {
            new_port(c, "");
            reset(c);
        });
        // (0) the premise, first: the full renderer ran.
        assert_ne!(after.text, after.before, "{key}: the write did not render");
        assert!(
            !after.text.contains("only an in-place edit"),
            "{key}: the write did not render:\n{}",
            after.text
        );
        assert_eq!(
            written_at(&after.text, "server.port"),
            Some(serde_json::json!(18_421)),
            "{key}: the write did not render:\n{}",
            after.text
        );
        after.holds_nothing_of(feature, key);
        let mut before = serde_json::to_value(after.load_before()).expect("serialises");
        let written = serde_json::to_value(after.load()).expect("serialises");
        before["server"]["port"] = serde_json::json!(18_421);
        assert_eq!(
            before, written,
            "{key}: the write changed more than the port:\n{}",
            after.text
        );
        assert!(
            is_on(&after.load(), name),
            "{key}: {name} off with the variable kept"
        );
        let on: Vec<_> = running(&after.load_without_vars())
            .into_iter()
            .filter(|(_, is)| *is)
            .collect();
        assert!(
            on.is_empty(),
            "{key}: on once the variable is gone: {on:?}\n{}",
            after.text
        );
    }
}

/// Runs one write of `edit` in `mode` on `file` and answers the text it left
/// and whether the file was left in place: a byte appended through a hard link
/// taken before the write shows at `file` only if no new file was renamed over
/// it (unix and Windows).
fn left_in_place(file: &std::path::Path, mode: CommentLoss, edit: Assign) -> (String, bool) {
    let link = file.with_extension("link");
    let _ = std::fs::remove_file(&link);
    std::fs::hard_link(file, &link).expect("a second link to the file");
    plan_config(file, mode, |c| {
        edit(c);
        Ok(SecretPlan::none())
    })
    .and_then(ConfigPlan::apply)
    .expect("the write");
    let read = || std::fs::read_to_string(file).expect("the file");
    let text = read();
    let mut through_link = std::fs::OpenOptions::new()
        .append(true)
        .open(&link)
        .expect("the link");
    std::io::Write::write_all(&mut through_link, b"#\n").expect("a byte through the link");
    drop(through_link);
    (text.clone(), read() == format!("{text}#\n"))
}

/// E4c (the no-change skip): a comment-keeping write whose closure only
/// assigns `events.store_dir` its default changes nothing, so the file is not
/// written at all: its bytes are the same, and it is the same file, not one
/// renamed over it. Its twin, a rewrite that changes the port, is renamed
/// over, which shows the check tells the two apart.
#[test]
fn a_typed_write_that_changes_nothing_is_not_written() {
    let scratch = tempfile::tempdir().expect("a scratch dir");
    let (vars, file) = (
        scratch.path().join("vars.env"),
        scratch.path().join("gateway.yaml"),
    );
    write_owner_only(&vars, "MCP_GATEWAY_EVENTS__STORE_DIR=/tmp/e\n").expect("vars");
    let before = format!("{COMMENT}env_files:\n  - '{}'\n", quoted_path(&vars));
    write_owner_only(&file, &before).expect("file");
    let (text, in_place) = left_in_place(&file, CommentLoss::Refuse, |c| {
        c.events.store_dir = "~/.mcp-gateway/events".into();
    });
    assert_eq!(text, before, "the file changed");
    assert!(in_place, "the write replaced the file");
    write_owner_only(&file, &before).expect("file again");
    let (_, in_place) = left_in_place(&file, CommentLoss::Rewrite, |c| new_port(c, ""));
    assert!(
        !in_place,
        "the check cannot see a rename: a rewrite read as in place"
    );
}

/// W13: a write that cannot read an env file the config names refuses, as a
/// serve does, rather than decide the switches without it: an
/// environment-configured feature would otherwise be written off, and stay off
/// once the file is fixed. The unquoted `\U` makes the env-file parser refuse
/// the line on every platform.
#[test]
fn w13_an_env_file_that_does_not_read_refuses_the_write() {
    let scratch = tempfile::tempdir().expect("a scratch dir");
    let vars = scratch.path().join("vars.env");
    write_owner_only(
        &vars,
        "MCP_GATEWAY_EVENTS__STORE_DIR=C:\\Users\\x\\events\n",
    )
    .expect("vars");
    let file = scratch.path().join("gateway.yaml");
    let body = format!("{COMMENT}env_files:\n  - '{}'\n", quoted_path(&vars));
    write_owner_only(&file, &body).expect("file");
    let written = plan_config(&file, CommentLoss::Rewrite, |config| {
        new_port(config, "");
        Ok(SecretPlan::none())
    })
    .and_then(ConfigPlan::apply);
    let error = written.expect_err("a write decided on half the environment");
    assert!(
        error.contains("vars.env"),
        "the refusal names the env file: {error}"
    );
    assert_eq!(
        std::fs::read_to_string(&file).expect("the file"),
        body,
        "the refused write changed the file"
    );
}

/// W13's guard: a read that writes nothing (doctor's literal load) still loads
/// such a config, as before, with the file's own values; only writes refuse it.
#[test]
fn w13_a_read_still_loads_past_an_env_file_that_does_not_read() {
    let scratch = tempfile::tempdir().expect("a scratch dir");
    let vars = scratch.path().join("vars.env");
    write_owner_only(&vars, "MCP_GATEWAY_SERVER__PORT=C:\\Users\\x\n").expect("vars");
    let file = scratch.path().join("gateway.yaml");
    write_owner_only(
        &file,
        format!(
            "env_files:\n  - '{}'\nserver:\n  port: 18420\n",
            quoted_path(&vars)
        ),
    )
    .expect("file");
    let read = Config::load_literal(Some(&file)).expect("a read loads as before");
    assert_eq!(
        read.server.port, 18_420,
        "the file's value, not the env file's"
    );
}

/// W13's splice proof: the text a comment-keeping write proves its edit
/// against decides the switches from the env files it names, so one that does
/// not read refuses the proof as it refuses the write.
#[test]
fn w13_the_splice_proof_refuses_an_env_file_that_does_not_read() {
    let scratch = tempfile::tempdir().expect("a scratch dir");
    let vars = scratch.path().join("vars.env");
    write_owner_only(
        &vars,
        "MCP_GATEWAY_EVENTS__STORE_DIR=C:\\Users\\x\\events\n",
    )
    .expect("vars");
    let text = format!("env_files:\n  - '{}'\n", quoted_path(&vars));
    let error = Config::from_file_text(&text)
        .expect_err("a proof decided on half the environment")
        .to_string();
    assert!(
        error.contains("vars.env"),
        "the refusal names the env file: {error}"
    );
}

#[test]
fn w12_a_first_write_of_a_missing_file_switches_nothing_on() {
    let scratch = tempfile::tempdir().expect("a scratch dir");
    let file = scratch.path().join("gateway.yaml");
    plan_config(&file, CommentLoss::Rewrite, |config| {
        new_port(config, "");
        Ok(SecretPlan::none())
    })
    .and_then(ConfigPlan::apply)
    .expect("the first write");
    let config = Config::load(Some(&file)).expect("reloads");
    let on: Vec<_> = running(&config).into_iter().filter(|(_, is)| *is).collect();
    assert!(on.is_empty(), "switched on by a first write: {on:?}");
}

#[test]
fn w5_the_splice_proof_holds_on_a_presence_on_file() {
    let scratch = tempfile::tempdir().expect("a scratch dir");
    let dir = quoted_path(scratch.path());
    let file = scratch.path().join("gateway.yaml");
    let body = format!(
        "{COMMENT}events:\n  store_dir: '{dir}/events'\nbackends:\n  a:\n    http_url: \"http://127.0.0.1:9/mcp\"\n"
    );
    write_owner_only(&file, &body).expect("file");
    plan_config(&file, CommentLoss::Refuse, |config| {
        config.backends.get_mut("a").expect("backend a").enabled = false;
        Ok(SecretPlan::none())
    })
    .and_then(ConfigPlan::apply)
    .expect("a backend edit is written in place");
    let text = std::fs::read_to_string(&file).expect("the written file");
    assert!(
        text.contains("only an in-place edit"),
        "not spliced:\n{text}"
    );
    let config = Config::load(Some(&file)).expect("reloads");
    assert!(config.events.is_enabled(), "{text}");
}
