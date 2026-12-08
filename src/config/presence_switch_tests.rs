// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! AUTO.5, AUTO.2: a feature whose `enabled` is not written follows its own configuration. Export runs when it has a
//! `sink_path`, cost governance when it has budgets or tool costs, events when it has sources or a store, playbooks
//! when the section is present; an absent section stays off, and an explicit `enabled` (true or false) always wins.
//! oauth already works this way (a backend's oauth block defaults `enabled` to true); its rows pin that.

use crate::gateway::test_helpers::write_owner_only;

use super::Config;

#[derive(Clone, Copy, Debug)]
enum Feature {
    Export,
    #[cfg(feature = "cost-governance")]
    CostGovernance,
    Events,
    Playbooks,
}

/// Every switch the table covers, for the rows that hold for all of them.
const ALL: &[Feature] = &[
    Feature::Export,
    #[cfg(feature = "cost-governance")]
    Feature::CostGovernance,
    Feature::Events,
    Feature::Playbooks,
];

impl Feature {
    fn is_on(self, config: &Config) -> bool {
        match self {
            Self::Export => config.control_plane.export.is_enabled(),
            #[cfg(feature = "cost-governance")]
            Self::CostGovernance => config.cost_governance.is_enabled(),
            Self::Events => config.events.is_enabled(),
            Self::Playbooks => config.playbooks.is_enabled(),
        }
    }

    /// The feature's section with its presence key and nothing else; `{dir}` is the row's scratch directory.
    fn configured(self) -> &'static str {
        match self {
            Self::Export => "control_plane:\n  export:\n    sink_path: '{dir}/export.jsonl'\n",
            #[cfg(feature = "cost-governance")]
            Self::CostGovernance => "cost_governance:\n  tool_costs:\n    t: 0.1\n",
            Self::Events => "events:\n  store_dir: '{dir}/events'\n",
            Self::Playbooks => "playbooks: {}\n",
        }
    }

    /// The section holding a setting that is not its presence key: the feature stays off.
    fn configured_without_its_key(self) -> Option<&'static str> {
        match self {
            Self::Export => Some("control_plane:\n  export:\n    max_batch: 5\n"),
            #[cfg(feature = "cost-governance")]
            Self::CostGovernance => Some("cost_governance:\n  default_cost: 0.1\n"),
            Self::Events => Some("events:\n  max_outbox: 10\n"),
            // The playbooks section itself is the presence key.
            Self::Playbooks => None,
        }
    }

    /// The section with an explicit `enabled` and no presence key.
    fn switch_alone(self, value: bool) -> String {
        match self {
            Self::Export => format!("control_plane:\n  export:\n    enabled: {value}\n"),
            #[cfg(feature = "cost-governance")]
            Self::CostGovernance => format!("cost_governance:\n  enabled: {value}\n"),
            Self::Events => format!("events:\n  enabled: {value}\n"),
            Self::Playbooks => format!("playbooks:\n  enabled: {value}\n"),
        }
    }

    /// The configured section plus an explicit `enabled: false`.
    fn configured_but_off(self) -> &'static str {
        match self {
            Self::Export => {
                "control_plane:\n  export:\n    enabled: false\n    sink_path: '{dir}/export.jsonl'\n"
            }
            #[cfg(feature = "cost-governance")]
            Self::CostGovernance => {
                "cost_governance:\n  enabled: false\n  tool_costs:\n    t: 0.1\n"
            }
            Self::Events => "events:\n  enabled: false\n  store_dir: '{dir}/events'\n",
            // The section is the presence key, so this is the explicit switch on its own.
            Self::Playbooks => "playbooks:\n  enabled: false\n",
        }
    }

    /// The feature's section path in a serialised config.
    fn section(self) -> &'static [&'static str] {
        match self {
            Self::Export => &["control_plane", "export"],
            #[cfg(feature = "cost-governance")]
            Self::CostGovernance => &["cost_governance"],
            Self::Events => &["events"],
            Self::Playbooks => &["playbooks"],
        }
    }

    /// The `enabled` a serialised `config` holds in this feature's section, if any.
    fn serialised_switch(self, config: &Config) -> Option<serde_json::Value> {
        let tree = serde_json::to_value(config).expect("JSON");
        self.section()
            .iter()
            .fold(&tree, |node, key| &node[*key])
            .get("enabled")
            .cloned()
    }
}

/// `path` as the text of a single-quoted YAML scalar: the rows quote their paths in single quotes, where a Windows
/// path's backslashes are literal, so only a quote in the path needs doubling.
pub(super) fn quoted_path(path: &std::path::Path) -> String {
    path.display().to_string().replace('\'', "''")
}

/// Loads `yaml` (with `{dir}` replaced by a scratch directory) through the real loader.
fn load(yaml: &str) -> Config {
    let scratch = tempfile::tempdir().expect("a scratch dir");
    let text = yaml.replace("{dir}", &quoted_path(scratch.path()));
    let file = scratch.path().join("gateway.yaml");
    write_owner_only(&file, &text).expect("the config file");
    Config::load(Some(&file)).unwrap_or_else(|e| panic!("does not load: {e}\n{text}"))
}

/// As [`load`], with `vars` (`NAME=value` lines) given to the loader through an env file the config names: the
/// loader merges `MCP_GATEWAY_*` from env files with the process environment, so the rows never set a variable in
/// this process.
fn load_with_vars(yaml: &str, vars: &str) -> Config {
    let scratch = tempfile::tempdir().expect("a scratch dir");
    let dir = scratch.path().display().to_string();
    let env_file = scratch.path().join("vars.env");
    write_owner_only(&env_file, vars.replace("{dir}", &dir)).expect("the env file");
    let text = format!(
        "env_files:\n  - '{}'\n{}",
        quoted_path(&env_file),
        yaml.replace("{dir}", &quoted_path(scratch.path()))
    );
    let file = scratch.path().join("gateway.yaml");
    write_owner_only(&file, &text).expect("the config file");
    Config::load(Some(&file)).unwrap_or_else(|e| panic!("does not load: {e}\n{text}\n{vars}"))
}

/// Presence is read from the merged tree, so a setting given through an `MCP_GATEWAY_...` variable counts like one
/// in the file, and an explicit switch given that way still wins.
#[test]
fn a_setting_from_the_environment_counts_like_one_in_the_file() {
    // Presence needs only the key, so a fixed value, as the spec's rows use: no
    // scratch path, which a quote or a Windows backslash could break.
    let store = load_with_vars("", "MCP_GATEWAY_EVENTS__STORE_DIR=/tmp/e\n");
    assert!(
        store.events.is_enabled(),
        "a store from the environment turns events on"
    );
    let cap_only = load_with_vars("", "MCP_GATEWAY_EVENTS__MAX_OUTBOX=10\n");
    assert!(
        !cap_only.events.is_enabled(),
        "an outbox cap alone is not events' configuration"
    );
    let off = load_with_vars(
        "events:\n  store_dir: '{dir}/events'\n",
        "MCP_GATEWAY_EVENTS__ENABLED=false\n",
    );
    assert!(
        !off.events.is_enabled(),
        "the explicit false from the environment wins"
    );
}

#[test]
fn feature_switches_follow_their_configuration() {
    let mut wrong = Vec::new();
    let mut check = |feature: Feature, case: &str, yaml: String, want: bool| {
        let got = feature.is_on(&load(&yaml));
        if got != want {
            wrong.push(format!(
                "{feature:?} {case}: enabled = {got}, want {want}\n{yaml}"
            ));
        }
    };
    for &feature in ALL {
        check(feature, "section absent", String::new(), false);
        check(feature, "configured", feature.configured().to_owned(), true);
        if let Some(yaml) = feature.configured_without_its_key() {
            check(
                feature,
                "configured without its key",
                yaml.to_owned(),
                false,
            );
        }
        check(
            feature,
            "configured, enabled: false",
            feature.configured_but_off().to_owned(),
            false,
        );
        check(
            feature,
            "enabled: true alone",
            feature.switch_alone(true),
            true,
        );
        check(
            feature,
            "enabled: false alone",
            feature.switch_alone(false),
            false,
        );
    }
    #[cfg(feature = "cost-governance")]
    check(
        Feature::CostGovernance,
        "budgets",
        String::from("cost_governance:\n  budgets:\n    daily: 5.0\n"),
        true,
    );
    check(
        Feature::Events,
        "sources",
        String::from("events:\n  sources:\n    schedule: true\n"),
        true,
    );
    assert!(
        wrong.is_empty(),
        "{} row(s) wrong:\n{}",
        wrong.len(),
        wrong.join("\n")
    );
}

/// W6: the presence bit lives only in memory. For each feature, a config that
/// runs it by presence serialises (JSON, and the YAML the writer uses) with
/// neither a `present` nor an `enabled` key in its section.
#[test]
fn w6_the_presence_bit_never_reaches_a_serialised_config() {
    for &feature in ALL {
        let config = load(feature.configured());
        assert!(
            feature.is_on(&config),
            "{feature:?}: the premise, on by presence"
        );
        let section = feature.section();
        let json = serde_json::to_value(&config).expect("JSON");
        let yaml =
            serde_json::to_value(crate::yaml::to_value(&config).expect("YAML")).expect("as JSON");
        for (form, tree) in [("json", &json), ("yaml", &yaml)] {
            let map = section
                .iter()
                .fold(tree, |node, key| &node[*key])
                .as_object()
                .unwrap_or_else(|| panic!("{form}: no {section:?} map"));
            for key in ["present", "enabled"] {
                assert!(
                    !map.contains_key(key),
                    "{form} holds {section:?}.{key}: {map:?}"
                );
            }
        }
    }
}

/// W7: `present` cannot be set from a file: the strict-keys check refuses it
/// under each of the four sections like any key the section does not have.
#[test]
fn w7_a_present_key_in_the_file_is_refused() {
    let sections = [
        "control_plane:\n  export:\n    present: true\n",
        #[cfg(feature = "cost-governance")]
        "cost_governance:\n  present: true\n",
        "events:\n  present: true\n",
        "playbooks:\n  present: true\n",
    ];
    for yaml in sections {
        let scratch = tempfile::tempdir().expect("a scratch dir");
        let file = scratch.path().join("gateway.yaml");
        write_owner_only(&file, yaml).expect("the config file");
        let refused = Config::load(Some(&file));
        assert!(refused.is_err(), "loaded a file spelling present:\n{yaml}");
    }
}

/// oauth: a backend's oauth block turns it on unless it says `enabled: false`; no block, no oauth.
#[test]
fn a_backend_oauth_block_follows_the_same_rule() {
    let cases = [
        ("oauth: {}", Some(true)),
        ("oauth:\n      enabled: false", Some(false)),
        ("", None),
    ];
    for (block, want) in cases {
        let yaml = format!(
            "backends:\n  remote:\n    http_url: \"https://mcp.example.invalid/mcp\"\n    {block}\n"
        );
        let config = load(&yaml);
        let got = config.backends["remote"].oauth.as_ref().map(|o| o.enabled);
        assert_eq!(got, want, "{block:?}");
    }
}

/// Library callers (b), upgrade note 9642: a `Config` built in code, or
/// deserialised with serde rather than loaded, reads an omitted (or `null`)
/// switch as off and writes `enabled: false`; an explicit `enabled: true`
/// stays on.
#[test]
fn a_config_not_loaded_reads_an_omitted_switch_as_off() {
    let built = Config::default();
    for &feature in ALL {
        assert!(!feature.is_on(&built), "{feature:?}: on when built in code");
        assert_eq!(
            feature.serialised_switch(&built),
            Some(serde_json::json!(false)),
            "{feature:?}: built in code"
        );
        let with = |switch: &str| {
            feature
                .configured_but_off()
                .replace("{dir}", "/tmp")
                .replace("enabled: false", switch)
        };
        let cases = [
            (
                "omitted",
                feature.configured().replace("{dir}", "/tmp"),
                false,
            ),
            ("null", with("enabled: null"), false),
            ("true", with("enabled: true"), true),
        ];
        for (case, yaml, on) in cases {
            let config: Config = crate::yaml::from_str(&yaml)
                .unwrap_or_else(|e| panic!("{feature:?} {case}: {e}\n{yaml}"));
            assert_eq!(feature.is_on(&config), on, "{feature:?} {case}:\n{yaml}");
            assert_eq!(
                feature.serialised_switch(&config),
                Some(serde_json::json!(on)),
                "{feature:?} {case}:\n{yaml}"
            );
        }
    }
}

/// Library callers (c), upgrade note 9642: a `Config` kept in memory while the
/// environment changes, then serialised, records the switches of its own load.
#[test]
fn an_in_memory_config_records_the_switches_of_its_own_load() {
    let scratch = tempfile::tempdir().expect("a scratch dir");
    let vars = scratch.path().join("vars.env");
    let file = scratch.path().join("gateway.yaml");
    write_owner_only(&file, format!("env_files:\n  - '{}'\n", quoted_path(&vars)))
        .expect("the config file");
    let load = || Config::load(Some(&file)).unwrap_or_else(|e| panic!("does not load: {e}"));
    let store = "MCP_GATEWAY_EVENTS__STORE_DIR=/tmp/e\n";

    write_owner_only(&vars, store).expect("the env file");
    let on = load();
    write_owner_only(&vars, "").expect("the variable is gone");
    assert!(
        !load().events.is_enabled(),
        "premise: off without the variable"
    );
    assert!(
        on.events.is_enabled(),
        "the kept config followed the environment"
    );
    assert_eq!(
        Feature::Events.serialised_switch(&on),
        None,
        "a load that ran events by presence writes no switch"
    );

    let off = load();
    write_owner_only(&vars, store).expect("the variable is back");
    assert!(load().events.is_enabled(), "premise: on with the variable");
    assert!(
        !off.events.is_enabled(),
        "the kept config followed the environment"
    );
    assert_eq!(
        Feature::Events.serialised_switch(&off),
        Some(serde_json::json!(false)),
        "a load that left events off writes enabled: false"
    );
}
