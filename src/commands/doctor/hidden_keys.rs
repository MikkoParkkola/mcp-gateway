// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! Hidden config keys: INTERNAL and AUTO rows of `docs/design/surface-4.0.md`.
//!
//! A hidden key is still read and validated, so a value an operator set keeps
//! applying; it is only left out of the reference, `init` and the examples.
//! `doctor` names every hidden key a config file sets, so it stays findable.
//! `scripts/release/check_surface_inventory.py` fails when this table and the
//! inventory disagree.

use std::path::Path;

use figment::value::{Dict, Value};

use super::super::regular_file::read_regular_text;
use super::CheckResult;

/// Hidden config keys in inventory form: `<name>` matches any map key and a
/// `[]` suffix steps into every list item.
pub(super) const HIDDEN_CONFIG_KEYS: &[&str] = &[
    "accounts.adapters[].clock_skew_seconds",
    "accounts.adapters[].max_lifetime_seconds",
    "accounts.limits",
    "accounts.limits.authority_bytes",
    "accounts.limits.journeys_created_per_minute",
    "accounts.limits.journeys_per_user",
    "accounts.limits.journeys_total",
    "accounts.limits.starts_per_minute_per_user",
    "accounts.limits.store_entries",
    "accounts.schema_version",
    "auth.api_keys[].approved_by",
    "auth.api_keys[].approved_by.digest_tag",
    "auth.api_keys[].approved_by.quota_principal",
    "auth.api_keys[].cli_host",
    "auth.client_circuit_breaker.failure_threshold",
    "auth.client_circuit_breaker.reset_timeout",
    "auth.client_circuit_breaker.success_threshold",
    "auth.dashboard_session",
    "auth.dashboard_session.absolute_timeout_secs",
    "auth.dashboard_session.idle_timeout_secs",
    "backends.<name>.a2a_agent_card_path",
    "backends.<name>.http_url",
    "backends.<name>.max_frame_bytes",
    "backends.<name>.oauth.enabled",
    "backends.<name>.oauth.token_refresh_buffer_secs",
    "backends.<name>.protocol_version",
    "backends.<name>.streamable_http",
    "backends.<name>.ws_url",
    "cache",
    "cache.default_ttl",
    "cache.max_entries",
    "capabilities.files.downloads_quota_bytes",
    "capabilities.name",
    "control_plane.export.enabled",
    "control_plane.export.max_batch",
    "control_plane.export.poll_interval_secs",
    "cost_governance.enabled",
    "events.dead_letter_max_bytes",
    "events.dead_letter_max_records",
    "events.default_ttl",
    "events.enabled",
    "events.max_in_flight",
    "events.max_outbox",
    "events.max_outbox_per_subscription",
    "events.max_subscriptions",
    "events.max_subscriptions_per_principal",
    "events.max_ttl",
    "events.max_verified_tail",
    "events.max_verified_tail_per_principal",
    "events.min_ttl",
    "events.queue_depth",
    "events.rate_limit_per_subscription",
    "events.rate_limit_per_subscription.burst",
    "events.rate_limit_per_subscription.per_minute",
    "events.retry_base",
    "events.retry_max_attempts",
    "events.retry_window",
    "events.schedule",
    "events.schedule.max_timers",
    "events.schedule.max_timers_per_principal",
    "events.secret_rotation_grace",
    "events.seen_max_per_route",
    "events.suspend_min_attempts",
    "events.suspend_window",
    "events.verification_per_host_per_minute",
    "events.verified_tail_ttl",
    "events.watch",
    "events.watch.max_pollers",
    "events.watch.max_pollers_per_principal",
    "failsafe.circuit_breaker.failure_threshold",
    "failsafe.circuit_breaker.reset_timeout",
    "failsafe.circuit_breaker.success_threshold",
    "failsafe.health_check.interval",
    "failsafe.health_check.timeout",
    "failsafe.rate_limit.burst_size",
    "failsafe.rate_limit.requests_per_second",
    "failsafe.retry.initial_backoff",
    "failsafe.retry.max_attempts",
    "failsafe.retry.max_backoff",
    "failsafe.retry.multiplier",
    "key_server.cleanup_interval_secs",
    "key_server.max_oidc_token_age_secs",
    "key_server.max_tokens_per_identity",
    "key_server.oidc[].auto_discover",
    "key_server.token_ttl_secs",
    "meta_mcp.cache_ttl",
    "meta_mcp.projection_mode",
    "meta_mcp.prompts_resources_fetch_timeout",
    "playbooks.enabled",
    "security.firewall.anomaly_min_observations",
    "security.firewall.anomaly_threshold",
    "security.firewall.collusion.common_principals",
    "security.firewall.collusion.min_matches",
    "security.firewall.collusion.window_secs",
    "security.firewall.memory_poisoning.max_entry_size_bytes",
    "security.message_signing.replay_window",
    "security.tool_policy.log_denied",
    "server.max_body_size",
    "server.shutdown_timeout",
    "streaming.buffer_size",
    "streaming.keep_alive_interval",
    "streaming.session_reaper_interval",
    "streaming.session_ttl",
    "tasks.default_ttl_ms",
    "tasks.expiry_interval",
    "tasks.logical_budget_bytes",
    "tasks.max_per_principal",
    "tasks.max_record_bytes",
    "tasks.max_records",
    "tasks.max_workers",
    "tasks.poll_interval_ms",
    "webhooks.rate_limit",
];

/// Hidden keys that `config` sets, in table order. A key is left out when a
/// longer key under it is also set, so a section and its field are not both
/// named, and a section holding only retired keys is not set: the loader
/// ignores those and warns about each itself.
pub(super) fn set_hidden_keys(config: &Dict) -> Vec<&'static str> {
    let set: Vec<&'static str> = HIDDEN_CONFIG_KEYS
        .iter()
        .copied()
        .filter(|key| {
            let path: Vec<&str> = key.split('.').collect();
            is_set(config, &path) && !holds_only_retired(config, &path)
        })
        .collect();
    set.iter()
        .copied()
        .filter(|key| {
            !set.iter().any(|other| {
                other
                    .strip_prefix(key)
                    .is_some_and(|tail| tail.starts_with('.'))
            })
        })
        .collect()
}

/// Hidden environment variables: the inventory's INTERNAL and AUTO env rows,
/// sorted. Some are read only by test builds or repository scripts, so doctor
/// names them as set, never as applied. The test hooks a debug build reads are
/// under that build's cfg here too: a release binary holds none of their names.
pub(super) const HIDDEN_ENV_VARS: &[&str] = &[
    "MCP_GATEWAY_AUTH__ENABLED",
    "MCP_GATEWAY_CAPABILITIES",
    "MCP_GATEWAY_DOCTOR_NO_REGISTRY_CHECK",
    "MCP_GATEWAY_HOST",
    "MCP_GATEWAY_KIND_CLUSTER",
    "MCP_GATEWAY_KIND_KEEP",
    "MCP_GATEWAY_KIND_NAMESPACE",
    "MCP_GATEWAY_MUTANT",
    "MCP_GATEWAY_MUTANT_CHILD",
    "MCP_GATEWAY_PROTOCOL_REVISION_WINDOW",
    "MCP_GATEWAY_ROLLOUT_TIMEOUT",
    "MCP_GATEWAY_RUNTIME_DOCKER_IMAGE",
    "MCP_GATEWAY_RUNTIME_DOCKER_RESTART_IMAGE",
    "MCP_GATEWAY_RUNTIME_DOCKER_SMOKE",
    "MCP_GATEWAY_SECRETS__STORE",
    "MCP_GATEWAY_SERVER__PUBLIC_URL",
    #[cfg(debug_assertions)]
    "MCP_GATEWAY_TEST_CLOCK",
    #[cfg(debug_assertions)]
    "MCP_GATEWAY_TEST_ERA_PROBE_CAP_MS",
    #[cfg(debug_assertions)]
    "MCP_GATEWAY_TEST_HOLD_CAPABILITY_SCAN",
    #[cfg(debug_assertions)]
    "MCP_GATEWAY_TEST_HOME_DIR",
    #[cfg(debug_assertions)]
    "MCP_GATEWAY_TEST_PAUSE_AT_PUBLISHED",
    #[cfg(debug_assertions)]
    "MCP_GATEWAY_TEST_SANDBOX_FAULT",
    #[cfg(debug_assertions)]
    "MCP_GATEWAY_TEST_TRUST_CA",
];

/// The prefix every gateway variable carries.
const PREFIX: &str = "MCP_GATEWAY_";

/// The names of the gateway variables this process has, for [`check_hidden`].
/// Every value is dropped here and never leaves this function.
pub(super) fn gateway_variable_names() -> Vec<String> {
    std::env::vars_os()
        .filter_map(|(name, _)| name.into_string().ok())
        .filter(|name| name.starts_with(PREFIX))
        .collect()
}

/// Whether `var` is the environment form of the hidden config key `key`: its
/// dots become double underscores and its letters upper case, and a `<name>`
/// segment matches one non-empty segment of the variable.
fn is_overlay_of(var: &str, key: &str) -> bool {
    let Some(rest) = var.strip_prefix(PREFIX) else {
        return false;
    };
    let got: Vec<&str> = rest.split("__").collect();
    let want: Vec<&str> = key.split('.').collect();
    got.len() == want.len()
        && got.iter().zip(&want).all(|(g, w)| {
            if *w == "<name>" {
                !g.is_empty()
            } else {
                !w.ends_with("[]") && g.eq_ignore_ascii_case(w) && *g == g.to_ascii_uppercase()
            }
        })
}

/// The hidden variables among `names`: the table's, in table order, then the
/// environment forms of hidden config keys, sorted, each name once. Names
/// only: no value ever reaches this function.
pub(super) fn set_hidden_env<'a>(names: impl IntoIterator<Item = &'a str>) -> Vec<String> {
    let names: std::collections::BTreeSet<&str> = names.into_iter().collect();
    let mut out: Vec<String> = HIDDEN_ENV_VARS
        .iter()
        .filter(|var| names.contains(*var))
        .map(|var| (*var).to_owned())
        .collect();
    for name in &names {
        let overlay = HIDDEN_CONFIG_KEYS
            .iter()
            .any(|key| is_overlay_of(name, key));
        if overlay && !out.iter().any(|known| known == name) {
            out.push((*name).to_owned());
        }
    }
    out
}

/// One presence-switched feature, as doctor reads it from the file alone: its
/// section, the keys that configure it, and each key read alone through the
/// section's type (so a short form of a default, such as `budgets: {}`, reads as the
/// default) beside the default's own serialised form.
struct Switched {
    section: &'static [&'static str],
    keys: &'static [&'static str],
    typed: fn(&serde_json::Value) -> Option<serde_json::Value>,
    default: fn() -> serde_json::Value,
}

fn typed<T: serde::de::DeserializeOwned + serde::Serialize>(
    raw: &serde_json::Value,
) -> Option<serde_json::Value> {
    serde_json::from_value::<T>(raw.clone())
        .ok()
        .and_then(|t| serde_json::to_value(t).ok())
}

fn default_of<T: Default + serde::Serialize>() -> serde_json::Value {
    serde_json::to_value(T::default()).unwrap_or_default()
}

const SWITCHED: &[Switched] = &[
    Switched {
        section: &["control_plane", "export"],
        keys: &["sink_path"],
        typed: typed::<crate::control_plane::ExportConfig>,
        default: default_of::<crate::control_plane::ExportConfig>,
    },
    #[cfg(feature = "cost-governance")]
    Switched {
        section: &["cost_governance"],
        keys: &["budgets", "tool_costs"],
        typed: typed::<crate::cost_accounting::config::CostGovernanceConfig>,
        default: default_of::<crate::cost_accounting::config::CostGovernanceConfig>,
    },
    Switched {
        section: &["events"],
        keys: &["store_dir", "sources"],
        typed: typed::<crate::config::EventsConfig>,
        default: default_of::<crate::config::EventsConfig>,
    },
    Switched {
        section: &["playbooks"],
        keys: &["directories"],
        typed: typed::<crate::config::PlaybooksConfig>,
        default: default_of::<crate::config::PlaybooksConfig>,
    },
];

/// One sentence per feature the file configures but switches off with an
/// explicit `enabled: false`, naming the configured keys. A key at its
/// default value is not counted, since a full rewrite writes exactly that.
fn switched_off(tree: &serde_json::Value) -> Vec<String> {
    let mut lines = Vec::new();
    for feature in SWITCHED {
        let Some(raw) = feature
            .section
            .iter()
            .try_fold(tree, |node, key| node.get(*key))
        else {
            continue;
        };
        if raw.get("enabled") != Some(&serde_json::Value::Bool(false)) {
            continue;
        }
        let default = (feature.default)();
        let configured: Vec<&str> = feature
            .keys
            .iter()
            .copied()
            .filter(|key| raw.get(*key).is_some())
            .filter(|key| {
                // Read through the type with this key alone, so a sibling
                // field that does not read cannot spoil the comparison.
                let mut alone = serde_json::Map::new();
                alone.insert((*key).to_owned(), raw[*key].clone());
                (feature.typed)(&serde_json::Value::Object(alone))
                    .is_none_or(|read| read.get(*key) != default.get(*key))
            })
            .collect();
        if !configured.is_empty() {
            lines.push(format!(
                "{}: configured ({}) but switched off by enabled: false in the file.",
                feature.section.join("."),
                configured.join(", ")
            ));
        }
    }
    lines
}

/// Whether the section at the plain `path` (no `<name>` or `[]` segment)
/// holds keys and every one is retired, so it applies no hidden setting.
fn holds_only_retired(config: &Dict, path: &[&str]) -> bool {
    if path
        .iter()
        .any(|seg| *seg == "<name>" || seg.ends_with("[]"))
    {
        return false;
    }
    let mut map = config;
    for (at, seg) in path.iter().enumerate() {
        let Some(Value::Dict(_, inner)) = map.get(*seg) else {
            return false;
        };
        if at + 1 < path.len() {
            map = inner;
            continue;
        }
        return !inner.is_empty()
            && inner.keys().all(|key| {
                let full: Vec<&str> = path.iter().copied().chain([key.as_str()]).collect();
                crate::config::is_retired_key(&full)
            });
    }
    false
}

/// Whether `map` holds something at `path`. `<name>` matches any map key; a
/// segment ending in `[]` names a list whose every item is searched.
fn is_set(map: &Dict, path: &[&str]) -> bool {
    let Some((head, rest)) = path.split_first() else {
        return true;
    };
    let below = |child: &Value| {
        rest.is_empty() || matches!(child, Value::Dict(_, inner) if is_set(inner, rest))
    };
    if *head == "<name>" {
        return map.values().any(below);
    }
    if let Some(list_key) = head.strip_suffix("[]") {
        return match map.get(list_key) {
            Some(Value::Array(_, items)) => items.iter().any(below),
            _ => false,
        };
    }
    map.get(*head).is_some_and(below)
}

/// Read the config file for its key names, never its values.
///
/// `Config::load` has already read this path through the mode-checked reader;
/// this second read opens it the same way (see `read_regular_text`), so a
/// FIFO or device is refused without blocking. A regular file swapped in since
/// the first read can still be read; only its key names are reported. Every
/// error is dropped unformatted, because a parser message can quote a line.
fn read_key_names(path: &Path) -> Option<(crate::wiped_bytes::WipedText, Dict)> {
    let text = read_regular_text(path).ok()?;
    // The loader's own reader: two equal keys keep the last, as the gateway does.
    let dict = crate::yaml::from_str_loose(text.expose_str()).ok()?;
    Some((text, dict))
}

/// The `doctor` row listing the advanced keys the config file at `path` sets
/// and the hidden variables among `env_names`, by name only.
///
/// A passing row, not a warning: setting a hidden key or variable is not a
/// fault, so the row only names them (with a variable set it claims nothing
/// about which value applies).
/// `None` when nothing hidden is set (a file that cannot be read or parsed
/// adds nothing; the configuration check already reports it).
pub(super) fn check_hidden(path: Option<&Path>, env_names: &[String]) -> Option<CheckResult> {
    let env = set_hidden_env(env_names.iter().map(String::as_str));
    let file = path.and_then(|path| read_key_names(path).map(|read| (path, read)));
    let mut sentences = Vec::new();
    if let Some((path, (text, dict))) = &file {
        let set = set_hidden_keys(dict);
        if !set.is_empty() {
            let rewrite =
                super::super::backend_url_keys::rewrite_url_aliases(text.expose_str(), None);
            let named: Vec<String> = set
                .iter()
                .map(|key| {
                    if URL_ALIASES.contains(key)
                        && upgrade_rewrites(text.expose_str(), &rewrite, key)
                    {
                        format!("{key} (run mcp-gateway upgrade to rewrite it as url)")
                    } else {
                        (*key).to_string()
                    }
                })
                .collect();
            let shown = format!("{} sets {}.", path.display(), named.join(", "));
            // With a hidden variable set, a file value may be overridden, so the
            // file sentence then claims nothing about what applies.
            sentences.push(if env.is_empty() {
                format!("{shown} Each value is applied; these keys are not in the configuration reference.")
            } else {
                format!("{shown} The configuration reference leaves these keys out.")
            });
        }
        if let Ok(tree) = crate::yaml::from_str::<serde_json::Value>(text.expose_str()) {
            sentences.extend(switched_off(&tree));
        }
    }
    if !env.is_empty() {
        sentences.push(format!(
            "Hidden variables set in the environment: {}. The reference leaves them out, and a variable overrides the file wherever both give the same key.",
            env.join(", ")
        ));
    }
    if sentences.is_empty() {
        return None;
    }
    Some(CheckResult::pass("Advanced settings", sentences.join(" ")).with_category("config"))
}

/// The older spellings of a backend's `url`, which `mcp-gateway upgrade` rewrites.
const URL_ALIASES: &[&str] = &["backends.<name>.http_url", "backends.<name>.ws_url"];

/// Whether `mcp-gateway upgrade` would rewrite the alias `key` names on some
/// line. The note follows what `upgrade` does, so a backend it keeps or leaves
/// for a hand edit gets none. Nothing from the file is shown.
fn upgrade_rewrites(
    text: &str,
    rewrite: &super::super::backend_url_keys::UrlRewrite,
    key: &str,
) -> bool {
    let alias = key.rsplit('.').next().unwrap_or(key);
    let lines: Vec<&str> = text.lines().collect();
    rewrite.changed.iter().any(|&n| {
        lines.get(n - 1).is_some_and(|line| {
            line.trim_start()
                .trim_start_matches(['"', '\''])
                .starts_with(alias)
        })
    })
}

#[cfg(tp3)]
#[cfg(test)]
#[path = "hidden_keys_tests.rs"]
mod tests;
