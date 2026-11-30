// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! surface-4.0 AUTO: a feature whose `enabled` is not spelled runs when its own
//! configuration is present, and an explicit `enabled` always wins. The
//! conditions live in [`PRESENCE_SWITCHES`] and nowhere else, and [`decide`]
//! applies them on every load, so every serialiser of a loaded config writes
//! each switch as the load decided it.

use super::Config;

/// One presence-switched feature.
pub(crate) struct Switch {
    /// The explicit switch's dotted key.
    pub(crate) key: &'static str,
    /// The keys whose presence turns the feature on; any one is enough.
    pub(crate) presence: &'static [&'static str],
    /// The feature's switch on a typed config.
    slot: fn(&mut Config) -> &mut Option<bool>,
    /// The feature's section at its default, serialised: a rewrite compares a
    /// presence key against it. The section alone, so no other section (auth
    /// least of all) is serialised for the comparison.
    pub(crate) default: fn() -> Option<crate::yaml::Value>,
}

fn default_of<T: Default + serde::Serialize>() -> Option<crate::yaml::Value> {
    crate::yaml::to_value(T::default()).ok()
}

fn export(config: &mut Config) -> &mut Option<bool> {
    &mut config.control_plane.export.enabled
}

#[cfg(feature = "cost-governance")]
fn cost_governance(config: &mut Config) -> &mut Option<bool> {
    &mut config.cost_governance.enabled
}

fn events(config: &mut Config) -> &mut Option<bool> {
    &mut config.events.enabled
}

fn playbooks(config: &mut Config) -> &mut Option<bool> {
    &mut config.playbooks.enabled
}

/// Every presence-switched feature. Cost governance's row exists only in
/// builds that have the feature.
pub(crate) const PRESENCE_SWITCHES: &[Switch] = &[
    Switch {
        key: "control_plane.export.enabled",
        presence: &["control_plane.export.sink_path"],
        slot: export,
        default: default_of::<crate::control_plane::ExportConfig>,
    },
    #[cfg(feature = "cost-governance")]
    Switch {
        key: "cost_governance.enabled",
        presence: &["cost_governance.budgets", "cost_governance.tool_costs"],
        slot: cost_governance,
        default: default_of::<crate::cost_accounting::config::CostGovernanceConfig>,
    },
    Switch {
        key: "events.enabled",
        presence: &["events.sources", "events.store_dir"],
        slot: events,
        default: default_of::<super::EventsConfig>,
    },
    Switch {
        key: "playbooks.enabled",
        presence: &["playbooks"],
        slot: playbooks,
        default: default_of::<super::PlaybooksConfig>,
    },
];

/// Whether `tree` holds any of `keys`.
pub(crate) fn any_present(tree: &figment::Figment, keys: &[&str]) -> bool {
    keys.iter().any(|key| tree.find_value(key).is_ok())
}

/// The switch a section has before a load decides it: off. One function for
/// the four Default impls and their serde field default, so the two cannot
/// drift apart.
#[allow(clippy::unnecessary_wraps)] // serde's `default = "..."` takes the field's own type
pub(crate) fn switched_off() -> Option<bool> {
    Some(false)
}

/// Reads a switch: an explicit `null` is the default `Some(false)`, so
/// deserialising never yields `None`. Only [`decide`] sets `None` (on).
pub(crate) fn null_is_off<'de, D>(deserializer: D) -> Result<Option<bool>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let read: Option<bool> = serde::Deserialize::deserialize(deserializer)?;
    Ok(read.or_else(switched_off))
}

/// Decides every feature's switch on `config`, extracted from `spelling`.
/// When `spelling` gives the switch's own key a value (not null), the bool
/// serde read from it stays. Otherwise the switch is `None` (on) when
/// `presence`, the file merged with the environment overlay, holds any of the
/// feature's presence keys, and `Some(false)` when it holds none. A literal
/// load passes the file alone as `spelling`, so it never takes a switch from
/// the environment, while the environment's presence keeps it from writing a
/// switch that would turn an environment-configured feature off.
pub(crate) fn decide(
    config: &mut Config,
    spelling: &figment::Figment,
    presence: &figment::Figment,
) {
    for switch in PRESENCE_SWITCHES {
        let spelled = spelling
            .find_value(switch.key)
            .is_ok_and(|value| !matches!(value, figment::value::Value::Empty(..)));
        if !spelled {
            *(switch.slot)(config) = if any_present(presence, switch.presence) {
                None
            } else {
                switched_off()
            };
        }
    }
}

/// The config a write starts from when there is no file: Default, with each
/// switch decided with no file, so the environment alone gives presence. An
/// env-file list the environment names that does not read is the load's own
/// error, so the write is refused rather than started on half a tree.
pub(crate) fn unwritten() -> crate::Result<Config> {
    let mut config = Config::default();
    let presence = Config::merged_tree(None)?;
    decide(&mut config, &figment::Figment::new(), &presence);
    Ok(config)
}
