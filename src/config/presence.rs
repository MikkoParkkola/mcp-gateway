// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! surface-4.0 AUTO: a feature whose `enabled` is not spelled runs when its own
//! configuration is present, and an explicit `enabled` always wins. The
//! conditions live in [`PRESENCE_SWITCHES`] and nowhere else; the loader, the
//! writer and doctor all read them from here.

use super::Config;

/// One presence-switched feature.
pub(crate) struct Switch {
    /// The explicit switch's dotted key.
    pub(crate) key: &'static str,
    /// The keys whose presence turns the feature on; any one is enough.
    pub(crate) presence: &'static [&'static str],
    /// The feature's switch on a typed config.
    slot: fn(&mut Config) -> &mut Option<bool>,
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
    },
    #[cfg(feature = "cost-governance")]
    Switch {
        key: "cost_governance.enabled",
        presence: &["cost_governance.budgets", "cost_governance.tool_costs"],
        slot: cost_governance,
    },
    Switch {
        key: "events.enabled",
        presence: &["events.sources", "events.store_dir"],
        slot: events,
    },
    Switch {
        key: "playbooks.enabled",
        presence: &["playbooks"],
        slot: playbooks,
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
/// serde read from it stays; otherwise the switch is `Some(false)`, as before
/// presence switched anything. `presence` is the file merged with the
/// environment overlay.
pub(crate) fn decide(
    config: &mut Config,
    spelling: &figment::Figment,
    presence: &figment::Figment,
) {
    let _ = presence;
    for switch in PRESENCE_SWITCHES {
        let spelled = spelling
            .find_value(switch.key)
            .is_ok_and(|value| !matches!(value, figment::value::Value::Empty(..)));
        if !spelled {
            *(switch.slot)(config) = switched_off();
        }
    }
}

/// The config a write starts from when there is no file: Default, with each
/// switch decided with no file, so the environment alone gives presence.
pub(crate) fn unwritten() -> Config {
    let mut config = Config::default();
    let presence = Config::merged_tree(None, &config.env_overlay());
    decide(&mut config, &figment::Figment::new(), &presence);
    config
}

/// `config` as a full rewrite over `text` writes it: each feature with no
/// explicit switch whose configuration the merged tree at write time (`text`
/// merged with `config`'s own environment overlay) does not hold is written
/// `enabled: false`, as every rewrite wrote before. A feature on by presence
/// keeps no switch, so the next load decides by presence again, and an
/// explicit switch is kept. Without this a rewrite would write each default
/// section's presence key unswitched and turn all four on.
pub(crate) fn pinned_for_rewrite(config: &Config, text: Option<&str>) -> Config {
    let tree = Config::merged_tree(text, &config.env_overlay());
    let mut pinned = config.clone();
    for switch in PRESENCE_SWITCHES {
        let enabled = (switch.slot)(&mut pinned);
        if enabled.is_none() && !any_present(&tree, switch.presence) {
            *enabled = Some(false);
        }
    }
    pinned
}
