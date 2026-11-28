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
    /// The feature's presence bit and its explicit switch, on a typed config.
    slots: fn(&mut Config) -> (&mut bool, &mut Option<bool>),
}

fn export(config: &mut Config) -> (&mut bool, &mut Option<bool>) {
    let export = &mut config.control_plane.export;
    (&mut export.present, &mut export.enabled)
}

#[cfg(feature = "cost-governance")]
fn cost_governance(config: &mut Config) -> (&mut bool, &mut Option<bool>) {
    let governance = &mut config.cost_governance;
    (&mut governance.present, &mut governance.enabled)
}

fn events(config: &mut Config) -> (&mut bool, &mut Option<bool>) {
    let events = &mut config.events;
    (&mut events.present, &mut events.enabled)
}

fn playbooks(config: &mut Config) -> (&mut bool, &mut Option<bool>) {
    let playbooks = &mut config.playbooks;
    (&mut playbooks.present, &mut playbooks.enabled)
}

/// Every presence-switched feature. Cost governance's row exists only in
/// builds that have the feature.
pub(crate) const PRESENCE_SWITCHES: &[Switch] = &[
    Switch {
        key: "control_plane.export.enabled",
        presence: &["control_plane.export.sink_path"],
        slots: export,
    },
    #[cfg(feature = "cost-governance")]
    Switch {
        key: "cost_governance.enabled",
        presence: &["cost_governance.budgets", "cost_governance.tool_costs"],
        slots: cost_governance,
    },
    Switch {
        key: "events.enabled",
        presence: &["events.sources", "events.store_dir"],
        slots: events,
    },
    Switch {
        key: "playbooks.enabled",
        presence: &["playbooks"],
        slots: playbooks,
    },
];

/// Whether `tree` holds any of `keys`.
pub(crate) fn any_present(tree: &figment::Figment, keys: &[&str]) -> bool {
    keys.iter().any(|key| tree.find_value(key).is_ok())
}

/// Sets every feature's presence bit on `config` from `tree`, the tree it was
/// extracted from: the merged file-and-environment tree on a resolving load,
/// the file alone on a literal one.
pub(crate) fn set_presence(config: &mut Config, tree: &figment::Figment) {
    for switch in PRESENCE_SWITCHES {
        *(switch.slots)(config).0 = any_present(tree, switch.presence);
    }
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
        let (_, enabled) = (switch.slots)(&mut pinned);
        if enabled.is_none() && !any_present(&tree, switch.presence) {
            *enabled = Some(false);
        }
    }
    pinned
}
