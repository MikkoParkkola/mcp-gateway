// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! surface-4.0 AUTO: a feature whose `enabled` is not spelled runs when its own
//! configuration is present, and an explicit `enabled` always wins. The
//! conditions live in [`PRESENCE_SWITCHES`] and nowhere else; the loader, the
//! writer and doctor all read them from here.

use super::Config;

/// Sets one feature's presence bit on a typed config.
type SetPresence = fn(&mut Config, bool);

/// Each switch, the keys whose presence turns it on (any one is enough), and
/// the setter of the feature's presence bit. Cost governance's row exists only
/// in builds that have the feature.
pub(crate) const PRESENCE_SWITCHES: &[(&str, &[&str], SetPresence)] = &[
    (
        "control_plane.export.enabled",
        &["control_plane.export.sink_path"],
        |config, present| config.control_plane.export.present = present,
    ),
    #[cfg(feature = "cost-governance")]
    (
        "cost_governance.enabled",
        &["cost_governance.budgets", "cost_governance.tool_costs"],
        |config, present| config.cost_governance.present = present,
    ),
    (
        "events.enabled",
        &["events.sources", "events.store_dir"],
        |config, present| config.events.present = present,
    ),
    ("playbooks.enabled", &["playbooks"], |config, present| {
        config.playbooks.present = present
    }),
];

/// Whether `tree` holds any of `keys`.
pub(crate) fn any_present(tree: &figment::Figment, keys: &[&str]) -> bool {
    keys.iter().any(|key| tree.find_value(key).is_ok())
}

/// Sets every feature's presence bit on `config` from `tree`, the tree it was
/// extracted from: the merged file-and-environment tree on a resolving load,
/// the file alone on a literal one.
pub(crate) fn set_presence(config: &mut Config, tree: &figment::Figment) {
    for (_, keys, set) in PRESENCE_SWITCHES {
        set(config, any_present(tree, keys));
    }
}
