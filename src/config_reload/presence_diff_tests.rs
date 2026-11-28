// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! W11: an edit that only adds a feature's presence key, at its default
//! value, leaves every serialised field equal but turns the feature on; the
//! reload's restart classifier must still name it, as it names any switch.

use crate::config::Config;
use crate::gateway::test_helpers::write_owner_only;

/// Loads `yaml` through the real loader (presence included).
fn loaded(yaml: &str) -> Config {
    let scratch = tempfile::tempdir().expect("a scratch dir");
    let file = scratch.path().join("gateway.yaml");
    write_owner_only(&file, yaml).expect("the config file");
    Config::load(Some(&file)).unwrap_or_else(|e| panic!("loads: {e}\n{yaml}"))
}

#[test]
fn w11_a_presence_only_edit_is_a_restart_change() {
    let base = "server:\n  port: 18420\n";
    let edits = [
        ("playbooks", "playbooks: {}\n"),
        (
            "events",
            "events:\n  store_dir: \"~/.mcp-gateway/events\"\n",
        ),
        #[cfg(feature = "cost-governance")]
        ("cost_governance", "cost_governance:\n  budgets: {}\n"),
        (
            "control_plane",
            "control_plane:\n  export:\n    sink_path: \"~/.mcp-gateway/export/siem.ndjson\"\n",
        ),
    ];
    let running = loaded(base);
    for (section, added) in edits {
        let wanted = loaded(&format!("{base}{added}"));
        let pending = super::diff::pending_restart_fields(&running, &wanted);
        assert!(
            pending.contains(&section),
            "adding {added:?} is not reported for a restart: {pending:?}"
        );
    }
}
