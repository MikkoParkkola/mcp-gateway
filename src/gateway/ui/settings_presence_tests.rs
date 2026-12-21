// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! A feature turned on by its configuration (events with a store, no `enabled`) is never written back as an explicit
//! switch: a settings save of an unrelated field leaves the file as it was, apart from that field.

use super::test_support::*;
use axum::http::StatusCode;
use serde_json::json;

const EVENTS_BY_PRESENCE: &str = "secrets:\n  store: files\nauth:\n  enabled: false\nenvironment: \"dev\"\nevents:\n  store_dir: \"/tmp/mcp-gw-presence-events\"\n";

/// The same file with cost governance turned on by its budgets instead: the switch the settings rule names
/// (`cost_governance.enabled`).
#[cfg(feature = "cost-governance")]
fn cost_by_presence() -> String {
    let (events, _) = EVENTS_BY_PRESENCE
        .split_once("events:")
        .expect("the events section");
    format!("{events}cost_governance:\n  budgets:\n    daily: 5.0\n")
}

#[tokio::test]
async fn a_derived_switch_is_never_written_back() {
    for file in [
        EVENTS_BY_PRESENCE.to_owned(),
        #[cfg(feature = "cost-governance")]
        cost_by_presence(),
    ] {
        let route = Route::new(&file).await;
        let (status, body) = route
            .save(json!([set("environment", &json!("prod"))]))
            .await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(
            route.text(),
            file.replace("\"dev\"", "\"prod\""),
            "the save rewrote more than the field it was asked to"
        );
    }
}
