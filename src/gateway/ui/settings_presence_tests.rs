// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! A feature turned on by its configuration (events with a store, no `enabled`) is never written back as an explicit
//! switch: a settings save of an unrelated field leaves the file as it was, apart from that field.

use super::test_support::*;
use axum::http::StatusCode;
use serde_json::json;

const EVENTS_BY_PRESENCE: &str = "secrets:\n  store: files\nauth:\n  enabled: false\nenvironment: \"dev\"\nevents:\n  store_dir: \"/tmp/mcp-gw-presence-events\"\n";

#[tokio::test]
async fn a_derived_switch_is_never_written_back() {
    let route = Route::new(EVENTS_BY_PRESENCE).await;
    let (status, body) = route
        .save(json!([set("environment", &json!("prod"))]))
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(
        route.text(),
        EVENTS_BY_PRESENCE.replace("\"dev\"", "\"prod\""),
        "the save rewrote more than the field it was asked to"
    );
}
