// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! The environment block's `exact` flag (R2), and a settings save of the
//! environment read back through this route on one shared live config, the
//! way the HTTP server wires them (R1). The Gateway › Settings field trusts
//! both: it edits only a name the route shows whole, and shows what a save
//! left in place.

use super::*;

/// The `environment` block for a gateway started with `name` configured.
async fn block_for(name: Option<&str>) -> Value {
    let started = Config {
        environment: name.map(str::to_owned),
        ..Config::default()
    };
    let (state, _dir) = fixture_with(started).await;
    read(&state).await["environment"].clone()
}

#[tokio::test]
async fn r2_a_name_cut_to_the_display_cap_is_not_exact() {
    let long = "n".repeat(200);
    let env = block_for(Some(long.as_str())).await;
    assert_eq!(env["source"], "config", "{env}");
    assert_eq!(env["name"], "n".repeat(128), "{env}");
    assert_eq!(env["exact"], false, "{env}");
}

#[tokio::test]
async fn r2_a_name_that_lost_a_hidden_or_surrounding_character_is_not_exact() {
    for name in ["blue\u{200b}green", " leading-space", "trailing-tab\t"] {
        let env = block_for(Some(name)).await;
        assert_eq!(env["source"], "config", "{name:?}: {env}");
        assert_eq!(env["exact"], false, "{name:?}: {env}");
    }
}

#[tokio::test]
async fn r2_a_name_shown_as_written_is_exact() {
    let at_cap = "x".repeat(128);
    for name in ["prod-eu", at_cap.as_str(), "staging \u{1F680}"] {
        let env = block_for(Some(name)).await;
        assert_eq!(env["name"], name, "{env}");
        assert_eq!(env["exact"], true, "{name:?}: {env}");
    }
}

#[tokio::test]
async fn r2_a_fallback_name_is_exact_whatever_was_configured() {
    // Nothing configured, or a name that cleans to nothing: the field is empty
    // and editable, so the flag must not lock it.
    for name in [None, Some("   "), Some("\u{200b}\u{feff}")] {
        let env = block_for(name).await;
        assert_ne!(env["source"], "config", "{name:?}: {env}");
        assert_eq!(env["exact"], true, "{name:?}: {env}");
    }
}

/// POST `body` to `uri` as the admin key, through the real router.
async fn post_admin(state: &Arc<AppState>, uri: &str, body: &Value) -> (StatusCode, Value) {
    let request = Request::builder()
        .method("POST")
        .uri(uri)
        .header(header::AUTHORIZATION, format!("Bearer {ADMIN}"))
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(body.to_string()))
        .expect("a request");
    let answer = tokio::time::timeout(
        Duration::from_secs(30),
        create_router(Arc::clone(state)).oneshot(request),
    )
    .await
    .expect("answered in time")
    .expect("the router answers");
    let status = answer.status();
    let bytes = to_bytes(answer.into_body(), usize::MAX)
        .await
        .expect("a body");
    (
        status,
        serde_json::from_slice(&bytes).unwrap_or(Value::Null),
    )
}

/// Preview `value` for the environment field, then save it on that revision.
async fn save_environment(state: &Arc<AppState>, value: Value) -> Value {
    let fields = serde_json::json!([{ "field": "environment", "value": value }]);
    let (status, preview) = post_admin(
        state,
        "/ui/api/settings/diff",
        &serde_json::json!({ "fields": fields }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "preview: {preview}");
    let revision = preview["revision"].clone();
    let (status, saved) = post_admin(
        state,
        "/ui/api/settings",
        &serde_json::json!({ "base_revision": revision, "fields": fields }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "save: {saved}");
    saved
}

#[tokio::test]
async fn r1_a_saved_name_is_what_the_route_shows_next_and_removing_it_falls_back() {
    let (state, dir) = fixture().await;
    attach_reload_context(&state, &dir);

    let saved = save_environment(&state, serde_json::json!({ "set": "prod-eu" })).await;
    assert_eq!(saved["restart_required"], serde_json::json!([]), "{saved}");
    let env = read(&state).await["environment"].clone();
    assert_eq!(
        env,
        serde_json::json!({ "name": "prod-eu", "source": "config", "exact": true })
    );

    save_environment(&state, serde_json::json!({ "remove": true })).await;
    let env = read(&state).await["environment"].clone();
    assert_ne!(env["source"], "config", "{env}");
    assert_eq!(env["exact"], true, "{env}");
}
