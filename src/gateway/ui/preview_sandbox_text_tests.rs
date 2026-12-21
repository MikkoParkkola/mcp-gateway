// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! What the describe step says about the sandbox. The plan is claimed only
//! after the host admitted a command; a url has none; a refused host or a
//! refused start answers with the refusal alone, so no applied claim exists.

use std::time::Duration;

use serde_json::{Value, json};

use super::seam::{self, Scripted};
use crate::preview_sandbox::Refusal;

/// An admin as the route's guard sees one.
fn admin() -> crate::gateway::auth::AuthenticatedClient {
    crate::gateway::auth::AuthenticatedClient {
        name: "preview-admin".into(),
        admin: true,
        authenticated: true,
        credential_kind: crate::security::audit::CredentialKind::ApiKey,
        principal: crate::gateway::auth::principal_of("preview-admin-key"),
        ..crate::gateway::auth::anonymous_client()
    }
}

async fn state() -> std::sync::Arc<crate::gateway::router::AppState> {
    crate::gateway::router::tests::audience_state(
        &crate::config::AuthConfig::default(),
        (None, None),
        |meta| meta,
    )
    .await
    .0
}

/// One `POST /ui/api/previews` with `body`, straight into the handler.
async fn posted(
    state: &std::sync::Arc<crate::gateway::router::AppState>,
    body: &Value,
) -> (u16, Value) {
    use axum::extract::{Extension, Json, State};
    let request = serde_json::from_value(body.clone()).expect("preview body");
    let guard = crate::gateway::ui::guard::Guard::for_route(
        crate::gateway::ui::routes::UI_PREVIEWS,
        &axum::http::Method::POST,
        Some(admin()),
    );
    let response = crate::gateway::ui::preview::preview_backend(
        State(std::sync::Arc::clone(state)),
        Extension(state.live_config.generation()),
        guard,
        Json(request),
    )
    .await;
    let status = response.status().as_u16();
    let bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .expect("body");
    (
        status,
        serde_json::from_slice(&bytes).unwrap_or(Value::Null),
    )
}

/// R13: the describe of a command whose host check passed carries the plan,
/// naming only what the run will do for certain: no network.
#[tokio::test(flavor = "current_thread")]
async fn r13_describe_of_a_command_carries_a_planned_sandbox() {
    let state = state().await;
    seam::script(Scripted::host(vec![Ok(())]));
    let (status, body) = posted(&state, &json!({"name": "f1", "command": "sh f1.sh"})).await;
    assert_eq!(status, 202, "describe: {body}");
    assert_eq!(
        body["preview"]["sandbox_plan"],
        json!({"status": "planned", "network": {"run": "none"}}),
        "{body}"
    );
}

/// R13: a url has no sandbox; the key stays, null, so the shape is one.
#[tokio::test(flavor = "current_thread")]
async fn r13_describe_of_a_url_has_a_null_sandbox_plan() {
    let state = state().await;
    let (status, body) = posted(
        &state,
        &json!({"name": "q", "url": "http://127.0.0.1:9/mcp"}),
    )
    .await;
    assert_eq!(status, 202, "describe: {body}");
    let preview = body["preview"].as_object().expect("preview");
    assert_eq!(preview.get("sandbox_plan"), Some(&Value::Null), "{body}");
}

/// R19u: a host that refuses gets the refusal and no plan.
#[tokio::test(flavor = "current_thread")]
async fn r19u_a_refusing_host_answers_no_plan() {
    let state = state().await;
    seam::script(Scripted::host(vec![Err(Refusal::Container)]));
    let (status, body) = posted(&state, &json!({"name": "f1", "command": "sh f1.sh"})).await;
    assert_eq!(status, 422, "{body}");
    assert_eq!(body, json!({"error": Refusal::Container.to_string()}));
}

/// R19: a preview that was planned and then refused at start applies nothing:
/// the answer is the refusal alone, with no preview to carry an applied claim.
#[tokio::test(flavor = "current_thread")]
async fn r19_an_admitted_preview_whose_start_refuses_applies_nothing() {
    let state = state().await;
    let body = json!({"name": "f1", "command": "sh f1.sh"});
    seam::script(Scripted::host(vec![Ok(())]));
    let (status, described) = posted(&state, &body).await;
    assert_eq!(status, 202, "describe: {described}");
    assert!(
        described["preview"]["sandbox_plan"].is_object(),
        "{described}"
    );
    let refusal = Refusal::Step("binding".to_owned());
    seam::script(Scripted::refused_after(Duration::ZERO, refusal.clone()));
    let mut confirmed = body;
    confirmed["confirm"] = described["confirm"].clone();
    let (status, refused) = posted(&state, &confirmed).await;
    assert_eq!(status, 422, "{refused}");
    assert_eq!(refused, json!({"error": refusal.to_string()}));
}
