// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! MIK-8350: the answer to a caller found dead at attach is the auth layer's
//! answer to an invalid credential, byte for byte.

use axum::body::to_bytes;
use axum::response::Response;

use super::dead_attach_refusal;
use crate::gateway::middleware::bearer_unauthorized_response;

async fn parts(response: Response) -> (u16, Vec<(String, Vec<u8>)>, Vec<u8>) {
    let (parts, body) = response.into_parts();
    let mut headers: Vec<_> = parts
        .headers
        .iter()
        .map(|(name, value)| (name.to_string(), value.as_bytes().to_vec()))
        .collect();
    headers.sort();
    let body = to_bytes(body, usize::MAX).await.expect("a bounded body");
    (parts.status.as_u16(), headers, body.to_vec())
}

#[tokio::test]
async fn a_dead_attach_is_answered_as_an_invalid_credential_is() {
    let dead = parts(dead_attach_refusal()).await;
    let invalid = parts(bearer_unauthorized_response("Invalid token")).await;
    assert_eq!(dead, invalid, "status, headers and body all equal");
    assert_eq!(dead.0, 401);
}

/// With no backend registered, the baseline still records the served-list
/// digest, so the first backend added later is not read as a change.
#[tokio::test]
async fn an_empty_registry_baseline_still_carries_the_served_digest() {
    use crate::gateway::streaming::{ResolvedCaller, ViewSubject};
    let (state, _store) = crate::gateway::router::tests::test_router_app_state().await;
    let judge = super::OwnedViewJudge::shared(&state);
    let caller = ResolvedCaller {
        client: crate::gateway::auth::anonymous_client(),
        identity: None,
        agent: None,
    };
    let baseline = judge.baseline(&caller, &ViewSubject::default(), "");
    let carried = baseline
        .get("")
        .expect("a nameless entry carries the digest");
    assert!(!carried.served.is_empty());
    assert!(carried.shown.is_empty(), "it shows nothing of any backend");
}

/// An open stream asks which backends its held credential may still read.
/// With authentication on and no credential held, nothing resolves: the
/// answer is `None` (the stream ends), never the public identity's view.
#[tokio::test]
async fn a_credential_that_no_longer_resolves_has_no_live_backends() {
    use crate::gateway::streaming::ViewSubject;
    let (state, _store) = crate::gateway::router::tests::test_router_app_state().await;
    let subject = ViewSubject::default();
    let open = super::live_backends(&state, (None, &subject), "", vec!["alpha".to_owned()]).await;
    assert!(
        open.is_some(),
        "control: with authentication off it resolves"
    );
    let config = crate::config::AuthConfig {
        enabled: true,
        ..crate::config::AuthConfig::default()
    };
    let (guarded, _guarded_store) =
        crate::gateway::router::tests::test_router_app_state_with_auth(&config).await;
    let closed =
        super::live_backends(&guarded, (None, &subject), "", vec!["alpha".to_owned()]).await;
    assert!(
        closed.is_none(),
        "with authentication on, no credential is dead"
    );
}

/// An auth config that turns authentication on with one API key: `key-alpha`
/// as `k1` or `key-beta` as `k2`.
fn one_key(alpha: bool) -> crate::config::AuthConfig {
    let key = if alpha {
        "sha256:39a00d29356083a9c9d65c14652350d61b11d5d2e8582da510887c8e11be08c8\n    name: k1"
    } else {
        "sha256:8fd493b2a681a4810d9fd40526a9de960deb255e7bfbb1c4d509d06d6da6ff5b\n    name: k2"
    };
    let yaml = format!("enabled: true\napi_keys:\n  - key_sha256: {key}\n    backends: [alpha]\n");
    crate::yaml::from_str(&yaml).expect("an auth config")
}

/// A credential the stream holds that a reload then removes from the live
/// config: it resolves while its key is configured and stops resolving
/// (`None`, the stream ends) once the live config no longer has it, without
/// restarting anything.
#[tokio::test]
async fn a_held_key_removed_from_the_live_config_has_no_live_backends() {
    use crate::gateway::streaming::ViewSubject;
    let (state, _store) =
        crate::gateway::router::tests::test_router_app_state_with_auth(&one_key(true)).await;
    let presenting = |key: &str| {
        let mut headers = axum::http::HeaderMap::new();
        let bearer = format!("Bearer {key}").parse().expect("a header value");
        headers.insert(axum::http::header::AUTHORIZATION, bearer);
        crate::gateway::auth::live::held_credential(&headers).expect("held")
    };
    let dropped_key = presenting("key-alpha");
    let added_key = presenting("key-beta");
    let subject = ViewSubject::default();
    let backends = || vec!["alpha".to_owned()];
    let open = super::live_backends(&state, (Some(&dropped_key), &subject), "", backends()).await;
    assert!(open.is_some(), "control: the configured key resolves");
    let mut reloaded = (*state.live_config.get()).clone();
    reloaded.auth = one_key(false);
    state.live_config.set(reloaded);
    let closed = super::live_backends(&state, (Some(&dropped_key), &subject), "", backends()).await;
    assert!(closed.is_none(), "a key the live config dropped is dead");
    // Control: the reload replaced the key table rather than breaking it.
    let kept = super::live_backends(&state, (Some(&added_key), &subject), "", backends()).await;
    assert!(kept.is_some(), "the key the reload added resolves");
}
