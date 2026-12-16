// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! PUBPF: a caller that presents a configured key on a public path meets the
//! same per-client quota and circuit breaker as on a protected path; a caller
//! that presents nothing keeps the public identity and no quota.

use std::sync::Arc;
use std::time::Duration;

use axum::body::Body;
use axum::http::{Request, StatusCode, header};
use tower::Service;

use super::{AuthState, ResolvedAuthConfig, auth_middleware};
use crate::config::{ApiKeyConfig, AuthConfig, CircuitBreakerConfig};

const SECRET: &str = "public-preflight-secret-0123456789";
const PUBLIC_PATH: &str = "/mcp";

fn fixture(rate_limit: u32) -> (AuthState, Arc<ResolvedAuthConfig>) {
    let config = AuthConfig {
        enabled: true,
        public_paths: vec![PUBLIC_PATH.to_string()],
        api_keys: vec![ApiKeyConfig {
            key_sha256: Some(crate::config::api_key_digest_spec(SECRET.as_bytes())),
            name: "limited".to_string(),
            rate_limit,
            backends: vec!["*".to_string()],
            ..Default::default()
        }],
        client_circuit_breaker: Some(CircuitBreakerConfig {
            failure_threshold: 2,
            success_threshold: 1,
            reset_timeout: Duration::from_secs(60),
        }),
        ..AuthConfig::default()
    };
    let resolved = Arc::new(ResolvedAuthConfig::from_config(
        &config,
        crate::gateway::record_principal::TEST_RECORD_KEY,
    ));
    let state = AuthState {
        key_server: None,
        dashboard_bootstrap: Arc::new(super::DashboardBootstrap::new()),
        tls_enabled: false,
        live_config: Arc::new(crate::config_reload::LiveConfig::with_auth(
            crate::config::Config::default(),
            Arc::clone(&resolved),
        )),
        agent_auth: crate::gateway::oauth::AgentAuthState::new(false, Arc::default()),
    };
    (state, resolved)
}

/// The status the real middleware answers a request to the public path with.
async fn status(state: &AuthState, bearer: Option<&str>) -> StatusCode {
    let mut router = axum::Router::new()
        .route(PUBLIC_PATH, axum::routing::get(|| async { StatusCode::OK }))
        .layer(axum::middleware::from_fn_with_state(
            state.clone(),
            auth_middleware,
        ))
        .layer(axum::Extension(state.live_config.generation()));
    let mut builder = Request::builder().uri(PUBLIC_PATH);
    if let Some(credential) = bearer {
        builder = builder.header(header::AUTHORIZATION, format!("Bearer {credential}"));
    }
    router
        .call(builder.body(Body::empty()).expect("request builds"))
        .await
        .expect("middleware is infallible")
        .status()
}

#[tokio::test]
async fn pubpf_a_key_with_quota_one_is_limited_on_a_public_path() {
    let (state, _) = fixture(1);
    assert_eq!(status(&state, Some(SECRET)).await, StatusCode::OK);
    assert_eq!(
        status(&state, Some(SECRET)).await,
        StatusCode::TOO_MANY_REQUESTS,
        "the second call spent a quota of one and was still admitted"
    );
}

#[tokio::test]
async fn pubpf_a_tripped_breaker_refuses_the_key_on_a_public_path() {
    let (state, resolved) = fixture(100);
    let client = resolved.validate_token(SECRET).expect("the key validates");
    resolved.record_client_failure(&client);
    resolved.record_client_failure(&client);
    assert_eq!(
        status(&state, Some(SECRET)).await,
        StatusCode::SERVICE_UNAVAILABLE,
        "an open breaker did not refuse the key on a public path"
    );
}

#[tokio::test]
async fn pubpf_an_anonymous_public_request_has_no_quota() {
    let (state, _) = fixture(1);
    for _ in 0..3 {
        assert_eq!(status(&state, None).await, StatusCode::OK);
    }
}

/// The key-server branch: a temporary token whose scope allows one request a
/// minute is refused on its second call to a public path.
#[tokio::test]
async fn pubpf_a_key_server_token_with_quota_one_is_limited_on_a_public_path() {
    let key_server = Arc::new(crate::key_server::KeyServer::new(
        crate::config::KeyServerConfig::default(),
        crate::key_server::email_hash::EmailHashKey::for_test(),
    ));
    let now = u64::try_from(
        crate::clock::utc_now()
            .expect("the test clock reads")
            .timestamp(),
    )
    .expect("the clock is past 1970");
    let token = crate::key_server::TemporaryToken {
        issuance_row: None,
        jti: crate::key_server::InMemoryTokenStore::generate_jti(),
        token: crate::key_server::InMemoryTokenStore::generate_bearer(),
        identity: crate::key_server::oidc::VerifiedIdentity::for_test(
            "sub".to_string(),
            "user@issuer.test".to_string(),
            None,
            vec![],
            "https://issuer.test".to_string(),
        ),
        scopes: crate::key_server::store::TokenScopes {
            backends: vec!["*".to_string()],
            tools: vec![],
            rate_limit: 1,
        },
        iat: now,
        exp: now + 3600,
        client_ip: None,
    };
    let bearer = token.token.clone();
    crate::key_server::store::activate_for_test(
        key_server.store.as_ref(),
        key_server.config.token_ttl_secs,
        token,
    );
    let (mut state, _) = fixture(100);
    state.key_server = Some(key_server);
    assert_eq!(status(&state, Some(&bearer)).await, StatusCode::OK);
    assert_eq!(
        status(&state, Some(&bearer)).await,
        StatusCode::TOO_MANY_REQUESTS,
        "the second call spent a quota of one and was still admitted"
    );
}
