// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! A caller that presents a configured key or a key-server token on a public
//! path meets the same per-client quota and circuit breaker as on a protected
//! path; a caller that presents nothing keeps the public identity and no quota.

use std::sync::Arc;
use std::time::Duration;

use axum::body::Body;
use axum::http::{Request, StatusCode, header};
use tower::Service;

use super::{AuthState, AuthenticatedClient, ResolvedAuthConfig, auth_middleware};
use crate::config::{ApiKeyConfig, AuthConfig, CircuitBreakerConfig};

const SECRET: &str = "public-preflight-secret-0123456789";
const PUBLIC_PATH: &str = "/mcp";

fn fixture(rate_limit: u32) -> (AuthState, Arc<ResolvedAuthConfig>) {
    let resolved = Arc::new(ResolvedAuthConfig::from_config(&AuthConfig {
        enabled: true,
        bearer_token: None,
        api_keys: vec![ApiKeyConfig {
            key: SECRET.to_string(),
            name: "limited".to_string(),
            rate_limit,
            backends: vec!["*".to_string()],
            allowed_tools: None,
            denied_tools: None,
            admin: false,
        }],
        public_paths: vec![PUBLIC_PATH.to_string()],
        client_circuit_breaker: Some(CircuitBreakerConfig {
            enabled: true,
            failure_threshold: 2,
            success_threshold: 1,
            reset_timeout: Duration::from_secs(60),
        }),
        single_user: false,
    }));
    let state = AuthState {
        auth_config: Arc::clone(&resolved),
        key_server: None,
        dashboard_bootstrap: Arc::new(super::DashboardBootstrap::new()),
        tls_enabled: false,
    };
    (state, resolved)
}

/// The status and identity the real middleware answers a request to the
/// public path with: `authenticated` when it attached a credential's client,
/// `public` when it handed over the public identity.
async fn answer(state: &AuthState, bearer: Option<&str>) -> (StatusCode, String) {
    let mut router = axum::Router::new()
        .route(
            PUBLIC_PATH,
            axum::routing::get(
                |axum::Extension(client): axum::Extension<AuthenticatedClient>| async move {
                    if client.authenticated {
                        "authenticated"
                    } else {
                        "public"
                    }
                },
            ),
        )
        .layer(axum::middleware::from_fn_with_state(
            state.clone(),
            auth_middleware,
        ));
    let mut builder = Request::builder().uri(PUBLIC_PATH);
    if let Some(credential) = bearer {
        builder = builder.header(header::AUTHORIZATION, format!("Bearer {credential}"));
    }
    let response = router
        .call(builder.body(Body::empty()).expect("request builds"))
        .await
        .expect("middleware is infallible");
    let status = response.status();
    let body = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .expect("body reads");
    (status, String::from_utf8_lossy(&body).into_owned())
}

#[tokio::test]
async fn pubpf_a_key_with_quota_one_is_limited_on_a_public_path() {
    let (state, _) = fixture(1);
    assert_eq!(answer(&state, Some(SECRET)).await.0, StatusCode::OK);
    assert_eq!(
        answer(&state, Some(SECRET)).await.0,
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
        answer(&state, Some(SECRET)).await.0,
        StatusCode::SERVICE_UNAVAILABLE,
        "an open breaker did not refuse the key on a public path"
    );
}

#[tokio::test]
async fn pubpf_an_anonymous_public_request_has_no_quota() {
    let (state, _) = fixture(1);
    for _ in 0..3 {
        assert_eq!(
            answer(&state, None).await,
            (StatusCode::OK, "public".to_string())
        );
    }
}

/// A fixture whose key server holds one temporary token with `rate_limit`
/// requests per minute; returns the state and the token's bearer value.
async fn with_key_server_token(rate_limit: u32) -> (AuthState, String) {
    let key_server = Arc::new(crate::key_server::KeyServer::new(
        crate::config::KeyServerConfig::default(),
    ));
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("the host clock reads")
        .as_secs();
    let token = crate::key_server::TemporaryToken {
        jti: crate::key_server::InMemoryTokenStore::generate_jti(),
        token: crate::key_server::InMemoryTokenStore::generate_bearer(),
        identity: crate::key_server::oidc::VerifiedIdentity::new(
            "sub".to_string(),
            "user@issuer.test".to_string(),
            None,
            vec![],
            "https://issuer.test".to_string(),
        ),
        scopes: crate::key_server::store::TokenScopes {
            backends: vec!["*".to_string()],
            tools: vec![],
            rate_limit,
        },
        iat: now,
        exp: now + 3600,
        client_ip: None,
    };
    let bearer = token.token.clone();
    key_server.store.insert(token).await;
    let (mut state, _) = fixture(100);
    state.key_server = Some(key_server);
    (state, bearer)
}

/// This branch authenticates a key-server temporary token on a public path
/// (the 3.5 line hands it the public identity), so the token's own quota has
/// to hold there as it does on a protected path.
#[tokio::test]
async fn pubpf_a_key_server_token_with_quota_one_is_limited_on_a_public_path() {
    let (state, bearer) = with_key_server_token(1).await;
    assert_eq!(
        answer(&state, Some(&bearer)).await,
        (StatusCode::OK, "authenticated".to_string())
    );
    assert_eq!(
        answer(&state, Some(&bearer)).await.0,
        StatusCode::TOO_MANY_REQUESTS,
        "the second call spent the token's quota of one and was still admitted"
    );
}

/// A token with no rate limit (`0`) is admitted as before: the preflight
/// adds no limit the token did not carry.
#[tokio::test]
async fn pubpf_an_unlimited_key_server_token_is_unchanged_on_a_public_path() {
    let (state, bearer) = with_key_server_token(0).await;
    for _ in 0..3 {
        assert_eq!(
            answer(&state, Some(&bearer)).await,
            (StatusCode::OK, "authenticated".to_string())
        );
    }
}

/// A key-server token whose breaker is open is refused on a public path, as
/// it would be on a protected one.
#[tokio::test]
async fn pubpf_a_tripped_breaker_refuses_a_key_server_token_on_a_public_path() {
    let (state, bearer) = with_key_server_token(0).await;
    let key_server = state.key_server.as_ref().expect("the fixture has one");
    let (client, _) = key_server
        .validate_token(&bearer)
        .await
        .expect("the token validates");
    state.auth_config.record_client_failure(&client);
    state.auth_config.record_client_failure(&client);
    assert_eq!(
        answer(&state, Some(&bearer)).await.0,
        StatusCode::SERVICE_UNAVAILABLE,
        "an open breaker did not refuse the token on a public path"
    );
}
