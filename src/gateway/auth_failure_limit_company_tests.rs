// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! One bearer that is both an agent token and a company token keeps both
//! identities, though authentication now checks the agent half itself.

use aws_lc_rs::encoding::AsDer;
use aws_lc_rs::rsa::{KeyPair, KeySize};
use aws_lc_rs::signature::KeyPair as _;
use axum::middleware::from_fn_with_state;
use axum::routing::{get, post as post_route};
use axum::{Json, Router};
use base64::Engine;
use jsonwebtoken::{Algorithm, EncodingKey, Header};

use super::*;
use crate::gateway::auth::{AuthenticatedClient, CredentialKind, auth_middleware};
use crate::gateway::oauth::{GatewayKeyPair, OAuthAgentIdentity, agent_auth_middleware};
use crate::gateway::router::build_auth_state;
use crate::key_server::oidc_test_harness::{AUD, load};
use crate::key_server::policy::PolicyEngine;
use crate::key_server::{InMemoryTokenStore, OidcVerifier};

const KEY_ID: &str = "limit-rsa";

fn pem(label: &str, der: &[u8]) -> String {
    let text = base64::engine::general_purpose::STANDARD.encode(der);
    format!("-----BEGIN {label}-----\n{text}\n-----END {label}-----\n")
}

/// A fresh RSA key: what signs with it, and its public half. RS256 is the one
/// algorithm agent tokens and company tokens share.
fn rsa_key() -> (EncodingKey, String) {
    let pair = KeyPair::generate(KeySize::Rsa2048).expect("an RSA key");
    let private = pair.as_der().expect("the private half");
    let public = pair.public_key().as_der().expect("the public half");
    let signing = EncodingKey::from_rsa_pem(pem("PRIVATE KEY", private.as_ref()).as_bytes())
        .expect("a signing key");
    (signing, pem("PUBLIC KEY", public.as_ref()))
}

/// A key server whose provider publishes `key` beside an ES256 one.
async fn key_server(key: &EncodingKey) -> Arc<KeyServer> {
    let mut jwk = jsonwebtoken::jwk::Jwk::from_encoding_key(key, Algorithm::RS256)
        .expect("an RSA key has a JWK");
    jwk.common.key_id = Some(KEY_ID.to_string());
    let es256 = GatewayKeyPair::generate().expect("an ES256 key");
    let mut keys = serde_json::to_value(es256.jwks()).expect("a key set");
    keys["keys"]
        .as_array_mut()
        .expect("a list of keys")
        .push(json!(jwk));

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let addr = listener.local_addr().expect("local address");
    let serve_keys = move || {
        let keys = keys.clone();
        async move { Json(keys) }
    };
    let app = Router::new().route("/jwks", get(serve_keys));
    tokio::spawn(async move { axum::serve(listener, app).await.expect("serve") });

    let yaml = company_yaml().replace("JWKS", &format!("http://{addr}/jwks"));
    let config = load(&yaml).expect("the key server config loads");
    Arc::new(KeyServer {
        store: Arc::new(InMemoryTokenStore::for_config(&config)),
        oidc: Arc::new(OidcVerifier::with_http_client(
            config.oidc.clone(),
            reqwest::Client::new(),
        )),
        policy: Arc::new(PolicyEngine::new(config.policies.clone())),
        config,
        email_key: crate::key_server::email_hash::EmailHashKey::for_test(),
        issuance_log: None,
        revocation_signals: std::sync::atomic::AtomicU64::new(0),
    })
}

/// 200 when the request carries the company client and the agent, else 409.
async fn both_identities(request: Request<Body>) -> StatusCode {
    let company = request
        .extensions()
        .get::<AuthenticatedClient>()
        .is_some_and(|client| client.credential_kind == CredentialKind::OidcBearer);
    let agent = request
        .extensions()
        .get::<OAuthAgentIdentity>()
        .is_some_and(|agent| agent.client_id == "both");
    if company && agent {
        StatusCode::OK
    } else {
        StatusCode::CONFLICT
    }
}

#[tokio::test]
async fn a_token_valid_as_agent_and_company_keeps_both_identities() {
    let (signing, public) = rsa_key();
    let registry = AgentRegistry::new();
    registry.register(AgentDefinition {
        client_id: "both".to_string(),
        name: "both".to_string(),
        hs256_secret: None,
        rs256_public_key: Some(public),
        scopes: vec![],
        issuer: None,
        audience: Some(AUD.to_string()),
    });
    let agents = Some(Arc::new(registry));
    let server = Some(key_server(&signing).await);
    let auth = auth(&["/mcp"], vec![]);
    let (state, _dir) = audience_state(&auth, (server, agents), |meta| meta).await;

    let mut header = Header::new(Algorithm::RS256);
    header.kid = Some(KEY_ID.to_string());
    let claims =
        json!({ "iss": ISS_A, "sub": "both", "aud": AUD, "iat": now(), "exp": now() + 300 });
    let token = jsonwebtoken::encode(&header, &claims, &signing).expect("sign");

    let app = Router::new()
        .route("/mcp", post_route(both_identities))
        .layer(from_fn_with_state(
            state.agent_auth.clone(),
            agent_auth_middleware,
        ))
        .layer(from_fn_with_state(
            build_auth_state(&state),
            auth_middleware,
        ));
    // Twice: the second time the token is a remembered one.
    for _ in 0..2 {
        let mut request = post(PEER, &[], &token);
        request
            .extensions_mut()
            .insert(state.live_config.generation());
        let answer = app.clone().oneshot(request).await.expect("an answer");
        assert_eq!(answer.status(), StatusCode::OK);
    }
}
