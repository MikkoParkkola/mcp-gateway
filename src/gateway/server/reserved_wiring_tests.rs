// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! The boot path hands the consent client ids to every gateway-auth verifier:
//! the key server's, the Cloudflare Access one and the agent registry. Each row
//! builds the verifier the way `run` does, from a config whose `accounts`
//! block names `CONSENT`, so an unwired site fails here.

use axum::Router;
use axum::routing::get;
use serde_json::json;
use tokio::net::TcpListener;

use super::Gateway;
use crate::config::Config;
use crate::gateway::oauth::jwt::{JwtError, validate_agent_token};
use crate::gateway::oauth::{GatewayKeyPair, jwks_handler};
use crate::key_server::handler::key_server_routes;
use crate::key_server::issuance_row_tests::open_log;
use crate::key_server::oidc_test_harness::{AUD, Harness, ISS_A, config_yaml, load};
use crate::personal_accounts::reserved_clients::accounts_with_client_id;
use crate::security::audit::AuditFailurePolicy;
use crate::security::caller_identity::{
    CallerIdentityConfig, CallerIdentityMode, CloudflareAccessConfig,
};

const CONSENT: &str = "consent-client.apps.example";
const AGENT_AUD: &str = "mcp-gateway-agents";
const AGENT_SECRET: &str = "0123456789abcdef0123456789abcdef";

/// A config that names `CONSENT` as a consent client and runs nothing else.
fn base_config() -> Config {
    let mut config = Config {
        accounts: Some(accounts_with_client_id(CONSENT)),
        ..Config::default()
    };
    config.auth.enabled = false;
    config.security.transparency_log.enabled = Some(false);
    config
}

/// The key server `start_key_server` builds, served on loopback beside the
/// JWKS its providers trust, wrapped as the harness so the harness's mint and
/// exchange helpers drive it.
async fn started_key_server(dir: &tempfile::TempDir) -> Harness {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("local_addr");
    let policy = format!(
        "policies:\n  - match: {{ issuer: \"{ISS_A}\" }}\n    \
         scopes: {{ backends: [\"*\"], tools: [\"*\"], rate_limit: 0 }}\n"
    );
    let yaml =
        config_yaml("[]", &policy).replace("JWKS", &format!("http://{addr}/.well-known/jwks.json"));
    let mut config = base_config();
    config.key_server = load(&yaml).expect("the key server config loads");
    let gateway = Gateway::new(config).await.expect("the config is valid");
    let log = open_log(dir, AuditFailurePolicy::BestEffort);
    let (tx, _rx) = tokio::sync::broadcast::channel(1);
    let ks = gateway
        .start_key_server(&tx, dir.path(), Some(&log))
        .expect("starts")
        .expect("enabled");
    let key = std::sync::Arc::new(GatewayKeyPair::generate().expect("keypair"));
    let jwks = Router::new()
        .route("/.well-known/jwks.json", get(jwks_handler))
        .with_state(std::sync::Arc::clone(&key));
    let live = std::sync::Arc::new(crate::config_reload::LiveConfig::new(
        crate::config::Config::default(),
    ));
    let app = key_server_routes(std::sync::Arc::clone(&ks), live).merge(jwks);
    tokio::spawn(async move {
        axum::serve(listener, app).await.expect("serve");
    });
    Harness { addr, key, ks }
}

#[tokio::test]
async fn token_exchange_refuses_a_consent_client_token_with_401_invalid_token() {
    let dir = crate::test_dir_keep::kept_tempdir();
    let h = started_key_server(&dir).await;
    let (status, body) = h.exchange(&h.mint(ISS_A, "sub-1", &json!({}))).await;
    assert_eq!(
        status, 200,
        "a token for the gateway alone exchanges: {body}"
    );
    let token = h.mint(ISS_A, "sub-1", &json!({"aud": [AUD, CONSENT]}));
    let (status, body) = h.exchange(&token).await;
    assert_eq!(status, 401, "{body}");
    assert_eq!(body["error"], "invalid_token", "{body}");
}

#[tokio::test]
async fn the_cloudflare_access_verifier_the_gateway_builds_reserves_the_consent_client() {
    let mut config = base_config();
    config.security.caller_identity = CallerIdentityConfig {
        mode: CallerIdentityMode::CloudflareAccess,
        cloudflare_access: CloudflareAccessConfig {
            team_domain: "reserved.cloudflareaccess.com".to_owned(),
            audiences: vec![AUD.to_owned()],
        },
        ..CallerIdentityConfig::default()
    };
    let gateway = Gateway::new(config).await.expect("the config is valid");
    let meta = gateway
        .build_meta_mcp()
        .await
        .expect("meta-MCP builds")
        .meta_mcp;
    let verifier = meta.access_verifier().expect("Cloudflare mode");
    assert!(verifier.reserved().key_of(CONSENT).is_some());
    assert!(verifier.reserved().key_of(AUD).is_none());
}

fn agent_token(claims: &serde_json::Value) -> String {
    let now = i64::try_from(crate::clock::unix_secs().expect("a clock after the epoch"))
        .expect("seconds fit i64");
    let mut body = json!({"sub": "agent-1", "iat": now, "exp": now + 300, "aud": AGENT_AUD});
    for (k, v) in claims.as_object().expect("object") {
        body[k] = v.clone();
    }
    jsonwebtoken::encode(
        &jsonwebtoken::Header::new(jsonwebtoken::Algorithm::HS256),
        &body,
        &jsonwebtoken::EncodingKey::from_secret(AGENT_SECRET.as_bytes()),
    )
    .expect("sign")
}

#[tokio::test]
async fn the_agent_registry_the_gateway_builds_refuses_a_consent_client_token() {
    let mut config = base_config();
    config.agent_auth.enabled = true;
    config.agent_auth.agents = vec![
        serde_json::from_value(json!({
            "client_id": "agent-1",
            "name": "Agent",
            "hs256_secret": AGENT_SECRET,
            "audience": AGENT_AUD,
            "scopes": ["tools:*"],
        }))
        .expect("an agent definition"),
    ];
    let gateway = Gateway::new(config).await.expect("the config is valid");
    let registry = gateway
        .build_agent_auth()
        .expect("agent auth builds")
        .registry;

    let accepted = validate_agent_token(&agent_token(&json!({})), &registry);
    assert!(accepted.is_ok(), "{accepted:?}");
    for claims in [
        json!({"aud": [AGENT_AUD, CONSENT]}),
        json!({"azp": CONSENT}),
    ] {
        let refused = validate_agent_token(&agent_token(&claims), &registry);
        assert!(
            matches!(
                &refused,
                Err(JwtError::JwtVerification(e))
                    if matches!(e.kind(), jsonwebtoken::errors::ErrorKind::InvalidAudience)
            ),
            "{claims}: {refused:?}"
        );
    }
}
