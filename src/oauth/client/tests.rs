// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
use super::*;

// =========================================================================
// PKCE generation
// =========================================================================

#[test]
fn test_pkce_generation() {
    let (verifier, challenge) = generate_pkce();

    // Verifier should be base64url encoded
    assert!(verifier.len() >= 43);
    assert!(!verifier.contains('+'));
    assert!(!verifier.contains('/'));

    // Challenge should be different from verifier (it's hashed)
    assert_ne!(verifier, challenge);
}

#[test]
fn pkce_verifier_is_base64url_safe() {
    for _ in 0..10 {
        let (verifier, challenge) = generate_pkce();
        // base64url characters only
        assert!(!verifier.contains('+'));
        assert!(!verifier.contains('/'));
        assert!(!verifier.contains('='));
        assert!(!challenge.contains('+'));
        assert!(!challenge.contains('/'));
        assert!(!challenge.contains('='));
    }
}

#[test]
fn pkce_challenge_is_sha256_of_verifier() {
    let (verifier, challenge) = generate_pkce();
    // Manually compute expected challenge
    let mut hasher = Sha256::new();
    hasher.update(verifier.as_bytes());
    let expected_bytes = hasher.finalize();
    let expected = URL_SAFE_NO_PAD.encode(expected_bytes);
    assert_eq!(challenge, expected);
}

#[test]
fn pkce_generates_unique_values() {
    let (v1, c1) = generate_pkce();
    let (v2, c2) = generate_pkce();
    assert_ne!(v1, v2, "Two PKCE verifiers should be unique");
    assert_ne!(c1, c2, "Two PKCE challenges should be unique");
}

// =========================================================================
// State generation
// =========================================================================

#[test]
fn state_is_base64url_safe() {
    for _ in 0..10 {
        let state = generate_state();
        assert!(!state.contains('+'));
        assert!(!state.contains('/'));
        assert!(!state.contains('='));
        assert!(!state.is_empty());
    }
}

#[test]
fn state_generates_unique_values() {
    let s1 = generate_state();
    let s2 = generate_state();
    assert_ne!(s1, s2);
}

#[test]
fn state_has_sufficient_length() {
    let state = generate_state();
    // 16 random bytes -> 22 base64url chars
    assert!(
        state.len() >= 20,
        "State should be at least 20 chars, got {}",
        state.len()
    );
}

// =========================================================================
// Client ID generation
// =========================================================================

#[test]
fn client_id_is_base64url_safe() {
    let id = generate_client_id();
    assert!(!id.contains('+'));
    assert!(!id.contains('/'));
    assert!(!id.contains('='));
}

#[test]
fn client_id_generates_unique_values() {
    let id1 = generate_client_id();
    let id2 = generate_client_id();
    assert_ne!(id1, id2);
}

// =========================================================================
// OAuthClient construction and has_valid_token
// =========================================================================

#[test]
fn new_client_has_no_valid_token() {
    let storage =
        Arc::new(TokenStorage::new(std::env::temp_dir().join("oauth_test_no_token")).unwrap());
    let client = OAuthClient::new(
        Client::new(),
        "test-backend".to_string(),
        "http://localhost:8080".to_string(),
        vec!["read".to_string()],
        storage,
        OAuthClientConfig {
            token_refresh_buffer_secs: 300,
            ..Default::default()
        },
    );
    assert!(!client.has_valid_token());
}

#[test]
fn client_with_valid_token_returns_true() {
    let storage =
        Arc::new(TokenStorage::new(std::env::temp_dir().join("oauth_test_valid_token")).unwrap());
    let client = OAuthClient::new(
        Client::new(),
        "test-backend".to_string(),
        "http://localhost:8080".to_string(),
        vec![],
        storage,
        OAuthClientConfig {
            token_refresh_buffer_secs: 300,
            ..Default::default()
        },
    );

    // Inject a non-expired token
    let token = TokenInfo::from_response(
        "access_token_123".to_string(),
        Some("Bearer".to_string()),
        None,
        Some(3600), // expires in 1 hour
        None,
    );
    *client.current_token.write() = Some(token);

    assert!(client.has_valid_token());
}

#[test]
fn client_with_expired_token_returns_false() {
    let storage =
        Arc::new(TokenStorage::new(std::env::temp_dir().join("oauth_test_expired_token")).unwrap());
    let client = OAuthClient::new(
        Client::new(),
        "test-backend".to_string(),
        "http://localhost:8080".to_string(),
        vec![],
        storage,
        OAuthClientConfig {
            token_refresh_buffer_secs: 300,
            ..Default::default()
        },
    );

    // Inject an expired token
    let mut token =
        TokenInfo::from_response("expired_token".to_string(), None, None, Some(3600), None);
    token.expires_at = Some(0); // expired long ago
    *client.current_token.write() = Some(token);

    assert!(!client.has_valid_token());
}

// =========================================================================
// backend_name accessor
// =========================================================================

#[test]
fn backend_name_returns_configured_name() {
    let storage =
        Arc::new(TokenStorage::new(std::env::temp_dir().join("oauth_test_backend_name")).unwrap());
    let client = OAuthClient::new(
        Client::new(),
        "my-service".to_string(),
        "http://localhost:8080".to_string(),
        vec![],
        storage,
        OAuthClientConfig {
            token_refresh_buffer_secs: 300,
            ..Default::default()
        },
    );
    assert_eq!(client.backend_name(), "my-service");
}

// =========================================================================
// needs_proactive_refresh
// =========================================================================

#[test]
fn needs_proactive_refresh_false_when_no_token() {
    // GIVEN: client with no token
    let storage = Arc::new(
        TokenStorage::new(std::env::temp_dir().join("oauth_test_refresh_no_token")).unwrap(),
    );
    let client = OAuthClient::new(
        Client::new(),
        "backend".to_string(),
        "http://localhost".to_string(),
        vec![],
        storage,
        OAuthClientConfig {
            token_refresh_buffer_secs: 300,
            ..Default::default()
        },
    );

    // WHEN / THEN: no token means no proactive refresh needed
    assert!(!client.needs_proactive_refresh());
}

#[test]
fn needs_proactive_refresh_false_when_token_no_expiry() {
    // GIVEN: token with no expiry (never expires)
    let storage = Arc::new(
        TokenStorage::new(std::env::temp_dir().join("oauth_test_refresh_no_expiry")).unwrap(),
    );
    let client = OAuthClient::new(
        Client::new(),
        "backend".to_string(),
        "http://localhost".to_string(),
        vec![],
        storage,
        OAuthClientConfig {
            token_refresh_buffer_secs: 300,
            ..Default::default()
        },
    );
    let token = TokenInfo::from_response("tok".to_string(), None, None, None, None);
    *client.current_token.write() = Some(token);

    // WHEN / THEN: no expiry → never needs refresh
    assert!(!client.needs_proactive_refresh());
}

#[test]
fn needs_proactive_refresh_true_when_within_buffer() {
    // GIVEN: token expiring in 200s with a 300s buffer
    let storage = Arc::new(
        TokenStorage::new(std::env::temp_dir().join("oauth_test_refresh_within_buf")).unwrap(),
    );
    let client = OAuthClient::new(
        Client::new(),
        "backend".to_string(),
        "http://localhost".to_string(),
        vec![],
        storage,
        OAuthClientConfig {
            token_refresh_buffer_secs: 300,
            ..Default::default()
        },
    );
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let token = TokenInfo {
        expires_at: Some(now + 200), // only 200s left, buffer is 300s
        ..TokenInfo::from_response("tok".to_string(), None, None, None, None)
    };
    *client.current_token.write() = Some(token);

    // WHEN / THEN: 200s remaining < 300s buffer → should refresh
    assert!(client.needs_proactive_refresh());
}

#[test]
fn needs_proactive_refresh_false_when_outside_buffer() {
    // GIVEN: token expiring in 1h with 300s buffer
    let storage = Arc::new(
        TokenStorage::new(std::env::temp_dir().join("oauth_test_refresh_outside_buf")).unwrap(),
    );
    let client = OAuthClient::new(
        Client::new(),
        "backend".to_string(),
        "http://localhost".to_string(),
        vec![],
        storage,
        OAuthClientConfig {
            token_refresh_buffer_secs: 300,
            ..Default::default()
        },
    );
    let token = TokenInfo::from_response("tok".to_string(), None, None, Some(3600), None);
    *client.current_token.write() = Some(token);

    // WHEN / THEN: 3600s remaining >> 300s buffer -> no refresh yet
    assert!(!client.needs_proactive_refresh());
}

// =========================================================================
// purge_client_id_if_invalid -- static vs dynamic clients
// =========================================================================

#[test]
fn purge_keeps_configured_static_client_on_invalid_client() {
    // GIVEN: a client with a configured client_secret. Its client_id is
    // operator-supplied static config (Slack/Figma style), NOT a dynamic
    // registration -- purging it would delete valid config.
    let dir = tempfile::tempdir().unwrap();
    let storage = Arc::new(TokenStorage::new(dir.path().to_path_buf()).unwrap());
    let client = OAuthClient::new(
        Client::new(),
        "slack".to_string(),
        "http://localhost".to_string(),
        vec![],
        Arc::clone(&storage),
        OAuthClientConfig {
            client_id: Some("configured-static-id".to_string()),
            client_secret: Some("configured-secret".to_string()),
            token_refresh_buffer_secs: 300,
            ..Default::default()
        },
    );
    storage
        .save_client_id("slack", "http://localhost", "configured-static-id")
        .unwrap();

    // WHEN: the server rejects the token request with invalid_client.
    client.purge_client_id_if_invalid(r#"{"error":"invalid_client"}"#);

    // THEN: the configured id survives in memory AND on disk.
    assert_eq!(
        client.client_id.read().clone(),
        Some("configured-static-id".to_string()),
        "configured static client_id must NOT be purged from memory"
    );
    assert_eq!(
        storage.load_client_id("slack", "http://localhost"),
        Some("configured-static-id".to_string()),
        "configured static client_id file must NOT be deleted"
    );
}

#[test]
fn purge_keeps_public_configured_client_without_secret_on_invalid_client() {
    // GIVEN: an operator-configured PUBLIC client -- client_id set via
    // config, no client_secret (e.g. a native/PKCE-only app registration).
    // Defect 2 (MIK-6750 r7): the old `client_secret.is_some()` guard did
    // NOT protect this case -- an invalid_client rejection erased the
    // operator's configured id and the next auth attempt used a
    // generated/DCR id instead of the one the operator configured.
    let dir = tempfile::tempdir().unwrap();
    let storage = Arc::new(TokenStorage::new(dir.path().to_path_buf()).unwrap());
    let client = OAuthClient::new(
        Client::new(),
        "public-app".to_string(),
        "http://localhost".to_string(),
        vec![],
        Arc::clone(&storage),
        OAuthClientConfig {
            client_id: Some("configured-public-id".to_string()),
            client_secret: None,
            token_refresh_buffer_secs: 300,
            ..Default::default()
        },
    );

    // WHEN: the server rejects the token request with invalid_client.
    client.purge_client_id_if_invalid(r#"{"error":"invalid_client"}"#);

    // THEN: the configured id survives -- it is operator config, not a
    // dynamic registration, regardless of client_secret presence.
    assert_eq!(
        client.client_id.read().clone(),
        Some("configured-public-id".to_string()),
        "configured public (no-secret) client_id must NOT be purged"
    );
}

#[test]
fn purge_clears_dynamically_registered_client_on_invalid_client() {
    // GIVEN: a client_id obtained via Dynamic Client Registration -- set the
    // way `ensure_client_id_with_redirect`/`restore_persisted_client_id`
    // would (client_id + `ClientIdSource::Registered` together), NOT via
    // `OAuthClientConfig`. Driving this through config (as the pre-fix test
    // did) is indistinguishable from the Defect 2 scenario above and no
    // longer represents "dynamic" after the provenance fix.
    let dir = tempfile::tempdir().unwrap();
    let storage = Arc::new(TokenStorage::new(dir.path().to_path_buf()).unwrap());
    let mut client = OAuthClient::new(
        Client::new(),
        "dyn".to_string(),
        "http://localhost".to_string(),
        vec![],
        Arc::clone(&storage),
        OAuthClientConfig {
            client_secret: None,
            token_refresh_buffer_secs: 300,
            ..Default::default()
        },
    );
    // Credentials are keyed by the issuer that granted them, so this client
    // has to have discovered one before it can find its own on disk. What is
    // under test here is provenance, not keying.
    client.auth_metadata = Some(test_auth_metadata("https://as.invalid-test"));
    let key = storage_key("dyn", "https://as.invalid-test");
    storage
        .save_client_id(&key, "http://localhost", "dynamic-id")
        .unwrap();
    *client.client_id.write() = Some("dynamic-id".to_string());
    *client.client_id_source.write() = Some(ClientIdSource::Registered);

    // WHEN: the server rejects the token request with invalid_client.
    client.purge_client_id_if_invalid("error=invalid_client&error_description=rejected");

    // THEN: the stale dynamic registration is purged from memory AND disk so
    // the next attempt re-registers.
    assert!(
        client.client_id.read().is_none(),
        "dynamic client_id must be purged from memory"
    );
    assert_eq!(
        storage.load_client_id(&key, "http://localhost"),
        None,
        "dynamic client_id file must be deleted"
    );
}

#[test]
fn restore_persisted_client_id_tags_loaded_id_as_registered_and_purgeable() {
    // GIVEN: no operator-configured client_id, but a prior Dynamic Client
    // Registration persisted to disk (as `ensure_client_id_with_redirect`
    // would have done on an earlier run).
    let dir = tempfile::tempdir().unwrap();
    let storage = Arc::new(TokenStorage::new(dir.path().to_path_buf()).unwrap());
    storage
        .save_client_id(
            &storage_key("dyn", "https://as.invalid-test"),
            "http://localhost",
            "persisted-dyn-id",
        )
        .unwrap();
    let mut client = OAuthClient::new(
        Client::new(),
        "dyn".to_string(),
        "http://localhost".to_string(),
        vec![],
        Arc::clone(&storage),
        OAuthClientConfig {
            client_secret: None,
            token_refresh_buffer_secs: 300,
            ..Default::default()
        },
    );
    client.auth_metadata = Some(test_auth_metadata("https://as.invalid-test"));
    assert!(
        client.client_id.read().is_none(),
        "precondition: no operator-configured client_id"
    );

    // WHEN: `initialize()`'s restore step loads the persisted id.
    client.restore_persisted_client_id();

    // THEN: the loaded id is tagged Registered, not Configured, so a later
    // invalid_client rejection can purge and re-register it.
    assert_eq!(
        client.client_id.read().clone(),
        Some("persisted-dyn-id".to_string())
    );
    client.purge_client_id_if_invalid(r#"{"error":"invalid_client"}"#);
    assert!(
        client.client_id.read().is_none(),
        "an id restored from a prior DCR must be purgeable"
    );
}

#[test]
fn restore_persisted_client_id_never_overwrites_configured_id() {
    // GIVEN: an operator-configured client_id, AND (pathologically) a
    // different id sitting in the client_id storage file.
    let dir = tempfile::tempdir().unwrap();
    let storage = Arc::new(TokenStorage::new(dir.path().to_path_buf()).unwrap());
    storage
        .save_client_id("cfg", "http://localhost", "stale-on-disk-id")
        .unwrap();
    let client = OAuthClient::new(
        Client::new(),
        "cfg".to_string(),
        "http://localhost".to_string(),
        vec![],
        Arc::clone(&storage),
        OAuthClientConfig {
            client_id: Some("configured-id".to_string()),
            client_secret: None,
            token_refresh_buffer_secs: 300,
            ..Default::default()
        },
    );

    // WHEN: `initialize()`'s restore step runs.
    client.restore_persisted_client_id();

    // THEN: the configured id is untouched -- restore is a no-op when a
    // client_id is already set -- and it remains non-purgeable.
    assert_eq!(
        client.client_id.read().clone(),
        Some("configured-id".to_string())
    );
    client.purge_client_id_if_invalid(r#"{"error":"invalid_client"}"#);
    assert_eq!(
        client.client_id.read().clone(),
        Some("configured-id".to_string()),
        "configured client_id must survive purge even with a stale disk record"
    );
}

#[test]
fn purge_is_noop_without_invalid_client_marker() {
    // GIVEN: any client with a persisted id.
    let dir = tempfile::tempdir().unwrap();
    let storage = Arc::new(TokenStorage::new(dir.path().to_path_buf()).unwrap());
    let client = OAuthClient::new(
        Client::new(),
        "dyn".to_string(),
        "http://localhost".to_string(),
        vec![],
        Arc::clone(&storage),
        OAuthClientConfig {
            client_id: Some("keep-me".to_string()),
            client_secret: None,
            token_refresh_buffer_secs: 300,
            ..Default::default()
        },
    );

    // WHEN: the error body is unrelated (e.g. invalid_grant).
    client.purge_client_id_if_invalid(r#"{"error":"invalid_grant"}"#);

    // THEN: nothing is purged.
    assert_eq!(client.client_id.read().clone(), Some("keep-me".to_string()));
}

// =========================================================================
// RFC 8707 Resource Indicator (issue #369)
// =========================================================================

fn resource_test_client(resource_url: &str) -> OAuthClient {
    let dir = tempfile::tempdir().unwrap();
    let storage = Arc::new(TokenStorage::new(dir.path().to_path_buf()).unwrap());
    OAuthClient::new(
        Client::new(),
        "res-test".to_string(),
        resource_url.to_string(),
        vec!["openid".to_string()],
        storage,
        OAuthClientConfig {
            token_refresh_buffer_secs: 300,
            ..Default::default()
        },
    )
}

fn protected_resource(resource: &str) -> ProtectedResourceMetadata {
    ProtectedResourceMetadata {
        resource: resource.to_string(),
        authorization_servers: vec![],
        bearer_methods_supported: vec![],
        scopes_supported: vec![],
    }
}

/// The authorization URL MUST carry the RFC 8707 `resource` parameter, using
/// the canonical identifier from discovered protected-resource metadata. This
/// is the exact regression from issue #369: without it, strict providers
/// (e.g. kapa.ai) reject the flow with `server_error`.
#[test]
fn authorize_url_includes_resource_indicator_from_metadata() {
    let mut client = resource_test_client("https://influxdb-docs.mcp.kapa.ai");
    client.resource_metadata = Some(protected_resource("https://influxdb-docs.mcp.kapa.ai/"));

    let url = client
        .build_authorize_url(
            "https://mcp.kapa.ai/auth/public/authorize",
            "client-abc",
            "http://localhost:36721/oauth/callback",
            "state-xyz",
            "challenge-123",
        )
        .expect("URL should build");

    let resource = url
        .query_pairs()
        .find(|(k, _)| k == "resource")
        .map(|(_, v)| v.into_owned());
    assert_eq!(
        resource.as_deref(),
        Some("https://influxdb-docs.mcp.kapa.ai/"),
        "authorize URL must include the RFC 8707 resource indicator (issue #369)"
    );

    // Sanity: the pre-existing params survive the extraction refactor.
    let keys: Vec<String> = url.query_pairs().map(|(k, _)| k.into_owned()).collect();
    for expected in [
        "response_type",
        "client_id",
        "redirect_uri",
        "state",
        "code_challenge",
        "code_challenge_method",
        "scope",
        "resource",
    ] {
        assert!(keys.contains(&expected.to_string()), "missing {expected}");
    }
}

/// When protected-resource metadata was never discovered, the indicator falls
/// back to the configured MCP endpoint URL rather than being dropped.
#[test]
fn authorize_url_resource_falls_back_to_endpoint_url() {
    let client = resource_test_client("https://example.test/mcp");

    let url = client
        .build_authorize_url(
            "https://auth.example.test/authorize",
            "cid",
            "http://localhost:5000/oauth/callback",
            "st",
            "ch",
        )
        .expect("URL should build");

    let resource = url
        .query_pairs()
        .find(|(k, _)| k == "resource")
        .map(|(_, v)| v.into_owned());
    assert_eq!(resource.as_deref(), Some("https://example.test/mcp"));
}

/// Metadata `resource` wins over the raw endpoint URL when both are available.
#[test]
fn resource_indicator_prefers_metadata_over_url() {
    let mut client = resource_test_client("https://raw.example.test/mcp");
    assert_eq!(client.resource_indicator(), "https://raw.example.test/mcp");

    client.resource_metadata = Some(protected_resource("https://canonical.example.test/"));
    assert_eq!(
        client.resource_indicator(),
        "https://canonical.example.test/"
    );
}

fn param<'a>(params: &'a [(&'static str, String)], key: &str) -> Option<&'a str> {
    params
        .iter()
        .find(|(k, _)| *k == key)
        .map(|(_, v)| v.as_str())
}

fn secret_client(resource_url: &str, secret: &str) -> OAuthClient {
    let dir = tempfile::tempdir().unwrap();
    let storage = Arc::new(TokenStorage::new(dir.path().to_path_buf()).unwrap());
    OAuthClient::new(
        Client::new(),
        "res-test".to_string(),
        resource_url.to_string(),
        vec!["openid".to_string()],
        storage,
        OAuthClientConfig {
            client_secret: Some(secret.to_string()),
            token_refresh_buffer_secs: 300,
            ..Default::default()
        },
    )
}

/// The `authorization_code` token-exchange body MUST carry `resource` (issue
/// #369) alongside the standard grant params.
#[test]
fn token_exchange_params_include_resource() {
    let mut client = resource_test_client("https://mcp.example.test/");
    client.resource_metadata = Some(protected_resource("https://canonical.example.test/"));

    let params = client.token_exchange_params(
        "auth-code",
        "http://localhost:9/oauth/callback",
        "cid",
        "verifier",
    );

    assert_eq!(param(&params, "grant_type"), Some("authorization_code"));
    assert_eq!(param(&params, "code"), Some("auth-code"));
    assert_eq!(param(&params, "code_verifier"), Some("verifier"));
    assert_eq!(
        param(&params, "resource"),
        Some("https://canonical.example.test/"),
        "token exchange must send the RFC 8707 resource indicator"
    );
    // No secret configured -> no client_secret leaked into the body.
    assert_eq!(param(&params, "client_secret"), None);
}

/// The `refresh_token` body MUST carry `resource` so refreshed tokens stay
/// audience-bound (issue #369), and forward a configured `client_secret`.
#[test]
fn refresh_params_include_resource_and_secret() {
    let client = secret_client("https://mcp.example.test/", "s3cr3t");

    let params = client.refresh_params("refresh-abc", "cid");

    assert_eq!(param(&params, "grant_type"), Some("refresh_token"));
    assert_eq!(param(&params, "refresh_token"), Some("refresh-abc"));
    assert_eq!(param(&params, "client_secret"), Some("s3cr3t"));
    assert_eq!(
        param(&params, "resource"),
        Some("https://mcp.example.test/"),
        "refresh must send the RFC 8707 resource indicator"
    );
}

/// The `client_credentials` body MUST carry `resource` — the exact gap the
/// external review caught before ship (issue #369).
#[test]
fn client_credentials_params_include_resource() {
    let mut client = resource_test_client("https://mcp.example.test/");
    client.resource_metadata = Some(protected_resource("https://canonical.example.test/"));

    let params = client.client_credentials_params("cid");

    assert_eq!(param(&params, "grant_type"), Some("client_credentials"));
    assert_eq!(param(&params, "client_id"), Some("cid"));
    assert_eq!(param(&params, "scope"), Some("openid"));
    assert_eq!(
        param(&params, "resource"),
        Some("https://canonical.example.test/"),
        "client_credentials must send the RFC 8707 resource indicator"
    );
}

// =========================================================================
// Credentials are keyed by the issuer that granted them (MCP 2026-07-28)
// =========================================================================

/// Build a client whose authorization server has already been discovered.
///
/// `initialize` is what normally sets `auth_metadata`, and it needs a live
/// authorization server. These tests are about which key the storage calls
/// use once discovery has happened, so they set the outcome of discovery
/// directly rather than standing a server up to produce it.
fn test_auth_metadata(issuer: &str) -> AuthorizationServerMetadata {
    serde_json::from_value(serde_json::json!({
        "issuer": issuer,
        "authorization_endpoint": format!("{issuer}/authorize"),
        "token_endpoint": format!("{issuer}/token"),
    }))
    .unwrap()
}

fn client_at_issuer(dir: &std::path::Path, issuer: &str) -> OAuthClient {
    let storage = Arc::new(TokenStorage::new(dir.to_path_buf()).unwrap());
    let mut client = OAuthClient::new(
        Client::new(),
        "test-backend".to_string(),
        "https://backend.example.com/mcp".to_string(),
        vec![],
        storage,
        OAuthClientConfig::default(),
    );
    client.auth_metadata = Some(test_auth_metadata(issuer));
    client
}

#[test]
fn a_client_id_is_read_back_under_the_issuer_that_registered_it() {
    // The stable half. Keying must not drift between runs, or the gateway
    // re-registers on every restart and pops a browser tab each time.
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path().to_path_buf();
    let issuer = "https://auth.example.com";

    let client = client_at_issuer(&dir, issuer);
    client
        .storage
        .save_client_id(
            &storage_key("test-backend", issuer),
            "https://backend.example.com/mcp",
            "cid-from-this-issuer",
        )
        .unwrap();

    client.restore_persisted_client_id();

    assert_eq!(
        client.client_id.read().clone(),
        Some("cid-from-this-issuer".to_string()),
        "a registration made against this issuer must be found again"
    );
}

#[test]
fn a_client_id_from_another_issuer_is_not_reused() {
    // The rule this exists for: a client MUST NOT reuse a credential with a
    // different authorization server, and MUST re-register when it changes.
    // Keyed by backend alone, moving a backend to a new authorization server
    // silently presents a client id that server never issued.
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path().to_path_buf();

    let other = client_at_issuer(&dir, "https://auth.example.com");
    other
        .storage
        .save_client_id(
            &storage_key("test-backend", "https://auth.example.com"),
            "https://backend.example.com/mcp",
            "cid-from-the-old-issuer",
        )
        .unwrap();

    let client = client_at_issuer(&dir, "https://auth.other-as.test");
    client.restore_persisted_client_id();

    assert_eq!(
        client.client_id.read().clone(),
        None,
        "the same backend behind a different authorization server must \
         re-register, not inherit the previous server's client id"
    );
}

#[test]
fn a_client_id_stored_without_an_issuer_is_not_reused() {
    // Upgrade behaviour, stated so it is a decision rather than a surprise:
    // a credential written by a version that keyed on the backend alone
    // cannot be attributed to any issuer, so it is not served to one. The
    // gateway re-registers, which is what the specification asks for.
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path().to_path_buf();

    let client = client_at_issuer(&dir, "https://auth.example.com");
    client
        .storage
        .save_client_id(
            "test-backend",
            "https://backend.example.com/mcp",
            "cid-from-before-the-upgrade",
        )
        .unwrap();

    client.restore_persisted_client_id();

    assert_eq!(client.client_id.read().clone(), None);
}

// =============================================================================
// Re-initializing onto a different authorization server (found in review, v4.0.0)
// =============================================================================

fn injected_token() -> TokenInfo {
    TokenInfo::from_response(
        "token-from-the-previous-issuer".to_string(),
        Some("Bearer".to_string()),
        Some("refresh-from-the-previous-issuer".to_string()),
        Some(3600),
        None,
    )
}

#[test]
fn a_different_issuer_drops_the_previous_issuers_token_and_registered_id() {
    let dir = tempfile::tempdir().unwrap();
    let client = client_at_issuer(dir.path(), "https://as-two.invalid-test");
    *client.current_token.write() = Some(injected_token());
    *client.client_id.write() = Some("cid-registered-with-as-one".to_string());
    *client.client_id_source.write() = Some(ClientIdSource::Registered);

    client.drop_credentials_from_other_issuer(Some("https://as-one.invalid-test"));

    assert!(
        client.current_token.read().is_none(),
        "a token issued by the previous authorization server must not survive the change"
    );
    assert!(
        client.client_id.read().is_none(),
        "a client id registered with the previous server must not survive the change"
    );
}

#[test]
fn the_same_issuer_keeps_the_credentials_it_already_holds() {
    let dir = tempfile::tempdir().unwrap();
    let client = client_at_issuer(dir.path(), "https://as-one.invalid-test");
    *client.current_token.write() = Some(injected_token());

    client.drop_credentials_from_other_issuer(Some("https://as-one.invalid-test"));

    assert!(
        client.current_token.read().is_some(),
        "an unchanged issuer must not cost the caller its token"
    );
}

#[test]
fn a_configured_client_id_belongs_to_the_operator_and_survives() {
    let dir = tempfile::tempdir().unwrap();
    let client = client_at_issuer(dir.path(), "https://as-two.invalid-test");
    *client.client_id.write() = Some("cid-the-operator-configured".to_string());
    *client.client_id_source.write() = Some(ClientIdSource::Configured);

    client.drop_credentials_from_other_issuer(Some("https://as-one.invalid-test"));

    assert_eq!(
        client.client_id.read().as_deref(),
        Some("cid-the-operator-configured"),
        "a configured client id is not the previous issuer's to take away"
    );
}

// =========================================================================
// Issuer provenance through `initialize`
// =========================================================================

/// What the protected-resource document says, which is what decides where
/// `initialize` gets its issuer string from. Three states because there are
/// three assignment sites, and an `Option` collapses two of them.
#[derive(Clone)]
enum ResourceDocument {
    /// No document at all: the endpoint answers 404.
    Absent,
    /// A valid document that names no authorization server.
    WithoutAuthorizationServer,
    /// A valid document advertising this authorization server identifier.
    Advertising(String),
}

/// Serve both well-known documents from one address: the protected-resource
/// document described by `resource_document`, and authorization-server
/// metadata claiming `issuer_claimed`.
///
/// Serving address and claimed identity are separate parameters so a test can
/// make them differ by exactly one character.
async fn serve_oauth_documents(
    base: &str,
    resource_document: ResourceDocument,
    issuer_claimed: &str,
) -> String {
    use axum::{Router, response::IntoResponse, routing::get};

    let addr: std::net::SocketAddr = base.trim_start_matches("http://").parse().unwrap();
    let listener = tokio::net::TcpListener::bind(addr).await.unwrap();

    let as_body = serde_json::json!({
        "issuer": issuer_claimed,
        "authorization_endpoint": format!("{issuer_claimed}authorize"),
        "token_endpoint": format!("{issuer_claimed}token"),
    });
    let resource = base.to_string();
    let prm_body = match resource_document {
        ResourceDocument::Absent => None,
        ResourceDocument::WithoutAuthorizationServer => {
            Some(serde_json::json!({ "resource": resource }))
        }
        ResourceDocument::Advertising(auth_server) => Some(
            serde_json::json!({ "resource": resource, "authorization_servers": [auth_server] }),
        ),
    };

    let app = Router::new()
        .route(
            "/.well-known/oauth-authorization-server",
            get(move || {
                let body = as_body.clone();
                async move { axum::Json(body) }
            }),
        )
        .route(
            "/.well-known/oauth-protected-resource",
            get(move || {
                let body = prm_body.clone();
                async move {
                    // No document is the fallback path, not an empty one: an
                    // empty body would parse into metadata advertising nothing.
                    body.map_or_else(
                        || axum::http::StatusCode::NOT_FOUND.into_response(),
                        |b| axum::Json(b).into_response(),
                    )
                }
            }),
        );

    tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });
    base.to_string()
}

fn client_for(resource_url: &str, dir: &std::path::Path) -> OAuthClient {
    OAuthClient::new(
        Client::new(),
        "issuer-provenance".to_string(),
        resource_url.to_string(),
        vec![],
        Arc::new(TokenStorage::new(dir.to_path_buf()).unwrap()),
        OAuthClientConfig::default(),
    )
}

async fn free_addr() -> String {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    drop(listener);
    format!("http://{addr}")
}

/// The comparison arm is only half the control: which arm runs is decided by
/// three assignments in `initialize`, and a mis-tagged advertised identifier
/// would leave every metadata test green. Driven end to end from the resource
/// URL so the classification itself is under test.
#[tokio::test]
async fn an_issuer_advertised_by_protected_resource_metadata_is_compared_exactly() {
    let base = free_addr().await;
    let served = serve_oauth_documents(
        &base,
        ResourceDocument::Advertising(base.clone()),
        &format!("{base}/"),
    )
    .await;
    let dir = tempfile::tempdir().unwrap();
    let mut client = client_for(&format!("{served}/mcp"), dir.path());

    let err = client
        .initialize()
        .await
        .expect_err("an advertised identifier differing by a trailing slash must be refused");
    assert!(
        err.to_string().contains("issuer mismatch"),
        "unexpected error: {err}"
    );
}

/// Same documents, minus the advertisement. Nothing then reflects the server's
/// own spelling, so the synthesised origin tolerates the slash and an Auth0-
/// shaped server stays reachable.
#[tokio::test]
async fn an_issuer_reached_by_the_origin_fallback_tolerates_a_trailing_slash() {
    let base = free_addr().await;
    let served = serve_oauth_documents(&base, ResourceDocument::Absent, &format!("{base}/")).await;
    let dir = tempfile::tempdir().unwrap();
    let mut client = client_for(&format!("{served}/mcp"), dir.path());

    client
        .initialize()
        .await
        .expect("the origin fallback tolerates a trailing slash");
}

/// The third assignment site: a valid protected-resource document that names no
/// authorization server. It reaches the same fallback as a missing document,
/// but by a different branch, and a mis-tag there would be invisible to both
/// tests above.
#[tokio::test]
async fn resource_metadata_naming_no_authorization_server_falls_back_to_the_origin() {
    let base = free_addr().await;
    let served = serve_oauth_documents(
        &base,
        ResourceDocument::WithoutAuthorizationServer,
        &format!("{base}/"),
    )
    .await;
    let dir = tempfile::tempdir().unwrap();
    let mut client = client_for(&format!("{served}/mcp"), dir.path());

    client
        .initialize()
        .await
        .expect("a document naming no authorization server falls back to the origin");
}

// =========================================================================
// Refresh keeps the refresh token when the provider does not rotate it
// (RFC 6749 §6: the server MAY issue a new one, and may omit it)
// =========================================================================

/// A token endpoint that answers every `refresh_token` grant with a fresh
/// access token. Tests call the renewal path directly, so each call refreshes.
/// It returns `rotate_once` as a new refresh token on the first refresh only
/// and omits the field otherwise. Every other grant is refused, so a test cannot
/// pass through the `client_credentials` fallback. Returns the issuer URL and
/// the refresh tokens the endpoint received, in order.
async fn serve_refresh_endpoint(
    rotate_once: Option<&'static str>,
) -> (String, Arc<std::sync::Mutex<Vec<String>>>) {
    use axum::{Router, response::IntoResponse, routing::post};
    use std::collections::HashMap;

    let seen = Arc::new(std::sync::Mutex::new(Vec::new()));
    let log = Arc::clone(&seen);
    let app = Router::new().route(
        "/token",
        post(move |axum::Form(form): axum::Form<HashMap<String, String>>| {
            let log = Arc::clone(&log);
            async move {
                if form.get("grant_type").map(String::as_str) != Some("refresh_token") {
                    return axum::http::StatusCode::BAD_REQUEST.into_response();
                }
                let first = {
                    let mut seen = log.lock().unwrap();
                    seen.push(form.get("refresh_token").cloned().unwrap_or_default());
                    seen.len() == 1
                };
                let mut body = serde_json::json!({
                    "access_token": "fresh-access",
                    "token_type": "Bearer",
                    "expires_in": 30,
                });
                if let (true, Some(rt)) = (first, rotate_once) {
                    body["refresh_token"] = serde_json::json!(rt);
                }
                axum::Json(body).into_response()
            }
        }),
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let issuer = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });
    (issuer, seen)
}

/// A client at `issuer` holding an expired access token and refresh token `rt`.
fn client_holding_refresh_token(dir: &std::path::Path, issuer: &str, rt: &str) -> OAuthClient {
    let client = client_at_issuer(dir, issuer);
    *client.client_id.write() = Some("cid".to_string());
    *client.current_token.write() = Some(TokenInfo::from_response(
        "stale-access".to_string(),
        None,
        Some(rt.to_string()),
        Some(0),
        None,
    ));
    client
}

fn stored_refresh_token(client: &OAuthClient, issuer: &str) -> Option<String> {
    client
        .storage
        .load(
            &storage_key("test-backend", issuer),
            "https://backend.example.com/mcp",
        )
        .and_then(|t| t.refresh_token)
}

#[tokio::test]
async fn a_refresh_without_a_new_refresh_token_keeps_the_old_one() {
    let (issuer, seen) = serve_refresh_endpoint(None).await;
    let tmp = tempfile::tempdir().unwrap();
    let client = client_holding_refresh_token(tmp.path(), &issuer, "rt-1");

    assert!(client.attempt_background_renewal().await, "first refresh");
    assert!(
        client.attempt_background_renewal().await,
        "second refresh must not need interactive authorization"
    );

    assert_eq!(*seen.lock().unwrap(), vec!["rt-1", "rt-1"]);
    let held = client.current_token.read().clone().unwrap();
    assert_eq!(held.access_token, "fresh-access");
    assert_eq!(held.refresh_token.as_deref(), Some("rt-1"));
    assert_eq!(
        stored_refresh_token(&client, &issuer).as_deref(),
        Some("rt-1"),
        "the saved token must keep the refresh token too"
    );
}

#[tokio::test]
async fn a_rotated_refresh_token_replaces_the_old_one() {
    // Rotates on the first refresh, omits on the second: the new token must
    // replace the old one and then be the one kept.
    let (issuer, seen) = serve_refresh_endpoint(Some("rt-2")).await;
    let tmp = tempfile::tempdir().unwrap();
    let client = client_holding_refresh_token(tmp.path(), &issuer, "rt-1");

    assert!(client.attempt_background_renewal().await, "first refresh");
    assert!(client.attempt_background_renewal().await, "second refresh");
    assert!(client.attempt_background_renewal().await, "third refresh");

    assert_eq!(*seen.lock().unwrap(), vec!["rt-1", "rt-2", "rt-2"]);
    assert_eq!(
        client.current_token.read().clone().unwrap().refresh_token.as_deref(),
        Some("rt-2")
    );
    assert_eq!(stored_refresh_token(&client, &issuer).as_deref(), Some("rt-2"));
}
