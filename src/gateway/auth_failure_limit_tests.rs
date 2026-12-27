// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! The limit on failed logins, through the real router: ten different wrong
//! credentials from one address, then 429 until the minute ends.

use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use axum::body::Body;
use axum::extract::ConnectInfo;
use axum::http::{HeaderValue, Request, StatusCode, header};
use axum::response::Response;
use serde_json::json;
use tower::ServiceExt;

use crate::config::{ApiKeyConfig, AuthConfig};
use crate::gateway::oauth::{AgentDefinition, AgentRegistry};
use crate::gateway::router::tests::{FixtureDir, audience_state};
use crate::gateway::router::{AppState, create_router};
use crate::key_server::KeyServer;
use crate::key_server::oidc_test_harness::{ADMIN, Harness, ISS_A, config_yaml};

const KEY: &str = "limit-known-key-0123456789";
const NEW_KEY: &str = "limit-new-key-0123456789";
const PEER: &str = "192.0.2.1";
const PROXY: &str = "192.0.2.10";
const REVOKE: &str = "/auth/tokens?issuer=a&subject=b";
const AGENT_SECRET: &str = "limit-agent-secret-0123456789abcdef";
const LIMITED: StatusCode = StatusCode::TOO_MANY_REQUESTS;
const REFUSED: StatusCode = StatusCode::UNAUTHORIZED;

type Gateway = (Arc<AppState>, FixtureDir);

fn key(secret: &str) -> ApiKeyConfig {
    ApiKeyConfig {
        key_sha256: Some(crate::config::api_key_digest_spec(secret.as_bytes())),
        name: secret.to_string(),
        backends: vec!["*".to_string()],
        ..Default::default()
    }
}

fn auth(public_paths: &[&str], keys: Vec<ApiKeyConfig>) -> AuthConfig {
    AuthConfig {
        enabled: true,
        bearer_token: Some("limit-static-bearer-0123456789".to_string()),
        api_keys: keys,
        public_paths: public_paths
            .iter()
            .map(|path| (*path).to_string())
            .collect(),
        ..AuthConfig::default()
    }
}

/// `/mcp` asks for a credential.
async fn protected(key_server: Option<Arc<KeyServer>>) -> Gateway {
    let auth = auth(&["/health"], vec![key(KEY), key(NEW_KEY)]);
    audience_state(&auth, (key_server, None), |meta| meta).await
}

/// `/mcp` is public, and agent authentication is on.
async fn with_agents(key_server: Option<Arc<KeyServer>>) -> Gateway {
    let auth = auth(&["/mcp"], vec![key(KEY), key(NEW_KEY)]);
    agent_gateway(&auth, key_server).await
}

/// Agent authentication is on, in front of whatever `auth` asks for.
async fn agent_gateway(auth: &AuthConfig, key_server: Option<Arc<KeyServer>>) -> Gateway {
    let registry = AgentRegistry::new();
    registry.register(AgentDefinition {
        client_id: "agent".to_string(),
        name: "agent".to_string(),
        hs256_secret: Some(AGENT_SECRET.to_string()),
        rs256_public_key: None,
        scopes: vec![],
        issuer: None,
        audience: Some("limit".to_string()),
    });
    audience_state(auth, (key_server, Some(Arc::new(registry))), |meta| meta).await
}

/// A key server that takes company tokens as bearers.
async fn company() -> Harness {
    Harness::start(&company_yaml()).await
}

fn company_yaml() -> String {
    let extra = format!(
        "delegated_bearer: true\npolicies:\n  - match: {{ issuer: \"{ISS_A}\" }}\n    \
         scopes: {{ backends: [\"*\"], tools: [\"*\"], rate_limit: 0 }}\n"
    );
    config_yaml("[]", &extra)
}

fn now() -> i64 {
    let secs = crate::clock::unix_secs().expect("a clock after the epoch");
    i64::try_from(secs).expect("seconds fit i64")
}

fn agent_token(secret: &str, expires_at: i64) -> String {
    let claims =
        json!({ "sub": "agent", "exp": expires_at, "iat": expires_at - 7200, "aud": "limit" });
    jsonwebtoken::encode(
        &jsonwebtoken::Header::new(jsonwebtoken::Algorithm::HS256),
        &claims,
        &jsonwebtoken::EncodingKey::from_secret(secret.as_bytes()),
    )
    .expect("sign an agent token")
}

fn wrong(n: usize) -> String {
    format!("limit-wrong-credential-{n:02}")
}

fn from_peer(request: axum::http::request::Builder, peer: &str) -> axum::http::request::Builder {
    let peer: IpAddr = peer.parse().expect("an address");
    request.extension(ConnectInfo(SocketAddr::new(peer, 40_000)))
}

/// `POST /mcp` from `peer`, forwarded through `lines` of `X-Forwarded-For`.
fn post(peer: &str, lines: &[&[u8]], bearer: &str) -> Request<Body> {
    let mut request = from_peer(Request::post("/mcp"), peer)
        .header(header::CONTENT_TYPE, "application/json")
        .header(header::AUTHORIZATION, format!("Bearer {bearer}"));
    for line in lines {
        let line = HeaderValue::from_bytes(line).expect("a header value");
        request = request.header("x-forwarded-for", line);
    }
    let body = json!({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {
        "protocolVersion": "2025-06-18",
        "capabilities": {},
        "clientInfo": {"name": "login-limit-test", "version": "1"}
    }});
    request
        .body(Body::from(body.to_string()))
        .expect("request builds")
}

async fn send(state: &Arc<AppState>, request: Request<Body>) -> Response {
    create_router(Arc::clone(state))
        .oneshot(request)
        .await
        .expect("the router answers")
}

async fn login(state: &Arc<AppState>, peer: &str, bearer: &str) -> StatusCode {
    send(state, post(peer, &[], bearer)).await.status()
}

async fn forwarded(state: &Arc<AppState>, peer: &str, line: &str, bearer: &str) -> StatusCode {
    let request = post(peer, &[line.as_bytes()], bearer);
    send(state, request).await.status()
}

/// A `DELETE` of the key server's, as its admin.
async fn delete(state: &Arc<AppState>, peer: &str, uri: &str, bearer: &str) -> StatusCode {
    let request = from_peer(Request::delete(uri), peer)
        .header(header::AUTHORIZATION, format!("Bearer {bearer}"))
        .body(Body::empty())
        .expect("request builds");
    send(state, request).await.status()
}

/// Ten different wrong credentials from `peer`, each checked and refused.
async fn block(state: &Arc<AppState>, peer: &str) {
    for n in 0..10 {
        assert_eq!(login(state, peer, &wrong(n)).await, REFUSED, "guess {n}");
    }
}

fn trust(state: &AppState, proxies: &[&str]) {
    let mut config = (*state.live_config.get()).clone();
    config.security.caller_identity.trusted_proxies = proxies
        .iter()
        .map(|proxy| proxy.parse().expect("an address"))
        .collect();
    state.live_config.set(config);
}

/// How many of `bearers`, sent at once from one address, got 401 and 429.
async fn burst(state: &Arc<AppState>, bearers: Vec<String>) -> (usize, usize) {
    let mut tasks = tokio::task::JoinSet::new();
    for bearer in bearers {
        let state = Arc::clone(state);
        tasks.spawn(async move { login(&state, PEER, &bearer).await });
    }
    let statuses = tasks.join_all().await;
    let count = |wanted| statuses.iter().filter(|status| **status == wanted).count();
    (count(REFUSED), count(LIMITED))
}

#[tokio::test]
async fn the_eleventh_wrong_credential_gets_429() {
    let (closed, _dir) = protected(None).await;
    let (open, _open_dir) = {
        let auth = auth(&["/mcp"], vec![key(KEY)]);
        audience_state(&auth, (None, None), |meta| meta).await
    };
    for state in [closed, open] {
        block(&state, PEER).await;
        let refused = send(&state, post(PEER, &[], &wrong(10))).await;
        assert_eq!(refused.status(), LIMITED);
        assert_eq!(
            refused.headers().get(header::RETRY_AFTER),
            Some(&HeaderValue::from_static("60"))
        );
        assert_eq!(login(&state, PEER, &wrong(0)).await, LIMITED);
        assert_eq!(login(&state, "192.0.2.2", &wrong(0)).await, REFUSED);
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn parallel_guesses_get_exactly_ten_checks() {
    let (state, _dir) = protected(None).await;
    let guesses = (0..50).map(wrong).collect();
    assert_eq!(burst(&state, guesses).await, (10, 40));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn parallel_agent_guesses_get_exactly_ten_checks() {
    let harness = company().await;
    let (state, _dir) = with_agents(Some(Arc::clone(&harness.ks))).await;
    let expires_at = now() + 3600;
    let guesses = (0..50)
        .map(|n| agent_token(&wrong(n).repeat(2), expires_at))
        .collect();
    assert_eq!(burst(&state, guesses).await, (10, 40));
}

#[tokio::test]
async fn a_new_valid_key_waits_while_the_address_is_blocked() {
    let (state, _dir) = protected(None).await;
    block(&state, PEER).await;
    assert_eq!(login(&state, PEER, NEW_KEY).await, LIMITED);
    tokio::time::pause();
    tokio::time::advance(Duration::from_secs(61)).await;
    tokio::time::resume();
    assert_eq!(login(&state, PEER, NEW_KEY).await, StatusCode::OK);
}

/// The adapter refuses the first request on its own; that must not read as a
/// login.
#[tokio::test]
async fn a_guess_refused_before_its_check_is_not_remembered() {
    let (state, _dir) = with_agents(None).await;
    let accounts: crate::config::Config = crate::yaml::from_str(
        r"
accounts:
  schema_version: accounts.v1
  enabled: false
  deployment: single_process
  instance_id: limit-fixture
  store_dir: /unused/limit-fixture-store
  authority_dir: /unused/limit-fixture-authority
  current_key_id: primary
  keys:
    primary: env:LIMIT_FIXTURE_STORE
  adapters:
    - kind: openwebui_signed_header
      installation_id: fixture-installation
      header: x-openwebui-assertion
      issuer: open-webui
      hmac_secret_ref: env:LIMIT_FIXTURE_HMAC
      allowed_api_key_names: [owui]
",
    )
    .expect("the adapter config parses");
    let mut config = (*state.live_config.get()).clone();
    config.accounts = accounts.accounts;
    state.live_config.set(config);

    let mut first = post(PEER, &[], &wrong(0));
    first.headers_mut().insert(
        "x-openwebui-assertion",
        HeaderValue::from_static("not-an-assertion"),
    );
    let refused = send(&state, first).await.status();
    assert!(refused.is_client_error(), "{refused}");
    for n in 1..10 {
        assert_eq!(login(&state, PEER, &wrong(n)).await, REFUSED);
    }
    assert_eq!(login(&state, PEER, &wrong(0)).await, LIMITED);
}

#[tokio::test]
async fn an_admin_guess_with_a_bad_query_is_not_remembered() {
    let harness = company().await;
    let (state, _dir) = protected(Some(Arc::clone(&harness.ks))).await;
    let refused = delete(&state, PEER, "/auth/tokens?issuer=a", &wrong(0)).await;
    assert!(refused.is_client_error(), "{refused}");
    for n in 1..10 {
        assert_eq!(delete(&state, PEER, REVOKE, &wrong(n)).await, REFUSED);
    }
    assert_eq!(delete(&state, PEER, REVOKE, &wrong(0)).await, LIMITED);
}

#[tokio::test]
async fn a_credential_accepted_in_one_place_is_not_remembered_in_another() {
    let harness = company().await;
    let (state, _dir) = with_agents(Some(Arc::clone(&harness.ks))).await;
    let agent = agent_token(AGENT_SECRET, now() + 3600);
    let costs = |bearer: String| {
        from_peer(Request::get("/api/costs"), PEER)
            .header(header::AUTHORIZATION, format!("Bearer {bearer}"))
            .body(Body::empty())
            .expect("request builds")
    };
    // Each is accepted once, in its own place. The agent layer still wants an
    // agent token behind the gateway key, so its answer is not read here.
    login(&state, PEER, KEY).await;
    assert_eq!(login(&state, PEER, &agent).await, StatusCode::OK);
    let admin = delete(&state, PEER, REVOKE, ADMIN).await;
    assert!(admin.is_success(), "{admin}");

    block(&state, PEER).await;
    assert_eq!(delete(&state, PEER, REVOKE, KEY).await, LIMITED);
    assert_eq!(delete(&state, PEER, REVOKE, &agent).await, LIMITED);
    assert_eq!(login(&state, PEER, ADMIN).await, LIMITED);
    let elsewhere = send(&state, costs(agent)).await.status();
    assert_eq!(elsewhere, LIMITED, "an agent token on a protected path");
}

#[tokio::test]
async fn the_last_forwarded_line_is_read_first() {
    let (state, _dir) = protected(None).await;
    trust(&state, &[PROXY]);
    let through = |n: usize, client: &str, bearer: String| {
        let left = format!("203.0.113.{n}");
        let last = format!("203.0.113.{n},  {client} , {PROXY} ");
        post(PROXY, &[left.as_bytes(), last.as_bytes()], &bearer)
    };
    for n in 0..10 {
        let guess = send(&state, through(n, "198.51.100.1", wrong(n))).await;
        assert_eq!(guess.status(), REFUSED);
    }
    let blocked = send(&state, through(10, "198.51.100.1", wrong(10))).await;
    assert_eq!(blocked.status(), LIMITED);
    let other = send(&state, through(10, "198.51.100.2", wrong(10))).await;
    assert_eq!(other.status(), REFUSED);
}

#[tokio::test]
async fn odd_bytes_on_the_left_do_not_change_the_address() {
    let (state, _dir) = protected(None).await;
    trust(&state, &[PROXY]);
    let through = |n: u8, bearer: String| {
        let mut line = vec![0xf0 + n, 0xff];
        line.extend_from_slice(b", 198.51.100.1");
        post(PROXY, &[&line], &bearer)
    };
    for n in 0..10 {
        let guess = send(&state, through(n, wrong(n.into()))).await;
        assert_eq!(guess.status(), REFUSED);
    }
    let blocked = send(&state, through(10, wrong(10))).await;
    assert_eq!(blocked.status(), LIMITED);
    assert_eq!(
        forwarded(&state, PROXY, "198.51.100.1", &wrong(10)).await,
        LIMITED
    );
}

#[tokio::test]
async fn a_mapped_ipv4_proxy_is_recognised_in_the_chain() {
    let (state, _dir) = protected(None).await;
    trust(&state, &[PROXY, "192.0.2.11"]);
    let chain = "198.51.100.1, ::ffff:192.0.2.11";
    for n in 0..10 {
        assert_eq!(forwarded(&state, PROXY, chain, &wrong(n)).await, REFUSED);
    }
    let direct = forwarded(&state, PROXY, "198.51.100.1", &wrong(10)).await;
    assert_eq!(direct, LIMITED);
}

#[tokio::test]
async fn mapped_and_plain_ipv4_share_a_count() {
    let (state, _dir) = protected(None).await;
    for n in 0..10 {
        let peer = ["::ffff:192.0.2.1", PEER][n % 2];
        assert_eq!(login(&state, peer, &wrong(n)).await, REFUSED);
    }
    assert_eq!(login(&state, PEER, &wrong(10)).await, LIMITED);
    assert_eq!(login(&state, "::ffff:192.0.2.1", &wrong(10)).await, LIMITED);
}

#[tokio::test]
async fn a_neighbour_of_a_trusted_proxy_is_not_trusted() {
    let (state, _dir) = protected(None).await;
    trust(&state, &["2001:db8:1::1"]);
    for n in 0..11 {
        let claimed = format!("198.51.100.{n}");
        let status = forwarded(&state, "2001:db8:1::2", &claimed, &wrong(n)).await;
        assert_eq!(status, if n < 10 { REFUSED } else { LIMITED }, "guess {n}");
    }
}

#[tokio::test]
async fn forwarded_ipv6_neighbours_in_one_64_share_a_count() {
    let (state, _dir) = protected(None).await;
    trust(&state, &[PROXY]);
    for n in 0..10 {
        let client = format!("2001:db8:2::{n:x}");
        assert_eq!(forwarded(&state, PROXY, &client, &wrong(n)).await, REFUSED);
        let peer = format!("2001:db8:3::{n:x}");
        assert_eq!(login(&state, &peer, &wrong(n)).await, REFUSED);
    }
    let client = "2001:db8:2::ffff";
    assert_eq!(
        forwarded(&state, PROXY, client, &wrong(10)).await,
        LIMITED,
        "forwarded"
    );
    let peer = "2001:db8:3::ffff";
    assert_eq!(login(&state, peer, &wrong(10)).await, LIMITED, "direct");
    assert_eq!(login(&state, "2001:db8:4::1", &wrong(10)).await, REFUSED);
}

#[tokio::test]
async fn a_bracketed_ipv6_client_has_its_own_count() {
    let (state, _dir) = protected(None).await;
    trust(&state, &[PROXY]);
    let client = "[2001:db8:5::1]";
    for n in 0..10 {
        assert_eq!(forwarded(&state, PROXY, client, &wrong(n)).await, REFUSED);
    }
    for same in ["2001:db8:5::1", "[2001:db8:5::1]:443"] {
        assert_eq!(forwarded(&state, PROXY, same, &wrong(10)).await, LIMITED);
    }
    let other = "[2001:db8:6::1]";
    assert_eq!(forwarded(&state, PROXY, other, &wrong(10)).await, REFUSED);
}

#[tokio::test]
async fn loopback_is_limited_too() {
    let (state, _dir) = protected(None).await;
    block(&state, "127.0.0.1").await;
    assert_eq!(login(&state, "127.0.0.1", &wrong(10)).await, LIMITED);
}

#[tokio::test]
async fn a_wrong_agent_token_counts_on_a_public_path() {
    let (state, _dir) = with_agents(None).await;
    let expires_at = now() + 3600;
    for n in 0..11 {
        let guess = agent_token(&wrong(n).repeat(2), expires_at);
        let status = login(&state, PEER, &guess).await;
        assert_eq!(status, if n < 10 { REFUSED } else { LIMITED }, "guess {n}");
    }
}

/// With authentication off, the agent layer alone decides who gets in.
#[tokio::test]
async fn agent_guesses_are_limited_with_authentication_off() {
    // Off from the start: a reload changes the keys, never this switch.
    let (state, _dir) = agent_gateway(&AuthConfig::default(), None).await;
    let off = !state.live_config.generation().auth().enabled;
    assert!(off, "the fixture turned authentication on");
    let expires_at = now() + 3600;
    let known = agent_token(AGENT_SECRET, expires_at);
    assert_eq!(login(&state, PEER, &known).await, StatusCode::OK);
    for n in 0..11 {
        let expired = agent_token(AGENT_SECRET, now() - 3600 - n);
        assert_eq!(login(&state, PEER, &expired).await, REFUSED, "expired {n}");
    }
    let guess = |n: usize| agent_token(&wrong(n).repeat(2), expires_at);
    for n in 0..10 {
        assert_eq!(login(&state, PEER, &guess(n)).await, REFUSED, "guess {n}");
    }
    let refused = send(&state, post(PEER, &[], &guess(10))).await;
    assert_eq!(refused.status(), LIMITED);
    assert_eq!(
        refused.headers().get(header::RETRY_AFTER),
        Some(&HeaderValue::from_static("60"))
    );
    let new = agent_token(AGENT_SECRET, expires_at + 1);
    assert_eq!(login(&state, PEER, &new).await, LIMITED);
    assert_eq!(login(&state, PEER, &known).await, StatusCode::OK);
}

/// Old company tokens carrying the signature of another one: their age is no
/// proof that they were ever real.
#[tokio::test]
async fn a_forged_old_company_token_counts() {
    let harness = company().await;
    let (state, _dir) = protected(Some(Arc::clone(&harness.ks))).await;
    let old = json!({ "iat": now() - 3600 });
    let other = harness.mint(ISS_A, "someone", &old);
    let (_, signature) = other.rsplit_once('.').expect("a signed token");
    for n in 0..11 {
        let token = harness.mint(ISS_A, &format!("forged-{n}"), &old);
        let (body, _) = token.rsplit_once('.').expect("a signed token");
        let status = login(&state, PEER, &format!("{body}.{signature}")).await;
        assert_eq!(status, if n < 10 { REFUSED } else { LIMITED }, "guess {n}");
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn both_admin_delete_routes_are_limited() {
    let harness = company().await;
    let (state, _dir) = protected(Some(Arc::clone(&harness.ks))).await;
    for (uri, peer) in [("/auth/token/some-id", PEER), (REVOKE, "192.0.2.2")] {
        let (statuses, text) = crate::security::metrics_scrape::scrape_if_enabled(async {
            let mut statuses = Vec::new();
            for n in 0..11 {
                statuses.push(delete(&state, peer, uri, &wrong(n)).await);
            }
            statuses
        });
        assert_eq!(statuses[..10], [REFUSED; 10], "{uri}");
        assert_eq!(statuses[10], LIMITED, "{uri}");
        #[cfg(feature = "metrics")]
        {
            use crate::security::metrics_scrape::series;
            let text = text.expect("metrics are on");
            let count = |kind| series(&text, "mcp_auth_failures_total", kind);
            assert_eq!(count(r#"kind="invalid_credential""#), 10, "{uri}: {text}");
            assert_eq!(count(r#"kind="too_many_failures""#), 1, "{uri}: {text}");
        }
        #[cfg(not(feature = "metrics"))]
        assert!(text.is_none());
    }
}

// Guards: these hold without the limit too, and must keep holding with it.

#[tokio::test]
async fn a_known_key_works_while_its_address_is_blocked() {
    let harness = company().await;
    let (state, _dir) = protected(Some(Arc::clone(&harness.ks))).await;
    assert_eq!(login(&state, PEER, KEY).await, StatusCode::OK);
    let admin = delete(&state, PEER, REVOKE, ADMIN).await;
    assert!(admin.is_success(), "{admin}");
    let (exchanged, body) = harness
        .exchange(&harness.mint(ISS_A, "alice", &json!({})))
        .await;
    assert_eq!(exchanged, 200, "{body}");
    let temporary = body["access_token"].as_str().expect("a token");

    block(&state, PEER).await;
    assert_eq!(login(&state, PEER, KEY).await, StatusCode::OK);
    assert_eq!(login(&state, PEER, temporary).await, StatusCode::OK);
    let admin = delete(&state, PEER, REVOKE, ADMIN).await;
    assert!(admin.is_success(), "{admin}");

    let (agents, _agents_dir) = with_agents(None).await;
    let agent = agent_token(AGENT_SECRET, now() + 3600);
    assert_eq!(login(&agents, PEER, &agent).await, StatusCode::OK);
    block(&agents, PEER).await;
    assert_eq!(login(&agents, PEER, &agent).await, StatusCode::OK);
}

#[cfg(feature = "webui")]
#[tokio::test]
async fn a_dashboard_session_works_while_its_address_is_blocked() {
    use crate::gateway::auth::{Now, SESSION_COOKIE, SessionLimits};
    let (state, _dir) = protected(None).await;
    let limits = SessionLimits::from(&state.live_config.get().auth.dashboard_session);
    let handle = state
        .dashboard_bootstrap
        .issue_session_at(Now::read(), &limits);
    block(&state, PEER).await;
    let request = from_peer(Request::get("/ui/api/status"), PEER)
        .header(header::COOKIE, format!("{SESSION_COOKIE}={handle}"))
        .body(Body::empty())
        .expect("request builds");
    assert_eq!(send(&state, request).await.status(), StatusCode::OK);
}

#[cfg(feature = "webui")]
#[tokio::test]
async fn the_login_link_works_while_loopback_is_blocked() {
    let (state, _dir) = protected(None).await;
    block(&state, "127.0.0.1").await;
    let value = state.dashboard_bootstrap.rearm();
    let link = format!("/dashboard?bootstrap={value}");
    let request = from_peer(Request::get(link), "127.0.0.1")
        .body(Body::empty())
        .expect("request builds");
    assert_eq!(send(&state, request).await.status(), StatusCode::SEE_OTHER);
}

#[tokio::test]
async fn one_old_key_retried_never_blocks() {
    let (state, _dir) = protected(None).await;
    for _ in 0..30 {
        assert_eq!(login(&state, PEER, &wrong(0)).await, REFUSED);
    }
    assert_eq!(login(&state, PEER, NEW_KEY).await, StatusCode::OK);
}

#[tokio::test]
async fn expired_credentials_do_not_block() {
    let past = now() - 3600;
    let mut keys = vec![key(NEW_KEY)];
    keys.extend((0..11).map(|n| ApiKeyConfig {
        expires_at: chrono::DateTime::from_timestamp(past, 0),
        ..key(&wrong(n))
    }));
    let harness = company().await;
    let ks = Some(Arc::clone(&harness.ks));
    let (state, _dir) = audience_state(&auth(&["/health"], keys), (ks, None), |meta| meta).await;
    for n in 0..11 {
        assert_eq!(login(&state, PEER, &wrong(n)).await, REFUSED);
        let old = harness.mint(ISS_A, &format!("old-{n}"), &json!({ "iat": past }));
        assert_eq!(login(&state, PEER, &old).await, REFUSED);
    }
    assert_eq!(login(&state, PEER, NEW_KEY).await, StatusCode::OK);

    let (agents, _agents_dir) = with_agents(None).await;
    for n in 0..11 {
        let expired = agent_token(AGENT_SECRET, past - n);
        assert_eq!(login(&agents, PEER, &expired).await, REFUSED);
    }
    let agent = agent_token(AGENT_SECRET, now() + 3600);
    assert_eq!(login(&agents, PEER, &agent).await, StatusCode::OK);
}

/// The gateway accepted these keys, so they are no guesses, though the agent
/// layer behind it wants an agent token and refuses them.
#[tokio::test]
async fn valid_keys_the_agent_layer_refuses_do_not_block() {
    let (state, _dir) = with_agents(None).await;
    let mut config = (*state.live_config.get()).clone();
    config.auth = auth(&["/mcp"], (0..11).map(|n| key(&wrong(n))).collect());
    state.live_config.set(config);
    for n in 0..11 {
        assert_eq!(login(&state, PEER, &wrong(n)).await, REFUSED, "key {n}");
    }
    let agent = agent_token(AGENT_SECRET, now() + 3600);
    assert_eq!(login(&state, PEER, &agent).await, StatusCode::OK);
}

#[tokio::test]
async fn a_forwarded_address_from_an_unlisted_peer_is_ignored() {
    let (state, _dir) = protected(None).await;
    block(&state, "198.51.100.1").await;
    let status = forwarded(&state, "203.0.113.5", "198.51.100.1", NEW_KEY).await;
    assert_eq!(status, StatusCode::OK);
}

#[tokio::test]
async fn a_removed_key_is_refused_although_remembered() {
    let (state, _dir) = protected(None).await;
    assert_eq!(login(&state, PEER, KEY).await, StatusCode::OK);
    let mut config = (*state.live_config.get()).clone();
    config.auth = auth(&["/health"], vec![key(NEW_KEY)]);
    state.live_config.set(config);
    assert_eq!(login(&state, PEER, KEY).await, REFUSED);
    assert_eq!(login(&state, PEER, NEW_KEY).await, StatusCode::OK);
}

/// The rows that need a company token signed with an RSA key.
#[path = "auth_failure_limit_company_tests.rs"]
mod company_token;
