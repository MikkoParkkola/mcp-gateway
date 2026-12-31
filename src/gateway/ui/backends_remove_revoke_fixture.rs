// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! A gateway over a real gateway.yaml whose servers sign in at a loopback
//! provider double, driven through the DELETE route.

use std::collections::HashMap;
use std::fmt::Write as _;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use axum::body::{Body, to_bytes};
use axum::http::{Request, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::{Form, Json, Router, extract::State, routing::any, routing::get, routing::post};
use serde_json::{Value, json};
use tower::ServiceExt;

use crate::backend::Backend;
use crate::config::{ApiKeyConfig, AuthConfig, Config, FailsafeConfig, LiveEnv};
use crate::config_reload::{LiveConfig, ReloadContext};
use crate::fs_lock::ExclusiveFileLock;
use crate::gateway::router::AppState;
use crate::gateway::test_helpers::write_owner_only;
use crate::oauth::client::storage_key;
use crate::oauth::client::token_server_fixture::client_with_metadata;
use crate::oauth::{MemoryKeys, OAuthClient, OAuthClientConfig, TokenInfo, TokenStorage};
use crate::secrets::SecretResolver;

const ADMIN_KEY: &str = "remove-revoke-admin-key";
pub(super) const CLIENT: &str = "configured-client";
pub(super) const GOOGLE: &str = "https://accounts.google.com";
pub(super) const REFRESH: &str = "refresh-held-7d1c";
pub(super) const ACCESS: &str = "access-held-93ab";

type Fields = HashMap<String, String>;

/// How the revocation endpoint answers.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Answer {
    Ok,
    Refuse,
    Redirect,
    Never,
}

struct Script {
    base: String,
    /// The revocation endpoint the metadata names.
    advertised: Option<String>,
    answer: Answer,
}

/// One authorization server on loopback.
#[derive(Clone)]
pub(super) struct Provider {
    pub base: String,
    script: Arc<parking_lot::Mutex<Script>>,
    revoked: Arc<tokio::sync::watch::Sender<Vec<Fields>>>,
    redirected: Arc<parking_lot::Mutex<usize>>,
    exchanges: Arc<tokio::sync::watch::Sender<usize>>,
    /// Closed (zero permits) while a row holds the token endpoint's answer.
    token_gate: Arc<tokio::sync::Semaphore>,
}

async fn metadata(State(p): State<Provider>) -> Json<Value> {
    Json(p.metadata(&p.base))
}

async fn revoke(State(p): State<Provider>, Form(form): Form<Fields>) -> Response {
    p.revoked.send_modify(|seen| seen.push(form));
    let answer = p.script.lock().answer;
    match answer {
        Answer::Ok => StatusCode::OK.into_response(),
        Answer::Refuse => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({"error": "server_error", "error_description": "body-never-logged"})),
        )
            .into_response(),
        Answer::Redirect => (
            StatusCode::TEMPORARY_REDIRECT,
            [(header::LOCATION, format!("{}/elsewhere", p.base))],
        )
            .into_response(),
        Answer::Never => std::future::pending().await,
    }
}

async fn token(State(p): State<Provider>) -> Json<Value> {
    p.exchanges.send_modify(|n| *n += 1);
    let _open = p.token_gate.acquire().await;
    Json(json!({
        "access_token": "access-fresh",
        "refresh_token": "refresh-fresh",
        "token_type": "Bearer",
        "expires_in": 3600,
    }))
}

impl Provider {
    pub(super) async fn start() -> Self {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        let provider = Self {
            base: base.clone(),
            script: Arc::new(parking_lot::Mutex::new(Script {
                advertised: Some(format!("{base}/revoke")),
                base,
                answer: Answer::Ok,
            })),
            revoked: Arc::new(tokio::sync::watch::channel(Vec::new()).0),
            redirected: Arc::default(),
            exchanges: Arc::new(tokio::sync::watch::channel(0).0),
            token_gate: Arc::new(tokio::sync::Semaphore::new(1)),
        };
        let app = Router::new()
            .route("/.well-known/oauth-authorization-server", get(metadata))
            .route("/revoke", post(revoke))
            .route("/token", post(token))
            .route(
                "/elsewhere",
                any(|State(p): State<Self>| async move {
                    *p.redirected.lock() += 1;
                    StatusCode::OK
                }),
            )
            .with_state(provider.clone());
        tokio::spawn(async move { axum::serve(listener, app).await });
        provider
    }

    /// The authorization server document under `issuer`.
    fn metadata(&self, issuer: &str) -> Value {
        let script = self.script.lock();
        let mut document = json!({
            "issuer": issuer,
            "authorization_endpoint": format!("{}/authorize", script.base),
            "token_endpoint": format!("{}/token", script.base),
            "code_challenge_methods_supported": ["S256"],
        });
        if let Some(endpoint) = &script.advertised {
            document["revocation_endpoint"] = json!(endpoint);
        }
        document
    }

    pub(super) fn answer(&self, answer: Answer) {
        self.script.lock().answer = answer;
    }

    pub(super) fn advertise(&self, endpoint: Option<&str>) {
        self.script.lock().advertised = endpoint.map(str::to_owned);
    }

    /// Every form `/revoke` received, in order.
    pub(super) fn revoked(&self) -> Vec<Fields> {
        self.revoked.borrow().clone()
    }

    /// The tokens `/revoke` received, in order.
    pub(super) fn tokens(&self) -> Vec<String> {
        self.revoked()
            .iter()
            .map(|form| form["token"].clone())
            .collect()
    }

    pub(super) fn redirected(&self) -> usize {
        *self.redirected.lock()
    }

    /// Wait until `n` revocation requests have arrived.
    pub(super) async fn saw_revokes(&self, n: usize) {
        let mut seen = self.revoked.subscribe();
        seen.wait_for(|forms| forms.len() >= n).await.unwrap();
    }

    /// Wait until the token endpoint has been asked.
    pub(super) async fn saw_exchange(&self) {
        let mut seen = self.exchanges.subscribe();
        seen.wait_for(|n| *n > 0).await.unwrap();
    }

    /// Hold the token endpoint's answers until the permit is dropped.
    pub(super) async fn hold_tokens(&self) -> tokio::sync::OwnedSemaphorePermit {
        let gate = Arc::clone(&self.token_gate);
        gate.acquire_owned().await.unwrap()
    }
}

/// One configured server.
pub(super) struct Server {
    pub name: &'static str,
    pub provider: Provider,
    google: bool,
    enabled: bool,
    client_id: Option<&'static str>,
    secret: Option<&'static str>,
}

impl Server {
    pub(super) async fn new(name: &'static str) -> Self {
        Self {
            name,
            provider: Provider::start().await,
            google: false,
            enabled: true,
            client_id: Some(CLIENT),
            secret: None,
        }
    }

    /// A server whose sign-in is under Google's issuer.
    pub(super) async fn google(name: &'static str, client_id: &'static str) -> Self {
        Self {
            google: true,
            client_id: Some(client_id),
            ..Self::new(name).await
        }
    }

    pub(super) fn disabled(mut self) -> Self {
        self.enabled = false;
        self
    }

    pub(super) fn with_secret(mut self, secret: &'static str) -> Self {
        self.secret = Some(secret);
        self
    }

    pub(super) fn registered_client(mut self) -> Self {
        self.client_id = None;
        self
    }

    pub(super) fn resource(&self) -> String {
        format!("{}/mcp", self.provider.base)
    }

    fn issuer(&self) -> String {
        if self.google {
            GOOGLE.to_owned()
        } else {
            self.provider.base.clone()
        }
    }

    pub(super) fn key(&self) -> String {
        storage_key(self.name, &self.issuer())
    }

    pub(super) fn yaml(&self) -> String {
        let mut text = format!(
            "  {}:\n    http_url: \"{}\"\n    enabled: {}\n    oauth:\n      enabled: true\n",
            self.name,
            self.resource(),
            self.enabled
        );
        if let Some(id) = self.client_id {
            let _ = writeln!(text, "      client_id: \"{id}\"");
        }
        if let Some(secret) = self.secret {
            let _ = writeln!(text, "      client_secret: \"{secret}\"");
        }
        text
    }

    pub(super) fn token_path(&self) -> PathBuf {
        store().token_path(&self.key(), &self.resource())
    }

    /// The saved sign-in, encrypted or not. Read with the key of the gateway
    /// under test, or an encrypted one left behind would look like none.
    pub(super) fn stored(&self) -> Option<TokenInfo> {
        let folder = TokenStorage::default_folder().expect("a home");
        TokenStorage::with_keys(folder, MemoryKeys::ready())
            .expect("a token store")
            .load(&self.key(), &self.resource())
    }

    /// Save a live grant, as an earlier sign-in would have.
    pub(super) fn sign_in(&self) {
        let token = TokenInfo::from_response(
            ACCESS.to_owned(),
            Some("Bearer".to_owned()),
            Some(REFRESH.to_owned()),
            Some(3600),
            None,
        );
        store()
            .save(&self.key(), &self.resource(), &token)
            .expect("the token saves");
    }

    /// A client of this server's credential with the provider's metadata
    /// already read, on a store of its own: what another process holds.
    pub(super) fn client(&self) -> OAuthClient {
        client_with_metadata(
            store(),
            self.name,
            &self.resource(),
            OAuthClientConfig {
                client_id: self.client_id.map(str::to_owned),
                client_secret: self.secret.map(str::to_owned),
                callback_host: Some("127.0.0.1".to_owned()),
                ..OAuthClientConfig::default()
            },
            self.provider.metadata(&self.issuer()),
        )
    }

    /// Hold this credential as another gateway process would.
    pub(super) async fn hold_lock(&self) -> ExclusiveFileLock {
        let path = self.token_path().with_extension("refresh.lock");
        ExclusiveFileLock::lease(
            &path,
            Duration::from_millis(50),
            tokio::time::Instant::now(),
        )
        .await
        .expect("nobody else holds it")
    }
}

/// The folder the gateway uses, in the test process's private home. What is
/// saved through this one is not encrypted.
pub(super) fn store() -> TokenStorage {
    let folder = TokenStorage::default_folder().expect("a home");
    TokenStorage::new(folder).expect("a token store")
}

/// `client` with its browser replaced: each link it would open is sent.
pub(super) fn opening(
    client: OAuthClient,
) -> (OAuthClient, tokio::sync::mpsc::UnboundedReceiver<String>) {
    let (sender, links) = tokio::sync::mpsc::unbounded_channel();
    let client = client
        .with_open_browser(Arc::new(move |link: &str| {
            sender.send(link.to_owned()).is_ok()
        }))
        .with_announce(Arc::new(|_: &str| {}));
    (client, links)
}

/// The person approving at the provider: the redirect is followed with a code.
pub(super) async fn approve(link: &str, issuer: &str) {
    let link = url::Url::parse(link).expect("an authorization link");
    let query: Fields = link.query_pairs().into_owned().collect();
    let callback = url::Url::parse_with_params(
        &query["redirect_uri"],
        &[
            ("code", "code-1"),
            ("state", query["state"].as_str()),
            ("iss", issuer),
        ],
    )
    .expect("a callback URL");
    let browser = reqwest::Client::builder().no_proxy().build().unwrap();
    browser.get(callback).send().await.expect("it answers");
}

#[derive(Debug)]
pub(super) struct Reply {
    pub status: StatusCode,
    pub body: String,
}

impl Reply {
    pub(super) fn note(&self) -> String {
        serde_json::from_str::<Value>(&self.body)
            .ok()
            .and_then(|body| body["note"].as_str().map(str::to_owned))
            .unwrap_or_default()
    }

    /// The server is gone, whatever happened to its sign-in.
    pub(super) fn assert_removed(&self) {
        assert!(self.status.is_success(), "{} {}", self.status, self.body);
    }
}

pub(super) struct Rig {
    pub state: Arc<AppState>,
    pub ctx: Arc<ReloadContext>,
    router: Router,
    path: PathBuf,
    _dir: Arc<tempfile::TempDir>,
    _store: crate::gateway::router::tests::FixtureDir,
}

impl Rig {
    pub(super) async fn new(servers: &[&Server]) -> Self {
        Self::with_accounts(servers, None).await
    }

    pub(super) async fn with_accounts(
        servers: &[&Server],
        accounts: Option<crate::personal_accounts::AccountHandles>,
    ) -> Self {
        let auth = AuthConfig {
            enabled: true,
            api_keys: vec![ApiKeyConfig {
                key_sha256: Some(crate::config::api_key_digest_spec(ADMIN_KEY.as_bytes())),
                name: "admin".to_owned(),
                backends: vec!["*".to_owned()],
                admin: true,
                ..Default::default()
            }],
            ..AuthConfig::default()
        };
        let (mut state, fixture) =
            crate::gateway::router::tests::audience_state(&auth, (None, None), |m| m).await;
        let dir = crate::test_dir_keep::kept_tempdir();
        let path = dir.path().join("gateway.yaml");
        let mut text = "secrets:\n  store: files\nbackends:\n".to_owned();
        for server in servers {
            text.push_str(&server.yaml());
        }
        write_owner_only(&path, &text).expect("write config");
        let config = Config::load(Some(&path)).expect("config loads");
        // As a started gateway has it: one env gives the sign-in key to every
        // backend and to the reload.
        let env = Arc::new(LiveEnv::default());
        env.set_sign_in_keys(MemoryKeys::ready());
        let resolver = SecretResolver::new().with_env(Arc::clone(&env));
        let resolver = Arc::new(resolver);
        for server in servers.iter().filter(|server| server.enabled) {
            let backend = Arc::new(Backend::new(
                server.name,
                config.backends[server.name].clone(),
                &FailsafeConfig::default(),
                Duration::from_secs(60),
            ));
            // Before the registry's own, which has no key: the first one counts.
            backend.stamp_secret_resolver(Arc::clone(&resolver));
            if server.google {
                let client = server
                    .client()
                    .with_sign_in_status(Arc::clone(&backend.sign_in.status));
                backend.install_oauth_client_for_test(client);
            }
            assert!(state.backends.register(backend), "registration");
        }
        Arc::get_mut(&mut state)
            .expect("state is unique")
            .config_path = Some(path.clone());
        // The state's own config: a disabled server is found nowhere else.
        state
            .live_config
            .edit(|live| live.backends.clone_from(&config.backends));
        let ctx = Arc::new(
            ReloadContext::new(
                path.clone(),
                Arc::new(LiveConfig::new(config)),
                Arc::clone(&state.backends),
                FailsafeConfig::default(),
                Duration::from_secs(60),
            )
            .expect("the registry pairs with the config")
            .with_env(env),
        );
        state.meta_mcp.set_reload_context(Arc::clone(&ctx));
        let router =
            crate::gateway::router::create_router_with_accounts(Arc::clone(&state), None, accounts);
        Self {
            state,
            ctx,
            router,
            path,
            _dir: dir,
            _store: fixture,
        }
    }

    #[allow(clippy::disallowed_methods, reason = "a test's own registry")]
    pub(super) fn backend(&self, name: &str) -> Arc<Backend> {
        self.state.backends.get(name).expect("a live server")
    }

    #[allow(clippy::disallowed_methods, reason = "a test's own registry")]
    pub(super) fn running(&self, name: &str) -> bool {
        self.state.backends.get(name).is_some()
    }

    /// `DELETE /ui/api/backends/{name}`, as a future a row may spawn or drop.
    pub(super) fn delete(
        &self,
        name: &str,
    ) -> impl std::future::Future<Output = Reply> + Send + use<> {
        let request = Request::builder()
            .method("DELETE")
            .uri(format!("http://127.0.0.1:39400/ui/api/backends/{name}"))
            .header(header::AUTHORIZATION, format!("Bearer {ADMIN_KEY}"))
            .body(Body::empty())
            .expect("request builds");
        let router = self.router.clone();
        async move {
            let response = router.oneshot(request).await.expect("infallible");
            let status = response.status();
            let bytes = to_bytes(response.into_body(), 1 << 16).await.expect("body");
            Reply {
                status,
                body: String::from_utf8_lossy(&bytes).into_owned(),
            }
        }
    }

    /// Start the dashboard's sign-in of `name` from a new session.
    pub(super) async fn start_sign_in(&self, name: &str) -> Value {
        use crate::gateway::auth::{Now, SESSION_COOKIE, SessionLimits};
        let config = self.state.live_config.get();
        let limits = SessionLimits::from(&config.auth.dashboard_session);
        let bootstrap = &self.state.dashboard_bootstrap;
        let handle = bootstrap.issue_session_at(Now::read(), &limits);
        let request = Request::builder()
            .method("POST")
            .uri(format!(
                "http://127.0.0.1:39400/ui/api/backends/{name}/signin"
            ))
            .header(header::CONTENT_TYPE, "application/json")
            .header(header::COOKIE, format!("{SESSION_COOKIE}={handle}"))
            .body(Body::from("{}"))
            .expect("request builds");
        let response = self.router.clone().oneshot(request).await;
        let body = response.expect("infallible").into_body();
        let bytes = to_bytes(body, 1 << 16).await.expect("body");
        serde_json::from_slice(&bytes).unwrap_or(Value::Null)
    }

    /// Whether gateway.yaml still names `name`.
    pub(super) fn configured(&self, name: &str) -> bool {
        std::fs::read_to_string(&self.path)
            .expect("config reads")
            .contains(&format!("  {name}:"))
    }

    pub(super) fn write_config(&self, text: &str) {
        write_owner_only(&self.path, text).expect("write config");
    }
}
