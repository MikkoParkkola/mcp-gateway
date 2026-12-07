// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! The typed administration commands against a served router: for the same
//! admin key, each command and the web UI's own request give the same status,
//! body, gateway.yaml and audit record, on two gateways that start the same.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use futures::future::BoxFuture;
use serde_json::{Value, json};

use super::create_router;
use crate::commands::CliExit;
use crate::config::{ApiKeyConfig, AuthConfig, Config, FailsafeConfig, TransportConfig};
use crate::config_reload::{LiveConfig, ReloadContext};
use crate::discovery::config_scanner::ConfigScanner;
use crate::discovery::config_scanner::client_scan::{ClientScan, Fingerprint};
use crate::discovery::listing::{DiscoveryCache, ScanSource};
use crate::discovery::{DiscoveredServer, DiscoverySource, ServerMetadata};
use crate::security::TransparencyLogger;

const BEARER: &str = "remote-admin-parity-key-4f1c";
const START: &str = "# keep me\nsecrets:\n  store: files\nbackends:\n  a:\n    http_url: \"http://127.0.0.1:9/mcp\" # first\n";

/// One find in another client's config, the same on both gateways.
struct Finds;

impl ScanSource for Finds {
    fn fingerprint(&self) -> Fingerprint {
        ConfigScanner::fingerprint(&[])
    }
    fn scan(&self) -> BoxFuture<'_, ClientScan> {
        let mut found = DiscoveredServer::new(
            "found".to_owned(),
            String::new(),
            DiscoverySource::ClaudeDesktop,
            TransportConfig::Stdio {
                command: "npx -y found-server".to_owned(),
                cwd: None,
                protocol_version: None,
            },
            ServerMetadata::default(),
        );
        "digest-found".clone_into(&mut found.entry_digest);
        let scan = ClientScan {
            finds: vec![found],
            fingerprint: self.fingerprint(),
            unreadable: Vec::new(),
        };
        Box::pin(async move { scan })
    }
    fn now(&self) -> Instant {
        Instant::now()
    }
}

/// A served gateway over `START`, with an admin key, an audit log, a reload
/// context and a discovery cache that scans nothing on this host.
struct Gw {
    base: String,
    dir: Arc<tempfile::TempDir>,
    log: Arc<TransparencyLogger>,
    _store: crate::gateway::router::tests::FixtureDir,
}

impl Gw {
    async fn new() -> Self {
        let dir = crate::test_dir_keep::kept_tempdir();
        let path = dir.path().join("gateway.yaml");
        crate::gateway::test_helpers::write_owner_only(&path, START).expect("write config");
        let key = ApiKeyConfig {
            key: None,
            key_sha256: Some(crate::config::api_key_digest_spec(BEARER.as_bytes())),
            name: "parity-admin".to_string(),
            backends: vec!["*".to_string()],
            admin: true,
            kind: crate::config::ApiKeyKind::Shared,
            ..Default::default()
        };
        let auth = AuthConfig {
            enabled: true,
            api_keys: vec![key],
            ..Default::default()
        };
        let (mut state, store) =
            crate::gateway::router::tests::audience_state(&auth, (None, None), |m| m).await;
        let log = Arc::new(
            TransparencyLogger::open(Arc::new(
                crate::security::transparency_log::TransparencyLogConfig {
                    enabled: true,
                    path: dir
                        .path()
                        .join("audit.jsonl")
                        .to_string_lossy()
                        .into_owned(),
                    key_id: "remote-admin-parity".to_string(),
                    ..Default::default()
                },
            ))
            .expect("open log"),
        );
        log.keep_test_dir(Arc::clone(&dir));
        {
            let state = Arc::get_mut(&mut state).expect("state is unique");
            state.config_path = Some(path.clone());
            state.transparency_log = Some(Arc::clone(&log));
        }
        let running = Config::load(Some(&path)).expect("config loads");
        let ctx = ReloadContext::new(
            path,
            Arc::new(LiveConfig::new(running)),
            Arc::clone(&state.backends),
            FailsafeConfig::default(),
            Duration::from_secs(60),
        )
        .expect("the registry pairs with the config");
        state.meta_mcp.set_reload_context(Arc::new(ctx));
        let cache = Arc::new(DiscoveryCache::new(Arc::new(Finds)));
        // port-check: the listener serves on in the spawned task
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("a loopback port");
        let base = format!("http://{}", listener.local_addr().expect("its address"));
        let app = create_router(state)
            .layer(axum::Extension(cache))
            .into_make_service_with_connect_info::<SocketAddr>();
        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });
        Self {
            base,
            dir,
            log,
            _store: store,
        }
    }

    fn yaml(&self) -> String {
        std::fs::read_to_string(self.dir.path().join("gateway.yaml")).expect("config reads")
    }

    /// The `event` of every audit record, in order.
    fn events(&self) -> Vec<String> {
        std::fs::read_to_string(self.log.path())
            .unwrap_or_default()
            .lines()
            .filter_map(|line| serde_json::from_str::<Value>(line).ok())
            .filter_map(|entry| entry["event"].as_str().map(str::to_owned))
            .collect()
    }
}

/// The web UI's request: `method path` with `body`, under the admin key.
/// Its status and JSON body (`Null` for none).
async fn ui(gw: &Gw, method: reqwest::Method, path: &str, body: Option<&Value>) -> (u16, Value) {
    let mut request = reqwest::Client::new()
        .request(method, format!("{}{path}", gw.base))
        .bearer_auth(BEARER);
    if let Some(body) = body {
        request = request.json(body);
    }
    let response = request.send().await.expect("the gateway answers");
    let status = response.status().as_u16();
    let bytes = response.bytes().await.expect("the body reads");
    (
        status,
        serde_json::from_slice(&bytes).unwrap_or(Value::Null),
    )
}

/// The command `argv` against `gw`: its exit and its stdout as JSON (`Null`
/// for none).
async fn cli(gw: &Gw, argv: &[&str]) -> (CliExit, Value, String) {
    let mut words = argv.to_vec();
    words.extend(["--gateway", gw.base.as_str()]);
    let out = crate::commands::remote_admin::run_for_tests(&words, &gw.base, BEARER).await;
    let stdout = serde_json::from_slice(out.stdout()).unwrap_or(Value::Null);
    (out.exit(), stdout, out.stderr().to_owned())
}

/// The exit a gateway answer of `status` gives (the shared exit table).
fn exit_for(status: u16) -> CliExit {
    match status {
        200..=299 => CliExit::Ok,
        401 | 403 => CliExit::AuthRefused,
        404 => CliExit::NotFound,
        _ => CliExit::Gateway,
    }
}

/// `body` with each listed find's `find_id` checked and masked: it is an HMAC
/// under a key each gateway draws for itself, so two gateways never agree.
/// Only entries holding a `find_id` are touched: other bodies (the config
/// snapshot) have a `servers` list too.
fn masked(body: &Value, side: &str) -> Value {
    let mut body = body.clone();
    if let Some(servers) = body["servers"].as_array_mut() {
        for server in servers {
            let Some(id) = server.get("find_id").and_then(Value::as_str) else {
                continue;
            };
            assert!(
                id.len() == 64 && id.bytes().all(|b| b.is_ascii_hexdigit()),
                "{side}: a find id is 64 hex digits: {id:?} in {server}"
            );
            server["find_id"] = Value::from("<find_id>");
        }
    }
    body
}

/// One step: the UI's request on `ui_gw`, the command on `cli_gw`, then
/// [`agree`]. Both bodies.
async fn same(
    (ui_gw, cli_gw): (&Gw, &Gw),
    (method, path, body): (reqwest::Method, &str, Option<Value>),
    argv: &[&str],
) -> (Value, Value) {
    let (status, ui_body) = ui(ui_gw, method, path, body.as_ref()).await;
    let (exit, cli_body, stderr) = cli(cli_gw, argv).await;
    agree(
        (ui_gw, cli_gw),
        (status, &ui_body),
        (exit, &cli_body, &stderr),
        argv,
    );
    (ui_body, cli_body)
}

/// The same answer (exit for status; body, or the UI's reason on a refusal),
/// the same gateway.yaml and the same audit record.
fn agree(
    (ui_gw, cli_gw): (&Gw, &Gw),
    (status, ui_body): (u16, &Value),
    (exit, cli_body, stderr): (CliExit, &Value, &str),
    argv: &[&str],
) {
    assert_eq!(
        exit,
        exit_for(status),
        "{argv:?}: the UI got {status}: {stderr}"
    );
    if exit == CliExit::Ok {
        assert_eq!(
            masked(cli_body, &format!("CLI {argv:?}")),
            masked(ui_body, &format!("UI {argv:?}")),
            "{argv:?}: the same body"
        );
    } else if let Some(reason) = ui_body["error"].as_str() {
        assert!(
            stderr.contains(reason),
            "{argv:?}: the UI's reason {reason:?} in {stderr}"
        );
    }
    assert_eq!(
        cli_gw.yaml(),
        ui_gw.yaml(),
        "{argv:?}: the same gateway.yaml"
    );
    assert_eq!(
        cli_gw.events(),
        ui_gw.events(),
        "{argv:?}: the same audit record"
    );
}

/// CLIREMOTE.15: every command of this slice, in an order that changes the
/// config, against a gateway driven by the UI's requests and one driven by
/// the commands.
#[tokio::test]
async fn each_command_matches_the_ui_on_a_served_gateway() {
    use reqwest::Method;
    let (ui_gw, cli_gw) = (Gw::new().await, Gw::new().await);
    let pair = (&ui_gw, &cli_gw);
    let first: [(Method, &str, Option<Value>, &[&str]); 7] = [
        (
            Method::POST,
            "/ui/api/backends",
            Some(json!({"name": "fresh", "url": "http://127.0.0.1:9/mcp"})),
            &["add", "fresh", "--url", "http://127.0.0.1:9/mcp"],
        ),
        (
            Method::PATCH,
            "/ui/api/backends/fresh",
            Some(json!({"description": "changed"})),
            &["backends", "update", "fresh", "--description", "changed"],
        ),
        (
            Method::POST,
            "/ui/api/backends/a/revive",
            None,
            &["backends", "revive", "a"],
        ),
        (Method::POST, "/ui/api/reload", None, &["config", "reload"]),
        (Method::GET, "/ui/api/config", None, &["config", "show"]),
        (
            Method::GET,
            "/ui/api/registry",
            None,
            &["list", "--available"],
        ),
        (
            Method::GET,
            "/ui/api/registry/search?q=search",
            None,
            &["registry", "search", "search"],
        ),
    ];
    for (method, path, body, argv) in first {
        same(pair, (method, path, body), argv).await;
    }
    let (ui_listing, cli_listing) = same(
        pair,
        (Method::GET, "/ui/api/discovery", None),
        &["discovery", "list", "--source", "gateway"],
    )
    .await;
    // Each side adopts the find its own listing named, at that listing's
    // revision: a find id holds only on the gateway that listed it.
    let listed = |listing: &Value| {
        let id = listing["servers"][0]["find_id"].as_str();
        let revision = listing["revision"].as_str();
        (
            id.expect("a listed find").to_owned(),
            revision.expect("a listing revision").to_owned(),
        )
    };
    let (ui_id, ui_revision) = listed(&ui_listing);
    let (cli_id, cli_revision) = listed(&cli_listing);
    let adopt = json!({"find_id": ui_id, "revision": ui_revision});
    let (status, ui_body) = ui(
        &ui_gw,
        Method::POST,
        "/ui/api/discovery/adopt",
        Some(&adopt),
    )
    .await;
    let argv = [
        "discovery",
        "adopt",
        cli_id.as_str(),
        "--source",
        "gateway",
        "--revision",
        cli_revision.as_str(),
    ];
    let (exit, cli_body, stderr) = cli(&cli_gw, &argv).await;
    agree(pair, (status, &ui_body), (exit, &cli_body, &stderr), &argv);
    for name in ["fresh", "nope"] {
        let path = format!("/ui/api/backends/{name}");
        same(
            pair,
            (Method::DELETE, path.as_str(), None),
            &["remove", name, "--yes"],
        )
        .await;
    }
    assert!(
        ui_gw.events().len() >= 4,
        "premise: the changes were audited: {:?}",
        ui_gw.events()
    );
    assert!(ui_gw.yaml().contains("found"), "premise: the adopt landed");
}
