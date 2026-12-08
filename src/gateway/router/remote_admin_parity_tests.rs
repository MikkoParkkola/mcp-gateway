// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! The typed administration commands against a served router: for the same
//! admin key, each command and the web UI's own request give the same status,
//! body, `gateway.yaml` and audit record, on two gateways that start the same.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use axum::response::IntoResponse;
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
/// A key that is not an admin.
const VIEWER: &str = "remote-admin-parity-viewer-9b2e";
/// An admin key scoped to one backend no step touches, so not a gateway admin.
const SCOPED: &str = "remote-admin-parity-scoped-3a7d";
/// An admin key whose expiry has passed.
const EXPIRED: &str = "remote-admin-parity-expired-6e0b";
/// A key no longer in the key list: what a revoke leaves behind.
const REVOKED: &str = "remote-admin-parity-revoked-1c48";
/// The starting `gateway.yaml`, with backend `a` at `url`.
fn start(url: &str) -> String {
    format!(
        "# keep me\nsecrets:\n  store: files\nbackends:\n  a:\n    http_url: \"{url}\" # first\n"
    )
}

/// A loopback MCP server that answers initialize and tools/list, so a
/// revive of `a` can rebuild its transport. Any other request gets a
/// JSON-RPC error, so an unexpected call fails the revive, not passes it.
async fn upstream() -> String {
    let app = axum::Router::new().route(
        "/mcp",
        axum::routing::post(|body: axum::Json<Value>| async move {
            let id = body["id"].clone();
            if id.is_null() {
                return axum::http::StatusCode::ACCEPTED.into_response();
            }
            let mut answer = match body["method"].as_str() {
                Some("initialize") => json!({"result": {"protocolVersion": "2025-06-18",
                    "capabilities": {"tools": {}},
                    "serverInfo": {"name": "parity-upstream", "version": "0"}}}),
                Some("tools/list") => json!({"result": {"tools": []}}),
                _ => json!({"error": {"code": -32601, "message": "method not found"}}),
            };
            answer["jsonrpc"] = json!("2.0");
            answer["id"] = id;
            axum::Json(answer).into_response()
        }),
    );
    // port-check: the listener serves on in the spawned task
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("a loopback port");
    let address = listener.local_addr().expect("its address");
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    format!("http://{address}/mcp")
}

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

/// A served gateway over `start(url)`, with an admin key, an audit log, a reload
/// context and a discovery cache that scans nothing on this host.
struct Gw {
    base: String,
    dir: Arc<tempfile::TempDir>,
    log: Arc<TransparencyLogger>,
    state: Arc<super::AppState>,
    _store: crate::gateway::router::tests::FixtureDir,
}

impl Gw {
    async fn new(url: &str) -> Self {
        let dir = crate::test_dir_keep::kept_tempdir();
        let path = dir.path().join("gateway.yaml");
        crate::gateway::test_helpers::write_owner_only(&path, start(url)).expect("write config");
        let key = |bearer: &str, name: &str, admin: bool| ApiKeyConfig {
            key: None,
            key_sha256: Some(crate::config::api_key_digest_spec(bearer.as_bytes())),
            name: name.to_string(),
            backends: vec!["*".to_string()],
            admin,
            kind: crate::config::ApiKeyKind::Shared,
            ..Default::default()
        };
        let auth = AuthConfig {
            enabled: true,
            api_keys: vec![
                key(BEARER, "parity-admin", true),
                key(VIEWER, "parity-viewer", false),
                ApiKeyConfig {
                    backends: vec!["untouched".to_string()],
                    ..key(SCOPED, "parity-scoped-admin", true)
                },
                ApiKeyConfig {
                    // A fixed past instant: both gateways hold the same key.
                    expires_at: Some(
                        chrono::DateTime::parse_from_rfc3339("2026-01-01T00:00:00Z")
                            .expect("a fixed instant")
                            .with_timezone(&chrono::Utc),
                    ),
                    ..key(EXPIRED, "parity-expired-admin", true)
                },
            ],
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
        // Backend `a` from the config, registered as serve registers it, so a
        // revive reaches a real backend rather than a 404.
        let backend = crate::backend::Backend::new(
            "a",
            running.backends["a"].clone(),
            &FailsafeConfig::default(),
            Duration::from_secs(5),
        );
        assert!(
            state.backends.register(Arc::new(backend)),
            "backend a registers"
        );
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
        let app = create_router(Arc::clone(&state))
            .layer(axum::Extension(cache))
            .into_make_service_with_connect_info::<SocketAddr>();
        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });
        Self {
            base,
            dir,
            log,
            state,
            _store: store,
        }
    }

    /// Stop backend `name`: a stopped backend is terminal, so a revive
    /// answers without rebuilding its transport.
    async fn stop_backend(&self, name: &str) {
        #[allow(
            clippy::disallowed_methods,
            reason = "test: the fixture's own registry, not a tenant read"
        )]
        let backend = self
            .state
            .backends
            .get(name)
            .expect("the backend is registered");
        backend.stop().await.expect("the backend stops");
    }

    fn yaml(&self) -> String {
        std::fs::read_to_string(self.dir.path().join("gateway.yaml")).expect("config reads")
    }

    /// The stable fields of every audit record: see [`audit_records`].
    fn events(&self) -> Vec<Value> {
        audit_records(&self.log.path())
    }
}

/// The stable fields of every audit record in the log at `path`, in order.
/// An unreadable log, an unreadable record, or a record without a string
/// `event` fails: none of them may compare as an empty or equal log.
/// Timestamps, ids and chain hashes differ between two gateways by design and
/// are left out.
fn audit_records(path: &std::path::Path) -> Vec<Value> {
    let text = std::fs::read_to_string(path)
        .unwrap_or_else(|e| panic!("the audit log reads ({e}): {}", path.display()));
    text.lines()
        .map(|line| {
            let entry: Value = serde_json::from_str(line)
                .unwrap_or_else(|e| panic!("an unreadable audit record ({e}): {line}"));
            assert!(
                entry["event"].is_string(),
                "an audit record names its event: {line}"
            );
            let stable: serde_json::Map<String, Value> = STABLE
                .iter()
                .filter_map(|key| entry.get(*key).map(|v| ((*key).to_owned(), v.clone())))
                .collect();
            Value::Object(stable)
        })
        .collect()
}

/// An audit log that cannot be read fails the comparison; it never counts as
/// an empty log on both sides.
#[test]
#[should_panic(expected = "the audit log reads")]
fn an_unreadable_audit_log_fails() {
    let _ = audit_records(std::path::Path::new(
        "/nonexistent/remote-admin-parity/audit.jsonl",
    ));
}

/// A line that is JSON but names no event is not an audit record.
#[test]
#[should_panic(expected = "an audit record names its event")]
fn a_record_without_an_event_fails() {
    let dir = crate::test_dir_keep::kept_tempdir();
    let path = dir.path().join("audit.jsonl");
    std::fs::write(&path, "{\"operation\":\"add\"}\n").expect("write log");
    let _ = audit_records(&path);
}

/// The audit record fields two gateways must agree on for the same change.
const STABLE: [&str; 8] = [
    "event",
    "operation",
    "backend",
    "outcome",
    "result",
    "status",
    "route",
    "method",
];

/// The web UI's request: `method path` with `body`, under `bearer`. Its
/// status and raw body.
async fn ui(
    gw: &Gw,
    bearer: &str,
    (method, path, body): (reqwest::Method, &str, Option<&Value>),
) -> (u16, Vec<u8>) {
    let mut request = reqwest::Client::new()
        .request(method, format!("{}{path}", gw.base))
        .bearer_auth(bearer);
    if let Some(body) = body {
        request = request.json(body);
    }
    let response = request.send().await.expect("the gateway answers");
    let status = response.status().as_u16();
    let bytes = response.bytes().await.expect("the body reads");
    (status, bytes.to_vec())
}

/// What one command run gave: its exit and output, and the raw status and
/// body the gateway sent it.
struct Ran {
    exit: CliExit,
    stdout: Vec<u8>,
    stderr: String,
    raw: (u16, Vec<u8>),
}

/// The command `argv` against `gw` under `bearer`, its destination given as
/// `--gateway` and resolved as production resolves it.
async fn cli(gw: &Gw, bearer: &str, argv: &[&str]) -> Ran {
    let mut words = argv.to_vec();
    words.extend(["--gateway", gw.base.as_str()]);
    let (out, raw) = crate::commands::remote_admin::run_for_tests(&words, bearer).await;
    Ran {
        exit: out.exit(),
        stdout: out.stdout().to_vec(),
        stderr: out.stderr().to_owned(),
        raw: raw.unwrap_or_else(|| panic!("{argv:?}: the gateway sent no answer")),
    }
}

/// `bytes` as JSON, `Null` for none; anything else fails.
fn json_of(bytes: &[u8], side: &str) -> Value {
    if bytes.is_empty() {
        return Value::Null;
    }
    serde_json::from_slice(bytes).unwrap_or_else(|e| panic!("{side}: a malformed body ({e})"))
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

/// The secret references `body` says it stored: each names its own
/// gateway's store (a path, a time and a random part), so two gateways never
/// agree on one. Each is checked to name its field's slot.
fn references(body: &Value, side: &str) -> Vec<String> {
    let Some(stored) = body["secrets_stored"].as_array() else {
        return Vec::new();
    };
    stored
        .iter()
        .map(|entry| {
            let field = entry["field"].as_str().expect("a stored field");
            let reference = entry["reference"].as_str().expect("a stored reference");
            let slot = field.replace(['.', '_'], "-");
            assert!(
                reference.contains(&slot),
                "{side}: the reference {reference:?} names {field}'s slot"
            );
            reference.to_owned()
        })
        .collect()
}

/// `text` with each of `references` replaced by one placeholder.
fn unreferenced(text: &str, references: &[String]) -> String {
    references.iter().fold(text.to_owned(), |text, r| {
        text.replace(r.as_str(), "<reference>")
    })
}

/// Two gateway.yaml texts agree: the same parsed document (a backend's `env`
/// is written in the gateway's map order, which differs between processes)
/// and the same lines in any order, so a lost comment or a layout change
/// still shows.
fn assert_same_yaml(cli: &str, ui: &str, argv: &[&str]) {
    let parsed = |text: &str| crate::yaml::from_str::<Value>(text).expect("gateway.yaml parses");
    assert_eq!(parsed(cli), parsed(ui), "{argv:?}: the same gateway.yaml");
    let lines = |text: &str| {
        let mut lines: Vec<&str> = text.lines().collect();
        lines.sort_unstable();
        lines.join("\n")
    };
    assert_eq!(
        lines(cli),
        lines(ui),
        "{argv:?}: the same gateway.yaml lines"
    );
}

/// One step under the admin key: see [`same_as`].
async fn same(
    pair: (&Gw, &Gw),
    want: (u16, CliExit),
    request: (reqwest::Method, &str, Option<Value>),
    argv: &[&str],
) -> (Value, Value) {
    same_as(pair, (BEARER, want), request, argv).await
}

/// One step: the UI's request on the first gateway, the command on the
/// second, both under `bearer`. `want` is the step's intended status and the
/// CLI's exit for it, both written out, never derived from the answer (so
/// two matching refusals cannot pass for a success); then [`agree`]. Both
/// bodies as JSON.
async fn same_as(
    (ui_gw, cli_gw): (&Gw, &Gw),
    (bearer, (want, exit)): (&str, (u16, CliExit)),
    (method, path, body): (reqwest::Method, &str, Option<Value>),
    argv: &[&str],
) -> (Value, Value) {
    let answer = ui(ui_gw, bearer, (method, path, body.as_ref())).await;
    let ran = cli(cli_gw, bearer, argv).await;
    eprintln!("parity step {argv:?}: UI {}, CLI {}", answer.0, ran.raw.0);
    assert_eq!(answer.0, want, "{argv:?}: the step's intended status");
    agree((ui_gw, cli_gw), argv, (&answer, exit), &ran);
    (
        json_of(&answer.1, &format!("UI {argv:?}")),
        json_of(&ran.raw.1, &format!("CLI {argv:?}")),
    )
}

/// The same raw status and body on both sides; the CLI's intended `exit` and
/// its output for that answer; the same `gateway.yaml` and audit record.
fn agree(
    (ui_gw, cli_gw): (&Gw, &Gw),
    argv: &[&str],
    ((status, body), exit): (&(u16, Vec<u8>), CliExit),
    ran: &Ran,
) {
    let ui_side = format!("UI {argv:?}");
    let cli_side = format!("CLI {argv:?}");
    assert_eq!(ran.raw.0, *status, "{argv:?}: the same status");
    let answered = json_of(&ran.raw.1, &cli_side);
    let ui_answer = json_of(body, &ui_side);
    let (cli_refs, ui_refs) = (
        references(&answered, &cli_side),
        references(&ui_answer, &ui_side),
    );
    let mask = |value: &Value, refs: &[String], side: &str| -> Value {
        let text = unreferenced(&masked(value, side).to_string(), refs);
        serde_json::from_str(&text).expect("a masked body is JSON")
    };
    assert_eq!(
        mask(&answered, &cli_refs, &cli_side),
        mask(&ui_answer, &ui_refs, &ui_side),
        "{argv:?}: the same body"
    );
    assert_eq!(
        ran.exit, exit,
        "{argv:?}: the intended exit for {status}: {}",
        ran.stderr
    );
    if (200..300).contains(status) {
        // The body printed as the gateway sent it (a revive's exit 6 keeps
        // it too); none for an empty answer.
        assert_eq!(
            json_of(&ran.stdout, &cli_side),
            answered,
            "{argv:?}: stdout is the gateway's body"
        );
    } else {
        // A UI refusal's `error` is its text; the auth layer's 401 is a
        // JSON-RPC error whose text is `error.message`.
        let error = &answered["error"];
        let reason = error
            .as_str()
            .or_else(|| error["message"].as_str())
            .unwrap_or_else(|| panic!("{argv:?}: a refusal names its error: {answered}"));
        assert!(
            ran.stderr.contains(reason),
            "{argv:?}: the gateway's reason {reason:?} in {}",
            ran.stderr
        );
    }
    assert_same_yaml(
        &unreferenced(&cli_gw.yaml(), &cli_refs),
        &unreferenced(&ui_gw.yaml(), &ui_refs),
        argv,
    );
    let events = |gw: &Gw, refs: &[String]| unreferenced(&format!("{:?}", gw.events()), refs);
    assert_eq!(
        events(cli_gw, &cli_refs),
        events(ui_gw, &ui_refs),
        "{argv:?}: the same audit record"
    );
}

/// A backend the gateway cannot rebuild: `a`, still registered right after
/// its first revive, is stopped on both sides; each revive then answers 200
/// with `transport_rebuilt` false, and the CLI exits 6 with that body.
async fn not_rebuilt(pair: (&Gw, &Gw)) {
    pair.0.stop_backend("a").await;
    pair.1.stop_backend("a").await;
    let (not_revived, _) = same(
        pair,
        (200, CliExit::Gateway),
        (reqwest::Method::POST, "/ui/api/backends/a/revive", None),
        &["backends", "revive", "a"],
    )
    .await;
    assert_eq!(
        not_revived["transport_rebuilt"], false,
        "premise: the revive did not rebuild: {not_revived}"
    );
}

/// One step: the status it exists to get and the CLI's exit for it, the UI's
/// request, the command.
type Step = (
    (u16, CliExit),
    reqwest::Method,
    &'static str,
    Option<Value>,
    &'static [&'static str],
);

/// The steps before discovery, each with the status it exists to get.
fn first_steps() -> [Step; 7] {
    use reqwest::Method;
    [
        (
            (201, CliExit::Ok),
            Method::POST,
            "/ui/api/backends",
            Some(json!({"name": "fresh", "url": "http://127.0.0.1:9/mcp"})),
            &["add", "fresh", "--url", "http://127.0.0.1:9/mcp"],
        ),
        (
            (200, CliExit::Ok),
            Method::PATCH,
            "/ui/api/backends/fresh",
            Some(json!({"description": "changed"})),
            &["backends", "update", "fresh", "--description", "changed"],
        ),
        (
            (200, CliExit::Ok),
            Method::POST,
            "/ui/api/backends/a/revive",
            None,
            &["backends", "revive", "a"],
        ),
        (
            (200, CliExit::Ok),
            Method::POST,
            "/ui/api/reload",
            None,
            &["config", "reload"],
        ),
        (
            (200, CliExit::Ok),
            Method::GET,
            "/ui/api/config",
            None,
            &["config", "show"],
        ),
        (
            (200, CliExit::Ok),
            Method::GET,
            "/ui/api/registry",
            None,
            &["list", "--available"],
        ),
        (
            (200, CliExit::Ok),
            Method::GET,
            "/ui/api/registry/search?q=search",
            None,
            &["registry", "search", "search"],
        ),
    ]
}

/// CLIREMOTE.15: every command of this slice, in an order that changes the
/// config, against a gateway driven by the UI's requests and one driven by
/// the commands.
#[tokio::test]
async fn each_command_matches_the_ui_on_a_served_gateway() {
    use reqwest::Method;
    let url = upstream().await;
    let (ui_gw, cli_gw) = (Gw::new(&url).await, Gw::new(&url).await);
    let pair = (&ui_gw, &cli_gw);
    for (want, method, path, body, argv) in first_steps() {
        let revive = path.ends_with("/revive");
        let (answer, _) = same(pair, want, (method, path, body), argv).await;
        if revive {
            assert_eq!(
                answer["backend"], "a",
                "premise: the revive reached backend a: {answer}"
            );
            // Written out, not derived: this revive rebuilds (exit 0, by its
            // table entry); the stopped one below does not (exit 6).
            assert_eq!(
                answer["transport_rebuilt"], true,
                "the first revive rebuilds: {answer}"
            );
            not_rebuilt(pair).await;
        }
    }
    let (ui_listing, cli_listing) = same(
        pair,
        (200, CliExit::Ok),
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
    let answer = ui(
        &ui_gw,
        BEARER,
        (Method::POST, "/ui/api/discovery/adopt", Some(&adopt)),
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
    let ran = cli(&cli_gw, BEARER, &argv).await;
    eprintln!("parity step {argv:?}: UI {}, CLI {}", answer.0, ran.raw.0);
    assert_eq!(answer.0, 201, "{argv:?}: the adopt's intended status");
    agree(pair, &argv, (&answer, CliExit::Ok), &ran);
    // A removal that exists to succeed, then one of a backend never added.
    for (want, name) in [
        ((204, CliExit::Ok), "fresh"),
        ((404, CliExit::NotFound), "nope"),
    ] {
        let path = format!("/ui/api/backends/{name}");
        same(
            pair,
            want,
            (Method::DELETE, path.as_str(), None),
            &["remove", name, "--yes"],
        )
        .await;
    }
    // A principal that is not an admin: the same refusal on both sides, and
    // nothing written or audited differently.
    same_as(
        pair,
        (VIEWER, (403, CliExit::AuthRefused)),
        (Method::POST, "/ui/api/reload", None),
        &["config", "reload"],
    )
    .await;
    assert!(
        ui_gw.events().len() >= 4,
        "premise: the changes were audited: {:?}",
        ui_gw.events()
    );
    assert!(ui_gw.yaml().contains("found"), "premise: the adopt landed");
}

/// CLIREMOTE.16: env values from `--env-file` reach the gateway in the add
/// request's `env`, as the UI sends them: the same answer, the same
/// gateway.yaml (the secret value as a store reference, never as text, and an
/// ordinary value as typed) and the same audit record.
#[tokio::test]
async fn a_remote_add_with_env_values_matches_the_ui() {
    const SECRET: &str = "parity-env-secret-value-0f3e9a71c2";
    let url = upstream().await;
    let (ui_gw, cli_gw) = (Gw::new(&url).await, Gw::new(&url).await);
    let env = json!({"API_TOKEN": SECRET, "LOG_LEVEL": "debug"});
    let dir = crate::test_dir_keep::kept_tempdir();
    let file = dir.path().join("env.json");
    std::fs::write(&file, env.to_string()).expect("the env file writes");
    let file = file.to_str().expect("a UTF-8 temp path");
    same(
        (&ui_gw, &cli_gw),
        (201, CliExit::Ok),
        (
            reqwest::Method::POST,
            "/ui/api/backends",
            Some(json!({"name": "envy", "url": "http://127.0.0.1:9/mcp", "env": env})),
        ),
        &[
            "add",
            "envy",
            "--url",
            "http://127.0.0.1:9/mcp",
            "--env-file",
            file,
        ],
    )
    .await;
    let yaml = cli_gw.yaml();
    assert!(
        !yaml.contains(SECRET),
        "the secret is in gateway.yaml: {yaml}"
    );
    assert!(
        yaml.contains("API_TOKEN"),
        "premise: the env key landed: {yaml}"
    );
    assert!(
        yaml.contains("LOG_LEVEL: debug"),
        "an ordinary value stays as typed: {yaml}"
    );
}

/// The UI request and the command of each step of this slice, for a caller
/// the gateway refuses before it reads anything.
fn refused_steps() -> Vec<(reqwest::Method, String, Option<Value>, Vec<&'static str>)> {
    use reqwest::Method;
    let mut steps: Vec<_> = first_steps()
        .into_iter()
        .map(|(_, method, path, body, argv)| (method, path.to_owned(), body, argv.to_vec()))
        .collect();
    steps.extend([
        (
            Method::GET,
            "/ui/api/discovery".to_owned(),
            None,
            vec!["discovery", "list", "--source", "gateway"],
        ),
        (
            Method::POST,
            "/ui/api/discovery/adopt".to_owned(),
            Some(json!({"find_id": "f", "revision": "r"})),
            vec![
                "discovery",
                "adopt",
                "f",
                "--source",
                "gateway",
                "--revision",
                "r",
            ],
        ),
        (
            Method::DELETE,
            "/ui/api/backends/a".to_owned(),
            None,
            vec!["remove", "a", "--yes"],
        ),
    ]);
    steps
}

/// CLIREMOTE.17: a non-admin, a scoped admin, a revoked key and an expired
/// key each get the UI's own refusal through every command of this slice:
/// the same status and body, the gateway's reason shown verbatim, exit 3,
/// and nothing written or audited differently.
#[tokio::test]
async fn each_refused_credential_gets_the_ui_refusal() {
    let url = upstream().await;
    let (ui_gw, cli_gw) = (Gw::new(&url).await, Gw::new(&url).await);
    let before = ui_gw.yaml();
    for (bearer, want) in [(VIEWER, 403), (SCOPED, 403), (REVOKED, 401), (EXPIRED, 401)] {
        for (method, path, body, argv) in refused_steps() {
            same_as(
                (&ui_gw, &cli_gw),
                (bearer, (want, CliExit::AuthRefused)),
                (method, path.as_str(), body),
                &argv,
            )
            .await;
        }
    }
    assert_eq!(ui_gw.yaml(), before, "premise: no refused step wrote");
}
