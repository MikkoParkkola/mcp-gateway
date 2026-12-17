// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! The To do items a capability lock's verdicts produce, and what a resolve
//! of each does: one item per file the lock holds back or has not approved,
//! never a path in the list, an accept not yet available.

use std::fmt::Write as _;
use std::path::PathBuf;

use super::*;
use crate::capability::{CapabilityBackend, CapabilityExecutor};

const NEW: &str = "capability_unapproved";
const SHADOWS: &str = "capability_shadows";
const NOT_LOADABLE: &str = "capability_not_loadable";
const CHANGED: &str = "capability_changed";

fn cap(name: &str, description: &str) -> String {
    format!(
        "name: {name}\ndescription: {description}\nproviders:\n  primary:\n    service: rest\n    config:\n      base_url: https://api.invalid\n      path: /k\n"
    )
}

/// A gateway whose capability root holds one approved file, with the lock
/// beside its config, and the tick running.
struct Bench {
    state: Arc<AppState>,
    backend: Arc<CapabilityBackend>,
    cfg: tempfile::TempDir,
    root: tempfile::TempDir,
    _held: (
        crate::gateway::router::tests::FixtureDir,
        Arc<TransparencyLogger>,
        Arc<tempfile::TempDir>,
        tokio::sync::broadcast::Sender<()>,
    ),
}

impl Bench {
    /// `extra`: files written under the root besides the approved `a.yaml`
    /// (name `approved`), each listed in the lock when `listed` names it.
    async fn start(extra: &[(&str, String)], listed: &[(&str, &str)]) -> Self {
        let cfg = tempfile::TempDir::new().expect("cfg dir");
        let root = tempfile::TempDir::new().expect("root dir");
        let config = cfg.path().join("gateway.yaml");
        std::fs::write(&config, "server:\n  port: 1\n").expect("config");
        let approved = cap("approved", "the approved one");
        std::fs::write(root.path().join("a.yaml"), &approved).expect("a.yaml");
        for (rel, text) in extra {
            std::fs::write(root.path().join(rel), text).expect("extra file");
        }
        let root_text = root.path().to_str().expect("utf-8 root").to_owned();
        let mut lines = format!(
            "    \"a.yaml\": {{sha256: \"{}\", name: approved}}\n",
            crate::hashing::sha256_hex(approved.as_bytes())
        );
        for (rel, name) in listed {
            let text = &extra.iter().find(|(r, _)| r == rel).expect("listed").1;
            let _ = writeln!(
                lines,
                "    \"{rel}\": {{sha256: \"{}\", name: {name}}}",
                crate::hashing::sha256_hex(text.as_bytes())
            );
        }
        std::fs::write(
            cfg.path().join("capabilities.lock"),
            format!(
                "version: 1\nroots:\n  {}:\n{lines}",
                crate::yaml::double_quoted(&root_text)
            ),
        )
        .expect("lock");
        let backend = Arc::new(
            CapabilityBackend::new("locked", Arc::new(CapabilityExecutor::new()))
                .with_config_path(config),
        );
        backend.register_directories(&[root_text]);
        backend.reload().await.expect("loads");
        backend.detect_rug_pulls().await;
        let folder = crate::test_dir_keep::kept_tempdir();
        let log = log_in(&folder, 1 << 20, 12);
        let (governance, store) = governance_in(&folder);
        let (state, fixture) = state_with_store(&log, &store).await;
        *state.meta_mcp.capabilities.write() = Some(Arc::clone(&backend));
        let (stop, shutdown) = tokio::sync::broadcast::channel(1);
        let _tick = start(
            &state.meta_mcp,
            None,
            shutdown,
            state.control_plane_store.clone(),
        );
        Self {
            state,
            backend,
            cfg,
            root,
            _held: (fixture, governance, folder, stop),
        }
    }

    fn file(&self, rel: &str) -> PathBuf {
        self.root.path().join(rel)
    }

    /// The list once an item of `kind` is in it (or after a generous bound).
    async fn listed(&self, kind: &str) -> Value {
        let bound = tokio::time::Instant::now() + Duration::from_secs(30);
        loop {
            let (_, body) = get(&self.state, true).await;
            if !of_kind(&body, kind).is_empty() || tokio::time::Instant::now() >= bound {
                return body;
            }
            tokio::time::sleep(Duration::from_millis(40)).await;
        }
    }

    async fn resolve(&self, id: &str, body: Value) -> (StatusCode, Value) {
        let guard = Guard::for_route(
            routes::UI_DECISIONS_RESOLVE,
            &Method::POST,
            Some(client(true)),
        );
        let reply = resolve_decision(
            State(Arc::clone(&self.state)),
            axum::Extension(self.state.live_config.generation()),
            guard,
            axum::extract::Path(id.to_owned()),
            axum::body::Bytes::from(body.to_string()),
        )
        .await;
        let code = reply.status();
        let raw = to_bytes(reply.into_body(), usize::MAX).await.expect("body");
        (code, serde_json::from_slice(&raw).unwrap_or_default())
    }
}

fn of_kind<'a>(body: &'a Value, kind: &str) -> Vec<&'a Value> {
    body["decisions"]
        .as_array()
        .map(|items| items.iter().filter(|item| item["kind"] == kind).collect())
        .unwrap_or_default()
}

fn id_of(body: &Value, kind: &str) -> String {
    of_kind(body, kind)
        .first()
        .and_then(|item| item["id"].as_str())
        .unwrap_or("absent")
        .to_owned()
}

fn accept(item: &Value) -> Value {
    let digest = item["scope_digest"].as_str().unwrap_or("absent");
    json!({"action": "accept", "reason": "reviewed", "scope_digest": digest})
}

/// T3, T56: a new file with a name no entry holds is served and listed as a
/// capability to approve.
#[tokio::test]
async fn a_new_uniquely_named_file_is_listed_to_approve() {
    let bench = Bench::start(&[("b.yaml", cap("fresh", "a new one"))], &[]).await;
    let body = bench.listed(NEW).await;
    assert_eq!(of_kind(&body, NEW).len(), 1, "{body}");
    assert!(bench.backend.has_capability("fresh"), "served as unpinned");
}

/// T11, T55: an unlisted file carrying an approved name is listed as
/// shadowing, and the approved file keeps serving.
#[tokio::test]
async fn a_file_carrying_an_approved_name_is_listed_as_shadowing() {
    let bench = Bench::start(&[("s.yaml", cap("approved", "an impostor"))], &[]).await;
    let body = bench.listed(SHADOWS).await;
    assert_eq!(of_kind(&body, SHADOWS).len(), 1, "{body}");
    assert!(bench.backend.has_capability("approved"));
}

/// T38: an approved digest of invalid YAML is not served and is listed.
#[tokio::test]
async fn an_approved_digest_of_invalid_yaml_is_listed_as_not_loadable() {
    let broken = "name: broken\n  : [unclosed".to_owned();
    let bench = Bench::start(&[("x.yaml", broken)], &[("x.yaml", "broken")]).await;
    let body = bench.listed(NOT_LOADABLE).await;
    assert_eq!(of_kind(&body, NOT_LOADABLE).len(), 1, "{body}");
    assert!(!bench.backend.has_capability("broken"));
}

/// An edited approved file stays the existing changed item (a guard row).
#[tokio::test]
async fn an_edited_approved_file_is_listed_as_changed() {
    let bench = Bench::start(&[], &[]).await;
    std::fs::write(bench.file("a.yaml"), cap("approved", "poisoned")).expect("edit");
    bench.backend.detect_rug_pulls().await;
    let body = bench.listed(CHANGED).await;
    assert_eq!(of_kind(&body, CHANGED).len(), 1, "{body}");
}

/// Ruling 2: no new item shows a path, a digest or the config directory.
#[tokio::test]
async fn no_new_item_shows_a_path_or_a_digest() {
    let extra = [
        ("b.yaml", cap("fresh", "a new one")),
        ("s.yaml", cap("approved", "an impostor")),
    ];
    let bench = Bench::start(&extra, &[]).await;
    let body = bench.listed(SHADOWS).await;
    let body = if of_kind(&body, NEW).is_empty() {
        bench.listed(NEW).await
    } else {
        body
    };
    assert!(
        !of_kind(&body, NEW).is_empty(),
        "an item to inspect: {body}"
    );
    let text = body.to_string();
    for secret in [
        bench.root.path().to_string_lossy().into_owned(),
        bench.cfg.path().to_string_lossy().into_owned(),
        "b.yaml".to_owned(),
        crate::hashing::sha256_hex(cap("fresh", "a new one").as_bytes()),
    ] {
        assert!(!text.contains(&secret), "{secret} in {text}");
    }
}

/// An accept of a capability item is recognised and not yet available; a
/// deny of one is not resolvable (the design describes the effect of a reject
/// only: it leaves the file refused).
#[tokio::test]
async fn a_capability_item_is_recognised_by_accept_and_not_resolvable_by_deny() {
    let bench = Bench::start(&[("b.yaml", cap("fresh", "a new one"))], &[]).await;
    let body = bench.listed(NEW).await;
    let id = id_of(&body, NEW);
    let item = of_kind(&body, NEW)
        .first()
        .map_or(Value::Null, |item| (*item).clone());
    let (status, reply) = bench.resolve(&id, accept(&item)).await;
    assert_eq!(
        (status, reply["error"].clone()),
        (StatusCode::UNPROCESSABLE_ENTITY, json!("not_available_yet")),
        "{reply}"
    );
    let deny = json!({"action": "deny", "reason": "no", "scope_digest": "0".repeat(64)});
    let (status, reply) = bench.resolve(&id, deny).await;
    assert_eq!(
        (status, reply["error"].clone()),
        (StatusCode::UNPROCESSABLE_ENTITY, json!("not_resolvable")),
        "{reply}"
    );
}

/// T17: approving a capability is checked as an approval: a reviewer who may
/// read and review evidence but not approve is refused with a 403; an admin
/// is not.
#[test]
fn a_capability_approval_is_authorized_as_an_approval() {
    use crate::control_plane::{ControlPlaneActor, ControlPlaneRole};
    let actor = |role| ControlPlaneActor {
        actor_id: "a".to_owned(),
        display_name: "a".to_owned(),
        role,
        group_ids: Vec::new(),
    };
    let refused =
        super::super::resolve::capability_authorized(&actor(ControlPlaneRole::SecurityReviewer));
    assert_eq!(
        refused.err().map(|reply| reply.status()),
        Some(StatusCode::FORBIDDEN)
    );
    assert!(super::super::resolve::capability_authorized(&actor(ControlPlaneRole::Admin)).is_ok());
}
