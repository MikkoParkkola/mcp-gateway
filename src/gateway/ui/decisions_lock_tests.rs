// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! The To do items a capability lock's verdicts produce, and what a resolve
//! of each does: one item per file the lock holds back or has not approved,
//! never a path in the list, an accept not yet available.

use std::fmt::Write as _;
use std::path::PathBuf;

use super::super::resolve::{Held, resolve_held};
use super::*;
use crate::capability::{CapabilityBackend, CapabilityExecutor};

pub(super) const NEW: &str = "capability_unapproved";
pub(super) const SHADOWS: &str = "capability_shadows";
pub(super) const NOT_LOADABLE: &str = "capability_not_loadable";
pub(super) const CHANGED: &str = "capability_changed";

pub(super) fn cap(name: &str, description: &str) -> String {
    format!(
        "name: {name}\ndescription: {description}\nproviders:\n  primary:\n    service: rest\n    config:\n      base_url: https://api.invalid\n      path: /k\n"
    )
}

/// What the bench's lock file holds.
pub(super) enum LockFile {
    /// The approved file and the files the row lists.
    Listed,
    /// No lock file.
    Absent,
    /// These bytes, whatever they are.
    Bytes(Vec<u8>),
}

/// Whether the startup scan runs after the first load.
#[derive(Clone, Copy, Default, PartialEq, Eq)]
pub(super) enum Scan {
    /// As production starts: one scan after the first load.
    #[default]
    AfterLoad,
    /// None: only the loader has looked at the files.
    Never,
}

/// How a bench starts when the files are touched before the first load.
#[derive(Default)]
pub(super) struct Start<'a> {
    /// Files under the root rewritten after the lock is written.
    pub(super) edited: &'a [(&'a str, String)],
    /// Files under the root made unreadable (mode 000, unix only) after that.
    pub(super) unreadable: &'a [&'a str],
    pub(super) scan: Scan,
}

/// A gateway whose capability root holds one approved file, with the lock
/// beside its config, and the tick running.
pub(super) struct Bench {
    pub(super) state: Arc<AppState>,
    pub(super) backend: Arc<CapabilityBackend>,
    pub(super) cfg: tempfile::TempDir,
    pub(super) root: tempfile::TempDir,
    ticker: tokio::task::JoinHandle<()>,
    stop: tokio::sync::broadcast::Sender<()>,
    _held: (
        crate::gateway::router::tests::FixtureDir,
        Arc<TransparencyLogger>,
        Arc<tempfile::TempDir>,
    ),
}

impl Bench {
    /// `extra`: files written under the root besides the approved `a.yaml`
    /// (name `approved`), each listed in the lock when `listed` names it.
    pub(super) async fn start(extra: &[(&str, String)], listed: &[(&str, &str)]) -> Self {
        Self::start_over(extra, listed, |store| store).await
    }

    /// [`Self::start`], with the governance store passed through `wrap`.
    pub(super) async fn start_over(
        extra: &[(&str, String)],
        listed: &[(&str, &str)],
        wrap: impl FnOnce(
            Arc<dyn crate::control_plane::ControlPlaneStore>,
        ) -> Arc<dyn crate::control_plane::ControlPlaneStore>,
    ) -> Self {
        Self::build(extra, listed, LockFile::Listed, Start::default(), wrap).await
    }

    /// A gateway whose lock is not the listed one: absent, or these bytes.
    pub(super) async fn start_with_lock(extra: &[(&str, String)], lock: LockFile) -> Self {
        Self::build(extra, &[], lock, Start::default(), |store| store).await
    }

    /// [`Self::start`], with the files `edited` rewritten after the lock is
    /// written and before the first load, and the scan as `start` says.
    pub(super) async fn start_edited(
        extra: &[(&str, String)],
        listed: &[(&str, &str)],
        startup: Start<'_>,
    ) -> Self {
        Self::build(extra, listed, LockFile::Listed, startup, |store| store).await
    }

    async fn build(
        extra: &[(&str, String)],
        listed: &[(&str, &str)],
        lock: LockFile,
        startup: Start<'_>,
        wrap: impl FnOnce(
            Arc<dyn crate::control_plane::ControlPlaneStore>,
        ) -> Arc<dyn crate::control_plane::ControlPlaneStore>,
    ) -> Self {
        let cfg = tempfile::TempDir::new().expect("cfg dir");
        let root = tempfile::TempDir::new().expect("root dir");
        let config = cfg.path().join("gateway.yaml");
        std::fs::write(&config, "server:\n  port: 1\n").expect("config");
        let approved = cap("approved", "the approved one");
        std::fs::write(root.path().join("a.yaml"), &approved).expect("a.yaml");
        for (rel, text) in extra {
            let path = root.path().join(rel);
            if let Some(parent) = path.parent() {
                std::fs::create_dir_all(parent).expect("a folder under the root");
            }
            std::fs::write(path, text).expect("extra file");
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
        match lock {
            LockFile::Listed => std::fs::write(
                cfg.path().join("capabilities.lock"),
                format!(
                    "version: 1\nroots:\n  {}:\n{lines}",
                    crate::yaml::double_quoted(&root_text)
                ),
            )
            .expect("lock"),
            LockFile::Absent => {}
            LockFile::Bytes(bytes) => {
                std::fs::write(cfg.path().join("capabilities.lock"), bytes).expect("lock");
            }
        }
        for (rel, text) in startup.edited {
            std::fs::write(root.path().join(rel), text).expect("edited before the first load");
        }
        #[cfg(unix)]
        for rel in startup.unreadable {
            use std::os::unix::fs::PermissionsExt as _;
            std::fs::set_permissions(
                root.path().join(rel),
                std::fs::Permissions::from_mode(0o000),
            )
            .expect("made unreadable before the first load");
        }
        #[cfg(not(unix))]
        assert!(
            startup.unreadable.is_empty(),
            "unreadable rows are unix-only"
        );
        let backend = Arc::new(
            CapabilityBackend::new("locked", Arc::new(CapabilityExecutor::new()))
                .with_config_path(config),
        );
        backend.register_directories(&[root_text]);
        backend.reload().await.expect("loads");
        if startup.scan == Scan::AfterLoad {
            backend.detect_rug_pulls().await;
        }
        let folder = crate::test_dir_keep::kept_tempdir();
        let log = log_in(&folder, 1 << 20, 12);
        let (governance, store) = governance_in(&folder);
        let (state, fixture) = state_admin_with_store(&log, &wrap(store)).await;
        *state.meta_mcp.capabilities.write() = Some(Arc::clone(&backend));
        let (stop, shutdown) = tokio::sync::broadcast::channel(1);
        let ticker = start(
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
            ticker,
            stop,
            _held: (fixture, governance, folder),
        }
    }

    /// Stop the live tick, once a pass under way has published: from here on
    /// only a tick the row runs itself changes the list.
    pub(super) async fn stop_ticking(&mut self) {
        self.stop.send(()).expect("the live tick runs");
        (&mut self.ticker).await.expect("the live tick ends");
    }

    pub(super) fn file(&self, rel: &str) -> PathBuf {
        self.root.path().join(rel)
    }

    /// The list once an item of `kind` is in it (or after a generous bound).
    pub(super) async fn listed(&self, kind: &str) -> Value {
        let bound = tokio::time::Instant::now() + Duration::from_secs(30);
        loop {
            let (_, body) = get(&self.state, true).await;
            if !of_kind(&body, kind).is_empty() || tokio::time::Instant::now() >= bound {
                return body;
            }
            tokio::time::sleep(Duration::from_millis(40)).await;
        }
    }

    /// A resolve by a caller holding both permissions, through the route's handler.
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

    /// A resolve by a caller holding exactly the permissions `held` names,
    /// through the handler's own core (no role holds only one of them).
    pub(super) async fn resolve_as(
        &self,
        held: Held,
        id: &str,
        body: &Value,
    ) -> (StatusCode, Value) {
        let actor = crate::control_plane::ControlPlaneActor {
            actor_id: "a".to_owned(),
            display_name: "a".to_owned(),
            role: crate::control_plane::ControlPlaneRole::Admin,
            group_ids: Vec::new(),
        };
        let reply = resolve_held(&self.state, &actor, held, id, body.to_string().as_bytes()).await;
        let code = reply.status();
        let raw = to_bytes(reply.into_body(), usize::MAX).await.expect("body");
        (code, serde_json::from_slice(&raw).unwrap_or_default())
    }
}

pub(super) fn of_kind<'a>(body: &'a Value, kind: &str) -> Vec<&'a Value> {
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

pub(super) fn accept(item: &Value) -> Value {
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
    let served = bench
        .backend
        .list_capabilities()
        .into_iter()
        .find(|capability| capability.name == "approved")
        .map(|capability| capability.description);
    assert_eq!(served.as_deref(), Some("the approved one"));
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

/// An accept of a shadowing item says what to do (its name is already
/// reserved, so there is no entry to add: 409 `name_taken`); a deny of one is
/// not resolvable (the design describes the effect of a reject only: it leaves
/// the file refused).
#[tokio::test]
async fn a_capability_item_is_recognised_by_accept_and_not_resolvable_by_deny() {
    let bench = Bench::start(&[("s.yaml", cap("approved", "an impostor"))], &[]).await;
    let body = bench.listed(SHADOWS).await;
    let id = id_of(&body, SHADOWS);
    let item = first_of(&body, SHADOWS);
    let (status, reply) = bench.resolve(&id, accept(&item)).await;
    assert_eq!(
        (status, reply["error"].clone()),
        (StatusCode::CONFLICT, json!("name_taken")),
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

/// The first listed item of `kind`, or null.
pub(super) fn first_of(body: &Value, kind: &str) -> Value {
    of_kind(body, kind)
        .first()
        .map_or(Value::Null, |item| (*item).clone())
}

/// T17, through the handler's core: a capability is resolved under the
/// approval permission alone, a caller without it is refused with 403, and
/// one holding neither permission gets 403 for every id.
#[tokio::test]
async fn each_decision_kind_needs_its_own_permission() {
    let bench = Bench::start(&[("s.yaml", cap("approved", "an impostor"))], &[]).await;
    let body = bench.listed(SHADOWS).await;
    let id = id_of(&body, SHADOWS);
    let item = first_of(&body, SHADOWS);
    let held = |grant, approve| Held { grant, approve };
    let (status, reply) = bench
        .resolve_as(held(false, true), &id, &accept(&item))
        .await;
    assert_eq!(
        (status, reply["error"].clone()),
        (StatusCode::CONFLICT, json!("name_taken")),
        "an approve-only caller reaches the capability answer: {reply}"
    );
    let absent = "0".repeat(64);
    // The list shows every item to any admin, so resolve does not hide that a
    // capability exists: a grant-only caller is refused with 403 on it, and
    // gets the ordinary 404 on an id with nothing open.
    let (live, _) = bench
        .resolve_as(held(true, false), &id, &accept(&item))
        .await;
    let (gone, _) = bench
        .resolve_as(held(true, false), &absent, &accept(&item))
        .await;
    assert_eq!((live, gone), (StatusCode::FORBIDDEN, StatusCode::NOT_FOUND));
    for target in [id.as_str(), absent.as_str()] {
        let (status, _) = bench
            .resolve_as(held(false, false), target, &accept(&item))
            .await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{target}");
    }
}

/// A capability accept takes neither a ttl nor `permanent`.
#[tokio::test]
async fn a_capability_accept_with_grant_terms_is_refused() {
    let bench = Bench::start(&[("b.yaml", cap("fresh", "a new one"))], &[]).await;
    let body = bench.listed(NEW).await;
    let id = id_of(&body, NEW);
    let mut with_ttl = accept(&first_of(&body, NEW));
    with_ttl["ttl_seconds"] = json!(60);
    let mut permanent = accept(&first_of(&body, NEW));
    permanent["permanent"] = json!(true);
    for bad in [with_ttl, permanent] {
        let (status, reply) = bench.resolve(&id, bad).await;
        assert_eq!(
            (status, reply["error"].clone()),
            (StatusCode::UNPROCESSABLE_ENTITY, json!("invalid_body")),
            "{reply}"
        );
    }
}

/// An edited approved file's item is a capability item: it carries a scope
/// digest, a grant-only caller is refused with 403, a wrong digest is a
/// conflict, and an approve-only caller's accept replaces the entry.
#[tokio::test]
async fn a_changed_capability_is_resolved_as_a_capability() {
    let bench = Bench::start(&[], &[]).await;
    std::fs::write(bench.file("a.yaml"), cap("approved", "poisoned")).expect("edit");
    bench.backend.detect_rug_pulls().await;
    let body = bench.listed(CHANGED).await;
    let id = id_of(&body, CHANGED);
    let item = first_of(&body, CHANGED);
    assert!(item["scope_digest"].as_str().is_some_and(|d| d.len() == 64));
    let held = |grant, approve| Held { grant, approve };
    let (status, _) = bench
        .resolve_as(held(true, false), &id, &accept(&item))
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let stale = json!({"action": "accept", "reason": "r", "scope_digest": "1".repeat(64)});
    let (status, reply) = bench.resolve_as(held(false, true), &id, &stale).await;
    assert_eq!(
        (status, reply["error"].clone()),
        (StatusCode::CONFLICT, json!("scope_changed")),
        "{reply}"
    );
    let (status, reply) = bench
        .resolve_as(held(false, true), &id, &accept(&item))
        .await;
    assert_eq!(status, StatusCode::OK, "{reply}");
}

/// The scope digest is keyed: two decision sets with different keys list
/// different digests for the same file, so a list reader cannot test a guess.
#[test]
fn the_scope_digest_depends_on_the_sets_key() {
    use crate::decisions::{CapabilityFinding, DecisionSet, FindingKind};
    let digest_under = |key: u8| {
        let mut set = DecisionSet::with_key([key; 32]);
        let found = CapabilityFinding {
            file: "/r/b.yaml".to_owned(),
            root: "/r".to_owned(),
            relative: "b.yaml".to_owned(),
            digest: "d".repeat(64),
            lock_digest: "e".repeat(64),
            name: "fresh".to_owned(),
            kind: FindingKind::Unapproved,
        };
        set.set_capability_findings("caps", vec![found]);
        let now = crate::clock::utc_now().expect("a readable clock");
        set.set_capability_changes("caps", Vec::new(), now);
        set.list()[0]["scope_digest"].clone()
    };
    assert_eq!(digest_under(1), digest_under(1));
    assert_ne!(digest_under(1), digest_under(2));
}
