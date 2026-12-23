// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! What the `events/stream` rows share: a probe source, a hub, a gate the
//! test steers, and a reader of the stream's items.

use std::collections::HashSet;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use chrono::Utc;
use parking_lot::Mutex;
use serde_json::{Value, json};
use tokio::sync::watch;

use super::fanout::SourceEvent;
use super::records::Credential;
use super::rpc::Caller;
use super::types::{EventDescriptor, RpcError, SourceKind, Visibility};
use super::{
    EventSource, EventsHub, Judged, LiveCredentials, Opened, Services, StreamGate, StreamItem,
    StreamOpen,
};
use crate::security::tenant_reads::ReadAttribution;

pub(super) const NAME: &str = "webhook.probe";

/// A backend-scoped source of one type. `arguments.only` filters on the
/// occurrence's `tag`. The test changes what it offers and whom it admits.
pub(super) struct Probe {
    pub offered: AtomicBool,
    pub forbid: AtomicBool,
    pub input_schema: Mutex<Value>,
    pub payload_schema: Mutex<Value>,
    /// Run once, by the next `matches` question: a step a row wants taken
    /// part-way through a page read, after the page's clock was read.
    pub on_match: Mutex<Option<Box<dyn FnOnce() + Send>>>,
}

#[async_trait::async_trait]
impl EventSource for Probe {
    fn kind(&self) -> SourceKind {
        SourceKind::Webhook
    }
    fn descriptors(&self) -> Vec<EventDescriptor> {
        if !self.offered.load(Ordering::SeqCst) {
            return Vec::new();
        }
        vec![EventDescriptor {
            name: NAME.into(),
            description: "test".into(),
            input_schema: self.input_schema.lock().clone(),
            payload_schema: self.payload_schema.lock().clone(),
            scope: Visibility::Backend("b".into()),
            kind: SourceKind::Webhook,
        }]
    }
    async fn authorize(&self, _: &str, _: &str, _: &Value) -> Result<(), RpcError> {
        if self.forbid.load(Ordering::SeqCst) {
            return Err(RpcError::forbidden());
        }
        Ok(())
    }
    fn matches(
        &self,
        _principal: &str,
        arguments: &Value,
        event: &SourceEvent,
        _now: chrono::DateTime<Utc>,
    ) -> bool {
        let step = self.on_match.lock().take();
        if let Some(step) = step {
            step();
        }
        arguments
            .get("only")
            .and_then(Value::as_str)
            .is_none_or(|only| event.data["tag"] == only)
    }
}

/// The gate a test steers: what the caller is shown, and what the judge
/// withholds (by frame method, by an occurrence's tag, or `result`).
#[derive(Default)]
pub(super) struct Gate {
    pub dead: AtomicBool,
    /// The view check never answers: a backend that hangs.
    pub hang: AtomicBool,
    /// How many times the full check asked for the live view (only it does).
    pub visits: std::sync::atomic::AtomicUsize,
    pub hidden_backends: Mutex<HashSet<String>>,
    pub blocked: Mutex<HashSet<String>>,
    /// How long the judge takes to withhold a blocked frame (virtual time).
    pub delay: Mutex<std::time::Duration>,
    /// Run once, at the first `admits` question: a step a test wants taken
    /// part-way through a restart's backlog probe.
    pub on_admit: Mutex<Option<Box<dyn FnOnce() + Send>>>,
    /// Every frame that reached the judge, in order.
    pub judged: Mutex<Vec<Value>>,
}

#[async_trait::async_trait]
impl StreamGate for Gate {
    async fn visible(&self) -> Option<HashSet<String>> {
        self.visits.fetch_add(1, Ordering::SeqCst);
        if self.hang.load(Ordering::SeqCst) {
            std::future::pending::<()>().await;
        }
        if self.dead.load(Ordering::SeqCst) {
            return None;
        }
        let hidden = self.hidden_backends.lock();
        Some(
            ["b".to_owned()]
                .into_iter()
                .filter(|b| !hidden.contains(b))
                .collect(),
        )
    }
    async fn judge(&self, frame: Value, _hidden: Option<ReadAttribution>) -> Option<Judged> {
        self.judged.lock().push(frame.clone());
        let withheld = {
            let blocked = self.blocked.lock();
            let method = frame["method"].as_str().unwrap_or("result");
            let tag = frame["params"]["data"]["tag"].as_str().unwrap_or_default();
            blocked.contains(method) || blocked.contains(tag)
        };
        if withheld {
            let delay = *self.delay.lock();
            if !delay.is_zero() {
                tokio::time::sleep(delay).await;
            }
            return None;
        }
        Some(Judged(Box::new(move || serde_json::to_string(&frame).ok())))
    }
    async fn admits(&self, frame: Value, _hidden: Option<ReadAttribution>) -> bool {
        let step = self.on_admit.lock().take();
        if let Some(step) = step {
            step();
        }
        let blocked = self.blocked.lock();
        let method = frame["method"].as_str().unwrap_or("result");
        let tag = frame["params"]["data"]["tag"].as_str().unwrap_or_default();
        !(blocked.contains(method) || blocked.contains(tag))
    }
}

impl Gate {
    pub(super) fn block(&self, what: &str) {
        self.blocked.lock().insert(what.to_owned());
    }
}

pub(super) fn services(config: crate::config::Config) -> Services {
    Services {
        live: Arc::new(crate::config_reload::LiveConfig::new(config)),
        #[cfg(feature = "firewall")]
        firewall: None,
        audit: None,
        provenance: None,
        public_provenance: None,
        #[cfg(feature = "cost-governance")]
        budget: None,
        credentials: LiveCredentials::default(),
        record_key: Some(crate::gateway::record_principal::test_key_arc()),
    }
}

pub(super) struct Fixture {
    pub _dir: tempfile::TempDir,
    pub hub: Arc<EventsHub>,
    pub probe: Arc<Probe>,
    pub gate: Arc<Gate>,
    pub stop: watch::Sender<bool>,
}

/// The probe type's input schema: one optional filter on the tag.
fn probe_input_schema() -> Value {
    json!({ "type": "object", "properties": { "only": { "type": "string" } } })
}

pub(super) fn fixture_with(events: &crate::config::EventsConfig, services: Services) -> Fixture {
    let dir = tempfile::tempdir().expect("dir");
    let hub = EventsHub::open(events, dir.path()).expect("hub");
    let probe = Arc::new(Probe {
        offered: AtomicBool::new(true),
        forbid: AtomicBool::new(false),
        input_schema: Mutex::new(probe_input_schema()),
        payload_schema: Mutex::new(json!({"type": "object"})),
        on_match: Mutex::new(None),
    });
    hub.register_source(Arc::clone(&probe) as Arc<dyn EventSource>);
    assert!(hub.runtime.services.set(Arc::new(services)).is_ok());
    Fixture {
        _dir: dir,
        hub,
        probe,
        gate: Arc::new(Gate::default()),
        stop: watch::Sender::new(false),
    }
}

pub(super) fn fixture() -> Fixture {
    fixture_with(
        &crate::config::EventsConfig::default(),
        services(crate::config::Config::default()),
    )
}

/// A caller with no API key (authentication off) shown backend `b`.
pub(super) fn caller(principal: &str) -> Caller {
    Caller {
        previous_secret: false,
        principal: Some(principal.to_owned()),
        credential: Credential {
            kind: crate::security::audit::CredentialKind::None,
            principal: String::new(),
            api_key: None,
            expires_at: None,
            binding: None,
        },
        visible_backends: std::iter::once("b".to_owned()).collect(),
        admin: false,
        identity: None,
        read_key: None,
    }
}

pub(super) fn occurrence(tag: &str, data: Value) -> SourceEvent {
    let mut data = data;
    data["tag"] = json!(tag);
    SourceEvent {
        kind: SourceKind::Webhook,
        name: NAME.into(),
        backend: "b".into(),
        scope: Visibility::Backend("b".into()),
        owner: None,
        upstream_id: tag.into(),
        occurred_at: crate::clock::utc_now().expect("the test host's clock reads after 1970"),
        data,
        lifecycle_key: None,
        fence: None,
    }
}

impl Fixture {
    pub(super) async fn put(&self, tag: &str) {
        self.put_event(occurrence(tag, json!({}))).await;
    }
    pub(super) async fn put_event(&self, event: SourceEvent) {
        let services = Arc::clone(self.hub.runtime.services.get().expect("services"));
        self.hub.fan_out(&services, &event).await;
    }
    /// Open a stream for `who` with `params` on the fixture's gate.
    pub(super) async fn open_as(&self, who: Caller, params: Value) -> Result<Opened, RpcError> {
        let open = StreamOpen {
            id: json!(7),
            params: Some(params),
            param_headers: Vec::new(),
        };
        let gate = Arc::clone(&self.gate) as Arc<dyn StreamGate>;
        self.hub
            .open_stream(who, open, gate, self.stop.subscribe())
            .await
    }
    /// Open alice's stream from now at the floor heartbeat (five seconds).
    pub(super) async fn open(&self) -> Reader {
        let params = json!({ "name": NAME, "heartbeatMs": 5000 });
        let opened = self.open_as(caller("alice"), params).await;
        Reader::of(opened.expect("opened"))
    }
}

/// Refuse every access check on this thread until the guard drops.
pub(super) fn revoke() -> super::services::forced_verdict::Forced {
    super::services::forced_verdict::answer(super::services::AccessVerdict::Refuses)
}

/// The instant `secs` from now, on the crate's clock.
pub(super) fn in_seconds(secs: i64) -> chrono::DateTime<Utc> {
    let now = crate::clock::utc_now().expect("the test host's clock reads after 1970");
    now + chrono::TimeDelta::try_seconds(secs).expect("a small offset")
}

/// Reads a stream as its transport would: the first frame, then the items.
pub(super) struct Reader {
    pub first: Value,
    pub opened: Opened,
}

impl Reader {
    pub(super) fn of(opened: Opened) -> Self {
        let first = serde_json::from_str(&opened.first).expect("first frame is JSON");
        Self { first, opened }
    }
    /// The next item, or `None` when the channel closed.
    pub(super) async fn item(&mut self) -> Option<StreamItem> {
        crate::test_pause::within("a stream item", self.opened.items.recv()).await
    }
    /// The next single frame, parsed.
    pub(super) async fn frame(&mut self) -> Value {
        match self.item().await {
            Some(StreamItem::Frame(text)) => serde_json::from_str(&text).expect("JSON"),
            other => panic!("expected a frame, got {other:?}"),
        }
    }
    /// The close item's frames, parsed.
    pub(super) async fn terminal(&mut self) -> Vec<Value> {
        match self.item().await {
            Some(StreamItem::Terminal(frames)) => frames
                .iter()
                .map(|text| serde_json::from_str(text).expect("JSON"))
                .collect(),
            other => panic!("expected the terminal item, got {other:?}"),
        }
    }
    /// Read past every single frame to the close item; the frames read on
    /// the way, then the close's own.
    pub(super) async fn until_terminal(&mut self) -> (Vec<Value>, Vec<Value>) {
        let mut before = Vec::new();
        loop {
            match self.item().await {
                Some(StreamItem::Frame(text)) => {
                    before.push(serde_json::from_str(&text).expect("JSON"));
                }
                Some(StreamItem::Terminal(frames)) => {
                    let close = frames
                        .iter()
                        .map(|text| serde_json::from_str(text).expect("JSON"))
                        .collect();
                    return (before, close);
                }
                None => panic!("the stream was aborted, not closed"),
            }
        }
    }
}

/// An API key named `name` whose secret is `name` too, granted backend `b`.
fn key_config(name: &str) -> crate::config::ApiKeyConfig {
    crate::config::ApiKeyConfig {
        key: None,
        key_sha256: Some(crate::config::api_key_digest_spec(name.as_bytes())),
        name: name.to_owned(),
        backends: vec!["b".to_owned()],
        kind: crate::config::ApiKeyKind::Shared,
        ..Default::default()
    }
}

/// A config holding one API key per name, each named by its own secret.
pub(super) fn keyed_config(names: &[&str]) -> crate::config::Config {
    let mut config = crate::config::Config::default();
    config.auth.api_keys = names.iter().map(|name| key_config(name)).collect();
    config
}

/// A fixture whose live config holds the API keys `names`.
pub(super) fn keyed_fixture(names: &[&str]) -> Fixture {
    fixture_with(
        &crate::config::EventsConfig::default(),
        services(keyed_config(names)),
    )
}

/// The caller that presented API key `name`.
pub(super) fn key_caller(name: &str) -> Caller {
    let principal = crate::gateway::auth::principal_of(name)
        .storage_form()
        .to_owned();
    let mut who = caller(name);
    who.credential = Credential {
        kind: crate::security::audit::CredentialKind::ApiKey,
        principal: principal.clone(),
        api_key: Some(super::ApiKeyRef {
            name: name.to_owned(),
            principal,
            digest_tag: Some(crate::gateway::auth::secret_tag(name)),
        }),
        expires_at: None,
        binding: None,
    };
    who
}

impl Fixture {
    /// Publish a live config holding only the API keys `names`.
    pub(super) fn keep_keys(&self, names: &[&str]) {
        let services = self.hub.runtime.services.get().expect("services");
        services.live.set(keyed_config(names));
    }
    /// Open `who`'s stream from now at the floor heartbeat.
    pub(super) async fn open_for(&self, who: Caller) -> Reader {
        let params = json!({ "name": NAME, "heartbeatMs": 5000 });
        Reader::of(self.open_as(who, params).await.expect("opened"))
    }
}

/// A hub offering the probe type, with services, for a row outside this
/// module (the router's): the hub, and a way to insert an occurrence.
pub(crate) fn probe_hub(dir: &std::path::Path) -> Arc<EventsHub> {
    let hub = EventsHub::open(&crate::config::EventsConfig::default(), dir).expect("hub");
    let probe = Arc::new(Probe {
        offered: AtomicBool::new(true),
        forbid: AtomicBool::new(false),
        input_schema: Mutex::new(probe_input_schema()),
        payload_schema: Mutex::new(json!({"type": "object"})),
        on_match: Mutex::new(None),
    });
    hub.register_source(probe as Arc<dyn EventSource>);
    let services = services(crate::config::Config::default());
    assert!(hub.runtime.services.set(Arc::new(services)).is_ok());
    hub
}

/// The probe type's name, for a row outside this module.
pub(crate) const PROBE_NAME: &str = NAME;

/// Insert one occurrence tagged `tag` into `hub`'s probe type.
pub(crate) async fn probe_put(hub: &Arc<EventsHub>, tag: &str) {
    let services = Arc::clone(hub.runtime.services.get().expect("services"));
    hub.fan_out(&services, &occurrence(tag, json!({}))).await;
}

/// A frame's method; `result` for the final result frame.
pub(super) fn method(frame: &Value) -> &str {
    frame["method"].as_str().unwrap_or("result")
}

/// The methods of `frames`, in order.
pub(super) fn methods(frames: &[Value]) -> Vec<&str> {
    frames.iter().map(method).collect()
}

/// The error code a `terminated` frame carries.
pub(super) fn code(frame: &Value) -> i64 {
    frame["params"]["error"]["code"].as_i64().expect("a code")
}

pub(super) const ACTIVE: &str = "notifications/events/active";
pub(super) const EVENT: &str = "notifications/events/event";
pub(super) const HEARTBEAT: &str = "notifications/events/heartbeat";
pub(super) const TERMINATED: &str = "notifications/events/terminated";
pub(super) const RESULT: &str = "result";
