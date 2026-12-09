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
    pub hidden_backends: Mutex<HashSet<String>>,
    pub blocked: Mutex<HashSet<String>>,
    /// Every frame that reached the judge, in order.
    pub judged: Mutex<Vec<Value>>,
}

#[async_trait::async_trait]
impl StreamGate for Gate {
    async fn visible(&self) -> Option<HashSet<String>> {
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
        let blocked = self.blocked.lock();
        let method = frame["method"].as_str().unwrap_or("result");
        let tag = frame["params"]["data"]["tag"].as_str().unwrap_or_default();
        if blocked.contains(method) || blocked.contains(tag) {
            return None;
        }
        Some(Judged(Box::new(move || serde_json::to_string(&frame).ok())))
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

pub(super) fn fixture_with(events: &crate::config::EventsConfig, services: Services) -> Fixture {
    let dir = tempfile::tempdir().expect("dir");
    let hub = EventsHub::open(events, dir.path()).expect("hub");
    let probe = Arc::new(Probe {
        offered: AtomicBool::new(true),
        forbid: AtomicBool::new(false),
        input_schema: Mutex::new(json!({"type": "object"})),
        payload_schema: Mutex::new(json!({"type": "object"})),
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
        occurred_at: Utc::now(),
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
    /// Open alice's stream from now with the default heartbeat.
    pub(super) async fn open(&self) -> Reader {
        let opened = self.open_as(caller("alice"), json!({ "name": NAME })).await;
        Reader::of(opened.expect("opened"))
    }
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
}
