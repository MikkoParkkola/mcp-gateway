// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! T41 (SOURCE.3): a source plugs in through the trait alone. Crate-private
//! by design (I4 build notes): no public registration surface exists.

#![cfg_attr(
    test,
    allow(
        clippy::disallowed_methods,
        reason = "test code reads the host clock (MIK-8202 AC.14)"
    )
)]
use std::sync::atomic::{AtomicUsize, Ordering};

use rustls::pki_types::{CertificateDer, pem::PemObject as _};
use serde_json::{Value, json};

use super::fanout::SourceEvent;
use super::records::{Credential, Subscription};
use super::rpc::Caller;
use super::types::{EventDescriptor, SourceKind, Visibility};
use super::*;

const NAME: &str = "probe.thing";

/// A source written against the trait only.
#[derive(Default)]
struct Probe {
    first: AtomicUsize,
    last: AtomicUsize,
    /// Calls to the source's own `authorize`: upstream work a refusal ahead
    /// of it never reaches.
    authorized: AtomicUsize,
    refuse_start: std::sync::atomic::AtomicBool,
    deny: std::sync::atomic::AtomicBool,
    /// Another kind than the default `RestWatch`.
    kind: Option<SourceKind>,
}

#[async_trait::async_trait]
impl EventSource for Probe {
    fn kind(&self) -> SourceKind {
        self.kind.unwrap_or(SourceKind::RestWatch)
    }
    fn descriptors(&self) -> Vec<EventDescriptor> {
        vec![EventDescriptor {
            name: NAME.into(),
            description: "test source".into(),
            input_schema: json!({"type": "object", "properties": {"k": {"type": "string"}}}),
            payload_schema: json!({"type": "object"}),
            scope: Visibility::Owner,
            kind: self.kind(),
        }]
    }
    fn matches(
        &self,
        _principal: &str,
        _arguments: &Value,
        _event: &SourceEvent,
        _now: chrono::DateTime<chrono::Utc>,
    ) -> bool {
        true
    }
    async fn authorize(&self, _p: &str, _n: &str, _a: &Value) -> Result<(), RpcError> {
        self.authorized.fetch_add(1, Ordering::SeqCst);
        if self.deny.load(Ordering::SeqCst) {
            Err(RpcError::forbidden())
        } else {
            Ok(())
        }
    }
    async fn on_first_subscriber(
        &self,
        _key: &str,
        _principal: &str,
        _name: &str,
        _arguments: &Value,
    ) -> Result<(), RpcError> {
        self.first.fetch_add(1, Ordering::SeqCst);
        if self.refuse_start.load(Ordering::SeqCst) {
            return Err(RpcError::forbidden());
        }
        Ok(())
    }
    async fn on_last_subscriber(&self, _key: &str) {
        self.last.fetch_add(1, Ordering::SeqCst);
    }
}

fn caller(principal: &str) -> Caller {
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
        visible_backends: std::collections::HashSet::new(),
        admin: false,
        identity: None,
        read_key: None,
    }
}

fn whsec() -> String {
    use base64::Engine as _;
    format!(
        "whsec_{}",
        base64::engine::general_purpose::STANDARD.encode([7_u8; 32])
    )
}

fn services() -> Services {
    Services {
        live: Arc::new(crate::config_reload::LiveConfig::new(
            crate::config::Config::default(),
        )),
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

fn url(principal: &str) -> String {
    format!("https://{principal}.example/cb")
}

/// Seed a verified `(principal, url)` through a row of another event type,
/// so the subscribe under test needs no callback POST.
fn seed_verified(hub: &EventsHub, config: &crate::config::EventsConfig, principal: &str) {
    seed_verified_at(hub, config, principal, &url(principal));
}

fn seed_verified_at(
    hub: &EventsHub,
    config: &crate::config::EventsConfig,
    principal: &str,
    callback: &str,
) {
    let row: Subscription = serde_json::from_value(json!({
        "v": 1, "id": format!("seed_{principal}"), "principal": principal,
        "url": callback, "name": "seed", "arguments": {}, "secret": "whsec_x",
        "previous_secret": null, "previous_until": null,
        "granted_at": chrono::Utc::now(), "expires_at": null, "active": true,
        "failed_since": null, "last_delivery_at": null, "last_error": null
    }))
    .expect("row");
    let caps = store::Caps {
        per_principal: 10,
        global: 10,
    };
    hub.store
        .admit(
            row,
            true,
            caps,
            chrono::Duration::zero(),
            chrono::Utc::now(),
            tail_policy(config),
        )
        .expect("io")
        .expect("admitted");
}

async fn subscribe(hub: &Arc<EventsHub>, principal: &str) {
    subscribe_at(hub, principal, &url(principal)).await;
}

async fn subscribe_at(hub: &Arc<EventsHub>, principal: &str, callback: &str) {
    let params = json!({"name": NAME, "arguments": {"k": "v"}, "delivery": {
        "mode": "webhook", "url": callback, "secret": whsec()}});
    // Production starts the hub before it serves; a test that subscribes
    // first gets the default services, whose key names the handle.
    let _ = hub.runtime.services.set(Arc::new(services()));
    hub.subscribe(&caller(principal), Some(&params))
        .await
        .unwrap_or_else(|e| panic!("subscribe {principal}: {e:?}"));
}

async fn unsubscribe(hub: &Arc<EventsHub>, principal: &str) {
    let params =
        json!({"name": NAME, "arguments": {"k": "v"}, "delivery": {"url": url(principal)}});
    hub.unsubscribe(&caller(principal), Some(&params))
        .await
        .expect("unsubscribe");
}

/// Committed outbox records ([`crate::events::records::committed_records`]).
fn outbox_files(dir: &std::path::Path) -> usize {
    crate::events::records::committed_records(&dir.join("outbox")).len()
}

/// A rewrite staged beside its record is not a second record, whatever its
/// name, so a listing taken mid-rewrite counts each
/// record once.
#[test]
fn a_staged_rewrite_is_not_an_outbox_record() {
    let dir = crate::test_dir_keep::kept_tempdir();
    let outbox = dir.path().join("outbox");
    std::fs::create_dir(&outbox).expect("outbox");
    // The staged names `write_record` uses, and a stray non-record file.
    for name in [
        "a.json",
        "b.json",
        ".a.json.7.tmp",
        ".b.json.12.tmp",
        "notes.txt",
    ] {
        std::fs::write(outbox.join(name), b"{}").expect("write");
    }
    assert_eq!(outbox_files(dir.path()), 2);
    assert_eq!(
        crate::events::records::committed_records(&outbox),
        [outbox.join("a.json"), outbox.join("b.json")],
        "each committed record, once, in order"
    );
}

#[tokio::test]
async fn a_test_source_plugs_in_without_core_changes() {
    let dir = crate::test_dir_keep::kept_tempdir();
    let config = crate::config::EventsConfig::default();
    let hub = EventsHub::open(&config, dir.path()).expect("hub");
    hub.keep_test_dir(Arc::clone(&dir));
    let probe = Arc::new(Probe::default());
    hub.register_source(probe.clone());
    assert!(
        hub.catalogue().iter().any(|d| d.name == NAME),
        "the descriptor is listed"
    );
    for p in ["p1", "p2"] {
        seed_verified(&hub, &config, p);
        subscribe(&hub, p).await;
    }
    assert_eq!(
        probe.first.load(Ordering::SeqCst),
        1,
        "on_first_subscriber once for two subscribers with the same arguments"
    );
    let event = SourceEvent {
        kind: SourceKind::RestWatch,
        name: NAME.into(),
        backend: "probe".into(),
        scope: Visibility::Owner,
        owner: None,
        upstream_id: "u1".into(),
        occurred_at: chrono::Utc::now(),
        data: json!({"x": 1}),
        lifecycle_key: None,
        fence: None,
    };
    // Through the runtime's own entry points: start, then the emit queue.
    hub.start(services());
    // As the gateway wiring does: nothing is fanned out before the startup
    // reconcile (MIK-8076).
    assert!(hub.reconcile_catalogue(fanout::CatalogueScan::Complete));
    hub.emit(event);
    let mut records = outbox_files(dir.path());
    for _ in 0..100 {
        if records == 2 {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        records = outbox_files(dir.path());
    }
    assert_eq!(records, 2, "one record per subscriber");
    unsubscribe(&hub, "p1").await;
    assert_eq!(probe.last.load(Ordering::SeqCst), 0, "one subscriber left");
    unsubscribe(&hub, "p2").await;
    assert_eq!(
        probe.last.load(Ordering::SeqCst),
        1,
        "on_last_subscriber once"
    );

    // A restart replays the start once per distinct live key.
    subscribe(&hub, "p1").await;
    drop(hub);
    let hub = EventsHub::open(&config, dir.path()).expect("reopened hub");
    hub.keep_test_dir(Arc::clone(&dir));
    let again = Arc::new(Probe::default());
    hub.register_source(again.clone());
    hub.start(services());
    for _ in 0..100 {
        if again.first.load(Ordering::SeqCst) > 0 {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    tokio::time::sleep(std::time::Duration::from_millis(300)).await;
    assert_eq!(
        again.first.load(Ordering::SeqCst),
        1,
        "replayed once by start"
    );
}

fn event() -> SourceEvent {
    SourceEvent {
        kind: SourceKind::RestWatch,
        name: NAME.into(),
        backend: "probe".into(),
        scope: Visibility::Owner,
        owner: None,
        upstream_id: "u2".into(),
        occurred_at: chrono::Utc::now(),
        data: json!({}),
        lifecycle_key: None,
        fence: None,
    }
}

/// Several rows holding one key, with the source refusing the start: one
/// attempt per replay, not one per row.
#[tokio::test]
async fn a_refused_replay_is_attempted_once_per_key() {
    let dir = crate::test_dir_keep::kept_tempdir();
    let config = crate::config::EventsConfig::default();
    let hub = EventsHub::open(&config, dir.path()).expect("hub");
    hub.keep_test_dir(Arc::clone(&dir));
    let probe = Arc::new(Probe::default());
    hub.register_source(probe.clone());
    for p in ["p1", "p2", "p3"] {
        seed_verified(&hub, &config, p);
        subscribe(&hub, p).await;
    }
    drop(hub);
    let hub = EventsHub::open(&config, dir.path()).expect("reopened");
    hub.keep_test_dir(Arc::clone(&dir));
    let again = Arc::new(Probe::default());
    again.refuse_start.store(true, Ordering::SeqCst);
    hub.register_source(again.clone());
    hub.replay_starts().await;
    assert_eq!(again.first.load(Ordering::SeqCst), 1, "once for the key");
}

/// MIK-8053: the worker's sweep retries a start only for watch keys, whose
/// start is local. Another kind's start may reach a backend, so a refused one
/// is not retried every sweep.
#[tokio::test]
async fn a_sweep_does_not_retry_another_kinds_refused_start() {
    let dir = crate::test_dir_keep::kept_tempdir();
    let config = crate::config::EventsConfig::default();
    let other = || Probe {
        kind: Some(SourceKind::TaskSettled),
        ..Probe::default()
    };
    let hub = EventsHub::open(&config, dir.path()).expect("hub");
    hub.keep_test_dir(Arc::clone(&dir));
    hub.register_source(Arc::new(other()));
    seed_verified(&hub, &config, "p1");
    subscribe(&hub, "p1").await;
    drop(hub);
    let hub = EventsHub::open(&config, dir.path()).expect("reopened");
    hub.keep_test_dir(Arc::clone(&dir));
    let again = Arc::new(other());
    again.refuse_start.store(true, Ordering::SeqCst);
    hub.register_source(again.clone());
    hub.replay_starts().await;
    assert_eq!(
        again.first.load(Ordering::SeqCst),
        1,
        "premise: refused once"
    );
    hub.sweep(&services()).await;
    assert_eq!(
        again.first.load(Ordering::SeqCst),
        1,
        "not retried by the sweep"
    );
}

/// Replacing a source stops what the old one started and starts the new.
#[tokio::test]
async fn a_replaced_source_hands_its_keys_over() {
    let dir = crate::test_dir_keep::kept_tempdir();
    let config = crate::config::EventsConfig::default();
    let hub = EventsHub::open(&config, dir.path()).expect("hub");
    hub.keep_test_dir(Arc::clone(&dir));
    hub.start(services());
    let old = Arc::new(Probe::default());
    hub.register_source(old.clone());
    seed_verified(&hub, &config, "p1");
    subscribe(&hub, "p1").await;
    assert_eq!(old.first.load(Ordering::SeqCst), 1);
    let new = Arc::new(Probe::default());
    hub.register_source(new.clone());
    for _ in 0..100 {
        if new.first.load(Ordering::SeqCst) > 0 {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    assert_eq!(old.last.load(Ordering::SeqCst), 1, "old source stopped");
    assert_eq!(new.first.load(Ordering::SeqCst), 1, "new source started");
}

/// A source that stops authorizing a subscription ends it, and with it the
/// upstream work.
#[tokio::test]
async fn a_source_refusal_at_fan_out_ends_the_subscription() {
    let dir = crate::test_dir_keep::kept_tempdir();
    let config = crate::config::EventsConfig::default();
    let hub = EventsHub::open(&config, dir.path()).expect("hub");
    hub.keep_test_dir(Arc::clone(&dir));
    let probe = Arc::new(Probe::default());
    hub.register_source(probe.clone());
    seed_verified(&hub, &config, "p1");
    subscribe(&hub, "p1").await;
    probe.deny.store(true, Ordering::SeqCst);
    hub.fan_out(&services(), &event()).await;
    assert_eq!(outbox_files(dir.path()), 0, "nothing queued");
    assert!(
        hub.store.subscriptions().iter().all(|s| s.name != NAME),
        "the subscription is gone"
    );
    assert_eq!(
        probe.last.load(Ordering::SeqCst),
        1,
        "its upstream work stopped"
    );
}

/// The posts a receiver has received: the headers and body of each.
type Posts = Arc<parking_lot::Mutex<Vec<(axum::http::HeaderMap, Vec<u8>)>>>;

/// One HTTPS receiver with its own CA: the posts it got.
struct Receiver {
    url: String,
    root: CertificateDer<'static>,
    got: Posts,
}

async fn receiver() -> Receiver {
    receiver_answering(Arc::new(|_| axum::http::StatusCode::OK)).await
}

/// [`receiver`], answering the `n`th post (from 0) with `answer(n)`.
async fn receiver_answering(
    answer: Arc<dyn Fn(usize) -> axum::http::StatusCode + Send + Sync>,
) -> Receiver {
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    let ca = crate::mtls::CertGenerator::init_ca(&crate::mtls::CaParams {
        cn: "events lifecycle test CA",
        validity_days: 1,
    })
    .expect("CA");
    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
    listener.set_nonblocking(true).expect("non-blocking");
    let addr = listener.local_addr().expect("addr");
    let leaf_key = rcgen::KeyPair::generate().expect("leaf key");
    let mut leaf = rcgen::CertificateParams::default();
    let mut dn = rcgen::DistinguishedName::new();
    dn.push(rcgen::DnType::CommonName, "127.0.0.1");
    leaf.distinguished_name = dn;
    leaf.subject_alt_names = vec![rcgen::SanType::IpAddress(addr.ip())];
    let ca_key = rcgen::KeyPair::from_pem(&ca.key_pem).expect("CA key");
    let issuer = rcgen::Issuer::from_ca_cert_pem(&ca.cert_pem, ca_key).expect("issuer");
    let leaf_pem = leaf.signed_by(&leaf_key, &issuer).expect("leaf").pem();
    let tls = axum_server::tls_rustls::RustlsConfig::from_pem(
        leaf_pem.into_bytes(),
        leaf_key.serialize_pem().into_bytes(),
    )
    .await
    .expect("tls");
    let got = Arc::new(parking_lot::Mutex::new(Vec::new()));
    let sink = Arc::clone(&got);
    let app = axum::Router::new().route(
        "/hook",
        axum::routing::post(
            move |headers: axum::http::HeaderMap, body: axum::body::Bytes| {
                let sink = Arc::clone(&sink);
                let answer = Arc::clone(&answer);
                async move {
                    let n = {
                        let mut got = sink.lock();
                        got.push((headers, body.to_vec()));
                        got.len() - 1
                    };
                    answer(n)
                }
            },
        ),
    );
    tokio::spawn(async move {
        let _ = axum_server::from_tcp_rustls(listener, tls)
            .expect("listener")
            .serve(app.into_make_service())
            .await;
    });
    Receiver {
        url: format!("https://{addr}/hook"),
        root: CertificateDer::from_pem_slice(ca.cert_pem.as_bytes()).expect("root"),
        got,
    }
}

/// T41, delivery clause: a test-only source's event leaves the gateway as a
/// signed POST to the subscriber's HTTPS receiver, through the unchanged core.
#[tokio::test]
async fn a_test_source_event_reaches_a_receiver() {
    use base64::Engine as _;
    use hmac::{KeyInit as _, Mac as _};
    let rx = receiver().await;
    let dir = crate::test_dir_keep::kept_tempdir();
    let config = crate::config::EventsConfig {
        callback_allow_private: vec!["127.0.0.0/8".to_owned()],
        // A first attempt lost to a loaded runner is retried within the wait.
        retry_base: std::time::Duration::from_millis(200),
        ..crate::config::EventsConfig::default()
    };
    let hub = EventsHub::open_trusting(&config, dir.path(), rx.root.clone()).expect("hub");
    hub.keep_test_dir(Arc::clone(&dir));
    let probe = Arc::new(Probe::default());
    hub.register_source(probe.clone());
    seed_verified_at(&hub, &config, "p1", &rx.url);
    // Delivery needs the audit trail it promises (MIK-7802): a real log.
    let log = Arc::new(
        crate::security::TransparencyLogger::open(Arc::new(
            crate::security::TransparencyLogConfig {
                enabled: true,
                path: dir
                    .path()
                    .join("audit.jsonl")
                    .to_string_lossy()
                    .into_owned(),
                ..crate::security::TransparencyLogConfig::default()
            },
        ))
        .expect("audit log"),
    );
    // Started before the subscribe, as production serves only a started hub.
    hub.start(Services {
        audit: Some(log),
        ..services()
    });
    subscribe_at(&hub, "p1", &rx.url).await;
    assert!(hub.reconcile_catalogue(fanout::CatalogueScan::Complete));
    hub.emit(event());
    for _ in 0..600 {
        if !rx.got.lock().is_empty() {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    let posts = rx.got.lock().clone();
    let state = |sub: &str| -> String {
        std::fs::read_dir(dir.path().join(sub))
            .map(|d| {
                d.filter_map(Result::ok)
                    .filter_map(|e| std::fs::read_to_string(e.path()).ok())
                    .map(|t| {
                        let v: Value = serde_json::from_str(&t).unwrap_or_default();
                        format!(
                            "state={} attempt={} last_status={} dead_as={}",
                            v["state"], v["attempt"], v["last_status"], v["dead_as"]
                        )
                    })
                    .collect::<Vec<_>>()
                    .join("; ")
            })
            .unwrap_or_default()
    };
    assert_eq!(
        posts.len(),
        1,
        "one delivery to the receiver; outbox: [{}] dead: [{}]",
        state("outbox"),
        state("dead")
    );
    let body: Value = serde_json::from_slice(&posts[0].1).expect("json body");
    assert_eq!(body["name"], NAME);
    // Verified here with an independent HMAC over id.timestamp.body under
    // the subscriber's secret, not with the gateway's own signer.
    let header = |name: &str| {
        posts[0]
            .0
            .get(name)
            .and_then(|v| v.to_str().ok())
            .unwrap_or_default()
            .to_owned()
    };
    let (id, timestamp, signatures) = (
        header("webhook-id"),
        header("webhook-timestamp"),
        header("webhook-signature"),
    );
    assert!(
        !id.is_empty() && !timestamp.is_empty(),
        "id and timestamp present"
    );
    let key = base64::engine::general_purpose::STANDARD
        .decode(whsec().trim_start_matches("whsec_"))
        .expect("secret decodes");
    let mut mac = crate::hashing::HmacSha256::new_from_slice(&key).expect("key");
    mac.update(format!("{id}.{timestamp}.").as_bytes());
    mac.update(&posts[0].1);
    let expected = base64::engine::general_purpose::STANDARD.encode(mac.finalize().into_bytes());
    assert!(
        signatures
            .split(' ')
            .any(|part| part.strip_prefix("v1,") == Some(expected.as_str())),
        "the POST is signed under the subscriber's secret: {signatures}"
    );
}

/// MIK-8202: undoing a start on a clock before 1970 keeps the key started and
/// the source running; the clock cannot tell whether a live row holds it, so
/// reconciliation decides once it reads.
#[tokio::test]
async fn a_clock_before_the_epoch_keeps_an_undone_start() {
    let dir = crate::test_dir_keep::kept_tempdir();
    let hub = EventsHub::open(&crate::config::EventsConfig::default(), dir.path()).expect("hub");
    hub.keep_test_dir(Arc::clone(&dir));
    let probe = Arc::new(Probe::default());
    hub.register_source(probe.clone());
    let key = (
        probe.kind(),
        probe.lifecycle_key(
            "p1",
            NAME,
            &json!({}),
            crate::clock::utc_now().expect("clock"),
        ),
    );

    let mut started = std::collections::HashSet::from([key.clone()]);
    hub.undo_start(&mut started, key.clone()).await;
    assert!(
        !started.contains(&key),
        "control: an unheld key stayed started"
    );
    assert_eq!(
        probe.last.load(Ordering::SeqCst),
        1,
        "control: an unheld key's source was not stopped"
    );

    let mut started = std::collections::HashSet::from([key.clone()]);
    let _clock = crate::clock::test_clock::before_epoch();
    hub.undo_start(&mut started, key.clone()).await;
    assert!(
        started.contains(&key),
        "an unreadable clock dropped a started key"
    );
    assert_eq!(
        probe.last.load(Ordering::SeqCst),
        1,
        "an unreadable clock stopped the source"
    );
}

#[path = "hold_tests.rs"]
mod hold;

#[path = "email_trust_subscribe_tests.rs"]
mod email_trust_subscribe;

#[cfg(test)]
#[path = "subscribe_order_tests.rs"]
mod subscribe_order;

#[path = "reconcile_table_lifecycle_tests.rs"]
mod reconcile_table;

#[path = "lifecycle_revoke_notice_tests.rs"]
mod revoke_notice;

#[path = "lifecycle_unsub_durable_tests.rs"]
mod unsub_durable;

#[path = "sep3415_codes_tests.rs"]
mod sep3415_codes;
