// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! `events/poll`: paging, cursors, access parity, delivery refusals, the
//! poll rate, and the per-occurrence tenant verdict.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use chrono::Utc;
use serde_json::{Value, json};

use crate::events::fanout::SourceEvent;
use crate::events::records::Credential;
use crate::events::rpc::Caller;
use crate::events::types::{
    EventDescriptor, FORBIDDEN, NOT_FOUND, RESOURCE_EXHAUSTED, RpcError, SourceKind, UNSUPPORTED,
    Visibility,
};
use crate::events::{EventSource, EventsHub, LiveCredentials, Services};

/// Served to poll: a webhook type of backend `b`.
pub(super) const HOOK: &str = "hook.push";
/// Refused: owner-scoped.
const MINE: &str = "hook.mine";
/// Refused: an upstream backend notification.
const UPSTREAM: &str = "hook.upstream";

/// A webhook source of the three types; `refuse` makes it refuse callers.
struct Hooks {
    refuse: AtomicBool,
}

#[async_trait::async_trait]
impl EventSource for Hooks {
    fn kind(&self) -> SourceKind {
        SourceKind::Webhook
    }
    fn descriptors(&self) -> Vec<EventDescriptor> {
        let b = || Visibility::Backend("b".into());
        [
            (HOOK, SourceKind::Webhook, b()),
            (MINE, SourceKind::Webhook, Visibility::Owner),
            (UPSTREAM, SourceKind::BackendNotification, b()),
        ]
        .into_iter()
        .map(|(name, kind, scope)| EventDescriptor {
            name: name.into(),
            description: "hook".into(),
            input_schema: json!({"type": "object", "properties": {"repo": {"type": "string"}}}),
            payload_schema: json!({"type": "object"}),
            scope,
            kind,
        })
        .collect()
    }
    async fn authorize(&self, _: &str, _: &str, _: &Value) -> Result<(), RpcError> {
        if self.refuse.load(Ordering::SeqCst) {
            return Err(RpcError::forbidden());
        }
        Ok(())
    }
    fn matches(&self, _: &str, _: &Value, _: &SourceEvent, _: chrono::DateTime<Utc>) -> bool {
        true
    }
}

/// The hub's services: an optional guard (firewall) and audit log.
fn controls(
    #[cfg(feature = "firewall")] firewall: Option<Arc<crate::security::firewall::Firewall>>,
    audit: Option<Arc<crate::security::TransparencyLogger>>,
) -> Services {
    Services {
        audit,
        #[cfg(feature = "firewall")]
        firewall,
        credentials: LiveCredentials::default(),
        live: Arc::new(crate::config_reload::LiveConfig::new(
            crate::config::Config::default(),
        )),
        record_key: Some(crate::gateway::record_principal::test_key_arc()),
        provenance: None,
        public_provenance: None,
        #[cfg(feature = "cost-governance")]
        budget: None,
    }
}

pub(super) struct Poller {
    _dir: tempfile::TempDir,
    pub(super) hub: Arc<EventsHub>,
    hooks: Arc<Hooks>,
}

fn poller_with(services: Services) -> Poller {
    let dir = tempfile::tempdir().expect("dir");
    let hub = EventsHub::open(&crate::config::EventsConfig::default(), dir.path()).expect("hub");
    let hooks = Arc::new(Hooks {
        refuse: AtomicBool::new(false),
    });
    hub.register_source(Arc::clone(&hooks) as Arc<dyn EventSource>);
    assert!(hub.runtime.services.set(Arc::new(services)).is_ok());
    Poller {
        _dir: dir,
        hub,
        hooks,
    }
}

pub(super) fn poller() -> Poller {
    #[cfg(feature = "firewall")]
    return poller_with(controls(None, None));
    #[cfg(not(feature = "firewall"))]
    poller_with(controls(None))
}

/// An authenticated caller seeing `backends`, judged under key `k`.
fn who(principal: &str, backends: &[&str]) -> Caller {
    Caller {
        principal: Some(principal.to_owned()),
        identity: None,
        read_key: Some(format!("k-{principal}")),
        credential: Credential {
            kind: crate::security::audit::CredentialKind::None,
            principal: String::new(),
            api_key: None,
            expires_at: None,
            binding: None,
        },
        visible_backends: backends.iter().map(|b| (*b).to_owned()).collect(),
        admin: false,
        previous_secret: false,
    }
}

pub(super) fn alice() -> Caller {
    who("alice", &["b"])
}

impl Poller {
    /// One occurrence of `name` with `data`, through fan-out.
    pub(super) async fn emit(&self, name: &str, data: Value) {
        let services = Arc::clone(self.hub.runtime.services.get().expect("services"));
        let event = SourceEvent {
            kind: SourceKind::Webhook,
            name: name.into(),
            backend: "b".into(),
            scope: Visibility::Backend("b".into()),
            owner: None,
            upstream_id: crate::ids::new_v4().to_string(),
            occurred_at: crate::clock::utc_now().expect("a readable clock"),
            data,
            lifecycle_key: None,
            fence: None,
        };
        self.hub.fan_out(&services, &event).await;
    }
    pub(super) async fn call(&self, caller: &Caller, params: Value) -> Result<Value, RpcError> {
        self.hub.poll(caller, Some(&params)).await
    }
    pub(super) async fn ok(&self, caller: &Caller, params: Value) -> Value {
        self.call(caller, params).await.expect("a page")
    }
    /// `caller`'s cursor at the head of [`HOOK`].
    pub(super) async fn start(&self, caller: &Caller) -> String {
        let page = self.ok(caller, json!({"name": HOOK, "cursor": null})).await;
        page["cursor"].as_str().expect("cursor").to_owned()
    }
}

/// The `data.n` of each event on a page.
pub(super) fn ns(page: &Value) -> Vec<i64> {
    page["events"]
        .as_array()
        .expect("events")
        .iter()
        .map(|e| e["data"]["n"].as_i64().expect("n"))
        .collect()
}

fn code(answer: Result<Value, RpcError>) -> i32 {
    answer.expect_err("an error").code
}

// POLL.1: a null cursor gives no events and a fresh cursor.
#[tokio::test]
async fn null_cursor_gives_empty_and_fresh_cursor() {
    let p = poller();
    p.emit(HOOK, json!({"n": 0})).await;
    let page = p.ok(&alice(), json!({"name": HOOK, "cursor": null})).await;
    assert_eq!(page["events"], json!([]));
    assert!(page["cursor"].as_str().is_some_and(|c| !c.is_empty()));
    assert_eq!(page["hasMore"], json!(false));
    assert_eq!(page["truncated"], json!(false));
}

// POLL.1: 3 events, maxEvents 2: two with hasMore, then the last one
// without, nextPollMs > 0 and resultType "complete".
#[tokio::test]
async fn three_events_max_two_has_more_then_last_one() {
    let p = poller();
    let start = p.start(&alice()).await;
    for n in 0..3 {
        p.emit(HOOK, json!({"n": n})).await;
    }
    let params = |cursor: &str| json!({"name": HOOK, "cursor": cursor, "maxEvents": 2});
    let first = p.ok(&alice(), params(&start)).await;
    assert_eq!(ns(&first), [0, 1]);
    assert_eq!(first["hasMore"], json!(true));
    let next = first["cursor"].as_str().expect("cursor");
    let last = p.ok(&alice(), params(next)).await;
    assert_eq!(ns(&last), [2]);
    assert_eq!(last["hasMore"], json!(false));
    assert!(last["nextPollMs"].as_u64().is_some_and(|ms| ms > 0));
    assert_eq!(last["resultType"], json!("complete"));
}

// maxEvents is capped at 128; a non-integer is invalid.
#[tokio::test]
async fn max_events_capped_at_128() {
    let p = poller();
    let start = p.start(&alice()).await;
    for n in 0..130 {
        p.emit(HOOK, json!({"n": n})).await;
    }
    let params = json!({"name": HOOK, "cursor": start, "maxEvents": 1000});
    let page = p.ok(&alice(), params).await;
    assert_eq!(ns(&page).len(), 128);
    let bad = json!({"name": HOOK, "cursor": null, "maxEvents": "2"});
    assert_eq!(code(p.call(&alice(), bad).await), -32602);
}

// An event is {eventId, name, timestamp, data, _meta}: no cursor key.
#[tokio::test]
async fn projection_has_no_cursor_key() {
    let p = poller();
    let start = p.start(&alice()).await;
    p.emit(HOOK, json!({"n": 7})).await;
    let page = p.ok(&alice(), json!({"name": HOOK, "cursor": start})).await;
    let event = page["events"][0].as_object().expect("an event");
    let mut keys: Vec<&str> = event.keys().map(String::as_str).collect();
    keys.sort_unstable();
    assert_eq!(keys, ["_meta", "data", "eventId", "name", "timestamp"]);
    assert_eq!(event["name"], json!(HOOK));
}

// POLL.2: an unreadable (foreign-shaped) cursor is truncated, not an error.
#[tokio::test]
async fn stale_cursor_is_truncated_not_error() {
    let p = poller();
    p.emit(HOOK, json!({"n": 0})).await;
    let page = p
        .ok(&alice(), json!({"name": HOOK, "cursor": "not-a-cursor"}))
        .await;
    assert_eq!(page["truncated"], json!(true));
    assert_eq!(ns(&page), [0], "restarts from the oldest retained");
}

// POLL.2: a cursor behind the head with maxAgeMs restarts from now,
// truncated; a current one is not truncated.
#[tokio::test]
async fn max_age_floor_restarts_at_head_truncated() {
    let p = poller();
    let start = p.start(&alice()).await;
    p.emit(HOOK, json!({"n": 0})).await;
    let aged = |cursor: &str| json!({"name": HOOK, "cursor": cursor, "maxAgeMs": 1000});
    let behind = p.ok(&alice(), aged(&start)).await;
    assert_eq!(behind["events"], json!([]));
    assert_eq!(behind["truncated"], json!(true));
    let head = behind["cursor"].as_str().expect("cursor").to_owned();
    let current = p.ok(&alice(), aged(&head)).await;
    assert_eq!(current["truncated"], json!(false));
    p.emit(HOOK, json!({"n": 1})).await;
    let after = p.ok(&alice(), json!({"name": HOOK, "cursor": head})).await;
    assert_eq!(ns(&after), [1], "the head was after n=0");
    let bad = json!({"name": HOOK, "cursor": null, "maxAgeMs": -1});
    assert_eq!(code(p.call(&alice(), bad).await), -32602);
}

// POLL.3: a name that does not exist, or the caller cannot see, is
// NotFound; so is an unauthenticated caller's poll Forbidden.
#[tokio::test]
async fn unlisted_name_is_not_found() {
    let p = poller();
    let missing = json!({"name": "no.such", "cursor": null});
    assert_eq!(code(p.call(&alice(), missing).await), NOT_FOUND);
    let blind = who("carol", &[]);
    let hidden = json!({"name": HOOK, "cursor": null});
    assert_eq!(code(p.call(&blind, hidden.clone()).await), NOT_FOUND);
    let mut anonymous = alice();
    anonymous.principal = None;
    assert_eq!(code(p.call(&anonymous, hidden).await), FORBIDDEN);
}

// POLL.3: another caller's cursor, presented by one who cannot see the
// type, is the uniform NotFound (no probing).
#[tokio::test]
async fn foreign_cursor_is_not_found() {
    let p = poller();
    let bobs = p.start(&who("bob", &["b"])).await;
    let blind = who("carol", &[]);
    let params = json!({"name": HOOK, "cursor": bobs});
    assert_eq!(code(p.call(&blind, params).await), NOT_FOUND);
}

// POLL.3: a principal whose access is revoked between polls gets
// Forbidden on its next poll with its own cursor.
#[tokio::test]
async fn own_cursor_after_revoke_is_forbidden() {
    let p = poller();
    let cursor = p.start(&alice()).await;
    let revoked = who("alice", &[]);
    let params = json!({"name": HOOK, "cursor": cursor});
    assert_eq!(code(p.call(&revoked, params).await), FORBIDDEN);
}

// A refused caller costs the tap nothing: an invisible-type refusal, with
// or without its own cursor, takes no ring snapshot.
#[tokio::test]
async fn an_invisible_type_refusal_takes_no_snapshot() {
    let p = poller();
    let cursor = p.start(&alice()).await;
    p.emit(HOOK, json!({"n": 0})).await;
    let before = p.hub.tap_snapshots();
    let revoked = who("alice", &[]);
    for cursor in [json!(cursor), Value::Null] {
        let params = json!({"name": HOOK, "cursor": cursor});
        assert!(p.call(&revoked, params).await.is_err());
    }
    assert_eq!(p.hub.tap_snapshots(), before, "no snapshot for a refusal");
}

// POLL.3: the source refusing a caller with no cursor of its own is the
// uniform NotFound; with its own cursor, Forbidden.
#[tokio::test]
async fn source_refusal_without_own_cursor_is_not_found() {
    let p = poller();
    let own = p.start(&alice()).await;
    let bobs = p.start(&who("bob", &["b"])).await;
    p.hooks.refuse.store(true, Ordering::SeqCst);
    for cursor in [Value::Null, json!(bobs)] {
        let params = json!({"name": HOOK, "cursor": cursor});
        assert_eq!(code(p.call(&alice(), params).await), NOT_FOUND);
    }
    let params = json!({"name": HOOK, "cursor": own});
    assert_eq!(code(p.call(&alice(), params).await), FORBIDDEN);
}

// maxAgeMs is checked before the type and the rate: null is invalid, an
// invalid one on an unknown name is -32602, and none spends a token.
#[tokio::test]
async fn max_age_is_validated_before_gate_and_rate() {
    let p = poller();
    let null = json!({"name": HOOK, "cursor": null, "maxAgeMs": null});
    assert_eq!(code(p.call(&alice(), null).await), -32602);
    let unknown = json!({"name": "no.such", "cursor": null, "maxAgeMs": "5"});
    assert_eq!(code(p.call(&alice(), unknown).await), -32602);
    let bad = json!({"name": HOOK, "cursor": null, "maxAgeMs": -1});
    for _ in 0..300 {
        let answer = p.call(&alice(), bad.clone()).await;
        assert_eq!(code(answer), -32602, "past the burst, still -32602");
    }
    let good = json!({"name": HOOK, "cursor": null});
    p.call(&alice(), good).await.expect("no token was spent");
}

fn unsupported(answer: Result<Value, RpcError>, reason: &str) {
    let e = answer.expect_err("refused");
    assert_eq!(e.code, UNSUPPORTED);
    let want = json!({"feature": "deliveryMode", "value": "poll", "reason": reason});
    assert_eq!(e.data, Some(want));
}

// Owner-scoped types are not served to poll.
#[tokio::test]
async fn owner_scoped_type_is_unsupported() {
    let p = poller();
    let params = json!({"name": MINE, "cursor": null});
    unsupported(p.call(&alice(), params).await, "ownerScoped");
}

// FEN.2: an upstream backend type, which a per-subscriber listener fences,
// is a named refusal, never an empty success.
#[tokio::test]
async fn per_subscriber_backend_poll_is_unsupported_named_reason() {
    let p = poller();
    let params = json!({"name": UPSTREAM, "cursor": null});
    unsupported(p.call(&alice(), params).await, "demandDriven");
}

// The refusal is only for callers who see the type: else NotFound.
#[tokio::test]
async fn unsupported_is_not_a_probe() {
    let p = poller();
    let params = json!({"name": UPSTREAM, "cursor": null});
    assert_eq!(code(p.call(&who("carol", &[]), params).await), NOT_FOUND);
}

// events/list advertises poll for the served type only.
#[tokio::test]
async fn events_list_advertises_poll_where_served() {
    let p = poller();
    let list = p.hub.list(&alice(), None).expect("list");
    let delivery = |name: &str| {
        list["events"]
            .as_array()
            .and_then(|events| events.iter().find(|e| e["name"] == name))
            .map(|e| e["delivery"].clone())
    };
    assert_eq!(delivery(HOOK), Some(json!(["webhook", "poll", "push"])));
    assert_eq!(delivery(MINE), Some(json!(["webhook"])));
    assert_eq!(delivery(UPSTREAM), Some(json!(["webhook"])));
}

// The poll rate: 256 at once per principal, then -32025 pollRate; another
// principal is not charged.
#[tokio::test]
async fn rate_limit_after_gate_is_32025() {
    let p = poller();
    let params = json!({"name": HOOK, "cursor": null});
    for _ in 0..256 {
        let answer = p.call(&alice(), params.clone()).await;
        answer.expect("inside the burst");
    }
    // A slow host may refill a token or two meanwhile.
    let mut over = None;
    for _ in 0..64 {
        if let Err(e) = p.call(&alice(), params.clone()).await {
            over = Some(e);
            break;
        }
    }
    let over = over.expect("refused past the burst");
    assert_eq!(over.code, RESOURCE_EXHAUSTED);
    assert_eq!(over.data, Some(json!({"limit": "pollRate"})));
    let bob = p.call(&who("bob", &["b"]), params).await;
    bob.expect("a bucket per principal");
    let hidden = json!({"name": "no.such", "cursor": null});
    let gated = code(p.call(&alice(), hidden).await);
    assert_eq!(gated, NOT_FOUND, "gate first");
}

// Idle poll-rate buckets do not pile up: past the bound, a poll drops the
// full ones; a bucket still in use is kept.
#[test]
fn idle_rate_buckets_are_dropped_past_the_bound() {
    let limit = crate::config::EventsRateLimit {
        per_minute: 600,
        burst: 256,
    };
    let rates = crate::events::rate::RateLimits::new(&limit);
    let t0 = std::time::Instant::now();
    for n in 0..8 {
        let id = format!("p{n}");
        rates.take_bounded(&id, || t0, 4).expect("a token");
    }
    for _ in 0..255 {
        let _ = rates.take_bounded("busy", || t0, usize::MAX);
    }
    assert_eq!(rates.len(), 9);
    // A second later the eight idle ones are full again; "busy" is not.
    let later = t0 + std::time::Duration::from_secs(1);
    rates.take_bounded("new", || later, 4).expect("a token");
    assert_eq!(rates.len(), 2, "busy and new remain");
}

// A take seen out of order (an earlier instant after a later one) never
// moves a bucket's refill time back, so no interval is credited twice.
#[test]
fn an_earlier_instant_never_credits_refill_twice() {
    let limit = crate::config::EventsRateLimit {
        per_minute: 600,
        burst: 256,
    };
    let rates = crate::events::rate::RateLimits::new(&limit);
    let t0 = std::time::Instant::now();
    for _ in 0..256 {
        rates.take("p", t0).expect("the burst");
    }
    let t1 = t0 + std::time::Duration::from_secs(1);
    for _ in 0..10 {
        rates.take("p", t1).expect("one second refills ten");
    }
    assert!(rates.take("p", t1).is_err(), "empty at t1");
    // limit-under-test (injected-clock): an instant handed straight to the refill maths, no real wait
    let half = t0 + std::time::Duration::from_millis(500);
    assert!(
        rates.take("p", half).is_err(),
        "nothing at an earlier instant"
    );
    assert!(
        rates.take("p", t1).is_err(),
        "t0+0.5s..t1 was already credited"
    );
}

/// A poller under a blocking cross-tenant verdict on `repo`, auditing
/// fail-closed to `dir`.
#[cfg(feature = "firewall")]
pub(super) fn guarded(dir: &std::path::Path) -> (Poller, Arc<crate::security::TransparencyLogger>) {
    use crate::security::audit::AuditFailurePolicy;
    use crate::security::firewall::tenant_guard::{CrossTenantReads, TenantGuardConfig};
    use crate::security::firewall::{Firewall, FirewallConfig};
    let config = crate::security::TransparencyLogConfig {
        enabled: true,
        path: dir.join("audit.jsonl").to_string_lossy().into_owned(),
        ..crate::security::TransparencyLogConfig::default()
    };
    let log = crate::security::TransparencyLogger::open(Arc::new(config)).expect("log");
    let log = Arc::new(log.with_failure_policy(AuditFailurePolicy::FailClosed));
    let verdict = TenantGuardConfig {
        arg_keys: vec!["repo".into()],
        cross_tenant_reads: CrossTenantReads::Block,
        ..TenantGuardConfig::default()
    };
    let firewall = FirewallConfig {
        tenant_guard: verdict,
        ..FirewallConfig::default()
    };
    let firewall = Arc::new(Firewall::from_config(firewall, None));
    let p = poller_with(controls(Some(firewall), Some(Arc::clone(&log))));
    (p, log)
}

/// Tenant `acme`, then a second tenant, then `acme` again: n = 0, 1, 2.
#[cfg(feature = "firewall")]
async fn crossing(p: &Poller) {
    for (n, repo) in [(0, "acme"), (1, "other"), (2, "acme")] {
        p.emit(HOOK, json!({"n": n, "repo": repo})).await;
    }
}

// A page never serves a caller an occurrence that crosses tenants: it is
// left out and its refusal audited.
#[cfg(feature = "firewall")]
#[tokio::test]
async fn crossing_occurrence_is_omitted_and_audited() {
    let dir = crate::test_dir_keep::kept_tempdir();
    let (p, _log) = guarded(dir.path());
    let start = p.start(&alice()).await;
    crossing(&p).await;
    let page = p.ok(&alice(), json!({"name": HOOK, "cursor": start})).await;
    assert_eq!(ns(&page), [0, 2]);
    let audit = std::fs::read_to_string(dir.path().join("audit.jsonl")).unwrap_or_default();
    assert!(audit.contains("cross_tenant_read"), "{audit}");
}

// No wedge: the poll that met the blocked occurrence moves past it, and
// the next poll returns the later allowed one.
#[cfg(feature = "firewall")]
#[tokio::test]
async fn next_poll_after_a_blocked_occurrence_returns_later_allowed_ones() {
    let dir = crate::test_dir_keep::kept_tempdir();
    let (p, _log) = guarded(dir.path());
    let mut cursor = p.start(&alice()).await;
    crossing(&p).await;
    let mut seen = Vec::new();
    for _ in 0..3 {
        let params = json!({"name": HOOK, "cursor": cursor, "maxEvents": 1});
        let page = p.ok(&alice(), params).await;
        seen.extend(ns(&page));
        cursor = page["cursor"].as_str().expect("cursor").to_owned();
    }
    assert_eq!(seen, [0, 2]);
}

// Fail-closed audit outage: no page and no cursor move; the same cursor
// reads the occurrence once the log is back.
#[cfg(feature = "firewall")]
#[tokio::test]
async fn audit_outage_no_page_no_cursor_move() {
    let dir = crate::test_dir_keep::kept_tempdir();
    let (p, log) = guarded(dir.path());
    let start = p.start(&alice()).await;
    p.emit(HOOK, json!({"n": 0, "repo": "acme"})).await;
    let params = json!({"name": HOOK, "cursor": start});
    log.set_append_failure_for_test(true);
    assert!(p.call(&alice(), params.clone()).await.is_err());
    log.set_append_failure_for_test(false);
    assert_eq!(ns(&p.ok(&alice(), params).await), [0]);
}

// A fail-closed rejection audit that cannot be written fails the poll: no
// page, no cursor past the blocked occurrence until it is recorded.
#[cfg(feature = "firewall")]
#[tokio::test]
async fn rejection_audit_outage_fails_the_poll() {
    let dir = crate::test_dir_keep::kept_tempdir();
    let (p, log) = guarded(dir.path());
    let start = p.start(&alice()).await;
    crossing(&p).await;
    let first = json!({"name": HOOK, "cursor": start, "maxEvents": 1});
    let page = p.ok(&alice(), first).await;
    assert_eq!(ns(&page), [0]);
    let cursor = page["cursor"].as_str().expect("cursor").to_owned();
    let params = json!({"name": HOOK, "cursor": cursor, "maxEvents": 1});
    log.set_append_failure_for_test(true);
    assert!(
        p.call(&alice(), params.clone()).await.is_err(),
        "unrecorded"
    );
    log.set_append_failure_for_test(false);
    let again = p.ok(&alice(), params).await;
    let audit = std::fs::read_to_string(dir.path().join("audit.jsonl")).unwrap_or_default();
    assert!(audit.contains("cross_tenant_read"), "now recorded: {again}");
}

/// `alice` has read tenant `acme` (n = 0); her cursor after it.
#[cfg(feature = "firewall")]
pub(super) async fn after_acme(p: &Poller) -> String {
    let start = p.start(&alice()).await;
    p.emit(HOOK, json!({"n": 0, "repo": "acme"})).await;
    let page = p.ok(&alice(), json!({"name": HOOK, "cursor": start})).await;
    assert_eq!(ns(&page), [0]);
    page["cursor"].as_str().expect("cursor").to_owned()
}

// A tenant-blocked tail is not "more": hasMore stays false.
#[cfg(feature = "firewall")]
#[tokio::test]
async fn a_blocked_tail_does_not_set_has_more() {
    let dir = crate::test_dir_keep::kept_tempdir();
    let (p, _log) = guarded(dir.path());
    let cursor = after_acme(&p).await;
    p.emit(HOOK, json!({"n": 1, "repo": "acme"})).await;
    p.emit(HOOK, json!({"n": 2, "repo": "other"})).await;
    let params = json!({"name": HOOK, "cursor": cursor, "maxEvents": 1});
    let page = p.ok(&alice(), params).await;
    assert_eq!(ns(&page), [1]);
    assert_eq!(page["hasMore"], json!(false), "only a blocked one follows");
}

// Under maxAgeMs, a cursor behind only tenant-blocked occurrences is not
// truncated.
#[cfg(feature = "firewall")]
#[tokio::test]
async fn a_blocked_occurrence_does_not_set_truncated_under_max_age() {
    let dir = crate::test_dir_keep::kept_tempdir();
    let (p, _log) = guarded(dir.path());
    let cursor = after_acme(&p).await;
    p.emit(HOOK, json!({"n": 1, "repo": "other"})).await;
    let params = json!({"name": HOOK, "cursor": cursor, "maxAgeMs": 0});
    let page = p.ok(&alice(), params).await;
    assert_eq!(
        page["truncated"],
        json!(false),
        "nothing alice may see was skipped"
    );
}

// A page never comes back empty with more owed: blocked occurrences are
// read past until an allowed one fills it.
#[cfg(feature = "firewall")]
#[tokio::test]
async fn blocked_occurrences_are_read_past_to_fill_the_page() {
    let dir = crate::test_dir_keep::kept_tempdir();
    let (p, _log) = guarded(dir.path());
    let cursor = after_acme(&p).await;
    for (n, repo) in [(1, "other"), (2, "other"), (3, "acme")] {
        p.emit(HOOK, json!({"n": n, "repo": repo})).await;
    }
    let params = json!({"name": HOOK, "cursor": cursor, "maxEvents": 1});
    let page = p.ok(&alice(), params).await;
    assert_eq!(ns(&page), [3]);
    assert_eq!(page["hasMore"], json!(false));
}

// The occurrence judged to decide hasMore is delivered, and recorded, once:
// on the next poll, not on the one that looked ahead.
#[cfg(feature = "firewall")]
#[tokio::test]
async fn a_looked_ahead_occurrence_is_delivered_and_audited_once() {
    let dir = crate::test_dir_keep::kept_tempdir();
    let (p, _log) = guarded(dir.path());
    let cursor = after_acme(&p).await;
    let audit = || std::fs::read_to_string(dir.path().join("audit.jsonl")).unwrap_or_default();
    let records = |text: String| text.matches("\"tenant_read\"").count();
    let before = records(audit());
    p.emit(HOOK, json!({"n": 1, "repo": "acme"})).await;
    p.emit(HOOK, json!({"n": 2, "repo": "acme"})).await;
    let params = |c: &str| json!({"name": HOOK, "cursor": c, "maxEvents": 1});
    let first = p.ok(&alice(), params(&cursor)).await;
    assert_eq!(
        (ns(&first), first["hasMore"].clone()),
        (vec![1], json!(true))
    );
    assert_eq!(
        records(audit()),
        before + 1,
        "the look-ahead recorded nothing"
    );
    let next = first["cursor"].as_str().expect("cursor").to_owned();
    let second = p.ok(&alice(), params(&next)).await;
    assert_eq!(ns(&second), [2], "delivered on the next poll");
    assert_eq!(records(audit()), before + 2, "recorded once");
}
