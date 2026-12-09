// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! Gateway operational events (event-sources design §7: U5-U7).

#![cfg_attr(
    test,
    allow(
        clippy::disallowed_methods,
        reason = "test code reads the host clock (MIK-8202 AC.14)"
    )
)]
use std::sync::Arc;
use std::time::Duration;

use serde_json::{Value, json};

use super::super::fanout::SourceEvent;
use super::super::{EventSource, EventsHub, LiveCredentials, Services};
use super::*;
use crate::config::{ApiKeyConfig, ApiKeyKind, Config, api_key_digest_spec};
use crate::config_reload::LiveConfig;
use chrono::Utc;

impl Services {
    /// Admin standing of the key holder whose stored (bare) principal is
    /// `holder`, judged as the transport presents it: as its owner key.
    pub(crate) fn binding_test_admin(&self, holder: &str, at: chrono::DateTime<Utc>) -> bool {
        standing(self, &owner_key(holder), at).is_some_and(|s| s.admin)
    }
}

/// The owner key the transport gives the credential whose bare principal is
/// `bare` (handlers/tasks/owner.rs `session_owner_key`).
fn owner_key(bare: &str) -> String {
    crate::gateway::auth::credential_owner_key(
        &crate::gateway::record_principal::InternalPrincipal::new(bare.to_owned()),
    )
}

fn key(name: &str, secret: &str, admin: bool) -> ApiKeyConfig {
    ApiKeyConfig {
        key: None,
        key_sha256: Some(api_key_digest_spec(secret.as_bytes())),
        expires_at: None,
        name: name.to_owned(),
        rate_limit: 0,
        backends: vec!["*".to_owned()],
        allowed_tools: None,
        denied_tools: None,
        admin,
        kind: ApiKeyKind::Shared,
        ..Default::default()
    }
}

fn config(keys: Vec<ApiKeyConfig>) -> Config {
    let mut config = Config::default();
    config.auth.api_keys = keys;
    config
}

/// An admin `ops` and a non-admin `dev`.
fn keys(ops_admin: bool) -> Vec<ApiKeyConfig> {
    vec![key("ops", "s-ops", ops_admin), key("dev", "s-dev", false)]
}

/// The bare stored principal of the credential with `secret`: what the
/// bearer and a key's record hold.
fn bare(secret: &str) -> String {
    crate::gateway::auth::principal_of(secret)
        .storage_form()
        .to_owned()
}

/// The subscriber principal of the credential with `secret`, as the transport
/// passes it: its owner key, not its bare stored form.
fn principal(secret: &str) -> String {
    owner_key(&bare(secret))
}

/// A hub whose controls read `keys` from a live config the test can swap.
fn hub(dir: &std::path::Path, keys: Vec<ApiKeyConfig>) -> (Arc<EventsHub>, Arc<LiveConfig>) {
    hub_with(dir, keys, LiveCredentials::default())
}

/// [`hub`], with the given static credentials.
fn hub_with(
    dir: &std::path::Path,
    keys: Vec<ApiKeyConfig>,
    credentials: LiveCredentials,
) -> (Arc<EventsHub>, Arc<LiveConfig>) {
    let hub = EventsHub::open(&crate::config::EventsConfig::default(), dir).expect("hub");
    // The raw keys as published, unresolved: the operational source reads
    // them from the config, and a row may hold a pair load would refuse.
    let live = Arc::new(LiveConfig::with_auth(
        config(keys),
        Arc::new(crate::gateway::auth::ResolvedAuthConfig::from_config(
            &crate::config::AuthConfig::default(),
            crate::gateway::record_principal::TEST_RECORD_KEY,
        )),
    ));
    let services = Services {
        live: Arc::clone(&live),
        #[cfg(feature = "firewall")]
        firewall: None,
        audit: None,
        provenance: None,
        public_provenance: None,
        #[cfg(feature = "cost-governance")]
        budget: None,
        credentials,
        record_key: Some(crate::gateway::record_principal::test_key_arc()),
    };
    let _ = hub.runtime.services.set(Arc::new(services));
    (hub, live)
}

fn source(hub: &Arc<EventsHub>) -> OperationalSource {
    OperationalSource {
        hub: Arc::downgrade(hub),
    }
}

fn event(name: &str, data: Value) -> SourceEvent {
    SourceEvent {
        kind: SourceKind::GatewayOperational,
        name: name.into(),
        backend: "gateway".into(),
        scope: Visibility::Owner,
        owner: None,
        upstream_id: "u".into(),
        occurred_at: Utc::now(),
        data,
        lifecycle_key: None,
        fence: None,
    }
}

fn drained(hub: &EventsHub) -> Vec<(String, Value)> {
    let mut intake = hub.runtime.intake.lock().take().expect("intake");
    std::iter::from_fn(|| intake.try_recv().ok())
        .map(|e| (e.name, e.data))
        .collect()
}

/// U5: an admin holds all four; a non-admin holds only budget events and
/// receives only its own key's; a demoted admin loses the rest at once.
#[tokio::test]
async fn operational_events_are_operator_only_except_own_budget() {
    let dir = tempfile::tempdir().expect("dir");
    let (hub, live) = hub(dir.path(), keys(true));
    let source = source(&hub);
    let operator: Vec<String> = source
        .descriptors()
        .into_iter()
        .filter(|d| matches!(d.scope, Visibility::Operator))
        .map(|d| d.name)
        .collect();
    assert_eq!(operator, [HEALTH_CHANGED, KILL_SWITCH_CHANGED]);
    let (ops, dev, stranger) = (principal("s-ops"), principal("s-dev"), principal("x"));
    let none = json!({});
    for name in [HEALTH_CHANGED, KILL_SWITCH_CHANGED] {
        source.authorize(&ops, name, &none).await.expect("admin");
        let refused = source.authorize(&dev, name, &none).await;
        assert_eq!(refused.expect_err("non-admin").code, -32012, "{name}");
    }
    // A budget subscription names its scope; without one it covers every
    // scope, which needs admin standing, re-checked at every delivery.
    let (own, other) = (json!({"scope": "key:dev"}), json!({"scope": "key:ops"}));
    for name in [BUDGET_THRESHOLD, BUDGET_EXHAUSTED] {
        source.authorize(&dev, name, &own).await.expect("own key");
        source
            .authorize(&ops, name, &none)
            .await
            .expect("admin, all");
        source
            .authorize(&ops, name, &own)
            .await
            .expect("admin, any");
        for (who, args) in [(&dev, &none), (&dev, &other), (&stranger, &own)] {
            let refused = source.authorize(who, name, args).await;
            assert_eq!(refused.expect_err("refused").code, -32012, "{name} {args}");
        }
    }
    let budget = |scope: &str| event(BUDGET_THRESHOLD, json!({"scope": scope, "percent": 50}));
    assert!(source.matches(
        &dev,
        &own,
        &budget("key:dev"),
        crate::clock::utc_now().expect("clock")
    ));
    assert!(!source.matches(
        &dev,
        &own,
        &budget("key:ops"),
        crate::clock::utc_now().expect("clock")
    ));
    assert!(!source.matches(
        &dev,
        &own,
        &budget("global"),
        crate::clock::utc_now().expect("clock")
    ));
    assert!(source.matches(
        &ops,
        &none,
        &budget("global"),
        crate::clock::utc_now().expect("clock")
    ));
    live.set(config(keys(false)));
    for (name, args) in [
        (KILL_SWITCH_CHANGED, &none),
        (BUDGET_THRESHOLD, &none),
        (BUDGET_THRESHOLD, &own),
    ] {
        let refused = source.authorize(&ops, name, args).await;
        assert_eq!(refused.expect_err("demoted").code, -32012, "{name} {args}");
    }
}

/// U6: budget deliveries are exempt from the delivery charge; the rest are
/// charged as usual.
#[test]
fn budget_events_are_not_charged_to_the_budget_they_report() {
    let source = OperationalSource {
        hub: std::sync::Weak::new(),
    };
    assert!(!source.charges(BUDGET_THRESHOLD));
    assert!(!source.charges(BUDGET_EXHAUSTED));
    assert!(source.charges(HEALTH_CHANGED));
    assert!(source.charges(KILL_SWITCH_CHANGED));
}

/// U7: a kill and a revive are two events (a repeat kill is none), and a
/// tripped breaker on a registered backend's shared slot is one.
#[tokio::test]
async fn health_and_kill_switch_transitions_become_events() {
    let dir = tempfile::tempdir().expect("dir");
    let (hub, _) = hub(dir.path(), Vec::new());
    let kill = crate::kill_switch::KillSwitch::new();
    let backends = crate::backend::BackendRegistry::new();
    hub.install_operational_source(&kill, &backends, None);
    kill.kill("alpha");
    kill.kill("alpha");
    kill.revive("alpha");
    let backend = Arc::new(crate::backend::Backend::new(
        "beta",
        crate::config::BackendConfig::default(),
        &crate::config::FailsafeConfig::default(),
        Duration::from_secs(300),
    ));
    assert!(backends.register(Arc::clone(&backend)));
    backend.trip_circuit_breaker("test");
    assert_eq!(
        drained(&hub),
        [
            (
                KILL_SWITCH_CHANGED.to_owned(),
                json!({"backend": "alpha", "state": "killed"})
            ),
            (
                KILL_SWITCH_CHANGED.to_owned(),
                json!({"backend": "alpha", "state": "live"})
            ),
            (
                HEALTH_CHANGED.to_owned(),
                json!({"backend": "beta", "from": "closed", "to": "open"})
            ),
        ]
    );
}

/// MIK-8202 E2: an operational transition the clock cannot date (before
/// 1970) is not emitted: it is counted as a clock drop.
#[tokio::test]
async fn an_undatable_operational_event_is_dropped_and_counted() {
    let dir = tempfile::tempdir().expect("dir");
    let (hub, _) = hub(dir.path(), Vec::new());
    let kill = crate::kill_switch::KillSwitch::new();
    hub.install_operational_source(&kill, &crate::backend::BackendRegistry::new(), None);
    {
        let _clock = crate::clock::test_clock::before_epoch();
        kill.kill("alpha");
    }
    assert!(drained(&hub).is_empty(), "emitted an occurrence dated 1969");
    assert_eq!(hub.runtime.clock_drops(), 1, "the drop is counted");
}

/// The budget hook end to end: one spend that uses up `dev`'s budget is
/// three threshold events and one exhaustion, all scoped to `key:dev`.
#[cfg(feature = "cost-governance")]
#[tokio::test]
async fn a_spent_budget_becomes_threshold_and_exhaustion_events() {
    use crate::cost_accounting::{
        config::CostGovernanceConfig, enforcer::BudgetEnforcer, registry::CostRegistry,
    };
    let dir = tempfile::tempdir().expect("dir");
    let (hub, _) = hub(dir.path(), Vec::new());
    let mut cfg = CostGovernanceConfig {
        enabled: Some(true),
        ..Default::default()
    };
    cfg.budgets.per_key.insert("dev".into(), 1.0);
    let enforcer = BudgetEnforcer::new(cfg.clone(), Arc::new(CostRegistry::new(&cfg)));
    let source = hub.install_operational_source(
        &crate::kill_switch::KillSwitch::new(),
        &crate::backend::BackendRegistry::new(),
        None,
    );
    source.report_budgets(&enforcer);
    enforcer.record_spend("search", Some("dev"), 1.0);
    let threshold = |p: u8| {
        (
            BUDGET_THRESHOLD.to_owned(),
            json!({"scope": "key:dev", "percent": p}),
        )
    };
    assert_eq!(
        drained(&hub),
        [
            threshold(50),
            threshold(80),
            threshold(100),
            (BUDGET_EXHAUSTED.to_owned(), json!({"scope": "key:dev"})),
        ]
    );
}

/// Admit a live API-key subscription to `name` for the key `key`/`secret`.
fn admit(hub: &EventsHub, key: &str, secret: &str, name: &str) {
    // The row's owner is what /mcp subscribe stores (the owner key); its key
    // binding holds the key's bare principal.
    let (principal, key_principal) = (principal(secret), bare(secret));
    let row: super::super::records::Subscription = serde_json::from_value(json!({
        "v": 1, "principal": principal, "id": format!("sub_{key}"),
        "url": format!("https://h/{key}"), "name": name, "arguments": {},
        "secret": "whsec_x", "previous_secret": null, "previous_until": null,
        "granted_at": Utc::now(), "expires_at": null, "active": true,
        "failed_since": null, "last_delivery_at": null, "last_error": null,
        // Opened with the key's secret now: bound to that secret.
        "api_key": {"name": key, "principal": key_principal, "digest_tag": crate::gateway::auth::secret_tag(secret)},
        "credential_kind": serde_json::to_value(crate::security::audit::CredentialKind::ApiKey)
            .expect("kind"),
    }))
    .expect("row");
    let config = crate::config::EventsConfig::default();
    hub.store
        .admit(
            row,
            true,
            super::super::store::Caps {
                per_principal: 100,
                global: 100,
            },
            chrono::Duration::zero(),
            Utc::now(),
            super::super::tail_policy(&config),
        )
        .expect("io")
        .expect("admitted");
}

/// The caller `/mcp` makes of the API key `key`/`secret`: its owner key as the
/// principal, the key's bare principal in its credential.
fn key_caller(key: &str, secret: &str, admin: bool) -> super::super::rpc::Caller {
    super::super::rpc::Caller {
        previous_secret: false,
        principal: Some(principal(secret)),
        credential: super::super::records::Credential {
            kind: crate::security::audit::CredentialKind::ApiKey,
            principal: bare(secret),
            api_key: Some(crate::events::ApiKeyRef {
                name: key.to_owned(),
                principal: bare(secret),
                digest_tag: Some(crate::gateway::auth::secret_tag(secret)),
            }),
            expires_at: None,
            binding: None,
        },
        visible_backends: std::collections::HashSet::new(),
        admin,
        identity: None,
        read_key: None,
    }
}

/// Lead condition (2): at fan-out a non-admin's subscription to an operator
/// event ends unoffered, and an admin demoted after subscribing loses it too.
#[tokio::test]
async fn a_non_admin_never_receives_an_operator_event() {
    use base64::Engine as _;
    let dir = tempfile::tempdir().expect("dir");
    let (hub, live) = hub(dir.path(), keys(true));
    hub.install_operational_source(
        &crate::kill_switch::KillSwitch::new(),
        &crate::backend::BackendRegistry::new(),
        None,
    );
    // The admin subscribes through the hub, so the row under test is the one
    // the hub stores; a row of another type first verifies its callback, so
    // the subscribe sends no challenge.
    admit(&hub, "ops", "s-ops", "seed");
    let secret = format!(
        "whsec_{}",
        base64::engine::general_purpose::STANDARD.encode([7_u8; 32])
    );
    let params = json!({"name": KILL_SWITCH_CHANGED, "arguments": {},
        "delivery": {"mode": "webhook", "url": "https://h/ops", "secret": secret}});
    hub.subscribe(&key_caller("ops", "s-ops", true), Some(&params))
        .await
        .expect("the admin subscribes");
    // Seeded: the hub refuses a non-admin this subscription, which is the
    // state the fan-out check exists for.
    admit(&hub, "dev", "s-dev", KILL_SWITCH_CHANGED);
    let services = hub.runtime.services.get().cloned().expect("services");
    let holders = || -> Vec<String> {
        hub.store
            .subscriptions()
            .into_iter()
            .filter(|s| s.name == KILL_SWITCH_CHANGED)
            .map(|s| s.principal)
            .collect()
    };
    let killed = || {
        let mut e = event(
            KILL_SWITCH_CHANGED,
            json!({"backend": "a", "state": "killed"}),
        );
        e.scope = Visibility::Operator;
        e
    };
    hub.fan_out(&services, &killed()).await;
    assert_eq!(
        holders(),
        [principal("s-ops")],
        "the non-admin's subscription ended"
    );
    live.set(config(keys(false)));
    hub.fan_out(&services, &killed()).await;
    assert!(holders().is_empty(), "the demoted admin's ended too");
}

/// A key whose digest shares `secret`'s first 48 bits (its principal) and
/// differs after them: the collision MIK-7973 refuses at load, built here
/// directly so the check below cannot rely on that refusal.
fn twin_of(secret: &str, name: &str, admin: bool) -> ApiKeyConfig {
    let spec = api_key_digest_spec(secret.as_bytes());
    let (head, tail) = spec.split_at("sha256:".len() + 12);
    let flipped: String = tail
        .chars()
        .map(|c| if c == '0' { '1' } else { '0' })
        .collect();
    ApiKeyConfig {
        key_sha256: Some(format!("{head}{flipped}")),
        ..key(name, secret, admin)
    }
}

/// `MIK-8062.PREFIX.1`: when two unexpired keys share a principal, the
/// standing is ambiguous, so it fails closed: no standing for either name,
/// whichever key is configured first.
#[test]
fn a_principal_two_live_keys_share_has_no_standing() {
    // GIVEN: dev, and an admin key whose digest shares dev's first 48 bits
    for twin_first in [false, true] {
        let mut keys = vec![key("dev", "s-dev", false), twin_of("s-dev", "twin", true)];
        if twin_first {
            keys.reverse();
        }
        let dir = tempfile::tempdir().expect("dir");
        let (hub, _live) = hub(dir.path(), keys);
        // WHEN: the shared principal's standing is read
        let standing =
            source(&hub).standing(&principal("s-dev"), crate::clock::utc_now().expect("clock"));
        // THEN: it has none, so it is neither admin nor either key's holder
        assert!(
            standing.is_none(),
            "twin first {twin_first}: an ambiguous principal resolved to {:?}",
            standing.map(|s| (s.admin, s.key))
        );
    }
}

/// `MIK-8062.PREFIX.1`: a key whose principal is also the static bearer's is
/// just as ambiguous, so it gets neither the bearer's admin standing nor the
/// key's.
#[test]
fn a_principal_the_bearer_and_a_key_share_has_no_standing() {
    let credentials = LiveCredentials {
        bearer_principal: Some(bare("s-dev")),
        ..LiveCredentials::default()
    };
    let dir = tempfile::tempdir().expect("dir");
    let (hub, _live) = hub_with(dir.path(), vec![key("dev", "s-dev", false)], credentials);
    let standing =
        source(&hub).standing(&principal("s-dev"), crate::clock::utc_now().expect("clock"));
    assert!(
        standing.is_none(),
        "a key sharing the bearer's principal resolved to {:?}",
        standing.map(|s| (s.admin, s.key))
    );
}

/// `MIK-8062.PREFIX.2`: a principal only one unexpired key derives keeps
/// that key's standing, also when an expired key shares the principal.
#[test]
fn a_principal_one_live_key_derives_keeps_its_standing() {
    let mut twin = twin_of("s-dev", "twin", true);
    twin.expires_at = Some(Utc::now() - crate::duration_bound::delta!(hours, 1));
    for keys in [
        vec![key("dev", "s-dev", false)],
        vec![key("dev", "s-dev", false), twin.clone()],
        vec![twin, key("dev", "s-dev", false)],
    ] {
        let dir = tempfile::tempdir().expect("dir");
        let (hub, _live) = hub(dir.path(), keys);
        let standing =
            source(&hub).standing(&principal("s-dev"), crate::clock::utc_now().expect("clock"));
        let (admin, name) = standing
            .map(|s| (s.admin, s.key))
            .expect("dev has standing");
        assert!(!admin);
        assert_eq!(name.as_deref(), Some("dev"));
    }
}

/// `MIK-8062.PREFIX.2`: the static bearer alone keeps its admin standing, also
/// beside an expired key that shares its principal.
#[test]
fn the_bearer_alone_keeps_its_admin_standing() {
    let mut expired = key("dev", "s-dev", false);
    expired.expires_at = Some(Utc::now() - crate::duration_bound::delta!(hours, 1));
    for keys in [vec![], vec![expired]] {
        let credentials = LiveCredentials {
            bearer_principal: Some(bare("s-dev")),
            ..LiveCredentials::default()
        };
        let dir = tempfile::tempdir().expect("dir");
        let (hub, _live) = hub_with(dir.path(), keys, credentials);
        let standing =
            source(&hub).standing(&principal("s-dev"), crate::clock::utc_now().expect("clock"));
        let (admin, name) = standing
            .map(|s| (s.admin, s.key))
            .expect("the bearer has standing");
        assert!(admin, "the bearer is an admin");
        assert!(name.is_none(), "the bearer holds no key");
    }
}

/// MIK-8202: an operator's standing is judged on one clock reading. A clock
/// that reads, fails, then reads while the keys are scanned keeps an
/// unexpired admin key's standing, never refusing with -32012 (which ends
/// the subscription). A clock that fails at the reading is no verdict on the
/// principal: an internal error, never -32012.
#[tokio::test]
async fn standing_is_judged_on_one_clock_reading() {
    let dir = tempfile::tempdir().expect("dir");
    let now = crate::clock::utc_now().expect("a readable clock");
    let secs = u64::try_from(now.timestamp()).expect("after 1970");
    let expiring = |name: &str, secret: &str, admin: bool| ApiKeyConfig {
        expires_at: Some(now + crate::duration_bound::delta!(days, 1)),
        ..key(name, secret, admin)
    };
    let (hub, _) = hub(
        dir.path(),
        vec![
            expiring("dev", "s-dev", false),
            expiring("ops", "s-ops", true),
        ],
    );
    let source = source(&hub);
    {
        let _clock = crate::clock::test_clock::queued(&[Some(secs), None, None, Some(secs)]);
        let verdict = source
            .authorize(&principal("s-ops"), KILL_SWITCH_CHANGED, &json!({}))
            .await;
        assert!(verdict.is_ok(), "a live admin key refused: {verdict:?}");
        assert!(
            crate::clock::utc_now().is_err(),
            "the key scan read the clock again"
        );
    }
    {
        let _clock = crate::clock::test_clock::queued(&[None, Some(secs), Some(secs)]);
        let refused = source
            .authorize(&principal("s-ops"), KILL_SWITCH_CHANGED, &json!({}))
            .await
            .expect_err("no verdict on an unreadable clock");
        assert_ne!(
            refused.code, -32012,
            "an unreadable clock ended the subscription"
        );
        assert!(
            refused.is_clock_unreadable(),
            "a clock failure not told apart: {refused:?}"
        );
    }
}

/// T30, both on: one observer per slot feeds the markers and the
/// events alike; neither side is silenced by the other.
#[tokio::test]
async fn markers_and_events_share_the_one_observer_slot() {
    let dir = tempfile::tempdir().expect("dir");
    let (hub, _) = hub(dir.path(), Vec::new());
    let kill = crate::kill_switch::KillSwitch::new();
    let store = Arc::new(crate::counters::CounterStore::new(0));
    hub.install_operational_source(
        &kill,
        &crate::backend::BackendRegistry::new(),
        Some(crate::events::Markers {
            store: Arc::clone(&store),
            known: Arc::new(|_: &str| true),
        }),
    );
    kill.kill("alpha");
    assert_eq!(
        drained(&hub),
        [(
            KILL_SWITCH_CHANGED.to_owned(),
            json!({"backend": "alpha", "state": "killed"})
        )]
    );
    let kinds: Vec<_> = store.markers(0).into_iter().map(|m| m.kind).collect();
    assert_eq!(kinds, vec![crate::counters::MarkerKind::SwitchOff]);
}

/// ADR-022 (MIK-8862.ROT.5): a rotated key keeps its standing under its
/// explicit principal, and has none under the principal its new digest would
/// derive.
#[test]
fn a_rotated_key_keeps_its_standing_under_its_explicit_principal() {
    let mut dev = key("dev", "s-dev-new", false);
    dev.principal = Some(bare("s-dev-old"));
    let dir = tempfile::tempdir().expect("dir");
    let (hub, _live) = hub(dir.path(), vec![dev]);
    let now = crate::clock::utc_now().expect("clock");
    let standing = source(&hub).standing(&principal("s-dev-old"), now);
    assert_eq!(standing.and_then(|s| s.key).as_deref(), Some("dev"));
    assert!(
        source(&hub)
            .standing(&principal("s-dev-new"), now)
            .is_none()
    );
}

/// Operator events are gateway-wide: an admin key scoped to some backends
/// holds no standing for them, an admin key with `*` or no backends does.
#[tokio::test]
async fn a_backend_scoped_admin_key_holds_no_operator_standing() {
    let on = |name: &str, secret: &str, backends: &[&str]| ApiKeyConfig {
        backends: backends.iter().map(|b| (*b).to_owned()).collect(),
        ..key(name, secret, true)
    };
    let dir = tempfile::tempdir().expect("dir");
    let (hub, _live) = hub(
        dir.path(),
        vec![
            on("all", "s-all", &["*"]),
            on("none", "s-none", &[]),
            on("alpha", "s-alpha", &["alpha"]),
        ],
    );
    let source = source(&hub);
    let none = json!({});
    let mut wrong = Vec::new();
    for (who, secret, want) in [
        ("admin key, *", "s-all", true),
        ("admin key, []", "s-none", true),
        ("admin key, [alpha]", "s-alpha", false),
    ] {
        for name in [HEALTH_CHANGED, KILL_SWITCH_CHANGED] {
            let got = source
                .authorize(&principal(secret), name, &none)
                .await
                .is_ok();
            if got != want {
                wrong.push(format!("{who} {name}: admitted {got}, want {want}"));
            }
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

/// Standing is judged on a credential's owner key alone (the form /mcp gives a
/// credential caller). For a key and the static bearer the owner key has it;
/// the bare stored form, the length-prefixed caller-key form, an OIDC owner, a
/// subject owner and the empty string have none. The owner keys are spelled
/// out here, never built with the helper under test.
#[test]
fn standing_is_judged_on_the_owner_key_alone() {
    let credentials = LiveCredentials {
        bearer_principal: Some(bare("s-bearer")),
        ..LiveCredentials::default()
    };
    let dir = tempfile::tempdir().expect("dir");
    let (hub, _live) = hub_with(dir.path(), vec![key("dev", "s-dev", false)], credentials);
    let now = crate::clock::utc_now().expect("clock");
    let has = |p: &str| source(&hub).standing(p, now).map(|s| (s.admin, s.key));
    let (dev, bearer) = (bare("s-dev"), bare("s-bearer"));
    assert_eq!(
        has(&format!("credential:{dev}")),
        Some((false, Some("dev".to_owned())))
    );
    assert_eq!(has(&format!("credential:{bearer}")), Some((true, None)));
    for other in [
        dev.clone(),
        bearer,
        format!("credential:{}:{dev}", dev.len()),
        format!("oidc:{dev}"),
        format!("subject:{dev}"),
        String::new(),
    ] {
        assert!(has(&other).is_none(), "{other:?} has standing");
    }
}
