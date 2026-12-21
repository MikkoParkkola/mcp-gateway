// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

#![cfg_attr(
    test,
    allow(
        clippy::disallowed_methods,
        reason = "test code reads the host clock (MIK-8202 AC.14)"
    )
)]
use super::*;
use crate::config::{ApiKeyConfig, ApiKeyKind, Config, api_key_digest_spec};

fn key(
    name: &str,
    secret: &str,
    expires_at: Option<chrono::DateTime<chrono::Utc>>,
) -> ApiKeyConfig {
    ApiKeyConfig {
        key: None,
        key_sha256: Some(api_key_digest_spec(secret.as_bytes())),
        expires_at,
        name: name.to_owned(),
        rate_limit: 0,
        backends: vec!["x".to_owned()],
        allowed_tools: None,
        denied_tools: None,
        admin: false,
        kind: ApiKeyKind::Shared,
        ..Default::default()
    }
}

fn services(keys: Vec<ApiKeyConfig>) -> Services {
    let mut config = Config::default();
    config.auth.api_keys = keys;
    Services {
        live: Arc::new(LiveConfig::new(config)),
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

fn presented(name: &str, secret: &str) -> ApiKeyRef {
    ApiKeyRef {
        name: name.to_owned(),
        principal: crate::gateway::auth::principal_of(secret)
            .storage_form()
            .to_owned(),
        digest_tag: Some(crate::gateway::auth::secret_tag(secret)),
    }
}

#[test]
fn the_receipt_is_signed_only_when_stamping_is_on() {
    let bare = services(Vec::new()).provenance(
        "hooks",
        "webhook.c.r.received",
        crate::clock::utc_now().expect("clock"),
    );
    assert_eq!(bare["receipt"]["subject_kind"], "event");
    assert!(bare.get("signature").is_none());
    let signer = crate::attestation::BnautAttestationSigner::new(b"k".to_vec(), "id")
        .with_audience("test-gateway");
    let stamped = Services {
        provenance: Some(Arc::new(signer)),
        ..services(Vec::new())
    }
    .provenance(
        "hooks",
        "webhook.c.r.received",
        crate::clock::utc_now().expect("clock"),
    );
    assert_eq!(stamped["receipt"]["backend_id"], "hooks");
    assert!(stamped["signature"].as_str().is_some_and(|s| !s.is_empty()));
}

/// The `x` of `seed`: the real public key, without touching the skeleton's
/// `public_jwk` (Null until implemented).
fn x_of(seed: &[u8; 32]) -> String {
    use base64::Engine as _;
    use ring::signature::KeyPair as _;
    let key_pair =
        ring::signature::Ed25519KeyPair::from_seed_unchecked(seed).expect("a seed loads");
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(key_pair.public_key().as_ref())
}

/// A JWK text for `seed`/`kid`, built from literals plus the seed's real key.
fn jwk_for(seed: &[u8; 32], kid: &str) -> String {
    format!(
        "{{\"kty\":\"OKP\",\"crv\":\"Ed25519\",\"kid\":\"{kid}\",\"x\":\"{}\"}}",
        x_of(seed)
    )
}

/// MIK-8398 D1b: the event `provenance()` with both signers yields a value
/// whose public signature verifies Unbound — an event has no result to bind.
#[test]
fn d1b_dual_signed_event_provenance_is_unbound() {
    use crate::trust::provenance_public::{
        ProvenancePublicSigner, TrustSet, VerifyStatus, verify_public,
    };

    let public = ProvenancePublicSigner::from_seed_for_test([7u8; 32], "prov-test-1");
    let hmac = crate::attestation::BnautAttestationSigner::new(b"k".to_vec(), "id")
        .with_audience("test-gateway");
    let stamped = Services {
        provenance: Some(Arc::new(hmac)),
        public_provenance: Some(Arc::new(public)),
        ..services(Vec::new())
    }
    .provenance(
        "hooks",
        "webhook.c.r.received",
        crate::clock::utc_now().expect("clock"),
    );
    assert!(
        stamped.get("public_signature").is_some(),
        "dual-signed event provenance must add public_signature: {stamped}"
    );
    let trust = TrustSet::from_json(jwk_for(&[7u8; 32], "prov-test-1").as_str())
        .expect("the test JWK loads as a trust set");
    let verified = verify_public(&stamped, &trust, None).expect("an event verifies");
    assert_eq!(verified.status, VerifyStatus::Unbound);
}

/// MIK-8398 D1c (event half, lead row): with the HMAC signer only — the public
/// seed absent — the event provenance matches the primitive-built bytes
/// exactly, with no `public_signature`.
#[test]
fn d1c_event_without_public_seed_is_byte_identical() {
    use crate::trust::RuntimeProvenanceReceipt;

    let now = chrono::DateTime::parse_from_rfc3339("2026-07-13T10:15:30Z")
        .expect("the fixed time parses")
        .with_timezone(&chrono::Utc);
    let hmac = || {
        crate::attestation::BnautAttestationSigner::new(b"k".to_vec(), "id")
            .with_audience("test-gateway")
    };
    let stamped = Services {
        provenance: Some(Arc::new(hmac())),
        ..services(Vec::new())
    }
    .provenance("hooks", "webhook.c.r.received", now);
    let receipt =
        RuntimeProvenanceReceipt::event("hooks", "webhook.c.r.received", now.to_rfc3339());
    let expected = serde_json::to_value(receipt.sign(&hmac())).expect("expected serializes");
    assert_eq!(
        stamped, expected,
        "HMAC-only event provenance must match the primitive-built bytes"
    );
    assert!(
        stamped.get("public_signature").is_none(),
        "HMAC-only event provenance must carry no public_signature: {stamped}"
    );
    let members = stamped.as_object().expect("an object");
    assert_eq!(members.len(), 4, "no extra members: {stamped}");
    for member in ["receipt", "key_id", "algorithm", "signature"] {
        assert!(members.contains_key(member), "missing {member}: {stamped}");
    }
}

#[test]
fn the_live_key_must_match_by_secret_be_unexpired_and_grant_the_backend() {
    let alice = presented("alice", "s1");
    assert!(services(vec![key("alice", "s1", None)]).admits(Some(&alice), "x"));
    assert!(
        !services(vec![key("alice", "s1", None)]).admits(Some(&alice), "y"),
        "backend not granted"
    );
    assert!(
        !services(vec![key("alice", "s2", None)]).admits(Some(&alice), "x"),
        "replaced under the same name"
    );
    let past = chrono::Utc::now() - crate::duration_bound::delta!(seconds, 1);
    assert!(
        !services(vec![key("alice", "s1", Some(past))]).admits(Some(&alice), "x"),
        "expired"
    );
    assert!(!services(Vec::new()).admits(Some(&alice), "x"), "removed");
    assert!(
        services(Vec::new()).admits(None, "x"),
        "no API key to re-read"
    );
}

#[tokio::test]
async fn a_subscription_stored_with_a_bare_key_name_is_refused() {
    let stored = serde_json::json!({
        "v": 1, "id": "s", "principal": "p", "api_key_name": "alice",
        "url": "https://h/x", "name": "e", "arguments": {}, "secret": "whsec_x",
        "previous_secret": null, "previous_until": null,
        "granted_at": "2026-10-01T00:00:00Z", "expires_at": null, "active": true,
        "failed_since": null, "last_delivery_at": null, "last_error": null
    });
    let sub: Subscription = serde_json::from_value(stored).expect("loads");
    let live = services(vec![key("alice", "s1", None)]);
    assert_eq!(
        live.admission(&sub, Some("x")).await,
        AccessVerdict::Refuses
    );
    let rewritten = serde_json::to_value(&sub).expect("serialises");
    assert!(
        rewritten.get("api_key_name").is_none(),
        "never written back"
    );
}

fn bound(
    kind: crate::security::audit::CredentialKind,
    binding: Option<LiveBinding>,
) -> Subscription {
    let mut sub: Subscription = serde_json::from_value(serde_json::json!({
        "v": 1, "id": "s", "principal": "p", "url": "https://h/x", "name": "e",
        "arguments": {}, "secret": "whsec_x", "previous_secret": null,
        "previous_until": null, "granted_at": "2026-10-01T00:00:00Z",
        "expires_at": null, "active": true, "failed_since": null,
        "last_delivery_at": null, "last_error": null
    }))
    .expect("subscription");
    sub.credential_kind = Some(kind);
    sub.credential_principal = Some(
        crate::gateway::auth::principal_of("old")
            .storage_form()
            .to_owned(),
    );
    sub.binding = binding;
    sub
}

pub(super) fn with(credentials: LiveCredentials) -> Services {
    Services {
        credentials,
        record_key: Some(crate::gateway::record_principal::test_key_arc()),
        ..services(Vec::new())
    }
}

pub(super) fn key_server(delegated: bool) -> Arc<crate::key_server::KeyServer> {
    key_server_with(delegated, "a", 3600)
}

/// Services whose only live credential source is the key server `ks`.
pub(super) fn running(ks: Arc<crate::key_server::KeyServer>) -> Services {
    with(LiveCredentials {
        key_server: Some(ks),
        ..LiveCredentials::default()
    })
}

fn key_server_with(
    delegated: bool,
    audience: &str,
    max_age: u64,
) -> Arc<crate::key_server::KeyServer> {
    key_server_matching(
        delegated,
        audience,
        max_age,
        &serde_json::json!({"issuer": "https://idp"}),
    )
}

/// A running key server whose one policy rule matches `rule`.
fn key_server_matching(
    delegated: bool,
    audience: &str,
    max_age: u64,
    rule: &serde_json::Value,
) -> Arc<crate::key_server::KeyServer> {
    let config = serde_json::from_value(serde_json::json!({
        "enabled": true,
        "delegated_bearer": delegated,
        "max_oidc_token_age_secs": max_age,
        "oidc": [{"issuer": "https://idp", "audiences": [audience], "email_trusted": true}],
        "policies": [{
            "match": rule,
            "scopes": {"backends": ["x"]}
        }]
    }))
    .expect("key server config");
    Arc::new(crate::key_server::KeyServer::new(
        config,
        crate::key_server::email_hash::EmailHashKey::for_test(),
    ))
}

/// Design F9 (MIK-7769): the running static bearer must be the one the
/// subscription was made with.
#[tokio::test]
async fn a_static_bearer_subscription_needs_the_same_running_bearer() {
    use crate::security::audit::CredentialKind as Kind;
    let sub = bound(Kind::StaticBearer, Some(LiveBinding::StaticBearer));
    let same = with(LiveCredentials {
        bearer_principal: Some(
            crate::gateway::auth::principal_of("old")
                .storage_form()
                .to_owned(),
        ),
        ..LiveCredentials::default()
    });
    assert_eq!(same.admission(&sub, Some("x")).await, AccessVerdict::Admits);
    let rotated = with(LiveCredentials {
        bearer_principal: Some(
            crate::gateway::auth::principal_of("new")
                .storage_form()
                .to_owned(),
        ),
        ..LiveCredentials::default()
    });
    assert_eq!(
        rotated.admission(&sub, Some("x")).await,
        AccessVerdict::Refuses,
        "rotated bearer"
    );
    let mismatched = bound(Kind::KeyServerToken, Some(LiveBinding::StaticBearer));
    assert_eq!(
        same.admission(&mismatched, Some("x")).await,
        AccessVerdict::Refuses,
        "a binding of another kind is refused"
    );
}

/// MIK-7889 (#2695): the static-bearer re-check compares the full SHA-256 of
/// the bearer, not only the 12-hex log fingerprint. A running bearer whose
/// fingerprint matches but whose digest differs is refused.
#[tokio::test]
async fn a_static_bearer_recheck_compares_the_full_digest() {
    use crate::security::audit::CredentialKind as Kind;
    let digest = |t: &str| crate::hashing::sha256_hex(t.as_bytes());
    let sub = bound(
        Kind::StaticBearer,
        Some(LiveBinding::StaticBearerSha256 {
            bearer_sha256: digest("old"),
        }),
    );
    let live = |token: &str, fingerprint_of: &str| {
        with(LiveCredentials {
            bearer_principal: Some(
                crate::gateway::auth::principal_of(fingerprint_of)
                    .storage_form()
                    .to_owned(),
            ),
            bearer_sha256: Some(digest(token)),
            ..LiveCredentials::default()
        })
    };
    assert_eq!(
        live("old", "old").admission(&sub, Some("x")).await,
        AccessVerdict::Admits
    );
    assert_eq!(
        live("other", "old").admission(&sub, Some("x")).await,
        AccessVerdict::Refuses,
        "same 12-hex fingerprint, different bearer"
    );
    let none = with(LiveCredentials {
        bearer_principal: Some(
            crate::gateway::auth::principal_of("old")
                .storage_form()
                .to_owned(),
        ),
        ..LiveCredentials::default()
    });
    assert_eq!(
        none.admission(&sub, Some("x")).await,
        AccessVerdict::Refuses,
        "no running digest, no admission"
    );
}

/// MIK-7889: the running bearer yields both the fingerprint and the digest,
/// and none without a bearer.
#[test]
fn the_running_static_bearer_yields_a_fingerprint_and_a_full_digest() {
    let (principal, digest) = LiveCredentials::static_bearer(Some("tok"));
    assert_eq!(
        principal.as_deref(),
        Some(crate::gateway::auth::principal_of("tok").storage_form())
    );
    assert_eq!(digest, Some(crate::hashing::sha256_hex(b"tok")));
    assert_eq!(digest.unwrap().len(), 64);
    assert_eq!(LiveCredentials::static_bearer(None), (None, None));
}

/// MIK-8202 A2: one clock reading judges a whole admission. A clock that
/// reads, then fails, then reads again while one check runs admits a
/// key-server token that is live at the reading: never `Refuses`, which would
/// revoke the row. A clock that fails at the reading is `Undated`.
#[tokio::test]
async fn one_clock_reading_judges_a_key_server_token() {
    use crate::security::audit::CredentialKind as Kind;
    let ks = key_server(false);
    let now = crate::clock::unix_secs().expect("a readable clock");
    crate::key_server::store::activate_for_test(
        ks.store.as_ref(),
        ks.config.token_ttl_secs,
        crate::key_server::TemporaryToken {
            issuance_row: None,
            jti: "j1".into(),
            token: "mcpgw_t".into(),
            identity: crate::key_server::oidc::VerifiedIdentity::for_test(
                "u",
                "u@corp.example",
                None,
                Vec::new(),
                "https://idp",
            ),
            scopes: crate::key_server::store::TokenScopes {
                backends: vec!["x".into()],
                tools: Vec::new(),
                rate_limit: 0,
            },
            iat: now,
            exp: now + 600,
            client_ip: None,
        },
    );
    let live = with(LiveCredentials {
        key_server: Some(Arc::clone(&ks)),
        ..LiveCredentials::default()
    });
    let token = bound(
        Kind::KeyServerToken,
        Some(LiveBinding::KeyServerToken { jti: "j1".into() }),
    );
    {
        let _clock = crate::clock::test_clock::queued(&[Some(now), None, Some(now)]);
        assert_eq!(
            live.admission(&token, Some("x")).await,
            AccessVerdict::Admits,
            "a clock that failed inside the check refused a live token"
        );
        assert!(
            crate::clock::utc_now().is_err(),
            "the check read the clock more than once"
        );
    }
    {
        let _clock = crate::clock::test_clock::queued(&[None, Some(now), Some(now)]);
        assert_eq!(
            live.admission(&token, Some("x")).await,
            AccessVerdict::Undated
        );
    }
}

/// Design F9 (MIK-7769): key-server tokens live until revoked; delegated
/// bearers while the live policy grants the backend; a bound kind
/// without its binding is refused.
#[tokio::test]
async fn key_server_credentials_are_rechecked_where_they_were_issued() {
    use crate::security::audit::CredentialKind as Kind;
    let ks = key_server(false);
    let identity = crate::key_server::oidc::VerifiedIdentity::for_test(
        "u",
        "u@corp.example",
        None,
        Vec::new(),
        "https://idp",
    );
    let now = u64::try_from(chrono::Utc::now().timestamp()).expect("now");
    crate::key_server::store::activate_for_test(
        ks.store.as_ref(),
        ks.config.token_ttl_secs,
        crate::key_server::TemporaryToken {
            issuance_row: None,
            jti: "j1".into(),
            token: "mcpgw_t".into(),
            identity: identity.clone(),
            scopes: crate::key_server::store::TokenScopes {
                backends: vec!["x".into()],
                tools: Vec::new(),
                rate_limit: 0,
            },
            iat: now,
            exp: now + 600,
            client_ip: None,
        },
    );
    let live = with(LiveCredentials {
        key_server: Some(Arc::clone(&ks)),
        ..LiveCredentials::default()
    });
    let token = bound(
        Kind::KeyServerToken,
        Some(LiveBinding::KeyServerToken { jti: "j1".into() }),
    );
    assert_eq!(
        live.admission(&token, Some("x")).await,
        AccessVerdict::Admits
    );
    ks.store.revoke_by_jti("j1").await;
    assert_eq!(
        live.admission(&token, Some("x")).await,
        AccessVerdict::Refuses,
        "revoked token"
    );
    assert_eq!(
        with(LiveCredentials::default())
            .admission(&token, Some("x"))
            .await,
        AccessVerdict::Refuses,
        "no key server, nothing to vouch for the token"
    );

    let unbound = bound(Kind::KeyServerToken, None);
    assert_eq!(
        live.admission(&unbound, Some("x")).await,
        AccessVerdict::Refuses
    );
}

/// Design F9 (MIK-7769): a delegated bearer is re-checked against the
/// running key server: its policy grant, the delegated-bearer switch, the
/// verifying provider's configuration and the max token age.
#[tokio::test]
async fn a_delegated_bearer_is_rechecked_against_the_running_key_server() {
    use crate::security::audit::CredentialKind as Kind;
    let ks = key_server(true);
    let now = u64::try_from(chrono::Utc::now().timestamp()).expect("now");
    let oidc = |issued_at| {
        bound(
            Kind::OidcBearer,
            Some(LiveBinding::OidcBearer {
                issuer: "https://idp".into(),
                subject: "u".into(),
                email: "u@corp.example".into(),
                groups: Vec::new(),
                issued_at: Some(issued_at),
                provider_sha256: crate::gateway::auth::live::provider_fingerprint(
                    &ks,
                    "https://idp",
                ),
                trusted_email: None,
            }),
        )
    };
    let fresh = oidc(now);
    assert_eq!(
        running(key_server(true)).admission(&fresh, Some("x")).await,
        AccessVerdict::Admits
    );
    assert_eq!(
        running(key_server(true)).admission(&fresh, Some("y")).await,
        AccessVerdict::Refuses,
        "no grant"
    );
    assert_eq!(
        running(key_server(false))
            .admission(&fresh, Some("x"))
            .await,
        AccessVerdict::Refuses,
        "delegated bearers switched off"
    );
    assert_eq!(
        running(key_server_with(true, "b", 3600))
            .admission(&fresh, Some("x"))
            .await,
        AccessVerdict::Refuses,
        "the provider now expects another audience"
    );
    assert_eq!(
        running(key_server_with(true, "a", 60))
            .admission(&oidc(now - 600), Some("x"))
            .await,
        AccessVerdict::Refuses,
        "older than the running max age"
    );
}

/// A delegated bearer is re-checked from its stored binding, which carries
/// no trusted email: a rule matching on email or domain refuses it at every
/// re-check, the same way each time (no admit-then-drop flapping).
#[tokio::test]
async fn an_email_rule_refuses_a_stored_delegated_bearer_at_every_recheck() {
    use crate::security::audit::CredentialKind as Kind;
    let domain_rule = serde_json::json!({"issuer": "https://idp", "domain": "corp.example"});
    let ks = key_server_matching(true, "a", 3600, &domain_rule);
    let now = u64::try_from(chrono::Utc::now().timestamp()).expect("now");
    let sub = bound(
        Kind::OidcBearer,
        Some(LiveBinding::OidcBearer {
            issuer: "https://idp".into(),
            subject: "u".into(),
            email: "u@corp.example".into(),
            groups: Vec::new(),
            issued_at: Some(now),
            provider_sha256: crate::gateway::auth::live::provider_fingerprint(&ks, "https://idp"),
            trusted_email: None,
        }),
    );
    let services = with(LiveCredentials {
        key_server: Some(ks),
        ..LiveCredentials::default()
    });
    for check in ["first", "second", "third"] {
        assert_eq!(
            services.admission(&sub, Some("x")).await,
            AccessVerdict::Refuses,
            "{check} re-check"
        );
    }
}

/// MIK-8202 E5: a delegated bearer is not judged young on a clock that
/// cannot be read (before 1970), however fresh it was when bound: the check
/// is `Undated`, never `Admits` (and never a standing `Refuses`, which would
/// revoke).
#[tokio::test]
async fn a_delegated_bearer_is_undated_on_an_unreadable_clock() {
    use crate::security::audit::CredentialKind as Kind;
    let ks = key_server(true);
    let now = crate::clock::unix_secs().expect("now");
    let fresh = bound(
        Kind::OidcBearer,
        Some(LiveBinding::OidcBearer {
            issuer: "https://idp".into(),
            subject: "u".into(),
            email: "u@corp.example".into(),
            groups: Vec::new(),
            issued_at: Some(now),
            provider_sha256: crate::gateway::auth::live::provider_fingerprint(&ks, "https://idp"),
            trusted_email: None,
        }),
    );
    let running = with(LiveCredentials {
        key_server: Some(ks),
        ..LiveCredentials::default()
    });
    assert_eq!(
        running.admission(&fresh, Some("x")).await,
        AccessVerdict::Admits,
        "premise: admitted on a readable clock"
    );
    let _clock = crate::clock::test_clock::before_epoch();
    assert_eq!(
        running.admission(&fresh, Some("x")).await,
        AccessVerdict::Undated,
        "a bearer judged on an unreadable clock"
    );
}

/// Design F9 (MIK-7769): a dashboard session's subscription stops once the
/// session is logged out.
#[tokio::test]
async fn a_dashboard_session_subscription_ends_at_logout() {
    use crate::security::audit::CredentialKind as Kind;
    let dashboard = Arc::new(crate::gateway::auth::DashboardBootstrap::new());
    let handle = dashboard.issue_session();
    let session = bound(
        Kind::DashboardSession,
        Some(LiveBinding::DashboardSession {
            session_sha256: crate::hashing::sha256_hex(handle.as_bytes()),
        }),
    );
    let open = with(LiveCredentials {
        dashboard: Some(Arc::clone(&dashboard)),
        ..LiveCredentials::default()
    });
    assert_eq!(
        open.admission(&session, Some("x")).await,
        AccessVerdict::Admits
    );
    let limits = crate::gateway::auth::SessionLimits::default();
    assert!(dashboard.revoke(&handle, crate::gateway::auth::Now::read(), &limits));
    assert_eq!(
        open.admission(&session, Some("x")).await,
        AccessVerdict::Refuses,
        "logged out"
    );
}

/// MIK-8202 A2: one clock reading judges a dashboard session too. A clock
/// that reads, then fails, then reads again while one check runs admits a
/// session live at the reading, never `Refuses`; a clock that fails at the
/// reading is `Undated`.
#[tokio::test]
async fn one_clock_reading_judges_a_dashboard_session() {
    use crate::security::audit::CredentialKind as Kind;
    let dashboard = Arc::new(crate::gateway::auth::DashboardBootstrap::new());
    let handle = dashboard.issue_session();
    let session = bound(
        Kind::DashboardSession,
        Some(LiveBinding::DashboardSession {
            session_sha256: crate::hashing::sha256_hex(handle.as_bytes()),
        }),
    );
    let open = with(LiveCredentials {
        dashboard: Some(Arc::clone(&dashboard)),
        ..LiveCredentials::default()
    });
    // A whole second past the issue, so the reading is not before it.
    let now = crate::clock::unix_secs().expect("a readable clock") + 1;
    {
        let _clock = crate::clock::test_clock::queued(&[Some(now), None, Some(now)]);
        assert_eq!(
            open.admission(&session, Some("x")).await,
            AccessVerdict::Admits,
            "a clock that failed inside the check refused a live session"
        );
        assert!(
            crate::clock::utc_now().is_err(),
            "the check read the clock more than once"
        );
    }
    {
        let _clock = crate::clock::test_clock::queued(&[None, Some(now), Some(now)]);
        assert_eq!(
            open.admission(&session, Some("x")).await,
            AccessVerdict::Undated
        );
    }
}

/// MIK-7903: an event charge settles its reservation with its spend, so a
/// check that runs inside the settle sees the charge once.
#[cfg(feature = "cost-governance")]
#[test]
fn an_event_charge_settles_its_reservation_with_its_spend() {
    use crate::cost_accounting::config::CostGovernanceConfig;
    use crate::cost_accounting::enforcer::BudgetEnforcer;
    use crate::cost_accounting::registry::CostRegistry;

    // GIVEN: room for two charges of 1.0 on `dev`
    let mut cfg = CostGovernanceConfig {
        enabled: Some(true),
        ..CostGovernanceConfig::default()
    };
    cfg.budgets.per_key.insert("dev".to_owned(), 2.5);
    let registry = Arc::new(CostRegistry::new(&cfg));
    let enforcer = Arc::new(BudgetEnforcer::new(cfg, Arc::clone(&registry)));
    let mut services = services(Vec::new());
    services.budget = Some((Arc::clone(&enforcer), registry));
    let competing = enforcer.check_inside_next_settle("events:ev", Some("dev"));
    // WHEN: one charge settles, with a check made inside its settle
    assert!(services.charge("ev", Some("dev"), 1.0));
    // THEN: the charge counts once, so the second still fits
    assert!(
        competing.admitted(),
        "the charge was counted twice inside its settle"
    );
}

/// ADR-022 (MIK-8862.ROT.5, .ROT.6): a watch recorded before a rotation, under
/// the key's principal at the time, is still admitted once the key has a new
/// digest and keeps that principal explicitly.
#[test]
fn a_watch_survives_its_keys_rotation() {
    let watch = presented("alice", "s1");
    let mut rotated = key("alice", "s2", None);
    rotated.principal = Some(watch.principal.clone());
    rotated.previous_key_sha256 = Some(api_key_digest_spec(b"s1"));
    rotated.previous_expires_at =
        Some(chrono::Utc::now() + crate::duration_bound::delta!(minutes, 15));
    assert!(services(vec![rotated]).admits(Some(&watch), "x"));
    assert!(
        !services(vec![key("alice", "s2", None)]).admits(Some(&watch), "x"),
        "control: without the explicit principal the re-keyed watch is refused"
    );
}

/// An event charge is judged by the budgets current when it
/// is charged, not by the enforcer's startup copy: a reload that lowers the
/// budget refuses a charge the old one admitted.
#[cfg(feature = "cost-governance")]
#[test]
fn an_event_charge_after_a_lowering_reload_meets_the_new_budget() {
    use crate::cost_accounting::config::CostGovernanceConfig;
    use crate::cost_accounting::enforcer::BudgetEnforcer;
    use crate::cost_accounting::registry::CostRegistry;

    let mut cfg = CostGovernanceConfig {
        enabled: Some(true),
        ..CostGovernanceConfig::default()
    };
    cfg.budgets.per_key.insert("dev".to_owned(), 2.5);
    let registry = Arc::new(CostRegistry::new(&cfg));
    let enforcer = Arc::new(BudgetEnforcer::new(cfg.clone(), Arc::clone(&registry)));
    let mut services = services(Vec::new());
    services.budget = Some((enforcer, registry));
    assert!(services.charge("ev", Some("dev"), 1.0), "1 of 2.5");
    let mut lowered = cfg;
    lowered.budgets.per_key.insert("dev".to_owned(), 1.0);
    services.live.edit(|c| c.cost_governance = lowered);
    assert!(
        !services.charge("ev", Some("dev"), 1.0),
        "2 of the reloaded budget 1"
    );
}

#[path = "services_binding_tests.rs"]
mod binding;

#[path = "binding_admission_tests.rs"]
mod binding_admission;
