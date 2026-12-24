// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! One email-trust rule for every email-based authorization decision:
//! `allowed_domains` membership, key-server policy and control-plane role
//! mapping. Identities are built from plain claims through the verifier's
//! claims step, so each row exercises the same path a signed token takes.

use serde_json::{Value, json};

use super::oidc::{VerifiedIdentity, identity_from_claims_json};
use super::policy::{PolicyEngine, RequestedScopes};
use crate::config::{
    Config, KeyServerPolicyConfig, KeyServerProviderConfig, PolicyMatchConfig, PolicyScopesConfig,
};
use crate::control_plane::{ControlPlaneRole, ControlPlaneRoleMappingConfig, ControlPlaneRoleRule};

/// A provider whose config opts in to email trust.
const IDP: &str = "https://idp.corp.example";
/// A provider that does not opt in.
const PLAIN: &str = "https://plain.idp.example";
const GOOGLE: &str = "https://accounts.google.com";
/// The issuer of the gateway's own signed identity assertion.
const GATEWAY: &str = "mcp-gateway";

/// A provider config, built from JSON as an operator would write it.
fn provider(issuer: &str, email_trusted: bool, allowed: &[&str]) -> KeyServerProviderConfig {
    serde_json::from_value(json!({
        "issuer": issuer,
        "audiences": ["gateway"],
        "allowed_domains": allowed,
        "email_trusted": email_trusted,
    }))
    .expect("provider")
}

/// Claims for `issuer` plus `extra` (email, email_verified, hd, groups).
fn claims(issuer: &str, extra: &Value) -> Value {
    let mut c = json!({"iss": issuer, "sub": "user-1", "aud": "gateway", "exp": 4_000_000_000_u64, "iat": 1});
    for (k, v) in extra.as_object().expect("object") {
        c[k] = v.clone();
    }
    c
}

/// The identity the verifier yields for these claims from provider `p`.
fn id_from(p: &KeyServerProviderConfig, extra: &Value) -> VerifiedIdentity {
    identity_from_claims_json(p, claims(&p.issuer, extra)).expect("identity")
}

/// The identity from an opted-in provider at `issuer`.
fn id(issuer: &str, extra: &Value) -> VerifiedIdentity {
    id_from(&provider(issuer, true, &[]), extra)
}

/// A verified address from the opted-in provider.
fn verified(email: &str) -> VerifiedIdentity {
    id(IDP, &json!({"email": email, "email_verified": true}))
}

fn policy(
    issuer: Option<&str>,
    email: Option<&str>,
    domain: Option<&str>,
    group: Option<&str>,
    backend: &str,
) -> KeyServerPolicyConfig {
    KeyServerPolicyConfig {
        match_criteria: PolicyMatchConfig {
            domain: domain.map(str::to_string),
            issuer: issuer.map(str::to_string),
            email: email.map(str::to_string),
            group: group.map(str::to_string),
        },
        scopes: PolicyScopesConfig {
            backends: vec![backend.to_string()],
            ..Default::default()
        },
    }
}

/// The backend the first matching rule grants, or `None` when refused, with
/// `providers` OIDC providers configured.
fn granted_with(
    providers: usize,
    rules: Vec<KeyServerPolicyConfig>,
    identity: &VerifiedIdentity,
) -> Option<String> {
    PolicyEngine::for_providers(rules, providers)
        .resolve_scopes(identity, &RequestedScopes::default())
        .map(|s| s.backends.join(","))
}

fn granted(rules: Vec<KeyServerPolicyConfig>, identity: &VerifiedIdentity) -> Option<String> {
    granted_with(1, rules, identity)
}

/// Whether an exact-email rule for `email` selects this identity.
fn email_rule_selects(identity: &VerifiedIdentity, email: &str) -> bool {
    let rules = vec![policy(
        Some(&identity.issuer),
        Some(email),
        None,
        None,
        "hit",
    )];
    granted(rules, identity).is_some()
}

/// Whether a domain rule for `domain` selects this identity.
fn domain_rule_selects(identity: &VerifiedIdentity, domain: &str) -> bool {
    let rules = vec![policy(
        Some(&identity.issuer),
        None,
        Some(domain),
        None,
        "hit",
    )];
    granted(rules, identity).is_some()
}

fn role_rule(
    issuer: &str,
    email: Option<&str>,
    group: Option<&str>,
    role: ControlPlaneRole,
) -> ControlPlaneRoleRule {
    ControlPlaneRoleRule {
        issuer: issuer.to_string(),
        group: group.map(str::to_string),
        email: email.map(str::to_string),
        domain: None,
        role,
    }
}

// ---- Ruling 1: email trust is opt-in per provider; Google is built in ----

/// A provider's email decides nothing unless its config opts in.
#[test]
fn email_trust_is_opt_in_per_provider() {
    let bob = json!({"email": "bob@corp.example", "email_verified": true});
    let plain = id_from(&provider(PLAIN, false, &[]), &bob);
    assert!(
        !email_rule_selects(&plain, "bob@corp.example"),
        "not opted in"
    );
    assert!(!domain_rule_selects(&plain, "corp.example"), "not opted in");
    // Falsifier: the same claims from an opted-in provider.
    let opted = id(IDP, &bob);
    assert!(email_rule_selects(&opted, "bob@corp.example"));
    assert!(domain_rule_selects(&opted, "corp.example"));
}

/// Bob's mapping: his email rule sits ahead of a group rule that grants
/// admin to engineers.
fn bob_roles(issuer: &str) -> ControlPlaneRoleMappingConfig {
    ControlPlaneRoleMappingConfig {
        rules: vec![
            role_rule(
                issuer,
                Some("bob@corp.example"),
                None,
                ControlPlaneRole::Auditor,
            ),
            role_rule(issuer, None, Some("engineers"), ControlPlaneRole::Admin),
        ],
    }
}

/// Bob's policy: his email rule grants `readonly`, ahead of a group rule that
/// grants `everything`.
fn bob_policy(issuer: &str) -> Vec<KeyServerPolicyConfig> {
    vec![
        policy(
            Some(issuer),
            Some("bob@corp.example"),
            None,
            None,
            "readonly",
        ),
        policy(Some(issuer), None, None, Some("engineers"), "everything"),
    ]
}

/// Bob's ways past his narrow rule: an unverified address, no address, and
/// an address from a provider that does not opt in.
fn bob_variants() -> Vec<(&'static str, VerifiedIdentity)> {
    let groups = json!(["engineers"]);
    vec![
        (
            "unverified",
            id(IDP, &json!({"email": "bob@corp.example", "groups": groups})),
        ),
        ("omitted", id(IDP, &json!({"groups": groups}))),
        (
            "not opted in",
            id_from(
                &provider(PLAIN, false, &[]),
                &json!({"email": "robert@corp.example", "email_verified": true, "groups": groups}),
            ),
        ),
    ]
}

/// A rule that cannot be judged for lack of a trusted email stops evaluation:
/// skipping it would hand Bob the broader rule behind it.
#[test]
fn bob_email_rule_ahead_of_group_rule_never_yields_the_broader_policy() {
    for (how, bob) in bob_variants() {
        let issuer = bob.issuer.clone();
        assert_eq!(granted(bob_policy(&issuer), &bob), None, "{how}");
    }
    // Falsifier: a trusted address that is not Bob's reaches the group rule.
    let carol = id(
        IDP,
        &json!({"email": "carol@corp.example", "email_verified": true, "groups": ["engineers"]}),
    );
    assert_eq!(
        granted(bob_policy(IDP), &carol).as_deref(),
        Some("everything")
    );
}

#[test]
fn bob_email_rule_ahead_of_group_rule_never_yields_admin() {
    for (how, bob) in bob_variants() {
        let role = bob_roles(&bob.issuer).resolve_role(&bob);
        assert_eq!(
            role, None,
            "{how}: stops, so the caller falls back to Auditor"
        );
    }
    let carol = id(
        IDP,
        &json!({"email": "carol@corp.example", "email_verified": true, "groups": ["engineers"]}),
    );
    assert_eq!(
        bob_roles(IDP).resolve_role(&carol),
        Some(ControlPlaneRole::Admin)
    );
}

/// A rule combining a group and an email stops once its group matches; a
/// rule whose group misses is passed over as before.
#[test]
fn combined_rule_stops_only_when_its_other_criteria_match() {
    let bob = id(
        IDP,
        &json!({"email": "bob@corp.example", "groups": ["engineers"]}),
    );
    let combined = vec![
        policy(
            Some(IDP),
            Some("bob@corp.example"),
            None,
            Some("engineers"),
            "bob",
        ),
        policy(Some(IDP), None, None, Some("engineers"), "everything"),
    ];
    assert_eq!(granted(combined, &bob), None, "group matches: stop");
    let group_miss = vec![
        policy(
            Some(IDP),
            Some("bob@corp.example"),
            None,
            Some("admins"),
            "bob",
        ),
        policy(Some(IDP), None, None, Some("engineers"), "everything"),
    ];
    assert_eq!(
        granted(group_miss, &bob).as_deref(),
        Some("everything"),
        "group misses: continue"
    );
}

/// The same pair for role mapping: a combined group-and-email rule stops
/// once its group matches, and is passed over when its group misses.
#[test]
fn combined_role_rule_stops_only_when_its_other_criteria_match() {
    let bob = id(
        IDP,
        &json!({"email": "bob@corp.example", "groups": ["engineers"]}),
    );
    let roles = |group: &str| ControlPlaneRoleMappingConfig {
        rules: vec![
            ControlPlaneRoleRule {
                issuer: IDP.to_string(),
                group: Some(group.to_string()),
                email: Some("bob@corp.example".to_string()),
                domain: None,
                role: ControlPlaneRole::Auditor,
            },
            role_rule(IDP, None, Some("engineers"), ControlPlaneRole::Admin),
        ],
    };
    assert_eq!(
        roles("engineers").resolve_role(&bob),
        None,
        "group matches: stop"
    );
    assert_eq!(
        roles("admins").resolve_role(&bob),
        Some(ControlPlaneRole::Admin),
        "group misses: continue"
    );
}

/// Membership (`allowed_domains`) applies the same rule.
#[test]
fn allowed_domains_refuses_an_untrusted_address() {
    let alice = json!({"email": "alice@company.example", "email_verified": true});
    let google = provider(GOOGLE, true, &["company.example"]);
    assert!(
        identity_from_claims_json(&google, claims(GOOGLE, &alice)).is_err(),
        "Google without hd"
    );
    let plain = provider(PLAIN, false, &["company.example"]);
    assert!(
        identity_from_claims_json(&plain, claims(PLAIN, &alice)).is_err(),
        "not opted in"
    );
    let idp = provider(IDP, true, &["company.example"]);
    let unverified = json!({"email": "alice@company.example"});
    assert!(
        identity_from_claims_json(&idp, claims(IDP, &unverified)).is_err(),
        "unverified"
    );
    // Falsifier: a verified address from an opted-in provider is a member.
    assert!(identity_from_claims_json(&idp, claims(IDP, &alice)).is_ok());
}

/// Startup names every email rule that can never match, and the one line
/// that opts its provider in.
#[test]
fn email_trust_warnings_name_the_rule_and_the_opt_in() {
    let mut config = Config::default();
    config.key_server.enabled = true;
    config.key_server.oidc = vec![
        provider(PLAIN, false, &["corp.example"]),
        provider(IDP, true, &[]),
    ];
    config.key_server.policies = vec![
        policy(Some(PLAIN), Some("bob@corp.example"), None, None, "a"),
        policy(Some(IDP), Some("bob@corp.example"), None, None, "b"),
        policy(None, None, Some("corp.example"), None, "c"),
        policy(Some(IDP), Some("bob @corp.example"), None, None, "d"),
    ];
    config.control_plane.role_mapping = ControlPlaneRoleMappingConfig {
        rules: vec![role_rule(
            PLAIN,
            Some("bob@corp.example"),
            None,
            ControlPlaneRole::Admin,
        )],
    };
    let warnings = config.email_trust_warnings();
    let has = |a: &str, b: &str| warnings.iter().any(|w| w.contains(a) && w.contains(b));
    assert!(
        has("key_server.policies[0]", "email_trusted: true"),
        "{warnings:#?}"
    );
    assert!(has("key_server.policies[2]", "issuer"), "{warnings:#?}");
    assert!(
        has("control_plane.role_mapping rule 0", "email_trusted: true"),
        "{warnings:#?}"
    );
    assert!(
        has("key_server.oidc[0]", "email_trusted: true"),
        "{warnings:#?}"
    );
    assert!(
        !warnings.iter().any(|w| w.contains("policies[1]")),
        "{warnings:#?}"
    );
    assert!(
        has("key_server.policies[3]", "never matches"),
        "{warnings:#?}"
    );
}

/// An email rule on one provider's full assertion issuer, under an entry
/// not opted in, is told to opt in the `mcp-gateway` entry, never the full
/// issuer, which no entry may carry.
#[test]
fn an_assertion_rule_warning_names_the_gateway_entry() {
    let mut config = Config::default();
    config.key_server.enabled = true;
    config.key_server.oidc = vec![provider(GATEWAY, false, &[])];
    let full = super::oidc::gateway_issuer(IDP);
    config.key_server.policies = vec![policy(
        Some(&full),
        Some("bob@corp.example"),
        None,
        None,
        "a",
    )];
    let warnings = config.email_trust_warnings();
    let opt_in: Vec<_> = warnings
        .iter()
        .filter(|w| w.contains("email_trusted: true"))
        .collect();
    assert!(!opt_in.is_empty(), "{warnings:#?}");
    for w in opt_in {
        assert!(w.contains("entry for 'mcp-gateway'"), "{w}");
    }
}

/// Two entries with one issuer still load (4.0 refuses them), and startup
/// warns once, naming both indexes and the fix: the verifier uses only the
/// first, so the second's settings are ignored.
#[test]
fn duplicate_issuers_load_with_a_warning() {
    let mut config = Config::default();
    config.key_server.enabled = true;
    config.key_server.oidc = vec![provider(IDP, true, &[]), provider(IDP, true, &[])];
    config.key_server.validate().expect("duplicates still load");
    let warnings = config.email_trust_warnings();
    let duplicate: Vec<_> = warnings
        .iter()
        .filter(|w| w.contains("key_server.oidc[0] and key_server.oidc[1]"))
        .collect();
    assert_eq!(duplicate.len(), 1, "{warnings:#?}");
    assert!(duplicate[0].contains("merge them"), "{warnings:#?}");
    // Falsifier: distinct issuers draw no such warning.
    config.key_server.oidc = vec![provider(IDP, true, &[]), provider(PLAIN, true, &[])];
    assert!(
        !config
            .email_trust_warnings()
            .iter()
            .any(|w| w.contains("same issuer")),
        "distinct issuers"
    );
}

// ---- Ruling 2: issuer-less email rules with several providers ----

/// With several providers, an email rule naming no issuer cannot say whose
/// email it trusts, so it stops evaluation once its other criteria match.
#[test]
fn issuer_less_email_rule_stops_when_several_providers() {
    let carol = id(
        IDP,
        &json!({"email": "carol@corp.example", "email_verified": true, "groups": ["engineers"]}),
    );
    let rules = || {
        vec![
            policy(None, None, Some("corp.example"), None, "domain"),
            policy(Some(IDP), None, None, Some("engineers"), "everything"),
        ]
    };
    assert_eq!(
        granted_with(2, rules(), &carol),
        None,
        "two providers: stop"
    );
    // Falsifier: with one provider the rule still decides.
    assert_eq!(granted_with(1, rules(), &carol).as_deref(), Some("domain"));
}

// ---- Ruling 3: trust is bound to the value the verifier checked ----

/// A record read back from storage or the wire holds an untrusted address,
/// whatever trust-looking fields it carries.
#[test]
fn deserialized_identity_claiming_trust_reads_as_untrusted() {
    let record = json!({
        "subject": "user-1",
        "email": "bob@corp.example",
        "groups": [],
        "issuer": IDP,
        "email_verified": true,
        "trusted_email": "bob@corp.example",
        "hd": "corp.example",
    });
    let bob: VerifiedIdentity = serde_json::from_value(record).expect("record");
    assert!(!email_rule_selects(&bob, "bob@corp.example"));
    assert!(!domain_rule_selects(&bob, "corp.example"));
}

/// Editing the public `email` after verification moves no trust.
#[test]
fn editing_the_public_email_moves_no_trust() {
    let mut bob = verified("bob@corp.example");
    bob.email = "admin@corp.example".to_string();
    assert!(!email_rule_selects(&bob, "admin@corp.example"));
    // Falsifier: the verified address still decides.
    assert!(email_rule_selects(&bob, "bob@corp.example"));
}

/// Serializing an identity writes no trust evidence.
#[test]
fn serialized_identity_carries_no_trust() {
    let bob = serde_json::to_value(verified("bob@corp.example")).expect("json");
    let keys: Vec<&String> = bob.as_object().expect("object").keys().collect();
    assert!(!keys.iter().any(|k| k.contains("trust")), "{keys:?}");
}

// ---- Ruling 4: trust only after a passed audience check ----

/// An empty audience list proves nothing about who the token was for, so it
/// yields no trusted email; a foreign audience is refused outright.
#[test]
fn email_is_trusted_only_after_the_audience_check() {
    let mut open = provider(IDP, true, &[]);
    open.audiences.clear();
    let bob = id_from(
        &open,
        &json!({"email": "bob@corp.example", "email_verified": true}),
    );
    assert!(
        !email_rule_selects(&bob, "bob@corp.example"),
        "no audiences"
    );
    let mut foreign = claims(
        IDP,
        &json!({"email": "bob@corp.example", "email_verified": true}),
    );
    foreign["aud"] = json!("someone-else");
    assert!(
        identity_from_claims_json(&provider(IDP, true, &[]), foreign).is_err(),
        "foreign aud"
    );
    // A blank configured entry beside a real one matches no token.
    let mut mixed = provider(IDP, true, &[]);
    mixed.audiences.push(String::new());
    let mut blank = claims(
        IDP,
        &json!({"email": "bob@corp.example", "email_verified": true}),
    );
    blank["aud"] = json!("");
    assert!(
        identity_from_claims_json(&mixed, blank).is_err(),
        "blank aud against a blank entry"
    );
}

// ---- Ruling 5: one parser for addresses, hd and config criteria ----

/// Google vouches for an address only on the Workspace domain `hd` names,
/// or on its own consumer domains. Built in: no opt-in needed or honoured.
#[test]
fn google_email_needs_hd_naming_its_domain() {
    let alice = "alice@company.example";
    let google = |extra: &Value| id_from(&provider(GOOGLE, false, &[]), extra);
    let consumer = google(&json!({"email": alice, "email_verified": true}));
    assert!(!email_rule_selects(&consumer, alice), "no hd");
    assert!(!domain_rule_selects(&consumer, "company.example"), "no hd");
    let opted = id(GOOGLE, &json!({"email": alice, "email_verified": true}));
    assert!(
        !email_rule_selects(&opted, alice),
        "opt-in does not waive hd"
    );
    let elsewhere = google(&json!({"email": alice, "email_verified": true, "hd": "other.example"}));
    assert!(
        !email_rule_selects(&elsewhere, alice),
        "hd names another domain"
    );
    // Falsifiers: Workspace accounts, hd normalised, and Google's own domains.
    let workspace =
        google(&json!({"email": alice, "email_verified": true, "hd": "Company.Example."}));
    assert!(email_rule_selects(&workspace, alice));
    assert!(domain_rule_selects(&workspace, "company.example"));
    for gmail in ["carol@gmail.com", "carol@googlemail.com"] {
        let carol = google(&json!({"email": gmail, "email_verified": true}));
        assert!(email_rule_selects(&carol, gmail), "{gmail}");
    }
}

/// `email_verified` is trust only as JSON `true` or the string `"true"`.
#[test]
fn email_verified_accepts_only_true() {
    let bob = "bob@corp.example";
    for odd in [
        json!("True"),
        json!("yes"),
        json!(1),
        json!(false),
        json!("false"),
        Value::Null,
    ] {
        let identity = id(IDP, &json!({"email": bob, "email_verified": odd}));
        assert!(!email_rule_selects(&identity, bob), "{odd}");
    }
    for ok in [json!(true), json!("true")] {
        let identity = id(IDP, &json!({"email": bob, "email_verified": ok}));
        assert!(email_rule_selects(&identity, bob), "{ok}");
    }
}

/// Malformed addresses are never trusted.
#[test]
fn malformed_addresses_are_never_trusted() {
    for bad in [
        "mallory@evil.example@corp.example",
        "@corp.example",
        "alice@c\u{043e}rp.example",
        "alice @corp.example",
        "alice@corp.example\u{7}",
        "alice@corp..example",
        "alice@-corp.example",
        "alice@.",
        "   ",
    ] {
        let identity = verified(bad);
        assert!(!email_rule_selects(&identity, bad), "{bad:?}");
        assert!(!domain_rule_selects(&identity, "corp.example"), "{bad:?}");
    }
}

/// The domain compares lowercase with a trailing dot dropped, in addresses
/// and in rules alike; the local part compares exactly.
#[test]
fn domain_case_folds_and_local_part_does_not() {
    let alice = verified("Alice@Corp.EXAMPLE.");
    assert!(domain_rule_selects(&alice, "corp.example"));
    assert!(
        domain_rule_selects(&alice, "Corp.Example."),
        "rule domain normalised"
    );
    assert!(email_rule_selects(&alice, "Alice@corp.example"));
    assert!(
        !email_rule_selects(&alice, "alice@corp.example"),
        "local part exact"
    );
}

// ---- Ruling 6: the gateway's signed assertion ----

/// The assertion claims the gateway signs for `identity`.
async fn assertion_claims(identity: &VerifiedIdentity) -> Value {
    use crate::identity_propagation::{
        BackendDescriptor, IdentityPropagation, SignedAssertionStrategy,
    };
    use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
    let key =
        std::sync::Arc::new(crate::gateway::oauth::GatewayKeyPair::generate().expect("keygen"));
    let backend = BackendDescriptor {
        id: "memory".to_string(),
        audience: "https://memory.internal".to_string(),
        ..Default::default()
    };
    let cred = SignedAssertionStrategy::new(key, 300)
        .propagate(identity, &backend)
        .await
        .expect("propagate");
    let token = cred.headers[0].1.strip_prefix("Bearer ").expect("bearer");
    let payload = token.split('.').nth(1).expect("payload");
    serde_json::from_slice(&URL_SAFE_NO_PAD.decode(payload).expect("b64")).expect("json")
}

/// The sender signs an address in only when it is trusted, and marks it.
#[tokio::test]
async fn assertion_carries_only_a_trusted_email_and_marks_it() {
    let untrusted = [
        id(IDP, &json!({"email": "bob@corp.example"})),
        id_from(
            &provider(PLAIN, false, &[]),
            &json!({"email": "bob@corp.example", "email_verified": true}),
        ),
        id(
            GOOGLE,
            &json!({"email": "bob@corp.example", "email_verified": true}),
        ),
    ];
    for identity in &untrusted {
        let c = assertion_claims(identity).await;
        assert!(
            c["email"].as_str().is_none_or(str::is_empty),
            "{}: {}",
            identity.issuer,
            c["email"]
        );
        assert_ne!(c["email_trusted"], json!(true), "{}", identity.issuer);
    }
    let c = assertion_claims(&verified("bob@corp.example")).await;
    assert_eq!(c["email"], json!("bob@corp.example"));
    assert_eq!(c["email_trusted"], json!(true));
}

/// A receiver trusts an assertion's email only with the sender's marker.
#[test]
fn receiver_trusts_an_assertion_email_only_with_the_marker() {
    let gateway = provider(GATEWAY, true, &[]);
    // Real assertions name the sender's login provider in `tenant`.
    let unmarked = id_from(
        &gateway,
        &json!({"email": "bob@corp.example", "email_verified": true, "tenant": IDP}),
    );
    assert!(
        !email_rule_selects(&unmarked, "bob@corp.example"),
        "no marker"
    );
    let marked = id_from(
        &gateway,
        &json!({"email": "bob@corp.example", "email_trusted": true, "tenant": IDP}),
    );
    assert!(email_rule_selects(&marked, "bob@corp.example"));
}
