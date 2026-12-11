// SPDX-License-Identifier: MIT
//! One email-trust rule for every email-based authorization decision:
//! `allowed_domains` membership, key-server policy and control-plane role
//! mapping. Identities are built from plain claims through the verifier's
//! claims step, so each row exercises the same path a signed token takes.

use serde_json::{Value, json};

use super::oidc::{VerifiedIdentity, identity_from_claims_json};
use super::policy::{PolicyEngine, RequestedScopes};
use crate::config::{
    KeyServerPolicyConfig, KeyServerProviderConfig, PolicyMatchConfig, PolicyScopesConfig,
};
use crate::control_plane::{ControlPlaneRole, ControlPlaneRoleMappingConfig, ControlPlaneRoleRule};

const IDP: &str = "https://idp.corp.example";
const GOOGLE: &str = "https://accounts.google.com";
const ENTRA: &str = "https://login.microsoftonline.com/0b1c2d3e-0000-4000-8000-000000000001/v2.0";

fn provider(issuer: &str, allowed_domains: &[&str]) -> KeyServerProviderConfig {
    KeyServerProviderConfig {
        issuer: issuer.to_string(),
        jwks_uri: None,
        discovery_url: None,
        auto_discover: true,
        audiences: vec!["gateway".to_string()],
        allowed_domains: allowed_domains.iter().map(|d| (*d).to_string()).collect(),
    }
}

/// Claims for `issuer` plus `extra` (email, email_verified, hd, groups).
fn claims(issuer: &str, extra: &Value) -> Value {
    let mut c = json!({"iss": issuer, "sub": "user-1", "aud": "gateway", "exp": 4_000_000_000_u64, "iat": 1});
    for (k, v) in extra.as_object().expect("object") {
        c[k] = v.clone();
    }
    c
}

/// The identity the verifier yields for these claims.
fn id(issuer: &str, extra: &Value) -> VerifiedIdentity {
    identity_from_claims_json(&provider(issuer, &[]), claims(issuer, extra)).expect("identity")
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

/// The backend the first matching rule grants, or `None` when refused.
fn granted(rules: Vec<KeyServerPolicyConfig>, identity: &VerifiedIdentity) -> Option<String> {
    PolicyEngine::new(rules)
        .resolve_scopes(identity, &RequestedScopes::default())
        .map(|s| s.backends.join(","))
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

/// Bob's mapping: his email rule (viewer-like) sits ahead of a group rule
/// that grants admin to engineers.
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

/// Bob's three ways past his narrow rule: an unverified address, no address,
/// and (on Entra, where `email` is user-editable) an edited one.
fn bob_variants() -> Vec<(&'static str, VerifiedIdentity)> {
    let groups = json!(["engineers"]);
    vec![
        (
            "unverified",
            id(IDP, &json!({"email": "bob@corp.example", "groups": groups})),
        ),
        ("omitted", id(IDP, &json!({"groups": groups}))),
        (
            "altered on Entra",
            id(
                ENTRA,
                &json!({"email": "robert@corp.example", "email_verified": true, "groups": groups}),
            ),
        ),
    ]
}

/// A rule that cannot be judged for lack of trusted email evidence stops
/// evaluation: skipping it would hand Bob the broader rule behind it.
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
        assert_ne!(role, Some(ControlPlaneRole::Admin), "{how}");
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

/// Trust evidence comes only from the verifier. A record read back from
/// storage or the wire, whatever trust-looking fields it carries, holds an
/// untrusted address.
#[test]
fn deserialized_identity_claiming_trust_reads_as_untrusted() {
    let record = json!({
        "subject": "user-1",
        "email": "bob@corp.example",
        "groups": [],
        "issuer": IDP,
        "email_verified": true,
        "hosted_domain": "corp.example",
        "hd": "corp.example",
    });
    let bob: VerifiedIdentity = serde_json::from_value(record).expect("record");
    let rules = vec![policy(
        Some(IDP),
        Some("bob@corp.example"),
        None,
        None,
        "bob",
    )];
    assert_eq!(granted(rules, &bob), None);
    let rules = vec![policy(Some(IDP), None, Some("corp.example"), None, "corp")];
    assert_eq!(granted(rules, &bob), None);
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

/// Google vouches for an address only on the Workspace domain `hd` names,
/// or on its own consumer domains. A verified third-party address on a
/// consumer account proves nothing about that domain's owner.
#[test]
fn google_email_needs_hd_naming_its_domain() {
    let alice = "alice@company.example";
    let consumer = id(GOOGLE, &json!({"email": alice, "email_verified": true}));
    assert!(!email_rule_selects(&consumer, alice), "no hd");
    assert!(!domain_rule_selects(&consumer, "company.example"), "no hd");
    let elsewhere = id(
        GOOGLE,
        &json!({"email": alice, "email_verified": true, "hd": "other.example"}),
    );
    assert!(
        !email_rule_selects(&elsewhere, alice),
        "hd names another domain"
    );
    assert!(
        !domain_rule_selects(&elsewhere, "company.example"),
        "hd names another domain"
    );
    // Falsifiers: Workspace accounts and Google's own consumer domains.
    let workspace = id(
        GOOGLE,
        &json!({"email": alice, "email_verified": true, "hd": "company.example"}),
    );
    assert!(email_rule_selects(&workspace, alice));
    assert!(domain_rule_selects(&workspace, "company.example"));
    for gmail in ["carol@gmail.com", "carol@googlemail.com"] {
        let carol = id(GOOGLE, &json!({"email": gmail, "email_verified": true}));
        assert!(email_rule_selects(&carol, gmail), "{gmail}");
    }
}

/// Membership (`allowed_domains`) applies the same rule.
#[test]
fn allowed_domains_refuses_an_untrusted_address() {
    let alice = json!({"email": "alice@company.example", "email_verified": true});
    let google = provider(GOOGLE, &["company.example"]);
    assert!(
        identity_from_claims_json(&google, claims(GOOGLE, &alice)).is_err(),
        "Google without hd"
    );
    let idp = provider(IDP, &["company.example"]);
    let unverified = json!({"email": "alice@company.example"});
    assert!(
        identity_from_claims_json(&idp, claims(IDP, &unverified)).is_err(),
        "unverified"
    );
    // Falsifier: a verified address on a non-Google provider is a member.
    assert!(identity_from_claims_json(&idp, claims(IDP, &alice)).is_ok());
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

/// One parser decides an address's domain: exactly one `@`, a non-empty local
/// part, ASCII only, compared lowercase with a trailing dot dropped.
#[test]
fn one_email_parser_decides_the_domain() {
    let verified = |email: &str| id(IDP, &json!({"email": email, "email_verified": true}));
    assert!(
        !domain_rule_selects(
            &verified("mallory@evil.example@corp.example"),
            "corp.example"
        ),
        "two @"
    );
    assert!(
        !domain_rule_selects(&verified("@corp.example"), "corp.example"),
        "empty local part"
    );
    assert!(
        !domain_rule_selects(
            &verified("alice@c\u{043e}rp.example"),
            "c\u{043e}rp.example"
        ),
        "non-ASCII"
    );
    assert!(!email_rule_selects(&verified("   "), "   "), "blank");
    // Falsifiers: case and a trailing dot name the same domain.
    assert!(
        domain_rule_selects(&verified("Alice@Corp.EXAMPLE"), "corp.example"),
        "case"
    );
    assert!(
        domain_rule_selects(&verified("alice@corp.example."), "corp.example"),
        "trailing dot"
    );
}

/// The `email` the gateway signs into an identity assertion for `identity`.
async fn asserted_email(identity: &VerifiedIdentity) -> Value {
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
    let claims: Value =
        serde_json::from_slice(&URL_SAFE_NO_PAD.decode(payload).expect("b64")).expect("json");
    claims.get("email").cloned().unwrap_or(Value::Null)
}

/// Old receivers trust the assertion's `email` as-is, so the sender signs an
/// address in only when the rule trusts it.
#[tokio::test]
async fn assertion_carries_only_a_trusted_email() {
    let untrusted = [
        id(IDP, &json!({"email": "bob@corp.example"})),
        id(
            ENTRA,
            &json!({"email": "bob@corp.example", "email_verified": true}),
        ),
        id(
            GOOGLE,
            &json!({"email": "bob@corp.example", "email_verified": true}),
        ),
    ];
    for identity in &untrusted {
        let email = asserted_email(identity).await;
        assert!(
            email.as_str().is_none_or(str::is_empty),
            "{}: {email}",
            identity.issuer
        );
    }
    // Falsifier: a trusted address is still carried.
    let trusted = id(
        IDP,
        &json!({"email": "bob@corp.example", "email_verified": true}),
    );
    assert_eq!(asserted_email(&trusted).await, json!("bob@corp.example"));
}
