// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! A gateway's signed identity assertion names the login provider that
//! authenticated the user in `tenant`. A receiving gateway must keep two
//! people with the same `sub` at two providers apart: everything it keys on
//! (actor id, token slots, linked accounts, grants, events) reads the
//! identity's issuer and subject, so those must differ. Identities come
//! from plain claims through the verifier's claims step.

use serde_json::{Value, json};

use super::email_trust_tests::{granted, provider};
use super::oidc::VerifiedIdentity;
use super::oidc::claims_support_tests::identity_from_claims_json;
use crate::config::{KeyServerPolicyConfig, PolicyMatchConfig, PolicyScopesConfig};
use crate::control_plane::{ControlPlaneRole, ControlPlaneRoleMappingConfig, ControlPlaneRoleRule};

const GATEWAY: &str = "mcp-gateway";
const GOOGLE: &str = "https://accounts.google.com";
const OKTA: &str = "https://corp.okta.example";

/// Assertion claims as `SignedAssertionStrategy::mint` writes them, with
/// `tenant` set to `tenant` (or left out when `None`).
fn assertion(sub: &str, tenant: Option<Value>) -> Value {
    let mut c = json!({"iss": GATEWAY, "sub": sub, "aud": "gateway",
        "exp": 4_000_000_000_u64, "iat": 1, "email": "", "groups": []});
    if let Some(t) = tenant {
        c["tenant"] = t;
    }
    c
}

/// The identity the receiving gateway's verifier yields for an assertion.
fn received(sub: &str, tenant: &str) -> VerifiedIdentity {
    identity_from_claims_json(
        &provider(GATEWAY, false, &[]),
        assertion(sub, Some(json!(tenant))),
    )
    .expect("a valid assertion is accepted")
}

fn pair(id: &VerifiedIdentity) -> (String, String) {
    (id.issuer().to_owned(), id.subject().to_owned())
}

/// The bug: equal `sub` at two providers became one person downstream.
#[test]
fn equal_sub_at_two_tenants_stays_two_people() {
    let at_google = received("1234", GOOGLE);
    let at_okta = received("1234", OKTA);
    assert_ne!(at_google.stable_actor_id(), at_okta.stable_actor_id());
    assert_ne!(pair(&at_google), pair(&at_okta), "stores key on the pair");
}

/// The same person through the same provider stays one person.
#[test]
fn equal_sub_and_tenant_stay_one_person() {
    let a = received("1234", GOOGLE);
    let b = received("1234", GOOGLE);
    assert_eq!(a.stable_actor_id(), b.stable_actor_id());
    assert_eq!(pair(&a), pair(&b));
}

/// A sender cannot name a local identity: an assertion whose tenant is a
/// provider this gateway trusts directly, or a reserved grant authority, is
/// not that provider's (or authority's) user.
#[test]
fn tenant_never_becomes_a_local_identity() {
    let direct = identity_from_claims_json(
        &provider(GOOGLE, false, &[]),
        json!({"iss": GOOGLE, "sub": "1234", "aud": "gateway",
            "exp": 4_000_000_000_u64, "iat": 1}),
    )
    .expect("direct login");
    assert_ne!(pair(&received("1234", GOOGLE)), pair(&direct));
    for reserved in ["api_key", "mtls", "agent_oauth"] {
        assert_ne!(received("1234", reserved).issuer(), reserved);
    }
}

/// Without a usable tenant nothing separates two people: refused, never
/// folded into one shared id.
#[test]
fn assertion_without_a_tenant_is_refused() {
    let gateway = provider(GATEWAY, false, &[]);
    for tenant in [None, Some(json!("")), Some(json!("  ")), Some(json!(7))] {
        let shown = format!("{tenant:?}");
        assert!(
            identity_from_claims_json(&gateway, assertion("1234", tenant)).is_err(),
            "tenant {shown}: accepted"
        );
    }
}

/// `tenant` means something only in the gateway's own assertion. An
/// ordinary provider's `tenant` claim, of any type, changes nothing and
/// refuses nothing.
#[test]
fn ordinary_provider_tenant_claim_is_ignored() {
    let okta = provider(OKTA, false, &[]);
    let token = |tenant: Value| {
        json!({"iss": OKTA, "sub": "1234", "aud": "gateway",
            "exp": 4_000_000_000_u64, "iat": 1, "tenant": tenant})
    };
    let a = identity_from_claims_json(&okta, token(json!("a"))).expect("string tenant");
    let b = identity_from_claims_json(&okta, token(json!({"id": 1}))).expect("object tenant");
    assert_eq!(pair(&a), pair(&b));
    assert_eq!(pair(&a), (OKTA.to_owned(), "1234".to_owned()));
}

/// Rules written for the `mcp-gateway` issuer match every assertion as
/// before, and no direct login.
#[test]
fn gateway_issuer_rules_match_as_before() {
    let rule = KeyServerPolicyConfig {
        match_criteria: PolicyMatchConfig {
            issuer: GATEWAY.to_owned(),
            domain: None,
            email: None,
            group: None,
        },
        scopes: PolicyScopesConfig {
            backends: vec!["hit".to_owned()],
            ..Default::default()
        },
    };
    let roles = ControlPlaneRoleMappingConfig {
        rules: vec![ControlPlaneRoleRule {
            issuer: GATEWAY.to_owned(),
            group: None,
            email: None,
            domain: None,
            role: ControlPlaneRole::Admin,
        }],
    };
    for id in [received("1234", GOOGLE), received("1234", OKTA)] {
        assert_eq!(granted(vec![rule.clone()], &id).as_deref(), Some("hit"));
        assert!(roles.grants_admin(&id));
    }
    let direct = VerifiedIdentity::for_test("1234", "", None, vec![], GOOGLE);
    assert_eq!(granted(vec![rule], &direct), None);
    assert!(!roles.grants_admin(&direct));
}

/// A middle gateway re-asserts the identity it received; the third gateway
/// must still tell the two original providers apart.
#[test]
fn three_gateway_chain_keeps_providers_apart() {
    // What the middle gateway's `mint` writes: `sub` = subject(), `tenant`
    // = issuer() of the identity it received.
    let hop = |id: VerifiedIdentity| received(id.subject(), id.issuer());
    let via_google = hop(received("1234", GOOGLE));
    let via_okta = hop(received("1234", OKTA));
    assert_ne!(pair(&via_google), pair(&via_okta));
}

/// The worst case: two people sharing one linked personal account (the
/// vault's cached credential is keyed on this account key).
#[test]
fn equal_sub_at_two_tenants_never_share_a_linked_account() {
    use crate::personal_accounts::identity::{AccountKeyDescriptor, Principal, account_key};
    let descriptor = AccountKeyDescriptor {
        descriptor_id: "mail".to_owned(),
        provider: "google".to_owned(),
        resource: "https://mail.example/".to_owned(),
        issuer: "https://oauth.mail.example".to_owned(),
    };
    let (a, b) = (received("1234", GOOGLE), received("1234", OKTA));
    let key = |id: &VerifiedIdentity| {
        account_key(Some(Principal::Verified(id)), &descriptor)
            .expect("key")
            .digest()
            .expect("digest")
    };
    assert_ne!(key(&a), key(&b));
}

/// A rule may name one source provider through the full authority.
#[test]
fn a_rule_naming_the_full_authority_matches_one_provider() {
    let google = received("1234", GOOGLE);
    let rule = |issuer: &str| KeyServerPolicyConfig {
        match_criteria: PolicyMatchConfig {
            issuer: issuer.to_owned(),
            domain: None,
            email: None,
            group: None,
        },
        scopes: PolicyScopesConfig {
            backends: vec!["hit".to_owned()],
            ..Default::default()
        },
    };
    let only_google = rule(google.issuer());
    assert_eq!(
        granted(vec![only_google.clone()], &google).as_deref(),
        Some("hit")
    );
    assert_eq!(granted(vec![only_google], &received("1234", OKTA)), None);
}

/// Tenants compare exactly, as direct issuers do.
#[test]
fn tenant_spelling_is_exact() {
    assert_ne!(
        pair(&received("1234", "https://a")),
        pair(&received("1234", "https://a/"))
    );
    assert_ne!(
        pair(&received("1234", "https://A")),
        pair(&received("1234", "https://a"))
    );
}

/// The refusal names the missing claim, never a tenant or subject.
#[test]
fn refusal_names_neither_tenant_nor_subject() {
    let gateway = provider(GATEWAY, false, &[]);
    for tenant in [None, Some(json!("  ")), Some(json!(7))] {
        let err = identity_from_claims_json(&gateway, assertion("secret-sub-77", tenant))
            .expect_err("refused")
            .to_string();
        assert!(err.contains("tenant"), "names the claim: {err}");
        assert!(
            !err.contains("secret-sub-77") && !err.contains('7'),
            "{err}"
        );
    }
}

/// The parser accepts exactly what the constructor writes.
#[test]
fn assertion_authority_parser_is_strict() {
    use super::email_trust::{assertion_authority, assertion_tenant, provider_issuer};
    assert_eq!(assertion_tenant(&assertion_authority(GOOGLE)), Some(GOOGLE));
    let nested = assertion_authority(&assertion_authority(GOOGLE));
    assert_eq!(
        assertion_tenant(&nested),
        Some(assertion_authority(GOOGLE).as_str())
    );
    for bad in [
        "mcp-gateway",
        "mcp-gateway:",
        "mcp-gateway:0:",
        "mcp-gateway:2:  ",
        "mcp-gateway:3:ab",
        "mcp-gateway:03:abc",
        "mcp-gateway:+3:abc",
        "mcp-gatewayx:3:abc",
        "https://accounts.google.com",
    ] {
        assert_eq!(assertion_tenant(bad), None, "{bad}");
        assert_eq!(provider_issuer(bad), bad, "{bad}");
    }
}

/// No configured provider or header authority may take the shape.
#[test]
fn config_refuses_the_received_assertion_shape() {
    use super::email_trust::assertion_authority;
    let mut p = provider(&assertion_authority(GOOGLE), false, &[]);
    p.jwks_uri = Some("https://idp.example/.well-known/jwks.json".into());
    let config = crate::config::KeyServerConfig {
        enabled: true,
        oidc: vec![p],
        ..Default::default()
    };
    let err = config.validate().expect_err("refused").to_string();
    assert!(err.contains("received-assertion"), "{err}");
}
