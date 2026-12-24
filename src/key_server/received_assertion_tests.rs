// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! Rows for a gateway assertion received under the `mcp-gateway` entry:
//! one `sub` at two source providers (the signed `tenant`) is two people
//! for every key 3.5 derives from an identity.

use serde_json::{Value, json};

use super::oidc::{VerifiedIdentity, gateway_issuer, gateway_tenant, identity_from_claims_json};
use super::policy::{PolicyEngine, RequestedScopes};
use crate::config::{
    KeyServerConfig, KeyServerPolicyConfig, KeyServerProviderConfig, PolicyMatchConfig,
    PolicyScopesConfig,
};
use crate::control_plane::{ControlPlaneRole, ControlPlaneRoleMappingConfig, ControlPlaneRoleRule};
use crate::identity_grants::GrantSubject;

const GOOGLE: &str = "https://accounts.google.com";
const OKTA: &str = "https://corp.okta.example";

pub(crate) fn entry(issuer: &str) -> KeyServerProviderConfig {
    serde_json::from_value(json!({"issuer": issuer, "audiences": ["gw"],
        "allowed_domains": [], "email_trusted": false}))
    .expect("provider")
}

fn token(iss: &str, sub: &str, tenant: Option<Value>) -> Value {
    let mut t = json!({"iss": iss, "sub": sub, "aud": "gw", "exp": 4_000_000_000_u64, "iat": 1});
    if let Some(v) = tenant {
        t["tenant"] = v;
    }
    t
}

/// What this gateway makes of an assertion for `sub` from `tenant`.
fn via(tenant: &str, sub: &str) -> VerifiedIdentity {
    identity_from_claims_json(
        &entry("mcp-gateway"),
        token("mcp-gateway", sub, Some(json!(tenant))),
    )
    .expect("accepted")
}

#[test]
fn one_sub_two_tenants_gives_two_of_every_key() {
    let (a, b) = (via(GOOGLE, "42"), via(OKTA, "42"));
    // Grants: the subject handlers.rs builds from a verified identity.
    let grant = |id: &VerifiedIdentity| GrantSubject::new(&id.issuer, &id.subject, None);
    assert_ne!(grant(&a), grant(&b));
    // The key-server client key, which also keys its rate limit.
    assert_ne!(
        super::oidc_client_identity_key(&a),
        super::oidc_client_identity_key(&b)
    );
    // The control-plane actor id and the exchange cache's subject key.
    assert_ne!(a.stable_actor_id(), b.stable_actor_id());
}

#[test]
fn one_sub_one_tenant_stays_one_person() {
    assert_eq!(
        via(GOOGLE, "42").stable_actor_id(),
        via(GOOGLE, "42").stable_actor_id()
    );
}

#[test]
fn tenant_is_compared_exactly_and_never_becomes_a_local_issuer() {
    assert_ne!(
        via("https://a", "42").issuer,
        via("https://a/", "42").issuer
    );
    assert_ne!(via(GOOGLE, "42").issuer, GOOGLE);
    assert_ne!(via("mtls", "42").issuer, "mtls");
}

#[test]
fn assertion_without_usable_tenant_is_refused_without_echo() {
    for tenant in [None, Some(json!("")), Some(json!(" ")), Some(json!(9))] {
        let got =
            identity_from_claims_json(&entry("mcp-gateway"), token("mcp-gateway", "s-9", tenant));
        let err = got.expect_err("refused").to_string();
        assert!(
            err.contains("tenant") && !err.contains("s-9") && !err.contains('9'),
            "{err}"
        );
    }
}

#[test]
fn other_providers_ignore_a_tenant_claim() {
    let id = identity_from_claims_json(&entry(OKTA), token(OKTA, "42", Some(json!({"x": 1}))))
        .expect("accepted");
    assert_eq!((id.issuer.as_str(), id.subject.as_str()), (OKTA, "42"));
}

#[test]
fn gateway_rules_cover_every_assertion_and_full_issuer_one() {
    let policy = |issuer: &str| {
        PolicyEngine::new(vec![KeyServerPolicyConfig {
            match_criteria: PolicyMatchConfig {
                issuer: Some(issuer.to_owned()),
                ..Default::default()
            },
            scopes: PolicyScopesConfig {
                backends: vec!["b".to_owned()],
                ..Default::default()
            },
        }])
    };
    let grants = |engine: &PolicyEngine, id: &VerifiedIdentity| {
        engine
            .resolve_scopes(id, &RequestedScopes::default())
            .is_some()
    };
    let (a, b) = (via(GOOGLE, "42"), via(OKTA, "42"));
    let all = policy("mcp-gateway");
    assert!(grants(&all, &a) && grants(&all, &b));
    let one = policy(&a.issuer);
    assert!(grants(&one, &a) && !grants(&one, &b));
    let admin = ControlPlaneRoleMappingConfig {
        rules: vec![ControlPlaneRoleRule {
            issuer: "mcp-gateway".to_owned(),
            group: None,
            email: None,
            domain: None,
            role: ControlPlaneRole::Admin,
        }],
    };
    let is_admin = |id: &VerifiedIdentity| admin.resolve_role(id) == Some(ControlPlaneRole::Admin);
    assert!(is_admin(&a) && is_admin(&b));
}

#[test]
fn issuer_shape_parses_strictly_and_no_entry_may_use_it() {
    assert_eq!(gateway_tenant(&gateway_issuer(GOOGLE)), Some(GOOGLE));
    for bad in [
        "mcp-gateway",
        "mcp-gateway:1:",
        "mcp-gateway:02:ab",
        "mcp-gateway:+2:ab",
        "x:2:ab",
    ] {
        assert_eq!(gateway_tenant(bad), None, "{bad}");
    }
    let config = KeyServerConfig {
        enabled: true,
        oidc: vec![entry(&gateway_issuer(GOOGLE))],
        ..Default::default()
    };
    let err = config.validate().expect_err("refused").to_string();
    assert!(err.contains("received gateway"), "{err}");
}
