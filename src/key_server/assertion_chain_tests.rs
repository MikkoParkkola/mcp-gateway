// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! Received gateway assertions at the edges: an older gateway in the middle
//! of a chain, issuer spellings the config check must catch, the slot
//! eviction of a revoked grant, the public-provider rule safeguard, and one
//! assertion minted and verified end to end.

use serde_json::json;

use super::email_trust::assertion_authority;
use super::email_trust_tests::provider;
use super::oidc::claims_support_tests::identity_from_claims_json;

const GOOGLE: &str = "https://accounts.google.com";

fn assertion_with_tenant(tenant: &str) -> serde_json::Value {
    json!({"iss": "mcp-gateway", "sub": "1234", "aud": "gateway",
        "exp": 4_000_000_000_u64, "iat": 1, "tenant": tenant})
}

/// An older middle gateway already merged its people and sends its merged
/// identity's bare issuer, alone or at the end of a chain: refused, with a
/// reason that names the cause.
#[test]
fn a_tenant_from_an_older_merging_gateway_is_refused() {
    let gateway = provider("mcp-gateway", false, &[]);
    let nested = assertion_authority("mcp-gateway");
    let twice = assertion_authority(&nested);
    for tenant in ["mcp-gateway", nested.as_str(), twice.as_str()] {
        let got = identity_from_claims_json(&gateway, assertion_with_tenant(tenant));
        let Err(err) = got else {
            panic!("tenant {tenant:?}: accepted");
        };
        assert_eq!(
            err.reason_code(),
            "merged_assertion_source",
            "{tenant:?}: {err}"
        );
        assert!(err.to_string().contains("upgrade"), "{err}");
    }
    // Control: a chain that starts at a real provider is accepted.
    let keyed = assertion_authority(GOOGLE);
    assert!(identity_from_claims_json(&gateway, assertion_with_tenant(&keyed)).is_ok());
}

fn key_server_with(oidc_issuer: &str, rules: &serde_json::Value) -> crate::config::KeyServerConfig {
    serde_json::from_value(json!({
        "enabled": true,
        "oidc": [
            {"issuer": "mcp-gateway", "audiences": ["gateway"], "auto_discover": false,
             "jwks_uri": "https://gw.example/.well-known/jwks.json"},
            {"issuer": oidc_issuer, "audiences": ["gateway"], "auto_discover": false,
             "jwks_uri": "https://idp.example/.well-known/jwks.json"},
        ],
        "policies": rules,
    }))
    .expect("key server config")
}

/// The shape is judged on the exact issuer the verifier keys on, not only
/// on a trimmed copy: `mcp-gateway:3:ab ` (tenant `ab `) is the shape,
/// though its trimmed form is not.
#[test]
fn the_shape_check_reads_the_exact_issuer() {
    let err = key_server_with("mcp-gateway:3:ab ", &json!([]))
        .validate()
        .expect_err("refused")
        .to_string();
    assert!(err.contains("received-assertion"), "{err}");
}

/// An issuer-only rule naming a public provider through the full assertion
/// issuer is refused like one naming the provider directly; an issuer-only
/// rule on the bare `mcp-gateway` entry still loads.
#[test]
fn public_provider_safeguard_applies_inside_the_full_issuer() {
    let rule = |issuer: &str| json!([{"match": {"issuer": issuer}, "scopes": {"backends": ["b"]}}]);
    let full = assertion_authority(GOOGLE);
    let err = key_server_with("https://idp.example", &rule(&full))
        .validate()
        .expect_err("refused")
        .to_string();
    assert!(err.contains("multi-tenant"), "{err}");
    assert!(
        key_server_with("https://idp.example", &rule("mcp-gateway"))
            .validate()
            .is_ok()
    );
}

/// An email rule on one provider's full assertion issuer, with the
/// `mcp-gateway` entry not opted in, is told to opt in that entry, never the
/// full issuer, which no entry may carry.
#[test]
fn an_email_rule_refusal_names_the_gateway_entry() {
    let full = assertion_authority(GOOGLE);
    let rule = json!([{"match": {"issuer": full, "email": "bob@corp.example"},
        "scopes": {"backends": ["b"]}}]);
    let err = key_server_with("https://idp.example", &rule)
        .validate_email_trust(&crate::control_plane::ControlPlaneRoleMappingConfig::default())
        .expect_err("refused")
        .to_string();
    assert!(err.contains("entry 'mcp-gateway'"), "{err}");
}

/// Revoking a grant evicts the cached credential of a received-assertion
/// person, as it does for a direct login.
#[test]
fn a_received_assertion_person_has_an_eviction_prefix() {
    let authority = assertion_authority(GOOGLE);
    let subject =
        crate::identity_grants::GrantSubject::new(&authority, "1234", None).expect("names someone");
    assert!(crate::identity_propagation::identity_binding_prefix(&subject).is_some());
}

/// End to end: the gateway's own strategy mints an assertion for a person
/// from one provider, the real verifier accepts it under the `mcp-gateway`
/// entry, and a role rule from a validated config grants that person.
#[tokio::test]
async fn a_minted_assertion_verifies_and_matches_a_validated_role_rule() {
    use crate::identity_propagation::{
        BackendDescriptor, IdentityPropagation, SignedAssertionStrategy,
    };
    use crate::key_server::oidc_test_harness::{AUD, Harness, config_yaml};
    let extra = format!(
        "  - issuer: \"mcp-gateway\"\n    audiences: [\"{AUD}\"]\n    auto_discover: false\n    \
         jwks_uri: \"JWKS\"\n"
    );
    let h = Harness::start(&config_yaml("[]", &extra)).await;
    // Groups travel in the assertion (`groups` claim), so a group rule is one
    // a received assertion can meet.
    let person = |issuer: &str| {
        super::oidc::VerifiedIdentity::for_test("1234", "", None, vec!["ops".to_owned()], issuer)
            .untrusted()
    };
    let backend = BackendDescriptor {
        id: "b".to_owned(),
        audience: AUD.to_owned(),
        ..Default::default()
    };
    let strategy = SignedAssertionStrategy::new(std::sync::Arc::clone(&h.key), 60);
    let mut seen = Vec::new();
    for source in [
        super::oidc_test_harness::ISS_A,
        super::oidc_test_harness::ISS_B,
    ] {
        let cred = strategy
            .propagate(&person(source), &backend)
            .await
            .expect("minted");
        let bearer = cred.headers[0].1.strip_prefix("Bearer ").expect("bearer");
        let got = h.verify(bearer).await.expect("verified");
        assert_eq!(got.issuer(), assertion_authority(source));
        assert_eq!(got.groups(), ["ops".to_owned()], "the group travelled");
        seen.push(got);
    }
    assert_ne!(seen[0].stable_actor_id(), seen[1].stable_actor_id());
    let roles: crate::control_plane::ControlPlaneRoleMappingConfig = serde_json::from_value(
        json!({"rules": [{"issuer": "mcp-gateway", "group": "ops", "role": "viewer"}]}),
    )
    .expect("roles");
    roles.validate().expect("role mapping validates");
    assert!(roles.resolve_role(&seen[0]).is_some());
    assert!(roles.resolve_role(&seen[1]).is_some());
    // The same group from a direct login is another issuer's group.
    let direct = person(super::oidc_test_harness::ISS_A);
    assert!(roles.resolve_role(&direct).is_none());
}
