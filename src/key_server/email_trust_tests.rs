// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! One email-trust rule for every email-based authorization decision:
//! `allowed_domains` membership, key-server policy and control-plane role
//! mapping. Identities come from plain claims through the verifier's claims
//! step, so each row exercises the path a signed token takes.

use serde_json::{Value, json};

use super::oidc::VerifiedIdentity;
use super::oidc::claims_support_tests::identity_from_claims_json;
use super::policy::{PolicyEngine, RequestedScopes};
use crate::config::{
    KeyServerPolicyConfig, KeyServerProviderConfig, PolicyMatchConfig, PolicyScopesConfig,
};
use crate::control_plane::{ControlPlaneRole, ControlPlaneRoleMappingConfig, ControlPlaneRoleRule};

/// A provider whose config opts in to email trust.
pub(crate) const IDP: &str = "https://idp.corp.example";
/// A provider that does not opt in.
pub(crate) const PLAIN: &str = "https://plain.idp.example";
const GOOGLE: &str = "https://accounts.google.com";
/// The issuer of the gateway's own signed identity assertion.
const GATEWAY: &str = "mcp-gateway";

/// A provider config, built from JSON as an operator would write it.
pub(crate) fn provider(
    issuer: &str,
    email_trusted: bool,
    allowed: &[&str],
) -> KeyServerProviderConfig {
    serde_json::from_value(json!({
        "issuer": issuer,
        "audiences": ["gateway"],
        "allowed_domains": allowed,
        "email_trusted": email_trusted,
    }))
    .expect("provider")
}

/// Claims for `issuer` plus `extra` (`email`, `email_verified`, `hd`, `groups`).
pub(crate) fn claims(issuer: &str, extra: &Value) -> Value {
    let mut c = json!({"iss": issuer, "sub": "user-1", "aud": "gateway", "exp": 4_000_000_000_u64, "iat": 1});
    for (k, v) in extra.as_object().expect("object") {
        c[k] = v.clone();
    }
    c
}

/// The identity the verifier yields for these claims from provider `p`.
pub(crate) fn id_from(p: &KeyServerProviderConfig, extra: &Value) -> VerifiedIdentity {
    identity_from_claims_json(p, claims(&p.issuer, extra)).expect("identity")
}

/// The identity from an opted-in provider at `issuer`.
fn id(issuer: &str, extra: &Value) -> VerifiedIdentity {
    id_from(&provider(issuer, true, &[]), extra)
}

/// A verified address from the opted-in provider.
pub(crate) fn verified(email: &str) -> VerifiedIdentity {
    id(IDP, &json!({"email": email, "email_verified": true}))
}

fn policy(
    issuer: &str,
    email: Option<&str>,
    domain: Option<&str>,
    group: Option<&str>,
    backend: &str,
) -> KeyServerPolicyConfig {
    KeyServerPolicyConfig {
        match_criteria: PolicyMatchConfig {
            domain: domain.map(str::to_string),
            issuer: issuer.to_string(),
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
pub(crate) fn granted(
    rules: Vec<KeyServerPolicyConfig>,
    identity: &VerifiedIdentity,
) -> Option<String> {
    PolicyEngine::new(rules)
        .resolve_scopes(identity, &RequestedScopes::default())
        .ok()
        .map(|s| s.backends.join(","))
}

/// Whether an exact-email rule for `email` selects this identity.
pub(crate) fn email_rule_selects(identity: &VerifiedIdentity, email: &str) -> bool {
    granted(
        vec![policy(identity.issuer(), Some(email), None, None, "hit")],
        identity,
    )
    .is_some()
}

/// Whether a domain rule for `domain` selects this identity.
fn domain_rule_selects(identity: &VerifiedIdentity, domain: &str) -> bool {
    granted(
        vec![policy(identity.issuer(), None, Some(domain), None, "hit")],
        identity,
    )
    .is_some()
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

// ---- Opt-in trust; Google built in ----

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
    let opted = id(IDP, &bob);
    assert!(email_rule_selects(&opted, "bob@corp.example"));
    assert!(domain_rule_selects(&opted, "corp.example"));
}

/// Bob's email rule sits ahead of a group rule that grants more.
fn bob_policy(issuer: &str) -> Vec<KeyServerPolicyConfig> {
    vec![
        policy(issuer, Some("bob@corp.example"), None, None, "readonly"),
        policy(issuer, None, None, Some("engineers"), "everything"),
    ]
}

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
/// passing over it would hand Bob the broader rule behind it.
#[test]
fn bob_email_rule_ahead_of_group_rule_never_yields_the_broader_policy() {
    for (how, bob) in bob_variants() {
        assert_eq!(granted(bob_policy(bob.issuer()), &bob), None, "{how}");
    }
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
        assert_eq!(bob_roles(bob.issuer()).resolve_role(&bob), None, "{how}");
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

/// A rule combining a group and an email stops once its group matches; one
/// whose group misses is passed over as before.
#[test]
fn combined_rule_stops_only_when_its_other_criteria_match() {
    let bob = id(
        IDP,
        &json!({"email": "bob@corp.example", "groups": ["engineers"]}),
    );
    let policy_for = |group: &str| {
        vec![
            policy(IDP, Some("bob@corp.example"), None, Some(group), "bob"),
            policy(IDP, None, None, Some("engineers"), "everything"),
        ]
    };
    assert_eq!(granted(policy_for("engineers"), &bob), None, "policy: stop");
    assert_eq!(
        granted(policy_for("admins"), &bob).as_deref(),
        Some("everything"),
        "policy: continue"
    );
    let roles_for = |group: &str| ControlPlaneRoleMappingConfig {
        rules: vec![
            role_rule(
                IDP,
                Some("bob@corp.example"),
                Some(group),
                ControlPlaneRole::Auditor,
            ),
            role_rule(IDP, None, Some("engineers"), ControlPlaneRole::Admin),
        ],
    };
    assert_eq!(
        roles_for("engineers").resolve_role(&bob),
        None,
        "roles: stop"
    );
    assert_eq!(
        roles_for("admins").resolve_role(&bob),
        Some(ControlPlaneRole::Admin),
        "roles: continue"
    );
}

/// Membership (`allowed_domains`) applies the same rule.
#[test]
fn allowed_domains_refuses_an_untrusted_address() {
    let alice = json!({"email": "alice@company.example", "email_verified": true});
    let google = provider(GOOGLE, false, &["company.example"]);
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
    assert!(identity_from_claims_json(&idp, claims(IDP, &alice)).is_ok());
}

// ---- Trust only after a passed audience check ----

/// No audience list, or only blank entries, proves nothing about whom the
/// token was for: no trusted email. A blank entry never matches a token.
#[test]
fn email_is_trusted_only_after_the_audience_check() {
    let bob = json!({"email": "bob@corp.example", "email_verified": true});
    let mut open = provider(IDP, true, &[]);
    open.audiences.clear();
    assert!(
        !email_rule_selects(&id_from(&open, &bob), "bob@corp.example"),
        "no audiences"
    );
    let mut mixed = provider(IDP, true, &[]);
    mixed.audiences.push(String::new());
    let mut blank = claims(IDP, &bob);
    blank["aud"] = json!("");
    assert!(
        identity_from_claims_json(&mixed, blank).is_err(),
        "blank aud, blank entry"
    );
}

// ---- One parser for addresses, hd and rule criteria ----

/// Google vouches for an address only on the Workspace domain `hd` names,
/// or on its own consumer domains; the opt-in neither grants nor waives it.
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
        Value::Null,
    ] {
        let identity = id(IDP, &json!({"email": bob, "email_verified": odd}));
        assert!(!email_rule_selects(&identity, bob), "{odd}");
    }
    for ok in [json!(true), json!("true")] {
        assert!(
            email_rule_selects(&id(IDP, &json!({"email": bob, "email_verified": ok})), bob),
            "{ok}"
        );
    }
}

/// Malformed addresses are never trusted, even by a rule naming them.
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
    ] {
        assert!(!email_rule_selects(&verified(bad), bad), "{bad:?}");
    }
}

/// The domain compares lowercase with a trailing dot dropped, in addresses
/// and rules alike; the local part compares exactly.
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

// ---- The gateway's signed assertion, receiving side ----

/// A receiver trusts an assertion's email only with the sender's mark.
#[test]
fn receiver_trusts_an_assertion_email_only_with_the_marker() {
    let gateway = provider(GATEWAY, true, &[]);
    // A gateway assertion always carries its source provider in `tenant`.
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

// ---- Cloudflare Access: never trusted for email ----

/// An Access identity stays a grant subject and never reaches an email rule,
/// so there is no Access opt-in: the setting is refused as unknown, and an
/// email rule on the Access issuer is refused at load like any untrusted one.
#[test]
fn cloudflare_access_has_no_email_opt_in_and_its_email_rules_refuse() {
    use crate::security::caller_identity::CloudflareAccessConfig;
    let opt_in = serde_json::from_value::<CloudflareAccessConfig>(json!({
        "team_domain": "acme.cloudflareaccess.com",
        "audiences": ["gateway"],
        "email_trusted": true,
    }));
    assert!(opt_in.is_err(), "no Access email opt-in exists");

    let access = "https://acme.cloudflareaccess.com";
    let mut config = config_with(true, None, None);
    config.key_server.policies = vec![policy(
        access,
        Some("bob@corp.example"),
        None,
        Some("engineers"),
        "*",
    )];
    let refused = config
        .key_server
        .validate_email_trust(&config.control_plane.role_mapping)
        .expect_err("an email rule on the Access issuer is refused")
        .to_string();
    assert!(refused.contains(access), "{refused}");
    // No entry has this issuer: the fix named is `group`, never an opt-in
    // on an entry that does not exist.
    assert!(refused.contains("no key_server.oidc entry"), "{refused}");
    assert!(!refused.contains("email_trusted"), "{refused}");
    // Falsifier: the same rule on the opted-in key-server provider loads.
    config.key_server.policies = vec![policy(
        IDP,
        Some("bob@corp.example"),
        None,
        Some("engineers"),
        "*",
    )];
    config
        .key_server
        .validate_email_trust(&config.control_plane.role_mapping)
        .expect("the opted-in provider's email rule loads");
}

// ---- Startup refuses email rules that can never match ----

/// A config with one key-server provider and the given policy and role rules.
pub(crate) fn config_with(
    trusted: bool,
    policy_email: Option<&str>,
    role_email: Option<&str>,
) -> crate::config::Config {
    let mut config = crate::config::Config::default();
    config.key_server.enabled = true;
    config.key_server.oidc = vec![provider(IDP, trusted, &[])];
    config.key_server.policies = vec![policy(IDP, policy_email, None, Some("engineers"), "*")];
    config.control_plane.role_mapping = ControlPlaneRoleMappingConfig {
        rules: vec![role_rule(
            IDP,
            role_email,
            Some("engineers"),
            ControlPlaneRole::Auditor,
        )],
    };
    config
}

fn refusal(config: &crate::config::Config) -> String {
    config.validate().expect_err("refused at load").to_string()
}

/// An email or domain rule on a provider that does not opt in, or one the
/// parser rejects, can never match: startup refuses it and names the fix.
#[test]
fn startup_refuses_email_rules_that_cannot_match() {
    let policy = refusal(&config_with(false, Some("bob@corp.example"), None));
    assert!(policy.contains("email_trusted"), "{policy}");
    // The entry exists but is untrusted: the fix named is its opt-in.
    assert!(!policy.contains("no key_server.oidc entry"), "{policy}");
    let role = refusal(&config_with(false, None, Some("bob@corp.example")));
    assert!(role.contains("email_trusted"), "{role}");
    let malformed = refusal(&config_with(true, Some("bob @corp.example"), None));
    assert!(malformed.contains("never match"), "{malformed}");
    // The error names the entry and field, never the operator's value.
    assert!(
        malformed.contains("key_server.policies[0].email"),
        "{malformed}"
    );
    assert!(!malformed.contains("bob"), "{malformed}");
    let mut allowlist = config_with(false, None, None);
    allowlist.key_server.oidc[0].allowed_domains = vec!["corp.example".to_string()];
    assert!(refusal(&allowlist).contains("email_trusted"));
    // Falsifiers: opted in, or no email rule at all, loads.
    config_with(true, Some("bob@corp.example"), Some("bob@corp.example"))
        .validate()
        .expect("an opted-in provider's email rules load");
    config_with(false, None, None)
        .validate()
        .expect("group rules load");
}

/// Two entries with one issuer are refused: the verifier takes the first,
/// so the second's `allowed_domains` and opt-in would silently never apply.
/// Distinct entries still judge `allowed_domains` by their own opt-in.
#[test]
fn duplicate_issuers_refuse_and_allowed_domains_follow_their_own_entry() {
    let mut config = config_with(true, None, None);
    config.key_server.oidc = vec![provider(IDP, true, &[]), provider(IDP, true, &[])];
    let refused = refusal(&config);
    assert!(
        refused.contains("key_server.oidc[0] and key_server.oidc[1]"),
        "{refused}"
    );
    assert!(refused.contains("Merge them"), "{refused}");
    // An untrusted entry's domains are refused although another entry, with
    // its own issuer, is opted in.
    config.key_server.oidc = vec![
        provider(IDP, false, &["corp.example"]),
        provider(PLAIN, true, &[]),
    ];
    let refused = refusal(&config);
    assert!(
        refused.contains("key_server.oidc[0].allowed_domains[0]"),
        "{refused}"
    );
    // Falsifier: the opted-in entry's own domains load.
    config.key_server.oidc = vec![
        provider(IDP, true, &["corp.example"]),
        provider(PLAIN, false, &[]),
    ];
    config
        .validate()
        .expect("an opted-in entry's own domains load");
}
