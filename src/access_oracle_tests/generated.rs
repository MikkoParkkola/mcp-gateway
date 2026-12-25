// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! Old against new on made-up rules and callers.
//!
//! Each round builds rules, a caller and a call from a handful of short
//! words, so that rules often match, nearly match and overlap, and asks the
//! gateway's own functions. They compare the two decisions themselves
//! ([`super::same`]). The sequence is fixed, so a failure happens again.

use chrono::{DateTime, Utc};

use crate::config::{
    KeyServerPolicyConfig, KeyServerProviderConfig, PolicyMatchConfig, PolicyScopesConfig,
};
use crate::control_plane::ControlPlaneRole;
use crate::control_plane::role_mapping::{ControlPlaneRoleMappingConfig, ControlPlaneRoleRule};
use crate::gateway::auth::AuthenticatedClient;
use crate::gateway::oauth::{Action, Scope};
use crate::identity_grants::{
    CapabilityExposure, GrantAgent, GrantAgentKey, GrantScope, GrantSubject, IdentityGrant,
    IdentityGrantRequest, LocalIdentityGrantStore,
};
use crate::key_server::email_trust::EmailClaims;
use crate::key_server::oidc::VerifiedIdentity;
use crate::key_server::policy::{PolicyEngine, RequestedScopes};
use crate::mtls::access_control::MtlsPolicy;
use crate::mtls::config::{CertMatchConfig, MtlsConfig, PolicyRuleConfig, ToolScopeConfig};
use crate::mtls::identity::{CertFields, CertIdentity};
use crate::security::agent_identity::{ProofSource, ProvenAgentId};
use crate::security::policy::{PolicyAction, ToolPolicy, ToolPolicyConfig};

const ROUNDS: usize = 20_000;

/// A fixed sequence of choices (xorshift64*).
struct Dice(u64);

impl Dice {
    fn below(&mut self, sides: usize) -> usize {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        let roll = self.0.wrapping_mul(0x2545_F491_4F6C_DD1D) >> 33;
        usize::try_from(roll).unwrap_or(0) % sides
    }

    fn yes(&mut self) -> bool {
        self.below(2) == 0
    }

    fn word(&mut self, words: &[&str]) -> String {
        words[self.below(words.len())].to_owned()
    }

    fn maybe(&mut self, words: &[&str]) -> Option<String> {
        self.yes().then(|| self.word(words))
    }

    fn words(&mut self, words: &[&str], most: usize) -> Vec<String> {
        (0..self.below(most + 1))
            .map(|_| self.word(words))
            .collect()
    }
}

/// What a rule may say of a server or a tool, and what a call may name.
const PATTERNS: &[&str] = &[
    "*", "a", "ab", "a*", "ab*", "b", "b:a", "a:*", "a:a*", "a:ab", "*b", "*a*", "", "**", "é*",
    "aé", "A", "*:a",
];
const NAMES: &[&str] = &["a", "ab", "abc", "b", "ba", "aé", "A", "a*", "", "é"];
const TOOLS: &[&str] = &[
    "a", "ab", "abc", "b", "-a", "a-b", "a b", "aé", "A", "a*", "a:b", "_",
];
const ISSUERS: &[&str] = &[
    "https://one.invalid",
    "https://two.invalid",
    "https://accounts.google.com",
    "accounts.google.com",
    "mcp-gateway",
];
const ADDRESSES: &[&str] = &[
    "ann@one.invalid",
    "Ann@One.invalid",
    "bob@two.invalid",
    "ann@gmail.com",
    "ann@googlemail.com",
    "ann",
    "@one.invalid",
    "ann@",
    "",
    "ann@evil.invalid@one.invalid",
];
const DOMAINS: &[&str] = &[
    "one.invalid",
    "ONE.invalid",
    "two.invalid",
    "gmail.com",
    "",
    "one.invalid.",
];
const GROUPS: &[&str] = &["staff", "admins", "", "Staff"];

#[test]
fn tool_policies() {
    let dice = &mut Dice(1);
    for _ in 0..ROUNDS {
        let policy = ToolPolicy::from_config(&ToolPolicyConfig {
            enabled: dice.below(8) != 0,
            default_action: if dice.yes() {
                PolicyAction::Allow
            } else {
                PolicyAction::Deny
            },
            allow: dice.words(PATTERNS, 3),
            deny: dice.words(PATTERNS, 3),
            use_default_deny: dice.yes(),
            log_denied: false,
        });
        let (server, tool) = (dice.word(NAMES), dice.word(TOOLS));
        let _ = policy.judge(&server, &tool);
    }
}

#[test]
fn certificate_rules() {
    let dice = &mut Dice(2);
    for _ in 0..ROUNDS {
        let mut scope = |most| ToolScopeConfig {
            backends: dice.words(PATTERNS, most),
            tools: dice.words(PATTERNS, most),
        };
        let scopes: Vec<_> = (0..3).map(|_| (scope(3), scope(1))).collect();
        let policies = scopes
            .into_iter()
            .map(|(allow, deny)| PolicyRuleConfig {
                match_criteria: CertMatchConfig {
                    cn: dice.maybe(PATTERNS),
                    ou: dice.maybe(PATTERNS),
                    san_uri: dice.maybe(PATTERNS),
                    san_dns: dice.maybe(PATTERNS),
                    any: (dice.below(4) == 0).then(|| dice.yes()),
                },
                allow,
                deny,
            })
            .collect();
        let policy = MtlsPolicy::from_config(&MtlsConfig {
            enabled: true,
            policies,
            ..MtlsConfig::default()
        });
        let who = (dice.below(8) != 0).then(|| {
            CertIdentity::for_test(CertFields {
                common_name: dice.maybe(NAMES),
                organizational_unit: dice.maybe(NAMES),
                san_uris: dice.words(NAMES, 2),
                san_dns_names: dice.words(NAMES, 2),
                ..CertFields::default()
            })
        });
        let (server, tool) = (dice.word(NAMES), dice.word(TOOLS));
        let _ = policy.evaluate(who.as_ref(), &server, &tool);
        let _ = policy.refuses_backend(who.as_ref(), &server);
    }
}

#[test]
fn caller_scopes() {
    let dice = &mut Dice(3);
    for _ in 0..ROUNDS {
        let client = AuthenticatedClient {
            backends: dice.words(PATTERNS, 3),
            allowed_tools: dice.yes().then(|| dice.words(PATTERNS, 3)),
            denied_tools: dice.yes().then(|| dice.words(PATTERNS, 3)),
            admin: dice.yes(),
            authenticated: true,
            ..crate::gateway::auth::anonymous_client()
        };
        let (server, tool) = (dice.word(NAMES), dice.word(TOOLS));
        let _ = client.can_access_backend(&server);
        let _ = client.check_tool_scope(&server, &tool);
        let _ = client.admin_standing();

        let action = |dice: &mut Dice| match dice.below(4) {
            0 => Action::Any,
            1 => Action::Read,
            2 => Action::Execute,
            _ => Action::Write,
        };
        let scope = Scope {
            backend: dice.word(PATTERNS),
            tool: dice.word(PATTERNS),
            action: action(dice),
        };
        let wanted = action(dice);
        let _ = scope.grants(&server, &tool, &wanted);
        let _ = scope.may_grant_on(&server, &wanted);
    }
}

fn someone(dice: &mut Dice) -> VerifiedIdentity {
    // An address that is none leaves the identity without a trusted one.
    VerifiedIdentity::for_test(
        "subject",
        dice.word(ADDRESSES),
        None,
        dice.words(GROUPS, 2),
        dice.word(ISSUERS),
    )
}

#[test]
fn key_server_rules() {
    let dice = &mut Dice(4);
    for _ in 0..ROUNDS {
        let rules = (0..dice.below(4))
            .map(|_| KeyServerPolicyConfig {
                match_criteria: PolicyMatchConfig {
                    issuer: dice.word(&ISSUERS[..3]),
                    domain: dice.maybe(DOMAINS),
                    email: dice.maybe(ADDRESSES),
                    group: dice.maybe(GROUPS),
                },
                scopes: PolicyScopesConfig {
                    backends: dice.words(PATTERNS, 3),
                    tools: dice.words(PATTERNS, 3),
                    rate_limit: 0,
                },
            })
            .collect();
        let ask = RequestedScopes {
            backends: dice.words(PATTERNS, 3),
            tools: dice.words(PATTERNS, 3),
        };
        let _ = PolicyEngine::new(rules).resolve_scopes(&someone(dice), &ask);
    }
}

#[test]
fn role_rules() {
    let dice = &mut Dice(5);
    for _ in 0..ROUNDS {
        let rules = (0..dice.below(4))
            .map(|_| ControlPlaneRoleRule {
                issuer: dice.word(&ISSUERS[..3]),
                group: dice.maybe(GROUPS),
                email: dice.maybe(ADDRESSES),
                domain: dice.maybe(DOMAINS),
                role: if dice.yes() {
                    ControlPlaneRole::Admin
                } else {
                    ControlPlaneRole::Auditor
                },
            })
            .collect();
        let _ = ControlPlaneRoleMappingConfig { rules }.grants_admin(&someone(dice));
    }
}

#[test]
fn email_claims() {
    let dice = &mut Dice(6);
    for _ in 0..ROUNDS {
        let provider = KeyServerProviderConfig {
            issuer: dice.word(ISSUERS),
            jwks_uri: None,
            discovery_url: None,
            auto_discover: false,
            audiences: Vec::new(),
            allowed_domains: Vec::new(),
            email_trusted: dice.yes(),
        };
        let (address, hosted) = (dice.maybe(ADDRESSES), dice.maybe(DOMAINS));
        let _ = EmailClaims {
            audience_checked: dice.below(4) != 0,
            email: address.as_deref(),
            verified: dice.yes(),
            hosted_domain: hosted.as_deref(),
            marked: dice.yes(),
        }
        .trusted(&provider);
    }
}

#[test]
fn identity_grant_rows() {
    let dice = &mut Dice(7);
    let person = |dice: &mut Dice| {
        GrantSubject::for_test(
            dice.word(&["here", "there"]),
            dice.word(&["ann", "bob"]),
            dice.maybe(&["a label"]),
        )
    };
    let reach = |dice: &mut Dice| match dice.below(3) {
        0 => GrantScope::Read,
        1 => GrantScope::Execute,
        _ => GrantScope::Any,
    };
    let proof = |dice: &mut Dice| {
        if dice.yes() {
            ProofSource::MutualTls
        } else {
            ProofSource::VerifiedJwtSubject
        }
    };
    let moment = |dice: &mut Dice| -> DateTime<Utc> {
        let nanos = [0, 1, 999_999_999][dice.below(3)];
        let seconds = [-1, 0, 1][dice.below(3)];
        DateTime::from_timestamp(seconds, nanos).expect("a moment")
    };
    for _ in 0..ROUNDS {
        let rows: Vec<_> = (0..dice.below(5))
            .map(|row| IdentityGrant {
                grant_id: row.to_string(),
                subject: person(dice),
                agent: if dice.yes() {
                    GrantAgent::Any
                } else {
                    GrantAgent::Exact(GrantAgentKey {
                        source: proof(dice),
                        id: dice.word(&["x", "y"]),
                    })
                },
                capability: dice.word(&["mail", "files"]),
                tool: dice.maybe(&["read", "send"]),
                scope: reach(dice),
                owner: dice.yes().then(|| person(dice)),
                expires_at: dice.yes().then(|| moment(dice)),
                revoked_at: (dice.below(4) == 0).then(|| moment(dice)),
                provenance: String::new(),
                reason: String::new(),
            })
            .collect();
        let agent = dice
            .maybe(&["x", "y"])
            .map(|id| ProvenAgentId::for_test(&id, proof(dice)).into());
        let ask = IdentityGrantRequest {
            identity: (dice.below(6) != 0).then(|| person(dice)),
            agent_id: agent,
            capability: dice.word(&["mail", "files"]),
            tool: dice.maybe(&["read", "send"]),
            scope: reach(dice),
            exposure: match dice.below(6) {
                0 => CapabilityExposure::Public,
                1 => CapabilityExposure::Shared,
                _ => CapabilityExposure::Personal,
            },
            owner: (dice.below(6) != 0).then(|| person(dice)),
            now: moment(dice),
        };
        let _ = LocalIdentityGrantStore::from_grants(rows).evaluate(&ask);
    }
}
