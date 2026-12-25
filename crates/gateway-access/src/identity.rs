// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! When an email address may decide anything, and which identity rule applies.
//!
//! Addresses and domains arrive here already normalised. An address decides
//! something only as a [`TrustedEmail`], which only this module makes. A rule
//! that names an email or a domain, met by an identity with no trusted
//! address, stops the search: passing over it could reach a broader rule
//! behind it.

#[cfg(verus_only)]
use crate::text::lists;
#[cfg(verus_only)]
use crate::text::raw;
use crate::text::{listed, same};
#[cfg(verus_only)]
use vstd::prelude::*;
#[cfg(verus_only)]
use vstd::string::*;

/// What a verified token and its provider's settings say about an address.
#[derive(Debug, Clone, Copy)]
#[cfg_attr(verus_only, verus_verify)]
pub struct EmailFacts<'a> {
    /// The provider's issuer.
    pub issuer: &'a str,
    /// The token was checked to be meant for this gateway.
    pub audience_checked: bool,
    /// The operator lets this provider's addresses decide.
    pub opted_in: bool,
    /// The token says the address was verified.
    pub verified: bool,
    /// The gateway's own assertion marks the address as trusted by its sender.
    pub marked: bool,
    /// The normalised domain the provider hosts for this account, if any.
    pub hosted_domain: Option<&'a str>,
}

/// An address that may decide what its holder is allowed.
///
/// Only [`trust_email`] and [`restore_trusted_email`] make one, so an address
/// no rule judged cannot stand in for it:
///
/// ```compile_fail,E0451
/// let address = "root@example.com".to_owned();
/// let domain = "example.com".to_owned();
/// let forged = gateway_access::identity::TrustedEmail { address, domain };
/// ```
#[cfg_attr(not(verus_only), derive(Clone, PartialEq, Eq))]
#[cfg_attr(verus_only, verus_verify)]
pub struct TrustedEmail {
    address: String,
    domain: String,
    #[cfg(verus_only)]
    because: Ghost<EmailGrounds>,
}

/// Shows that there is an address, never which.
#[cfg(not(verus_only))]
impl core::fmt::Debug for TrustedEmail {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("TrustedEmail(<redacted>)")
    }
}

/// One thing a rule may ask of an identity.
#[derive(Debug, Clone, Copy)]
#[cfg_attr(verus_only, verus_verify)]
pub enum Wanted<'a> {
    /// The rule does not ask.
    NotAsked,
    /// The rule asks for something that can match nothing.
    Unusable,
    /// The rule asks for exactly this.
    Is(&'a str),
}

/// What an identity rule asks for. Every part it asks for must match.
#[derive(Debug, Clone, Copy)]
#[cfg_attr(verus_only, verus_verify)]
pub struct IdentityRule<'a> {
    /// The issuer, always.
    pub issuer: &'a str,
    /// A group.
    pub group: Wanted<'a>,
    /// A normalised address.
    pub email: Wanted<'a>,
    /// A normalised domain.
    pub domain: Wanted<'a>,
}

/// A verified identity, as rules see it.
#[derive(Clone, Copy)]
#[cfg_attr(not(verus_only), derive(Debug))]
#[cfg_attr(verus_only, verus_verify)]
pub struct Identity<'a> {
    /// Its issuer.
    pub issuer: &'a str,
    /// Its groups.
    pub groups: &'a [String],
    /// Its address, if it has one that may decide.
    pub trusted_email: Option<&'a TrustedEmail>,
}

/// What one rule says about an identity.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(verus_only, verus_verify)]
pub enum RuleVerdict {
    /// Everything asked for matches.
    Match,
    /// Something does not match; the next rule is read.
    Miss,
    /// The rule asks for an address and there is no trusted one: no further
    /// rule is read.
    Stop,
}

/// Which rule applies to an identity.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(verus_only, verus_verify)]
pub enum RuleChoice {
    /// The rule at this position is the first that matches.
    Applies(usize),
    /// The rule at this position could not be judged; none applies.
    Stopped(usize),
    /// No rule matches.
    NoMatch,
}

#[cfg(verus_only)]
verus! {

pub open spec fn is_google(issuer: Seq<u8>) -> bool {
    issuer == "https://accounts.google.com".spec_bytes() || issuer
        == "accounts.google.com".spec_bytes()
}

pub open spec fn is_consumer_domain(domain: Seq<u8>) -> bool {
    domain == "gmail.com".spec_bytes() || domain == "googlemail.com".spec_bytes()
}

/// The issuer of the gateway's own signed assertion.
pub open spec fn is_own_assertion(issuer: Seq<u8>) -> bool {
    issuer == "mcp-gateway".spec_bytes()
}

/// Whether an address in this domain may decide.
pub open spec fn trusts(facts: EmailFacts, domain: Seq<u8>) -> bool {
    facts.audience_checked && if is_google(facts.issuer.spec_bytes()) {
        facts.verified && (is_consumer_domain(domain) || (
        facts.hosted_domain.is_some() && facts.hosted_domain.unwrap().spec_bytes() == domain))
    } else if is_own_assertion(facts.issuer.spec_bytes()) {
        facts.opted_in && facts.marked
    } else {
        facts.opted_in && facts.verified
    }
}

/// The address is something, an `@`, and this domain, which has no other `@`.
pub open spec fn belongs(address: Seq<u8>, domain: Seq<u8>) -> bool {
    let at = address.len() - domain.len() - 1;
    &&& at >= 1
    &&& address[at] == 64u8
    &&& address.subrange(at + 1, address.len() as int) == domain
    &&& forall|i: int| 0 <= i < domain.len() ==> #[trigger] domain[i] != 64u8
}

/// Why an address may decide: this version's rule said so about a token, or
/// the gateway's own store kept it from when the rule did.
pub enum EmailGrounds {
    Token { trusted: bool },
    OwnStore,
}

impl TrustedEmail {
    #[verifier::type_invariant]
    spec fn sound(self) -> bool {
        &&& self.because@ != (EmailGrounds::Token { trusted: false })
        &&& belongs(raw(self.address), raw(self.domain))
    }

    pub closed spec fn grounds(self) -> EmailGrounds {
        self.because@
    }

    pub closed spec fn address_bytes(self) -> Seq<u8> {
        raw(self.address)
    }

    pub closed spec fn domain_bytes(self) -> Seq<u8> {
        raw(self.domain)
    }
}

pub open spec fn asked(want: Wanted) -> bool {
    want !is NotAsked
}

/// The rule's wish is met by this value.
pub open spec fn met(want: Wanted, have: Seq<u8>) -> bool {
    match want {
        Wanted::NotAsked => true,
        Wanted::Unusable => false,
        Wanted::Is(name) => name.spec_bytes() == have,
    }
}

pub open spec fn group_met(want: Wanted, groups: Seq<String>) -> bool {
    match want {
        Wanted::NotAsked => true,
        Wanted::Unusable => false,
        Wanted::Is(name) => lists(groups, name.spec_bytes()),
    }
}

pub open spec fn rule_verdict(rule: IdentityRule, who: Identity) -> RuleVerdict {
    if rule.issuer.spec_bytes() != who.issuer.spec_bytes() || !group_met(rule.group, who.groups@) {
        RuleVerdict::Miss
    } else if !asked(rule.email) && !asked(rule.domain) {
        RuleVerdict::Match
    } else if who.trusted_email.is_none() {
        RuleVerdict::Stop
    } else if met(rule.email, who.trusted_email.unwrap().address_bytes()) && met(
        rule.domain,
        who.trusted_email.unwrap().domain_bytes(),
    ) {
        RuleVerdict::Match
    } else {
        RuleVerdict::Miss
    }
}

/// Every rule before `at` misses.
pub open spec fn all_miss(rules: Seq<IdentityRule>, who: Identity, at: int) -> bool {
    forall|j: int| 0 <= j < at ==> rule_verdict(#[trigger] rules[j], who) == RuleVerdict::Miss
}

pub open spec fn is_choice(rules: Seq<IdentityRule>, who: Identity, choice: RuleChoice) -> bool {
    match choice {
        RuleChoice::Applies(i) => i < rules.len() && all_miss(rules, who, i as int)
            && rule_verdict(rules[i as int], who) == RuleVerdict::Match,
        RuleChoice::Stopped(i) => i < rules.len() && all_miss(rules, who, i as int)
            && rule_verdict(rules[i as int], who) == RuleVerdict::Stop,
        RuleChoice::NoMatch => all_miss(rules, who, rules.len() as int),
    }
}

}

/// Whether the issuer is Google, whose address rule is built in.
#[must_use]
#[cfg_attr(verus_only, verus_spec(yes =>
    ensures yes == is_google(issuer.spec_bytes()),
))]
pub fn is_google_issuer(issuer: &str) -> bool {
    same(issuer, "https://accounts.google.com") || same(issuer, "accounts.google.com")
}

/// Whether an address in this domain may decide what its holder is allowed.
/// The token was meant for this gateway, and:
/// - Google: the address is verified, and Google itself speaks for the domain
///   (it hosts it, or it is one of Google's own);
/// - the gateway's own assertion: the operator opted in and the sender marked
///   the address;
/// - any other provider: the operator opted in and the address is verified.
#[cfg_attr(verus_only, verus_spec(yes =>
    ensures yes == trusts(*facts, domain.spec_bytes()),
))]
fn is_trusted(facts: &EmailFacts<'_>, domain: &str) -> bool {
    if !facts.audience_checked {
        false
    } else if is_google_issuer(facts.issuer) {
        let hosted = match facts.hosted_domain {
            Some(hosted) => same(hosted, domain),
            None => false,
        };
        facts.verified && (same(domain, "gmail.com") || same(domain, "googlemail.com") || hosted)
    } else if same(facts.issuer, "mcp-gateway") {
        facts.opted_in && facts.marked
    } else {
        facts.opted_in && facts.verified
    }
}

/// Whether the address is something, an `@`, and this domain.
#[cfg_attr(verus_only, verus_spec(yes =>
    ensures yes == belongs(address.spec_bytes(), domain.spec_bytes()),
))]
fn is_in_domain(address: &str, domain: &str) -> bool {
    let whole = address.as_bytes();
    let part = domain.as_bytes();
    if whole.len() < 2 || part.len() > whole.len() - 2 {
        return false;
    }
    let start = whole.len() - part.len();
    if whole[start - 1] != b'@' {
        return false;
    }
    let mut i = 0;
    #[cfg_attr(verus_only, verus_spec(
        invariant
            whole@ == address.spec_bytes(),
            part@ == domain.spec_bytes(),
            i <= part.len(),
            2 <= whole.len(),
            part.len() <= whole.len() - 2,
            start == whole.len() - part.len(),
            forall|j: int| 0 <= j < i ==> whole@[start + j] == #[trigger] part@[j]
                && part@[j] != 64u8,
        decreases part.len() - i,
    ))]
    while i < part.len() {
        if whole[start + i] != part[i] || part[i] == b'@' {
            #[cfg(verus_only)]
            proof! {
                let tail = whole@.subrange(start as int, whole@.len() as int);
                assert(tail[i as int] == whole@[start + i]);
            }
            return false;
        }
        i += 1;
    }
    #[cfg(verus_only)]
    proof! {
        assert(whole@.subrange(start as int, whole@.len() as int) =~= part@);
    }
    true
}

/// The address, if it may decide: the rule trusts what the token says about
/// it, and the domain is its own.
#[must_use]
#[cfg_attr(verus_only, verus_spec(email =>
    ensures
        email.is_some() == (trusts(*facts, raw(domain)) && belongs(raw(address), raw(domain))),
        email.is_some() ==> email.unwrap().address_bytes() == raw(address)
            && email.unwrap().domain_bytes() == raw(domain)
            && email.unwrap().grounds() == (EmailGrounds::Token { trusted: true }),
))]
pub fn trust_email(
    facts: &EmailFacts<'_>,
    address: String,
    domain: String,
) -> Option<TrustedEmail> {
    if !is_trusted(facts, domain.as_str()) || !is_in_domain(address.as_str(), domain.as_str()) {
        return None;
    }
    Some(TrustedEmail {
        address,
        domain,
        #[cfg(verus_only)]
        because: verus_exec_expr!(Ghost(EmailGrounds::Token {
            trusted: trusts(*facts, raw(domain))
        })),
    })
}

/// An address [`trust_email`] accepted before, read back from the gateway's
/// own store. The store's word is taken for that, so nothing but the code
/// that reads the store may call this.
#[must_use]
#[cfg_attr(verus_only, verus_spec(email =>
    ensures
        email.is_some() == belongs(raw(address), raw(domain)),
        email.is_some() ==> email.unwrap().address_bytes() == raw(address)
            && email.unwrap().domain_bytes() == raw(domain)
            && email.unwrap().grounds() == EmailGrounds::OwnStore,
))]
pub fn restore_trusted_email(address: String, domain: String) -> Option<TrustedEmail> {
    if !is_in_domain(address.as_str(), domain.as_str()) {
        return None;
    }
    Some(TrustedEmail {
        address,
        domain,
        #[cfg(verus_only)]
        because: verus_exec_expr!(Ghost(EmailGrounds::OwnStore)),
    })
}

impl TrustedEmail {
    /// The address, normalised.
    #[must_use]
    #[cfg_attr(verus_only, verus_spec(address =>
        ensures address.spec_bytes() == self.address_bytes(),
    ))]
    pub fn address(&self) -> &str {
        self.address.as_str()
    }

    /// Its domain, normalised.
    #[must_use]
    #[cfg_attr(verus_only, verus_spec(domain =>
        ensures domain.spec_bytes() == self.domain_bytes(),
    ))]
    pub fn domain(&self) -> &str {
        self.domain.as_str()
    }
}

impl Wanted<'_> {
    #[cfg_attr(verus_only, verus_spec(yes =>
        ensures yes == asked(*self),
    ))]
    fn is_asked(&self) -> bool {
        match self {
            Wanted::NotAsked => false,
            Wanted::Unusable | Wanted::Is(_) => true,
        }
    }

    #[cfg_attr(verus_only, verus_spec(yes =>
        ensures yes == met(*self, have.spec_bytes()),
    ))]
    fn is_met(&self, have: &str) -> bool {
        match self {
            Wanted::NotAsked => true,
            Wanted::Unusable => false,
            Wanted::Is(name) => same(name, have),
        }
    }

    #[cfg_attr(verus_only, verus_spec(yes =>
        ensures yes == group_met(*self, groups@),
    ))]
    fn is_met_by_group(&self, groups: &[String]) -> bool {
        match self {
            Wanted::NotAsked => true,
            Wanted::Unusable => false,
            Wanted::Is(name) => listed(groups, name),
        }
    }
}

/// What one rule says about an identity.
#[must_use]
#[cfg_attr(verus_only, verus_spec(verdict =>
    ensures verdict == rule_verdict(*rule, *who),
))]
pub fn judge_rule(rule: &IdentityRule<'_>, who: &Identity<'_>) -> RuleVerdict {
    if !same(rule.issuer, who.issuer) || !rule.group.is_met_by_group(who.groups) {
        return RuleVerdict::Miss;
    }
    if !rule.email.is_asked() && !rule.domain.is_asked() {
        return RuleVerdict::Match;
    }
    let Some(email) = who.trusted_email else {
        return RuleVerdict::Stop;
    };
    if rule.email.is_met(email.address()) && rule.domain.is_met(email.domain()) {
        RuleVerdict::Match
    } else {
        RuleVerdict::Miss
    }
}

/// The rule that applies to an identity: the first that matches, unless one
/// before it stops the search.
#[must_use]
#[cfg_attr(verus_only, verus_spec(choice =>
    ensures is_choice(rules@, *who, choice),
))]
pub fn choose_rule(rules: &[IdentityRule<'_>], who: &Identity<'_>) -> RuleChoice {
    let mut i = 0;
    #[cfg_attr(verus_only, verus_spec(
        invariant i <= rules.len(), all_miss(rules@, *who, i as int),
        decreases rules.len() - i,
    ))]
    while i < rules.len() {
        match judge_rule(&rules[i], who) {
            RuleVerdict::Match => return RuleChoice::Applies(i),
            RuleVerdict::Stop => return RuleChoice::Stopped(i),
            RuleVerdict::Miss => {}
        }
        i += 1;
    }
    RuleChoice::NoMatch
}
