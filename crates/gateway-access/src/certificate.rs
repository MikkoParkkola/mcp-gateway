// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! The certificate policy: the first rule that names the caller's certificate
//! decides, a deny beats an allow, and no matching rule refuses.
//!
//! These lists take one more pattern shape than the tool lists: `*`,
//! `prefix*`, `*suffix`, `*middle*` or an exact name.

#[cfg(verus_only)]
use crate::text::{raw, starred, starts};
use crate::text::{same_bytes, starts_with};
#[cfg(verus_only)]
use vstd::prelude::*;
#[cfg(verus_only)]
use vstd::string::*;

/// Backends and tools a certificate rule names.
#[derive(Debug, Clone, Default)]
#[cfg_attr(verus_only, verus_verify)]
pub struct CertScope {
    /// Backend patterns.
    pub backends: Vec<String>,
    /// Tool patterns.
    pub tools: Vec<String>,
}

/// One certificate rule: which certificates it is about, and what they may
/// and may not call.
#[derive(Debug, Clone, Default)]
#[cfg_attr(verus_only, verus_verify)]
pub struct CertRule {
    /// Matches every certificate.
    pub any: bool,
    /// Pattern for the common name.
    pub common_name: Option<String>,
    /// Pattern for the organizational unit.
    pub unit: Option<String>,
    /// Pattern some URI name must match.
    pub uri: Option<String>,
    /// Pattern some DNS name must match.
    pub dns: Option<String>,
    /// What a matching certificate may call.
    pub allow: CertScope,
    /// What a matching certificate may never call.
    pub deny: CertScope,
}

/// The names a verified client certificate carries.
#[derive(Debug, Clone, Copy)]
#[cfg_attr(verus_only, verus_verify)]
pub struct CertNames<'a> {
    /// The subject's common name.
    pub common_name: Option<&'a str>,
    /// The subject's organizational unit.
    pub unit: Option<&'a str>,
    /// Its URI names.
    pub uris: &'a [String],
    /// Its DNS names.
    pub dns: &'a [String],
}

/// What the certificate policy says, and the rule that said it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(verus_only, verus_verify)]
pub struct CertVerdict {
    /// Whether the call may go on.
    pub allowed: bool,
    /// The position of the rule that decided; `None` when no rule matched.
    pub rule: Option<usize>,
}

#[cfg(verus_only)]
verus! {

pub open spec fn ends(name: Seq<u8>, suffix: Seq<u8>) -> bool {
    suffix.len() <= name.len() && name.subrange(name.len() - suffix.len(), name.len() as int)
        == suffix
}

pub open spec fn holds(name: Seq<u8>, part: Seq<u8>) -> bool {
    exists|at: int|
        0 <= at <= name.len() - part.len() && #[trigger] name.subrange(at, at + part.len()) == part
}

/// `*` opens the pattern.
pub open spec fn opens_with_star(pattern: Seq<u8>) -> bool {
    pattern.len() > 0 && pattern[0] == 42u8
}

pub open spec fn glob(pattern: Seq<u8>, name: Seq<u8>) -> bool {
    let n = pattern.len() as int;
    if opens_with_star(pattern) && starred(pattern) {
        n <= 2 || holds(name, pattern.subrange(1, n - 1))
    } else if opens_with_star(pattern) {
        ends(name, pattern.subrange(1, n))
    } else if starred(pattern) {
        starts(name, pattern.subrange(0, n - 1))
    } else {
        pattern == name
    }
}

pub open spec fn some_glob(patterns: Seq<String>, name: Seq<u8>) -> bool {
    exists|i: int| 0 <= i < patterns.len() && glob(raw(#[trigger] patterns[i]), name)
}

pub open spec fn some_named(pattern: Seq<u8>, names: Seq<String>) -> bool {
    exists|i: int| 0 <= i < names.len() && glob(pattern, raw(#[trigger] names[i]))
}

/// A criterion the rule states must be met by a name the certificate has.
pub open spec fn one_meets(pattern: Option<String>, name: Option<&str>) -> bool {
    pattern.is_some() ==> name.is_some() && glob(raw(pattern.unwrap()), name.unwrap().spec_bytes())
}

pub open spec fn some_meets(pattern: Option<String>, names: Seq<String>) -> bool {
    pattern.is_some() ==> some_named(raw(pattern.unwrap()), names)
}

/// The rule is about this certificate. A rule that states nothing is about
/// none.
pub open spec fn is_about(rule: CertRule, who: CertNames) -> bool {
    rule.any || {
        &&& one_meets(rule.common_name, who.common_name)
        &&& one_meets(rule.unit, who.unit)
        &&& some_meets(rule.uri, who.uris@)
        &&& some_meets(rule.dns, who.dns@)
        &&& (rule.common_name.is_some() || rule.unit.is_some() || rule.uri.is_some()
            || rule.dns.is_some())
    }
}

pub open spec fn rule_allows(rule: CertRule, server: Seq<u8>, tool: Seq<u8>) -> bool {
    &&& !some_glob(rule.deny.tools@, tool)
    &&& !some_glob(rule.deny.backends@, server)
    &&& some_glob(rule.allow.tools@, tool)
    &&& some_glob(rule.allow.backends@, server)
}

/// `at` is the first rule about this certificate.
pub open spec fn is_first_about(rules: Seq<CertRule>, who: CertNames, at: int) -> bool {
    &&& 0 <= at < rules.len()
    &&& is_about(rules[at], who)
    &&& forall|j: int| 0 <= j < at ==> !is_about(#[trigger] rules[j], who)
}

/// The certificate policy lets the call through: there is a certificate, a
/// rule is about it, and the first such rule allows the call.
pub open spec fn cert_allows(
    rules: Seq<CertRule>,
    who: Option<CertNames>,
    server: Seq<u8>,
    tool: Seq<u8>,
) -> bool {
    who.is_some() && exists|at: int| #[trigger]
        is_first_about(rules, who.unwrap(), at) && rule_allows(rules[at], server, tool)
}

}

#[cfg_attr(verus_only, verus_spec(yes =>
    ensures yes == ends(name@, suffix@),
))]
fn ends_with(name: &[u8], suffix: &[u8]) -> bool {
    if suffix.len() > name.len() {
        return false;
    }
    let tail = &name[name.len() - suffix.len()..];
    #[cfg(verus_only)]
    proof! {
        assert(tail@ =~= name@.subrange(name@.len() - suffix@.len(), name@.len() as int));
    }
    same_bytes(tail, suffix)
}

#[cfg_attr(verus_only, verus_spec(yes =>
    ensures yes == holds(name@, part@),
))]
fn contains(name: &[u8], part: &[u8]) -> bool {
    if part.len() > name.len() {
        return false;
    }
    let last = name.len() - part.len();
    let mut at = 0;
    #[cfg_attr(verus_only, verus_spec(
        invariant
            at <= last + 1,
            last == name.len() - part.len(),
            part.len() <= name.len(),
            forall|j: int| 0 <= j < at ==> #[trigger] name@.subrange(j, j + part@.len()) != part@,
        decreases last + 1 - at,
    ))]
    while at <= last {
        let rest = &name[at..];
        #[cfg(verus_only)]
        proof! {
            assert(rest@.subrange(0, part@.len() as int)
                =~= name@.subrange(at as int, at + part@.len()));
        }
        if starts_with(rest, part) {
            return true;
        }
        if at == last {
            return false;
        }
        at += 1;
    }
    false
}

/// Whether a certificate-policy pattern covers a name.
#[must_use]
#[cfg_attr(verus_only, verus_spec(yes =>
    ensures yes == glob(pattern.spec_bytes(), name.spec_bytes()),
))]
pub fn glob_covers(pattern: &str, name: &str) -> bool {
    let (pattern, name) = (pattern.as_bytes(), name.as_bytes());
    let n = pattern.len();
    if n == 0 {
        return same_bytes(pattern, name);
    }
    match (pattern[0] == b'*', pattern[n - 1] == b'*') {
        (true, true) => n <= 2 || contains(name, &pattern[1..n - 1]),
        (true, false) => ends_with(name, &pattern[1..n]),
        (false, true) => starts_with(name, &pattern[0..n - 1]),
        (false, false) => same_bytes(pattern, name),
    }
}

#[cfg_attr(verus_only, verus_spec(yes =>
    ensures yes == some_glob(patterns@, name.spec_bytes()),
))]
fn any_glob(patterns: &[String], name: &str) -> bool {
    let mut i = 0;
    #[cfg_attr(verus_only, verus_spec(
        invariant
            i <= patterns.len(),
            forall|j: int| 0 <= j < i ==> !glob(raw(#[trigger] patterns@[j]), name.spec_bytes()),
        decreases patterns.len() - i,
    ))]
    while i < patterns.len() {
        if glob_covers(patterns[i].as_str(), name) {
            return true;
        }
        i += 1;
    }
    false
}

#[cfg_attr(verus_only, verus_spec(yes =>
    ensures yes == one_meets(*pattern, name),
))]
fn meets(pattern: &Option<String>, name: Option<&str>) -> bool {
    match (pattern, name) {
        (None, _) => true,
        (Some(_), None) => false,
        (Some(pattern), Some(name)) => glob_covers(pattern.as_str(), name),
    }
}

#[cfg_attr(verus_only, verus_spec(yes =>
    ensures yes == some_meets(*stated, names@),
))]
fn meets_some(stated: &Option<String>, names: &[String]) -> bool {
    let Some(pattern) = stated else {
        return true;
    };
    let mut i = 0;
    #[cfg_attr(verus_only, verus_spec(
        invariant
            i <= names.len(),
            stated == Some(*pattern),
            forall|j: int| 0 <= j < i ==> !glob(raw(*pattern), raw(#[trigger] names@[j])),
        decreases names.len() - i,
    ))]
    while i < names.len() {
        if glob_covers(pattern.as_str(), names[i].as_str()) {
            return true;
        }
        i += 1;
    }
    false
}

impl CertRule {
    /// Whether this rule is about a certificate with these names.
    #[must_use]
    #[cfg_attr(verus_only, verus_spec(yes =>
        ensures yes == is_about(*self, *who),
    ))]
    pub fn is_about(&self, who: &CertNames<'_>) -> bool {
        if self.any {
            return true;
        }
        let states_something = self.common_name.is_some()
            || self.unit.is_some()
            || self.uri.is_some()
            || self.dns.is_some();
        states_something
            && meets(&self.common_name, who.common_name)
            && meets(&self.unit, who.unit)
            && meets_some(&self.uri, who.uris)
            && meets_some(&self.dns, who.dns)
    }

    /// Whether this rule, once it is about the caller, allows the call.
    #[cfg_attr(verus_only, verus_spec(yes =>
        ensures yes == rule_allows(*self, server.spec_bytes(), tool.spec_bytes()),
    ))]
    fn allows(&self, server: &str, tool: &str) -> bool {
        !any_glob(self.deny.tools.as_slice(), tool)
            && !any_glob(self.deny.backends.as_slice(), server)
            && any_glob(self.allow.tools.as_slice(), tool)
            && any_glob(self.allow.backends.as_slice(), server)
    }

    /// Whether this rule refuses every tool on `server`, read from the
    /// backend lists alone.
    #[must_use]
    #[cfg_attr(verus_only, verus_spec(yes =>
        ensures yes == (some_glob(self.deny.backends@, server.spec_bytes())
            || !some_glob(self.allow.backends@, server.spec_bytes())),
    ))]
    pub fn refuses_backend(&self, server: &str) -> bool {
        any_glob(self.deny.backends.as_slice(), server)
            || !any_glob(self.allow.backends.as_slice(), server)
    }
}

/// The first rule about this certificate.
#[must_use]
#[cfg_attr(verus_only, verus_spec(at =>
    ensures
        match at {
            Some(i) => is_first_about(rules@, *who, i as int),
            None => forall|j: int| 0 <= j < rules@.len() ==> !is_about(#[trigger] rules@[j], *who),
        },
))]
pub fn first_rule(rules: &[CertRule], who: &CertNames<'_>) -> Option<usize> {
    let mut i = 0;
    #[cfg_attr(verus_only, verus_spec(
        invariant
            i <= rules.len(),
            forall|j: int| 0 <= j < i ==> !is_about(#[trigger] rules@[j], *who),
        decreases rules.len() - i,
    ))]
    while i < rules.len() {
        if rules[i].is_about(who) {
            return Some(i);
        }
        i += 1;
    }
    None
}

/// What the certificate policy says about a call: refused without a
/// certificate, refused when no rule is about it, else as the first such rule
/// says.
#[must_use]
#[cfg_attr(verus_only, verus_spec(verdict =>
    ensures
        verdict.allowed == cert_allows(rules@, who, server.spec_bytes(), tool.spec_bytes()),
        match verdict.rule {
            Some(i) => who.is_some() && is_first_about(rules@, who.unwrap(), i as int),
            None => who.is_none() || forall|j: int| 0 <= j < rules@.len() ==> !is_about(
                #[trigger] rules@[j], who.unwrap()),
        },
))]
pub fn judge_certificate(
    rules: &[CertRule],
    who: Option<CertNames<'_>>,
    server: &str,
    tool: &str,
) -> CertVerdict {
    let Some(names) = who else {
        return CertVerdict {
            allowed: false,
            rule: None,
        };
    };
    let rule = first_rule(rules, &names);
    let allowed = match rule {
        Some(i) => rules[i].allows(server, tool),
        None => false,
    };
    CertVerdict { allowed, rule }
}
