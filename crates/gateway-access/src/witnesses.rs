// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! No statement in [`crate::proof`] is empty.
//!
//! Each function here builds a real case that meets a statement's conditions,
//! runs the real decision on it and shows the answer. A condition that could
//! never be met, or a decision that refused everything, would fail here.

use vstd::prelude::*;
use vstd::string::*;
use vstd::utf8::*;

use crate::admin::{Credential, makes_admin};
use crate::agent::{Action, AgentScope, agent_may, scope_allows};
use crate::browser::*;
use crate::call::*;
use crate::certificate::{
    CertNames, CertRule, CertScope, first_rule, glob, is_about, is_first_about, judge_certificate,
    rule_allows,
};
use crate::exchange::*;
use crate::grant::*;
use crate::identity::*;
use crate::name::plain;
use crate::permit::*;
use crate::proof::*;
use crate::scope::*;
use crate::text::*;
use crate::tools::*;

verus! {

/// The bytes of the short names used below.
proof fn names()
    ensures
        "*".spec_bytes() == star(),
        "a".spec_bytes() == seq![97u8],
        "b".spec_bytes() == seq![98u8],
        "a*".spec_bytes() == seq![97u8, 42u8],
        "ab".spec_bytes() == seq![97u8, 98u8],
        "".spec_bytes() == Seq::<u8>::empty(),
{
    reveal_strlit("*");
    assert(is_ascii("*"));
    is_ascii_spec_bytes("*");
    assert("*".spec_bytes() =~= star());
    reveal_strlit("a");
    assert(is_ascii("a"));
    is_ascii_spec_bytes("a");
    assert("a".spec_bytes() =~= seq![97u8]);
    reveal_strlit("b");
    assert(is_ascii("b"));
    is_ascii_spec_bytes("b");
    assert("b".spec_bytes() =~= seq![98u8]);
    reveal_strlit("a*");
    assert(is_ascii("a*"));
    is_ascii_spec_bytes("a*");
    assert("a*".spec_bytes() =~= seq![97u8, 42u8]);
    reveal_strlit("ab");
    assert(is_ascii("ab"));
    is_ascii_spec_bytes("ab");
    assert("ab".spec_bytes() =~= seq![97u8, 98u8]);
    reveal_strlit("");
    assert(is_ascii(""));
    is_ascii_spec_bytes("");
    assert("".spec_bytes() =~= Seq::<u8>::empty());
}

/// A list of one name.
fn one(name: &str) -> (list: Vec<String>)
    ensures
        list@.len() == 1,
        raw(list@[0]) == name.spec_bytes(),
{
    let mut list = Vec::new();
    list.push(name.to_owned());
    list
}

fn off() -> (rules: ToolRules)
    ensures
        !rules.enabled,
{
    ToolRules { enabled: false, default_allow: false, allow: Vec::new(), deny: Vec::new() }
}

/// Every check in force at once can still let a call through, and the same
/// caller is refused another tool. So `admits` is neither empty nor total.
fn a_call_can_pass_every_check() {
    proof { names(); }
    let a = one("a");
    let b = one("b");
    let rules = ToolRules { enabled: true, default_allow: false, allow: one("a"), deny: one("b") };
    let certificate = [CertRule {
        any: true,
        common_name: None,
        unit: None,
        uri: None,
        dns: None,
        allow: CertScope { backends: one("*"), tools: one("a") },
        deny: CertScope { backends: Vec::new(), tools: one("b") },
    }];
    let who = CertNames { common_name: None, unit: None, uris: &[], dns: &[] };
    let scopes = [AgentScope { backend: "a", tool: "a", action: Action::Execute }];
    let reach = Reach { backends: a.as_slice(), allowed_tools: Some(a.as_slice()), denied_tools: Some(b.as_slice()) };
    let q = Question {
        server: "a",
        tool: "a",
        reach: Some(reach),
        tools: &rules,
        certificate: CertificateGate::On(&certificate, Some(who)),
        agent: AgentGate::On(Some(&scopes)),
    };
    let answer = judge(q);
    proof {
        let (s, t) = (seq![97u8], seq![97u8]);
        assert(covers_tool(raw(a@[0]), s, t));
        assert(covers_tool(raw(rules.allow@[0]), s, t));
        assert(!covers(raw(b@[0]), t));
        assert(joined(s, t)[0] == 97u8);
        assert(!covers_tool(raw(b@[0]), s, t));
        assert(glob(raw(certificate@[0].allow.backends@[0]), s));
        assert(glob(raw(certificate@[0].allow.tools@[0]), t));
        assert(!glob(raw(certificate@[0].deny.tools@[0]), t));
        assert(is_first_about(certificate@, who, 0));
        assert(rule_allows(certificate@[0], s, t));
        assert(scope_allows(scopes@[0], s, t, Action::Execute));
        assert(plain(t));
        assert(admits(q));
    }
    assert(answer.is_ok());
    let refused = judge(Question { tool: "b", ..q });
    proof {
        assert(covers_tool(raw(rules.deny@[0]), seq![97u8], seq![98u8]));
        assert(!covers(raw(rules.allow@[0]), seq![98u8]));
        assert(joined(seq![97u8], seq![98u8]).len() == 3);
    }
    assert(refused.is_err());
}

/// The conditions of `a_restriction_never_adds_access` can be met with both
/// answers yes, and with yes before and no after.
fn a_restriction_can_be_added() {
    proof { names(); }
    let open = off();
    let b = one("b");
    let q = Question {
        server: "a", tool: "a", reach: None, tools: &open, certificate: CertificateGate::Off, agent: AgentGate::Off,
    };
    let closed = Question { agent: AgentGate::On(None), ..q };
    let deny_b = ToolRules { enabled: true, default_allow: true, allow: Vec::new(), deny: b };
    let narrowed = Question { tools: &deny_b, ..q };
    a_restriction_never_adds_access(closed, q);
    a_restriction_never_adds_access(narrowed, q);
    let before = judge(q);
    let after = judge(closed);
    let still = judge(narrowed);
    proof {
        assert(plain(seq![97u8]));
        assert(!covers(raw(deny_b.deny@[0]), seq![97u8]));
        assert(joined(seq![97u8], seq![97u8]).len() == 3);
        assert(admits(q));
        assert(admits(narrowed));
    }
    assert(before.is_ok());
    assert(after.is_err());
    assert(still.is_ok());
}

/// A rule of well-formed backends exists, its token is issued, and the token
/// carries a call; asking for a tool the rule does not grant issues none.
fn a_token_can_be_issued_and_refused() {
    proof { names(); }
    let backends = one("a");
    let tools = one("a*");
    let wish = one("ab");
    let other = one("b");
    let none: [String; 0] = [];
    let rule = Granted { backends: backends.as_slice(), tools: tools.as_slice() };
    a_token_is_never_wider_than_its_rule(rule, Asked { backends: &none, tools: wish.as_slice() }, "a", "ab");
    let issued = issue(rule, Asked { backends: &none, tools: wish.as_slice() });
    let refused = issue(rule, Asked { backends: &none, tools: other.as_slice() });
    proof {
        reveal_with_fuel(covered, 2);
        assert(raw(wish@[0]).subrange(0, 1) =~= raw(tools@[0]).drop_last());
        assert(entry_covers(raw(tools@[0]), raw(wish@[0])));
        assert(raw(other@[0]).subrange(0, 1) =~= seq![98u8]);
        assert(raw(tools@[0]).drop_last() =~= seq![97u8]);
        assert(raw(other@[0]).subrange(0, 1)[0] != raw(tools@[0]).drop_last()[0]);
        assert(!entry_covers(raw(tools@[0]), raw(other@[0])));
        assert(raw(tools@[0]) != star()) by { assert(raw(tools@[0]).len() == 2); }
        assert(!lists(tools@, star()));
        assert(narrowed(tools@, other@).len() == 0) by {
            assert(other@.drop_last().len() == 0);
            assert(other@.last() == other@[0]);
        }
        assert(narrowed(tools@, wish@).len() == 1) by {
            assert(wish@.drop_last().len() == 0);
            assert(wish@.last() == wish@[0]);
        }
    }
    assert(issued.is_ok());
    assert(refused.is_err());
    if let Ok(token) = &issued {
        let passes = reaches_backend(token.backends.as_slice(), "a");
        assert(raw(token.backends@[0]) == seq![97u8]);
        assert(passes);
    }
}

/// The facts of an ordinary opted-in provider's verified token.
fn verified() -> (facts: EmailFacts<'static>)
    ensures
        facts.verified && !facts.marked,
        forall|domain: Seq<u8>| #[trigger] trusts(facts, domain),
{
    proof {
        names();
        reveal_strlit("https://accounts.google.com");
        reveal_strlit("accounts.google.com");
        reveal_strlit("mcp-gateway");
        assert(is_ascii("https://accounts.google.com"));
        assert(is_ascii("accounts.google.com"));
        assert(is_ascii("mcp-gateway"));
        is_ascii_spec_bytes("https://accounts.google.com");
        is_ascii_spec_bytes("accounts.google.com");
        is_ascii_spec_bytes("mcp-gateway");
        assert("https://accounts.google.com".spec_bytes().len() > 1);
        assert("accounts.google.com".spec_bytes().len() > 1);
        assert("mcp-gateway".spec_bytes().len() > 1);
    }
    EmailFacts { issuer: "a", audience_checked: true, opted_in: true, verified: true, marked: false, hosted_domain: None }
}

/// One address in the domain `b`.
fn address() -> (address: String)
    ensures
        belongs(raw(address), "b".spec_bytes()),
{
    proof {
        names();
        reveal_strlit("a@b");
        assert(is_ascii("a@b"));
        is_ascii_spec_bytes("a@b");
        assert("a@b".spec_bytes() =~= seq![97u8, 64u8, 98u8]);
        assert("a@b".spec_bytes().subrange(2, 3) =~= "b".spec_bytes());
    }
    "a@b".to_owned()
}

/// A verified address is trusted for a provider the operator opted in, and a
/// rule can apply to it.
fn an_address_can_decide() {
    let rules = [IdentityRule { issuer: "a", group: Wanted::NotAsked, email: Wanted::NotAsked, domain: Wanted::Is("b") }];
    let none: [String; 0] = [];
    let trusted = trust_email(&verified(), address(), "b".to_owned());
    assert(trusted.is_some());
    let known = Identity { issuer: "a", groups: &none, trusted_email: trusted.as_ref() };
    let applies = choose_rule(&rules, &known);
    assert(rule_verdict(rules@[0], known) == RuleVerdict::Match);
    assert(applies == RuleChoice::Applies(0));
}

/// The same rule stops the same person unverified, or with a token meant for
/// someone else.
fn an_address_can_be_refused() {
    let rules = [IdentityRule { issuer: "a", group: Wanted::NotAsked, email: Wanted::NotAsked, domain: Wanted::Is("b") }];
    let none: [String; 0] = [];
    let mut facts = verified();
    facts.audience_checked = false;
    an_unverified_address_never_decides(facts, (address(), "b".to_owned()), &rules, ("a", &none));
    facts.audience_checked = true;
    facts.verified = false;
    an_unverified_address_never_decides(facts, (address(), "b".to_owned()), &rules, ("a", &none));
    let unknown = Identity { issuer: "a", groups: &none, trusted_email: None };
    let stops = choose_rule(&rules, &unknown);
    assert(rule_verdict(rules@[0], unknown) == RuleVerdict::Stop);
    assert(stops == RuleChoice::Stopped(0));
}

/// An address can be claimed for a domain it is not in.
fn an_address_can_be_in_another_domain() {
    proof { names(); }
    an_address_decides_only_for_its_own_domain(verified(), "a".to_owned(), "b".to_owned());
}

/// Admins exist, of both widths, and so do callers who are none.
fn some_are_admins() {
    proof { names(); }
    let every = one("*");
    let some = one("a");
    let gateway = admin_standing(makes_admin(Credential::OperatorBearer), every.as_slice());
    let scoped = admin_standing(makes_admin(Credential::ApiKey { marked_admin: true }), some.as_slice());
    let nobody = admin_standing(makes_admin(Credential::AuthOff), every.as_slice());
    assert(raw(some@[0]) != star()) by { assert(raw(some@[0])[0] == 97u8); }
    assert(raw(every@[0]) == star());
    assert(gateway == AdminStanding::Gateway);
    assert(scoped == AdminStanding::InScope);
    assert(nobody == AdminStanding::None);
    a_scoped_admin_is_not_a_gateway_admin(Credential::ApiKey { marked_admin: true }, some.as_slice());
    an_admin_capability_needs_an_admin(Credential::AuthOff, every.as_slice());
    let refused = clear_admin(true, nobody);
    let passed = clear_admin(true, scoped);
    assert(refused.is_none());
    assert(passed.is_some());
}

/// A live grant lets its owner in; the same row, revoked, does not.
fn a_grant_can_match() {
    let me = Person { authority: "a", subject: "b" };
    let ask = GrantAsk {
        person: me, agent: None, capability: "a", tool: Some("a"), reach: GrantReach::Read,
        now: Moment { seconds: 5, nanos: 0 },
    };
    let row = GrantRow {
        revoked: false, expires: Some(Moment { seconds: 6, nanos: 0 }), person: me, owner: Some(me),
        agent: None, capability: "a", tool: None, reach: GrantReach::Execute,
    };
    let live = [row];
    let ended = [GrantRow { revoked: true, ..row }];
    assert(row_covers(live@[0], ask));
    assert(!row_covers(ended@[0], ask));
    let yes = clear_grant(Exposure::Personal, Some(me), Some(ask), &live);
    an_unmatched_grant_lets_nothing_through(Some(me), Some(ask), &ended);
    assert(yes.is_ok());
}

/// A permit can be had, all the way.
fn a_permit_can_be_had() {
    proof { names(); }
    let open = off();
    let q = Question {
        server: "a", tool: "b", reach: None, tools: &open, certificate: CertificateGate::Off, agent: AgentGate::Off,
    };
    proof {
        assert(plain(seq![98u8]));
        assert(admits(q));
    }
    let answer = judge(q);
    assert(answer.is_ok());
    if let Ok(judged) = answer {
        let caller = judged.towards(Destination::Trusted);
        let admin = clear_admin(false, AdminStanding::None);
        let content = clear_content(Scan::Off);
        assert(caller.is_some() && admin.is_some() && content.is_some());
        if let (Some(caller), Some(admin), Some(content)) = (caller, admin, content) {
            let had = permit(caller, admin, no_grant_needed(), content);
            assert(had.is_some());
        }
    }
    let nameless = judge(Question { tool: "", ..q });
    if let Ok(judged) = nameless {
        if let (Some(caller), Some(admin), Some(content)) =
            (judged.towards(Destination::Trusted), clear_admin(false, AdminStanding::None), clear_content(Scan::Off))
        {
            let none = permit(caller, admin, no_grant_needed(), content);
            assert(none.is_none());
        }
    }
}

/// The conditions of the "nothing matched" statements can be met.
fn nothing_can_match() {
    proof { names(); }
    let open = off();
    let strict = ToolRules { enabled: true, default_allow: false, allow: Vec::new(), deny: Vec::new() };
    let none: [String; 0] = [];
    let no_rule: [CertRule; 0] = [];
    let no_scope: [AgentScope; 0] = [];
    let no_identity_rule: [IdentityRule; 0] = [];
    let who = CertNames { common_name: None, unit: None, uris: &none, dns: &none };
    let q = Question {
        server: "a", tool: "a", reach: None, tools: &open, certificate: CertificateGate::Off, agent: AgentGate::Off,
    };
    let reach = Reach { backends: &none, allowed_tools: None, denied_tools: None };
    an_empty_list_lets_nothing_through(Question { reach: Some(reach), ..q });
    an_unmatched_certificate_lets_nothing_through(Question { certificate: CertificateGate::On(&no_rule, Some(who)), ..q });
    an_unmatched_certificate_lets_nothing_through(Question { certificate: CertificateGate::On(&no_rule, None), ..q });
    an_unmatched_agent_scope_lets_nothing_through(Question { agent: AgentGate::On(Some(&no_scope)), ..q });
    an_unlisted_tool_is_refused_when_the_default_denies(Question { tools: &strict, ..q });
    an_empty_overlap_issues_no_token(Granted { backends: &none, tools: &none }, Asked { backends: &none, tools: &none });
    an_unmatched_identity_gets_no_rule(&no_identity_rule, Identity { issuer: "a", groups: &none, trusted_email: None });
}

/// The gateway's own page is answered and a rebound name is not.
fn a_browser_can_be_answered() {
    let own = HostFacts { numeric: true, loopback: true, public: None, hosted: false, bind_is_loopback: true };
    let rebound = HostFacts { numeric: false, loopback: false, ..own };
    let page = OriginFacts {
        own_loopback: true, public: false, hosted: false, bind_is_loopback: true, same_numeric_address: false,
    };
    a_rebound_name_is_refused(rebound);
    another_sites_page_is_refused(OriginFacts { own_loopback: false, ..page });
    let answered = host_admitted(own);
    let served = origin_admitted(page);
    let own_fetch = fetch_site_admitted(FetchSite::SameOrigin, false);
    assert(answered && served && own_fetch);
}

}
