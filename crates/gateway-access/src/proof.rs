// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! What the decisions guarantee, stated apart from how they are written.
//!
//! Every other contract in this crate says what one function computes. The
//! statements here say what that is worth. Each runs the real functions. They
//! do not cover every rule: a function changed together with its contract can
//! still pass, so review such a change by hand (ADR-036). The `witnesses` module shows that no statement is empty: each has a case where
//! its conditions hold.

use vstd::prelude::*;
use vstd::string::*;

use crate::admin::{Credential, is_admin_credential, makes_admin};
use crate::agent::{Action, AgentScope, scope_allows, some_scope_allows};
use crate::browser::{
    FetchSite, HostFacts, OriginFacts, fetch_site_admitted, host_admitted, origin_admitted,
};
use crate::call::*;
use crate::certificate::{
    CertNames, CertRule, cert_allows, is_about, is_first_about, judge_certificate, rule_allows,
    some_glob,
};
use crate::exchange::*;
use crate::grant::{Exposure, GrantAsk, GrantRow, Person, row_covers};
use crate::identity::*;
use crate::permit::*;
use crate::scope::*;
use crate::text::*;
use crate::tools::{ToolRules, tool_verdict, verdict_allows};

verus! {

// ---------------------------------------------------------------------------
// (a) A token is never wider than the rule that granted it.
// ---------------------------------------------------------------------------

/// Whatever the client asked for, a call the issued token lets through is a
/// call its rule grants. The token is read exactly as the gateway reads it:
/// through `token_allow_list`, `reaches_backend` and `tool_scope`.
pub fn a_token_is_never_wider_than_its_rule(rule: Granted, ask: Asked, server: &str, tool: &str)
    requires
        backends_well_formed(rule.backends@),
{
    if let Ok(token) = issue(rule, ask) {
        let allowed = token_allow_list(token.tools.as_slice());
        let scope = match &allowed {
            Some(list) => tool_scope(Some(list.as_slice()), None, server, tool),
            None => tool_scope(None, None, server, tool),
        };
        let passes = reaches_backend(token.backends.as_slice(), server) && matches!(scope, ToolScope::Inside);
        proof {
            let (s, t) = (server.spec_bytes(), tool.spec_bytes());
            if passes {
                narrowed_backends_stay_inside(rule.backends@, ask.backends@, s);
                if rule.tools@.len() > 0 {
                    narrowed_tools_stay_inside(rule.tools@, ask.tools@, s, t);
                    if ask.tools@.len() == 0 {
                        assert(token.tools@ == rule.tools@);
                    }
                }
            }
            assert(passes ==> carries(rule.backends@, rule.tools@, s, t));
        }
    }
}

/// `covered` keeps only wishes that some entry covers.
proof fn covered_are_covered(entries: Seq<String>, wishes: Seq<String>)
    ensures
        forall|k: int| 0 <= k < covered(entries, wishes).len() ==> some_entry_covers(
            entries,
            raw(#[trigger] covered(entries, wishes)[k]),
        ),
    decreases wishes.len(),
{
    if wishes.len() > 0 {
        let before = covered(entries, wishes.drop_last());
        covered_are_covered(entries, wishes.drop_last());
        assert forall|k: int| 0 <= k < covered(entries, wishes).len() implies some_entry_covers(
            entries,
            raw(#[trigger] covered(entries, wishes)[k]),
        ) by {
            if k < before.len() {
                assert(covered(entries, wishes)[k] == before[k]);
            }
        }
    }
}

/// An entry that covers a wish covers every name the wish covers.
proof fn covering_is_transitive(entry: Seq<u8>, wish: Seq<u8>, name: Seq<u8>)
    requires
        entry_covers(entry, wish),
        covers(wish, name),
    ensures
        covers(entry, name),
{
    if starred(entry) {
        let prefix = entry.drop_last();
        let whole = if starred(wish) { wish.drop_last() } else { wish };
        if starred(wish) {
            assert(name.subrange(0, prefix.len() as int) =~= name.subrange(0, whole.len() as int).subrange(
                0,
                prefix.len() as int,
            ));
        }
    }
}

proof fn narrowed_tools_stay_inside(
    entries: Seq<String>,
    wishes: Seq<String>,
    server: Seq<u8>,
    tool: Seq<u8>,
)
    requires
        some_covers(narrowed(entries, wishes), server, tool),
    ensures
        some_covers(entries, server, tool),
{
    if wishes.len() > 0 {
        if lists(entries, star()) {
            let i = choose|i: int| 0 <= i < entries.len() && raw(#[trigger] entries[i]) == star();
            assert(starts(tool, star().drop_last())) by {
                assert(tool.subrange(0, 0) =~= star().drop_last());
            }
            assert(covers_tool(raw(entries[i]), server, tool));
        } else {
            covered_are_covered(entries, wishes);
            let kept = covered(entries, wishes);
            let k = choose|k: int|
                0 <= k < kept.len() && covers_tool(raw(#[trigger] kept[k]), server, tool);
            let i = choose|i: int|
                0 <= i < entries.len() && entry_covers(raw(#[trigger] entries[i]), raw(kept[k]));
            if covers(raw(kept[k]), tool) {
                covering_is_transitive(raw(entries[i]), raw(kept[k]), tool);
            } else {
                covering_is_transitive(raw(entries[i]), raw(kept[k]), joined(server, tool));
            }
            assert(covers_tool(raw(entries[i]), server, tool));
        }
    }
}

proof fn narrowed_backends_stay_inside(entries: Seq<String>, wishes: Seq<String>, server: Seq<u8>)
    requires
        backends_well_formed(entries),
        reaches(narrowed(entries, wishes), server),
    ensures
        reaches(entries, server),
{
    if wishes.len() > 0 && !lists(entries, star()) {
        covered_are_covered(entries, wishes);
        let kept = covered(entries, wishes);
        let name = if lists(kept, star()) { star() } else { server };
        let k = choose|k: int| 0 <= k < kept.len() && raw(#[trigger] kept[k]) == name;
        let i = choose|i: int|
            0 <= i < entries.len() && entry_covers(raw(#[trigger] entries[i]), raw(kept[k]));
        assert(!starred(raw(entries[i])));
        assert(raw(entries[i]) == name);
    }
}

// ---------------------------------------------------------------------------
// (b) "Nothing matched" never means "everything is allowed".
// ---------------------------------------------------------------------------

/// A credential that lists no backend reaches none, and one whose allow list
/// covers nothing calls nothing, whatever the other rules say.
pub fn an_empty_list_lets_nothing_through(q: Question<'_, '_>)
    requires
        is_named(q),
        q.reach.is_some(),
        q.reach.unwrap().backends@.len() == 0 || (q.reach.unwrap().allowed_tools.is_some()
            && q.reach.unwrap().allowed_tools.unwrap()@.len() == 0),
{
    let answer = judge(q);
    assert(answer.is_err());
}

/// With a certificate policy in force, a caller no rule is about is refused,
/// and so is one with no certificate.
pub fn an_unmatched_certificate_lets_nothing_through(q: Question<'_, '_>)
    requires
        is_named(q),
        match q.certificate {
            CertificateGate::On(_, None) => true,
            CertificateGate::On(rules, Some(who)) => forall|j: int|
                0 <= j < rules@.len() ==> !is_about(#[trigger] rules@[j], who),
            CertificateGate::Off => false,
        },
{
    let answer = judge(q);
    assert(answer.is_err());
}

/// When agent tokens are required, no token and no matching scope both refuse.
pub fn an_unmatched_agent_scope_lets_nothing_through(q: Question<'_, '_>)
    requires
        is_named(q),
        match q.agent {
            AgentGate::On(None) => true,
            AgentGate::On(Some(scopes)) => forall|j: int|
                0 <= j < scopes@.len() ==> !scope_allows(
                    #[trigger] scopes@[j],
                    q.server.spec_bytes(),
                    q.tool.spec_bytes(),
                    Action::Execute,
                ),
            AgentGate::Off => false,
        },
{
    let answer = judge(q);
    assert(answer.is_err());
}

/// Where the operator set the tool policy to deny by default, a tool no entry
/// covers is refused.
pub fn an_unlisted_tool_is_refused_when_the_default_denies(q: Question<'_, '_>)
    requires
        is_named(q),
        q.tools.enabled,
        !q.tools.default_allow,
        !some_covers(q.tools.allow@, q.server.spec_bytes(), q.tool.spec_bytes()),
{
    let answer = judge(q);
    assert(answer.is_err());
}

/// A personal capability with no covering row is refused.
pub fn an_unmatched_grant_lets_nothing_through<'a>(
    owner: Option<Person<'a>>,
    ask: Option<GrantAsk<'a>>,
    rows: &[GrantRow<'a>],
)
    requires
        ask.is_some() ==> forall|j: int|
            0 <= j < rows@.len() ==> !row_covers(#[trigger] rows@[j], ask.unwrap()),
{
    let answer = clear_grant(Exposure::Personal, owner, ask, rows);
    assert(answer.is_err());
}

/// A rule that grants no backend issues no token, and a tool request that
/// overlaps nothing the rule grants issues none either.
pub fn an_empty_overlap_issues_no_token(rule: Granted, ask: Asked)
    requires
        rule.backends@.len() == 0 && ask.backends@.len() == 0 || (rule.tools@.len() > 0
            && ask.tools@.len() > 0 && narrowed(rule.tools@, ask.tools@).len() == 0),
{
    let answer = issue(rule, ask);
    assert(answer.is_err());
}

/// An identity no rule matches gets no rule.
pub fn an_unmatched_identity_gets_no_rule<'a>(rules: &[IdentityRule<'a>], who: Identity<'a>)
    requires
        forall|j: int|
            0 <= j < rules@.len() ==> rule_verdict(#[trigger] rules@[j], who) != RuleVerdict::Match,
{
    let choice = choose_rule(rules, &who);
    assert(!(choice is Applies));
}

// ---------------------------------------------------------------------------
// (c) An unverified email address never grants anything.
// ---------------------------------------------------------------------------

/// From the token to the rule, end to end: an address its provider did not
/// verify, or in a token meant for someone else, never brings its holder to a
/// rule that names an address or a domain, nor to any rule behind one. The
/// gateway's own assertion is the one other source, and there its sender must
/// have marked the address.
pub fn an_unverified_address_never_decides(
    facts: EmailFacts,
    (address, domain): (String, String),
    rules: &[IdentityRule],
    (issuer, groups): (&str, &[String]),
)
    requires
        !facts.audience_checked || (!facts.verified && (!facts.marked || !is_own_assertion(
            facts.issuer.spec_bytes(),
        ))),
{
    let trusted = trust_email(&facts, address, domain);
    assert(trusted.is_none());
    let who = Identity { issuer, groups, trusted_email: trusted.as_ref() };
    no_trusted_address_reaches_no_address_rule(rules, who);
}

/// An address decides only for the domain it is in.
pub fn an_address_decides_only_for_its_own_domain(facts: EmailFacts, address: String, domain: String)
    requires
        !belongs(raw(address), raw(domain)),
{
    let trusted = trust_email(&facts, address, domain);
    assert(trusted.is_none());
}

/// An identity without a trusted address never reaches a rule that names an
/// address or a domain, nor any rule behind it.
pub fn no_trusted_address_reaches_no_address_rule<'a>(
    rules: &[IdentityRule<'a>],
    who: Identity<'a>,
)
    requires
        who.trusted_email.is_none(),
{
    let choice = choose_rule(rules, &who);
    if let RuleChoice::Applies(at) = choice {
        assert(!asked(rules@[at as int].email) && !asked(rules@[at as int].domain));
        assert forall|j: int| 0 <= j < at implies rule_verdict(#[trigger] rules@[j], who)
            != RuleVerdict::Stop by {}
    }
}

// ---------------------------------------------------------------------------
// (d) Nobody becomes an admin without an admin credential.
// ---------------------------------------------------------------------------

/// Only the operator's bearer, a dashboard session, a key marked admin and an
/// identity mapped to admin hold any admin standing. Turning authentication
/// off, or coming in on a public path, never does.
pub fn admin_needs_an_admin_credential(credential: Credential, backends: &[String]) {
    let standing = admin_standing(makes_admin(credential), backends);
    assert(standing != AdminStanding::None ==> is_admin_credential(credential));
    assert(credential == Credential::AuthOff ==> standing == AdminStanding::None);
    assert(credential == Credential::PublicPath ==> standing == AdminStanding::None);
    assert(credential == (Credential::ApiKey { marked_admin: false }) ==> standing
        == AdminStanding::None);
    assert(credential == (Credential::Identity { mapped_admin: false }) ==> standing
        == AdminStanding::None);
}

/// A capability only an admin may call is refused without one.
pub fn an_admin_capability_needs_an_admin(credential: Credential, backends: &[String])
    requires
        !is_admin_credential(credential),
{
    let cleared = clear_admin(true, admin_standing(makes_admin(credential), backends));
    assert(cleared.is_none());
}

/// Gateway-wide powers need an admin whose scope is every backend.
pub fn a_scoped_admin_is_not_a_gateway_admin(credential: Credential, backends: &[String])
    requires
        backends@.len() > 0,
        !lists(backends@, star()),
{
    let standing = admin_standing(makes_admin(credential), backends);
    let wide = standing.is_gateway();
    assert(!wide);
}

// ---------------------------------------------------------------------------
// (e) Adding a restriction never adds access.
// ---------------------------------------------------------------------------

/// Every entry of `a` is an entry of `b`.
pub open spec fn entries_in(a: Seq<String>, b: Seq<String>) -> bool {
    forall|i: int| 0 <= i < a.len() ==> lists(b, raw(#[trigger] a[i]))
}

/// The credential lists of `tight` are those of `loose` with backends or
/// allowed tools taken away, an allow list added, or denied tools added.
pub open spec fn reach_tighter(tight: Option<Reach>, loose: Option<Reach>) -> bool {
    loose.is_some() ==> {
        let (t, l) = (tight.unwrap(), loose.unwrap());
        &&& tight.is_some()
        &&& entries_in(t.backends@, l.backends@)
        &&& (l.allowed_tools.is_some() ==> t.allowed_tools.is_some() && entries_in(
            t.allowed_tools.unwrap()@,
            l.allowed_tools.unwrap()@,
        ))
        &&& (l.denied_tools.is_some() ==> t.denied_tools.is_some() && entries_in(
            l.denied_tools.unwrap()@,
            t.denied_tools.unwrap()@,
        ))
    }
}

/// The policy was switched on, lost allow entries, gained deny entries, or
/// its default went from allow to deny.
pub open spec fn tools_tighter(tight: ToolRules, loose: ToolRules) -> bool {
    loose.enabled ==> {
        &&& tight.enabled
        &&& entries_in(tight.allow@, loose.allow@)
        &&& entries_in(loose.deny@, tight.deny@)
        &&& (tight.default_allow ==> loose.default_allow)
    }
}

/// The same certificate rule with allow entries taken away or deny entries
/// added.
pub open spec fn rule_tighter(tight: CertRule, loose: CertRule) -> bool {
    &&& forall|who: CertNames| is_about(tight, who) == #[trigger] is_about(loose, who)
    &&& entries_in(tight.allow.tools@, loose.allow.tools@)
    &&& entries_in(tight.allow.backends@, loose.allow.backends@)
    &&& entries_in(loose.deny.tools@, tight.deny.tools@)
    &&& entries_in(loose.deny.backends@, tight.deny.backends@)
}

pub open spec fn certificate_tighter(tight: CertificateGate, loose: CertificateGate) -> bool {
    match (tight, loose) {
        (_, CertificateGate::Off) => true,
        (CertificateGate::On(t, who), CertificateGate::On(l, same)) => {
            &&& who == same
            &&& t@.len() == l@.len()
            &&& forall|i: int| #![trigger t@[i]] #![trigger l@[i]]
                0 <= i < t@.len() ==> rule_tighter(t@[i], l@[i])
        },
        (CertificateGate::Off, CertificateGate::On(_, _)) => false,
    }
}

pub open spec fn agent_tighter(tight: AgentGate, loose: AgentGate) -> bool {
    match (tight, loose) {
        (_, AgentGate::Off) => true,
        (AgentGate::On(None), _) => true,
        (AgentGate::On(Some(t)), AgentGate::On(Some(l))) => forall|i: int|
            0 <= i < t@.len() ==> exists|j: int|
                0 <= j < l@.len() && #[trigger] l@[j] == #[trigger] t@[i],
        _ => false,
    }
}

/// `tight` asks about the same call as `loose`, under the same rules with
/// restrictions added.
pub open spec fn tighter(tight: Question<'_, '_>, loose: Question<'_, '_>) -> bool {
    &&& tight.server.spec_bytes() == loose.server.spec_bytes()
    &&& tight.tool.spec_bytes() == loose.tool.spec_bytes()
    &&& reach_tighter(tight.reach, loose.reach)
    &&& tools_tighter(*tight.tools, *loose.tools)
    &&& certificate_tighter(tight.certificate, loose.certificate)
    &&& agent_tighter(tight.agent, loose.agent)
}

/// A call the tightened rules let through, the rules let through before.
pub fn a_restriction_never_adds_access(tight: Question<'_, '_>, loose: Question<'_, '_>)
    requires
        tighter(tight, loose),
        is_named(tight),
{
    let after = judge(tight);
    let before = judge(loose);
    proof {
        if after.is_ok() {
            let (s, t) = (tight.server.spec_bytes(), tight.tool.spec_bytes());
            if loose.reach.is_some() {
                let (n, w) = (tight.reach.unwrap(), loose.reach.unwrap());
                fewer_backends(n.backends@, w.backends@, s);
                if w.allowed_tools.is_some() {
                    fewer_patterns(n.allowed_tools.unwrap()@, w.allowed_tools.unwrap()@, s, t);
                }
                if w.denied_tools.is_some() {
                    fewer_patterns(w.denied_tools.unwrap()@, n.denied_tools.unwrap()@, s, t);
                }
            }
            if loose.tools.enabled {
                fewer_patterns(tight.tools.allow@, loose.tools.allow@, s, t);
                fewer_patterns(loose.tools.deny@, tight.tools.deny@, s, t);
            }
            certificate_only_tightens(tight.certificate, loose.certificate, s, t);
            assert(agent_admits(loose.agent, s, t));
            assert(admits(loose));
        }
    }
    assert(after.is_ok() ==> before.is_ok());
}

proof fn fewer_patterns(few: Seq<String>, many: Seq<String>, server: Seq<u8>, tool: Seq<u8>)
    requires
        entries_in(few, many),
    ensures
        some_covers(few, server, tool) ==> some_covers(many, server, tool),
{
    if some_covers(few, server, tool) {
        let i = choose|i: int| 0 <= i < few.len() && covers_tool(raw(#[trigger] few[i]), server, tool);
        assert(lists(many, raw(few[i])));
    }
}

proof fn fewer_backends(few: Seq<String>, many: Seq<String>, server: Seq<u8>)
    requires
        entries_in(few, many),
    ensures
        reaches(few, server) ==> reaches(many, server),
{
    if reaches(few, server) {
        let name = if lists(few, star()) { star() } else { server };
        let i = choose|i: int| 0 <= i < few.len() && raw(#[trigger] few[i]) == name;
        assert(lists(many, raw(few[i])));
    }
}

proof fn fewer_globs(few: Seq<String>, many: Seq<String>, name: Seq<u8>)
    requires
        entries_in(few, many),
    ensures
        some_glob(few, name) ==> some_glob(many, name),
{
    if some_glob(few, name) {
        let i = choose|i: int|
            0 <= i < few.len() && crate::certificate::glob(raw(#[trigger] few[i]), name);
        assert(lists(many, raw(few[i])));
    }
}

proof fn certificate_only_tightens(
    tight: CertificateGate,
    loose: CertificateGate,
    server: Seq<u8>,
    tool: Seq<u8>,
)
    requires
        certificate_tighter(tight, loose),
        certificate_admits(tight, server, tool),
    ensures
        certificate_admits(loose, server, tool),
{
    if let (CertificateGate::On(t, Some(who)), CertificateGate::On(l, _)) = (tight, loose) {
        let at = choose|at: int| #[trigger]
            is_first_about(t@, who, at) && rule_allows(t@[at], server, tool);
        assert(rule_tighter(t@[at], l@[at]));
        assert forall|j: int| 0 <= j < at implies !is_about(#[trigger] l@[j], who) by {
            assert(rule_tighter(t@[j], l@[j]));
            assert(!is_about(t@[j], who));
        }
        assert(is_first_about(l@, who, at));
        fewer_globs(t@[at].allow.tools@, l@[at].allow.tools@, tool);
        fewer_globs(t@[at].allow.backends@, l@[at].allow.backends@, server);
        fewer_globs(l@[at].deny.tools@, t@[at].deny.tools@, tool);
        fewer_globs(l@[at].deny.backends@, t@[at].deny.backends@, server);
    }
}

// ---------------------------------------------------------------------------
// (f) A permit exists only when every decision said yes, and is for that call.
// ---------------------------------------------------------------------------

/// The one way from a question to a permit, end to end.
pub fn a_permit_means_every_decision_said_yes<'a>(
    q: Question<'a, 'a>,
    destination: Destination,
    (needs_admin, credential, backends): (bool, Credential, &[String]),
    (owner, ask, rows): (Option<Person<'a>>, Option<GrantAsk<'a>>, &[GrantRow<'a>]),
    scan: Scan,
    (other_server, other_tool): (&str, &str),
) {
    let Ok(judged) = judge(q) else { return };
    let Some(caller) = judged.towards(destination) else { return };
    let Some(admin) = clear_admin(needs_admin, admin_standing(makes_admin(credential), backends)) else { return };
    let Ok(grant) = clear_grant(Exposure::Personal, owner, ask, rows) else { return };
    let Some(content) = clear_content(scan) else { return };
    let Some(permit) = permit(caller, admin, grant, content) else { return };
    assert(admits(q));
    assert(destination != Destination::Refused);
    assert(needs_admin ==> is_admin_credential(credential));
    assert(ask.is_some() && exists|i: int|
        0 <= i < rows@.len() && row_covers(#[trigger] rows@[i], ask.unwrap()));
    assert(scan != Scan::Blocked);
    let right = permit.covers(q.server, q.tool);
    assert(right);
    let wrong = permit.covers(other_server, other_tool);
    let judged_by_grants = permit.is_for_a_capability();
    assert(judged_by_grants);
    assert(wrong ==> other_server.spec_bytes() == q.server.spec_bytes()
        && other_tool.spec_bytes() == q.tool.spec_bytes());
}

/// Whatever permit exists, however it was come by, four decisions said yes.
pub proof fn every_permit_has_grounds(tracked permit: &Permit)
    ensures
        permit.grounds_hold(),
{
    permit.show_grounds();
}

/// A permit made without asking the grants never opens the door to a
/// capability, whose tools may be someone's own.
pub fn an_unasked_grant_opens_no_capability(caller: Cleared, admin: AdminCleared, content: ContentCleared) {
    if let Some(permit) = permit(caller, admin, no_grant_needed(), content) {
        let opens = permit.is_for_a_capability();
        assert(!opens);
    }
}

/// Nobody but the person who started this process calls a capability without
/// the grants having been asked.
pub fn only_the_local_operator_skips_the_grants(credential: Credential) {
    if let Some(cleared) = clear_own_capability(credential) {
        assert(credential == Credential::LocalOperator);
        assert(!(credential == Credential::AuthOff || credential == Credential::PublicPath));
    }
}

/// Nor does it cover a call a capability's definition makes.
pub fn a_definition_calls_only_under_a_capability_permit(permit: Permit, server: &str, tool: &str) {
    let opens = permit.is_for_a_capability();
    let call = permit.for_its_definition(server, tool);
    assert(call.is_some() ==> opens);
}

/// The door for everything but tool calls never carries one.
pub fn the_other_door_never_carries_a_tool_call(method: &str) {
    if let Some(other) = OtherMethod::new(method) {
        let name = other.as_str();
        assert(!crate::name::calls_a_tool(name.spec_bytes()));
        assert(name.spec_bytes() == method.spec_bytes());
    }
}

// ---------------------------------------------------------------------------
// (g) A web page on someone else's name is not answered.
// ---------------------------------------------------------------------------

/// DNS rebinding: a request addressed to a name that is neither loopback nor
/// one the operator configured is refused, wherever the gateway listens.
pub fn a_rebound_name_is_refused(facts: HostFacts)
    requires
        !facts.numeric,
        !facts.loopback,
        facts.public != Some(true),
        !facts.hosted,
{
    let admitted = host_admitted(facts);
    assert(!admitted);
}

/// A script on another origin is refused, and so is any request the browser
/// calls cross-site, unless it is the hosted sign-in return.
pub fn another_sites_page_is_refused(facts: OriginFacts)
    requires
        !facts.own_loopback,
        !facts.public,
        !facts.hosted,
        facts.bind_is_loopback || !facts.same_numeric_address,
{
    let admitted = origin_admitted(facts);
    assert(!admitted);
    let cross = fetch_site_admitted(FetchSite::Other, false);
    assert(!cross);
}

}
