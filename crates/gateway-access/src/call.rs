// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! The judgement of one call by every rule in force for its caller.
//!
//! [`judge`] answers for the caller, [`Judged::towards`] for the address the
//! call goes to. What passes both is a [`Cleared`], the first of the four
//! clearances a [`Permit`](crate::permit::Permit) is made from.

use crate::agent::{Action, AgentScope, agent_may};
use crate::certificate::{CertNames, CertRule, judge_certificate};
use crate::name::is_plain_name;
use crate::scope::{Reach, ToolScope, reaches_backend, tool_scope};
use crate::tools::{ToolRules, ToolVerdict};
#[cfg(verus_only)]
use crate::{
    agent::some_scope_allows,
    certificate::{cert_allows, is_about, is_first_about},
    name::plain,
    scope::{reaches, tool_scope_of},
    tools::{tool_verdict, verdict_allows},
};
#[cfg(verus_only)]
use vstd::prelude::*;
#[cfg(verus_only)]
use vstd::string::*;

/// The certificate policy, if one is in force.
#[derive(Debug, Clone, Copy)]
#[cfg_attr(verus_only, verus_verify)]
pub enum CertificateGate<'a> {
    /// No certificate policy, or one with no rules.
    Off,
    /// These rules, and the names on the caller's verified certificate.
    On(&'a [CertRule], Option<CertNames<'a>>),
}

/// The agent-token requirement, if it is in force.
#[derive(Debug, Clone, Copy)]
#[cfg_attr(verus_only, verus_verify)]
pub enum AgentGate<'a> {
    /// Agent tokens are not required.
    Off,
    /// They are; the scopes of the caller's validated token, if it has one.
    On(Option<&'a [AgentScope<'a>]>),
}

/// One call and every rule in force for it.
#[derive(Debug, Clone, Copy)]
#[cfg_attr(verus_only, verus_verify)]
pub struct Question<'a, 'r> {
    /// The backend called.
    pub server: &'a str,
    /// The tool called.
    pub tool: &'a str,
    /// The caller's credential lists. `None` for a caller that has no
    /// credential scope: the local program that started the gateway.
    pub reach: Option<Reach<'r>>,
    /// The operator's tool policy.
    pub tools: &'r ToolRules,
    /// The certificate policy.
    pub certificate: CertificateGate<'r>,
    /// The agent-token requirement.
    pub agent: AgentGate<'r>,
}

/// The first check that refused a call.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(verus_only, verus_verify)]
pub enum Refusal {
    /// The tool's name has bytes a name may not have.
    Name,
    /// The credential does not reach the backend.
    Backend,
    /// The tool policy denies the tool by an entry.
    ToolDenied,
    /// The tool policy denies what no entry covers.
    ToolNotListed,
    /// The credential's allow list does not cover the tool.
    NotInAllowList,
    /// The credential's deny list covers the tool.
    InDenyList,
    /// The certificate policy refuses, by this rule if one matched.
    Certificate(Option<usize>),
    /// Agent tokens are required and the caller has none.
    NoAgent,
    /// The agent token's scopes do not permit the call.
    AgentScope,
}

/// What the address check said about the backend.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(verus_only, verus_verify)]
pub enum Destination {
    /// The address is the operator's own setting and is not judged again.
    Trusted,
    /// The address was judged and accepted.
    Accepted,
    /// The address was judged and refused.
    Refused,
}

/// The caller's rules let the call through; its destination is still open.
#[cfg_attr(not(verus_only), derive(Debug))]
#[cfg_attr(verus_only, verus_verify)]
pub struct Judged<'a> {
    server: &'a str,
    tool: &'a str,
    named: bool,
    by_allow_list: bool,
    certificate_rule: Option<usize>,
    #[cfg(verus_only)]
    admitted: Ghost<bool>,
}

/// The caller may call this tool.
#[cfg_attr(not(verus_only), derive(Debug))]
#[cfg_attr(verus_only, verus_verify)]
#[must_use]
pub struct Cleared<'a> {
    server: &'a str,
    tool: &'a str,
    named: bool,
    #[cfg(verus_only)]
    admitted: Ghost<bool>,
}

#[cfg(verus_only)]
verus! {

pub open spec fn certificate_admits(gate: CertificateGate, server: Seq<u8>, tool: Seq<u8>) -> bool {
    match gate {
        CertificateGate::Off => true,
        CertificateGate::On(rules, who) => cert_allows(rules@, who, server, tool),
    }
}

pub open spec fn agent_admits(gate: AgentGate, server: Seq<u8>, tool: Seq<u8>) -> bool {
    match gate {
        AgentGate::Off => true,
        AgentGate::On(None) => false,
        AgentGate::On(Some(scopes)) => some_scope_allows(scopes@, server, tool, Action::Execute),
    }
}

pub open spec fn reach_admits(reach: Option<Reach>, server: Seq<u8>, tool: Seq<u8>) -> bool {
    reach.is_some() ==> {
        let lists = reach.unwrap();
        &&& reaches(lists.backends@, server)
        &&& tool_scope_of(lists.allowed_tools, lists.denied_tools, server, tool)
            == ToolScope::Inside
    }
}

/// Every rule in force admits the call.
pub open spec fn admits(q: Question) -> bool {
    let (server, tool) = (q.server.spec_bytes(), q.tool.spec_bytes());
    &&& server.len() > 0
    &&& plain(tool)
    &&& reach_admits(q.reach, server, tool)
    &&& verdict_allows(tool_verdict(*q.tools, server, tool))
    &&& certificate_admits(q.certificate, server, tool)
    &&& agent_admits(q.agent, server, tool)
}

/// The first check that refuses a named call, in the order they are read.
pub open spec fn is_refusal(q: Question, refusal: Refusal) -> bool {
    let (server, tool) = (q.server.spec_bytes(), q.tool.spec_bytes());
    let name = plain(tool);
    let backend = q.reach.is_some() ==> reaches(q.reach.unwrap().backends@, server);
    let policy = tool_verdict(*q.tools, server, tool);
    let scope = if q.reach.is_some() {
        tool_scope_of(q.reach.unwrap().allowed_tools, q.reach.unwrap().denied_tools, server, tool)
    } else {
        ToolScope::Inside
    };
    let inside = name && backend && verdict_allows(policy) && scope == ToolScope::Inside;
    let certified = inside && certificate_admits(q.certificate, server, tool);
    match refusal {
        Refusal::Name => !name,
        Refusal::Backend => name && !backend,
        Refusal::ToolDenied => name && backend && policy == ToolVerdict::DenyList,
        Refusal::ToolNotListed => name && backend && policy == ToolVerdict::DefaultDeny,
        Refusal::NotInAllowList => name && backend && verdict_allows(policy) && scope
            == ToolScope::NotAllowed,
        Refusal::InDenyList => name && backend && verdict_allows(policy) && scope
            == ToolScope::Denied,
        Refusal::Certificate(rule) => {
            &&& inside
            &&& !certificate_admits(q.certificate, server, tool)
            &&& match (q.certificate, rule) {
                (CertificateGate::On(rules, Some(who)), Some(at)) => is_first_about(
                    rules@, who, at as int),
                (CertificateGate::On(rules, Some(who)), None) => forall|j: int|
                    0 <= j < rules@.len() ==> !is_about(#[trigger] rules@[j], who),
                (CertificateGate::On(_, None), _) => rule.is_none(),
                (CertificateGate::Off, _) => false,
            }
        },
        Refusal::NoAgent => certified && q.agent == AgentGate::On(None),
        Refusal::AgentScope => certified && q.agent is On && q.agent != AgentGate::On(None)
            && !agent_admits(q.agent, server, tool),
    }
}

/// The certificate rule that admitted a named call: the first one about the
/// caller's certificate, or none when that policy is off.
pub open spec fn is_certifier(q: Question, rule: Option<usize>) -> bool {
    match (q.certificate, rule) {
        (CertificateGate::On(rules, Some(who)), Some(at)) => is_named(q) && is_first_about(
            rules@, who, at as int),
        (CertificateGate::On(_, _), _) => rule.is_none() && !is_named(q),
        (CertificateGate::Off, _) => rule.is_none(),
    }
}

/// Neither part of the name is empty.
pub open spec fn names_both(server: Seq<u8>, tool: Seq<u8>) -> bool {
    server.len() > 0 && tool.len() > 0
}

/// The call names both a server and a tool.
pub open spec fn is_named(q: Question) -> bool {
    names_both(q.server.spec_bytes(), q.tool.spec_bytes())
}

impl<'a> Judged<'a> {
    #[verifier::type_invariant]
    spec fn sound(self) -> bool {
        &&& self.named == names_both(self.server.spec_bytes(), self.tool.spec_bytes())
        &&& self.named ==> self.admitted@ && plain(self.tool.spec_bytes())
    }

    pub closed spec fn server_bytes(self) -> Seq<u8> {
        self.server.spec_bytes()
    }

    pub closed spec fn tool_bytes(self) -> Seq<u8> {
        self.tool.spec_bytes()
    }

    /// Whether every rule in force admits the call it was judged as.
    pub closed spec fn admitted(self) -> bool {
        self.admitted@
    }

    /// It is the answer about the call `q` asks about.
    pub open spec fn is_about(self, q: Question) -> bool {
        &&& self.server_bytes() == q.server.spec_bytes()
        &&& self.tool_bytes() == q.tool.spec_bytes()
        &&& self.admitted() == admits(q)
    }

    pub closed spec fn listed(self) -> bool {
        self.by_allow_list
    }

    pub closed spec fn certified_by(self) -> Option<usize> {
        self.certificate_rule
    }
}

impl<'a> Cleared<'a> {
    #[verifier::type_invariant]
    spec fn sound(self) -> bool {
        &&& self.named == names_both(self.server.spec_bytes(), self.tool.spec_bytes())
        &&& self.named ==> self.admitted@ && plain(self.tool.spec_bytes())
    }

    pub closed spec fn server_bytes(self) -> Seq<u8> {
        self.server.spec_bytes()
    }

    pub closed spec fn tool_bytes(self) -> Seq<u8> {
        self.tool.spec_bytes()
    }

    /// Whether every rule in force admits the call it was judged as.
    pub closed spec fn admitted(self) -> bool {
        self.admitted@
    }

    pub closed spec fn names_both(self) -> bool {
        self.named
    }

    pub proof fn show_sound(tracked &self)
        ensures
            self.names_both() == names_both(self.server_bytes(), self.tool_bytes()),
            self.names_both() ==> self.admitted() && plain(self.tool_bytes()),
    {
        use_type_invariant(self);
    }
}

}

/// Judge a call by every rule in force for its caller, in this order: the
/// tool's name, the credential's backends, the operator's tool policy, the
/// credential's tool lists, the certificate policy, the agent token. The first
/// refusal is the answer.
///
/// A call that names no server or no tool has nothing to judge. It passes
/// here, and [`permit`] never lets it be sent.
#[cfg_attr(verus_only, verus_spec(answer =>
    ensures
        match answer {
            Ok(judged) => {
                &&& judged.is_about(q)
                &&& (is_named(q) ==> admits(q))
                &&& judged.listed() == (is_named(q) && tool_verdict(
                    *q.tools, q.server.spec_bytes(), q.tool.spec_bytes()) == ToolVerdict::AllowList)
                &&& is_certifier(q, judged.certified_by())
            },
            Err(refusal) => is_named(q) && !admits(q) && is_refusal(q, refusal),
        },
))]
pub fn judge<'a>(q: Question<'a, '_>) -> Result<Judged<'a>, Refusal> {
    let (server, tool) = (q.server, q.tool);
    let named = !server.as_bytes().is_empty() && !tool.as_bytes().is_empty();
    if !named {
        return Ok(Judged {
            server,
            tool,
            named,
            by_allow_list: false,
            certificate_rule: None,
            #[cfg(verus_only)]
            admitted: verus_exec_expr!(Ghost(admits(q))),
        });
    }
    if !is_plain_name(tool) {
        return Err(Refusal::Name);
    }
    if let Some(reach) = q.reach {
        if !reaches_backend(reach.backends, server) {
            return Err(Refusal::Backend);
        }
    }
    let policy = q.tools.judge(server, tool);
    match policy {
        ToolVerdict::DenyList => return Err(Refusal::ToolDenied),
        ToolVerdict::DefaultDeny => return Err(Refusal::ToolNotListed),
        ToolVerdict::Off | ToolVerdict::AllowList | ToolVerdict::Default => {}
    }
    if let Some(reach) = q.reach {
        match tool_scope(reach.allowed_tools, reach.denied_tools, server, tool) {
            ToolScope::NotAllowed => return Err(Refusal::NotInAllowList),
            ToolScope::Denied => return Err(Refusal::InDenyList),
            ToolScope::Inside => {}
        }
    }
    let certificate_rule = match q.certificate {
        CertificateGate::Off => None,
        CertificateGate::On(rules, who) => {
            let verdict = judge_certificate(rules, who, server, tool);
            if !verdict.allowed {
                return Err(Refusal::Certificate(verdict.rule));
            }
            verdict.rule
        }
    };
    match q.agent {
        AgentGate::Off => {}
        AgentGate::On(None) => return Err(Refusal::NoAgent),
        AgentGate::On(Some(scopes)) => {
            if !agent_may(scopes, server, tool, Action::Execute) {
                return Err(Refusal::AgentScope);
            }
        }
    }
    let by_allow_list = match policy {
        ToolVerdict::AllowList => true,
        _ => false,
    };
    Ok(Judged {
        server,
        tool,
        named,
        by_allow_list,
        certificate_rule,
        #[cfg(verus_only)]
        admitted: verus_exec_expr!(Ghost(admits(q))),
    })
}

impl<'a> Judged<'a> {
    /// Whether an entry of the tool policy's allow list admitted the call.
    #[must_use]
    #[cfg_attr(verus_only, verus_spec(yes =>
        ensures yes == self.listed(),
    ))]
    pub fn by_allow_list(&self) -> bool {
        self.by_allow_list
    }

    /// The certificate rule that admitted the call, if that policy is in force.
    #[must_use]
    #[cfg_attr(verus_only, verus_spec(rule =>
        ensures rule == self.certified_by(),
    ))]
    pub fn certificate_rule(&self) -> Option<usize> {
        self.certificate_rule
    }

    /// The caller's clearance, once the destination is judged: `None` when
    /// its address was refused.
    #[must_use]
    #[cfg_attr(verus_only, verus_spec(cleared =>
        ensures
            cleared.is_some() == (destination != Destination::Refused),
            cleared.is_some() ==> {
                &&& cleared.unwrap().server_bytes() == self.server_bytes()
                &&& cleared.unwrap().tool_bytes() == self.tool_bytes()
                &&& cleared.unwrap().admitted() == self.admitted()
            },
    ))]
    pub fn towards(self, destination: Destination) -> Option<Cleared<'a>> {
        #[cfg(verus_only)]
        proof! { use_type_invariant(&self); }
        match destination {
            Destination::Refused => None,
            Destination::Trusted | Destination::Accepted => Some(Cleared {
                server: self.server,
                tool: self.tool,
                named: self.named,
                #[cfg(verus_only)]
                admitted: self.admitted,
            }),
        }
    }
}

impl<'a> Cleared<'a> {
    /// The backend it is about.
    #[cfg_attr(verus_only, verus_spec(server =>
        ensures server.spec_bytes() == self.server_bytes(),
    ))]
    pub fn server(&self) -> &'a str {
        self.server
    }

    /// The tool it is about.
    #[cfg_attr(verus_only, verus_spec(tool =>
        ensures tool.spec_bytes() == self.tool_bytes(),
    ))]
    pub fn tool(&self) -> &'a str {
        self.tool
    }

    /// Whether the call named both a server and a tool. One that did not was
    /// never judged, and gets no permit.
    #[cfg_attr(verus_only, verus_spec(yes =>
        ensures yes == self.names_both(),
    ))]
    pub fn is_named(&self) -> bool {
        self.named
    }
}
