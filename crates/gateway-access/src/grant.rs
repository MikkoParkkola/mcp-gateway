// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! Identity grants: who may call a capability that belongs to a person.

use crate::text::same;
#[cfg(verus_only)]
use vstd::prelude::*;
#[cfg(verus_only)]
use vstd::string::*;

/// Who a capability is for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(verus_only, verus_verify)]
pub enum Exposure {
    /// Anyone the other checks admit.
    Public,
    /// Shared by the gateway's users, as before personal capabilities existed.
    Shared,
    /// One person: needs that person's live grant.
    Personal,
}

/// A person, by the authority that vouches for them.
#[derive(Debug, Clone, Copy)]
#[cfg_attr(verus_only, verus_verify)]
pub struct Person<'a> {
    /// The identity authority.
    pub authority: &'a str,
    /// The identifier inside that authority.
    pub subject: &'a str,
}

/// How an agent was proven.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(verus_only, verus_verify)]
pub enum AgentProof {
    /// A client certificate.
    Certificate,
    /// A validated agent token.
    Token,
}

/// A proven agent.
#[derive(Debug, Clone, Copy)]
#[cfg_attr(verus_only, verus_verify)]
pub struct Agent<'a> {
    /// How it was proven.
    pub proof: AgentProof,
    /// Its identifier there.
    pub id: &'a str,
}

/// What a grant row lets its person do, or what a call asks to do.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(verus_only, verus_verify)]
pub enum GrantReach {
    /// Capabilities declared read-only.
    Read,
    /// Any call to the capability.
    Execute,
    /// Any operation.
    Any,
}

/// A point in time: whole seconds, then nanoseconds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(verus_only, verus_verify)]
pub struct Moment {
    /// Seconds since 1970.
    pub seconds: i64,
    /// Nanoseconds inside that second.
    pub nanos: u32,
}

/// One grant row, as the decision reads it.
#[derive(Debug, Clone, Copy)]
#[cfg_attr(verus_only, verus_verify)]
pub struct GrantRow<'a> {
    /// The row was taken back.
    pub revoked: bool,
    /// When it ends, if it ends.
    pub expires: Option<Moment>,
    /// Who it is for.
    pub person: Person<'a>,
    /// Whose capability it is about, if it says.
    pub owner: Option<Person<'a>>,
    /// The one agent it is for; `None` for any agent.
    pub agent: Option<Agent<'a>>,
    /// The capability.
    pub capability: &'a str,
    /// The one tool it is for; `None` for every tool of the capability.
    pub tool: Option<&'a str>,
    /// What it lets the person do.
    pub reach: GrantReach,
}

/// One call, as the grants judge it.
#[derive(Debug, Clone, Copy)]
#[cfg_attr(verus_only, verus_verify)]
pub struct GrantAsk<'a> {
    /// The caller.
    pub person: Person<'a>,
    /// The calling agent, when one was proven.
    pub agent: Option<Agent<'a>>,
    /// The capability called.
    pub capability: &'a str,
    /// The tool called.
    pub tool: Option<&'a str>,
    /// What the call does.
    pub reach: GrantReach,
    /// Now.
    pub now: Moment,
}

/// Why a personal capability was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(verus_only, verus_verify)]
pub enum GrantRefusal {
    /// The caller proved no identity.
    NoIdentity,
    /// The capability names no owner.
    NoOwner,
    /// It belongs to someone else.
    NotTheOwner,
    /// No live row covers the call.
    NoGrant,
}

/// Why a call needs no grant, or which row gave it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(verus_only, verus_verify)]
pub enum GrantBasis {
    /// The capability is public.
    Public,
    /// The capability is shared.
    Shared,
    /// This row covers the call.
    Row(usize),
    /// The person who started this process calls their own capability.
    LocalOperator,
}

#[cfg(verus_only)]
verus! {

pub open spec fn same_person(a: Person, b: Person) -> bool {
    a.authority.spec_bytes() == b.authority.spec_bytes() && a.subject.spec_bytes()
        == b.subject.spec_bytes()
}

/// `a` is strictly after `b`.
pub open spec fn after(a: Moment, b: Moment) -> bool {
    a.seconds > b.seconds || (a.seconds == b.seconds && a.nanos > b.nanos)
}

pub open spec fn reach_covers(held: GrantReach, wanted: GrantReach) -> bool {
    held == wanted || held == GrantReach::Any || (held == GrantReach::Execute && wanted
        == GrantReach::Read)
}

pub open spec fn agent_covers(named: Option<Agent>, calling: Option<Agent>) -> bool {
    named.is_some() ==> {
        &&& calling.is_some()
        &&& named.unwrap().proof == calling.unwrap().proof
        &&& named.unwrap().id.spec_bytes() == calling.unwrap().id.spec_bytes()
    }
}

/// The row is live and about this call.
pub open spec fn row_covers(row: GrantRow, ask: GrantAsk) -> bool {
    &&& !row.revoked
    &&& (row.expires.is_some() ==> after(row.expires.unwrap(), ask.now))
    &&& same_person(row.person, ask.person)
    &&& (row.owner.is_some() ==> same_person(row.owner.unwrap(), ask.person))
    &&& agent_covers(row.agent, ask.agent)
    &&& row.capability.spec_bytes() == ask.capability.spec_bytes()
    &&& (row.tool.is_some() ==> ask.tool.is_some() && row.tool.unwrap().spec_bytes()
        == ask.tool.unwrap().spec_bytes())
    &&& reach_covers(row.reach, ask.reach)
}

/// The caller may call the capability: it is not personal, or the caller owns
/// it and holds a live row for this call.
pub open spec fn grant_allows(
    exposure: Exposure,
    owner: Option<Person>,
    ask: Option<GrantAsk>,
    rows: Seq<GrantRow>,
) -> bool {
    exposure != Exposure::Personal || {
        &&& ask.is_some()
        &&& owner.is_some()
        &&& same_person(owner.unwrap(), ask.unwrap().person)
        &&& exists|i: int| 0 <= i < rows.len() && row_covers(#[trigger] rows[i], ask.unwrap())
    }
}

/// What the answer names: the first covering row, or what was missing.
pub open spec fn is_grant_answer(
    exposure: Exposure,
    owner: Option<Person>,
    ask: Option<GrantAsk>,
    rows: Seq<GrantRow>,
    answer: Result<GrantBasis, GrantRefusal>,
) -> bool {
    match answer {
        Ok(GrantBasis::Public) => exposure == Exposure::Public,
        Ok(GrantBasis::Shared) => exposure == Exposure::Shared,
        Ok(GrantBasis::LocalOperator) => false,
        Ok(GrantBasis::Row(i)) => {
            &&& exposure == Exposure::Personal
            &&& i < rows.len()
            &&& row_covers(rows[i as int], ask.unwrap())
            &&& forall|j: int| 0 <= j < i ==> !row_covers(#[trigger] rows[j], ask.unwrap())
        },
        Err(GrantRefusal::NoIdentity) => ask.is_none(),
        Err(GrantRefusal::NoOwner) => ask.is_some() && owner.is_none(),
        Err(GrantRefusal::NotTheOwner) => ask.is_some() && owner.is_some()
            && !same_person(owner.unwrap(), ask.unwrap().person),
        Err(GrantRefusal::NoGrant) => ask.is_some() && owner.is_some()
            && same_person(owner.unwrap(), ask.unwrap().person),
    }
}

}

#[cfg_attr(verus_only, verus_spec(yes =>
    ensures yes == same_person(*a, *b),
))]
fn is_same_person(a: &Person<'_>, b: &Person<'_>) -> bool {
    same(a.authority, b.authority) && same(a.subject, b.subject)
}

#[cfg_attr(verus_only, verus_spec(yes =>
    ensures yes == after(a, b),
))]
fn is_after(a: Moment, b: Moment) -> bool {
    a.seconds > b.seconds || (a.seconds == b.seconds && a.nanos > b.nanos)
}

impl GrantReach {
    /// Whether holding this reach covers `wanted`.
    #[must_use]
    #[cfg_attr(verus_only, verus_spec(yes =>
        ensures yes == reach_covers(self, wanted),
    ))]
    pub fn covers(self, wanted: Self) -> bool {
        match (self, wanted) {
            (Self::Any, _)
            | (Self::Execute, Self::Execute | Self::Read)
            | (Self::Read, Self::Read) => true,
            _ => false,
        }
    }
}

#[cfg_attr(verus_only, verus_spec(yes =>
    ensures yes == agent_covers(named, calling),
))]
fn agent_is(named: Option<Agent<'_>>, calling: Option<Agent<'_>>) -> bool {
    match (named, calling) {
        (None, _) => true,
        (Some(_), None) => false,
        (Some(named), Some(calling)) => {
            let same_proof = match (named.proof, calling.proof) {
                (AgentProof::Certificate, AgentProof::Certificate)
                | (AgentProof::Token, AgentProof::Token) => true,
                _ => false,
            };
            same_proof && same(named.id, calling.id)
        }
    }
}

impl GrantRow<'_> {
    /// Whether this row is live and about this call.
    #[must_use]
    #[cfg_attr(verus_only, verus_spec(yes =>
        ensures yes == row_covers(*self, *ask),
    ))]
    pub fn covers(&self, ask: &GrantAsk<'_>) -> bool {
        let live = match self.expires {
            Some(end) => is_after(end, ask.now),
            None => true,
        };
        let owned = match self.owner {
            Some(owner) => is_same_person(&owner, &ask.person),
            None => true,
        };
        let tool = match (self.tool, ask.tool) {
            (None, _) => true,
            (Some(_), None) => false,
            (Some(named), Some(called)) => same(named, called),
        };
        !self.revoked
            && live
            && owned
            && tool
            && is_same_person(&self.person, &ask.person)
            && agent_is(self.agent, ask.agent)
            && same(self.capability, ask.capability)
            && self.reach.covers(ask.reach)
    }
}

/// Whether the caller may call a capability. `rows` are the grants in the
/// order they are read; the first that covers the call is named.
#[cfg_attr(verus_only, verus_spec(basis =>
    ensures
        basis.is_ok() == grant_allows(exposure, owner, ask, rows@),
        is_grant_answer(exposure, owner, ask, rows@, basis),
))]
pub fn judge_grant(
    exposure: Exposure,
    owner: Option<Person<'_>>,
    ask: Option<GrantAsk<'_>>,
    rows: &[GrantRow<'_>],
) -> Result<GrantBasis, GrantRefusal> {
    match exposure {
        Exposure::Public => return Ok(GrantBasis::Public),
        Exposure::Shared => return Ok(GrantBasis::Shared),
        Exposure::Personal => {}
    }
    let Some(asked) = ask else {
        return Err(GrantRefusal::NoIdentity);
    };
    let Some(holder) = owner else {
        return Err(GrantRefusal::NoOwner);
    };
    if !is_same_person(&holder, &asked.person) {
        return Err(GrantRefusal::NotTheOwner);
    }
    let mut i = 0;
    #[cfg_attr(verus_only, verus_spec(
        invariant
            i <= rows.len(),
            exposure == Exposure::Personal,
            ask == Some(asked),
            owner == Some(holder),
            same_person(holder, asked.person),
            forall|j: int| 0 <= j < i ==> !row_covers(#[trigger] rows@[j], asked),
        decreases rows.len() - i,
    ))]
    while i < rows.len() {
        if rows[i].covers(&asked) {
            return Ok(GrantBasis::Row(i));
        }
        i += 1;
    }
    Err(GrantRefusal::NoGrant)
}
