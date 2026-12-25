// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! The permit without which no tool call is sent, and what it is made from.
//!
//! A [`Permit`] takes four clearances, each of which exists only because one
//! decision in this crate said yes: the caller may call the tool
//! ([`Cleared`]), the admin rule let it through ([`AdminCleared`]), the
//! identity grants did ([`GrantCleared`]) and the content scan did
//! ([`ContentCleared`]). None has a public constructor, and none can be
//! copied, so code outside this crate cannot make a permit any other way.
//!
//! Under the prover each value also carries the answer it stands for, with an
//! invariant that the rules answered it yes. Those fields do not exist in a
//! normal build.

use crate::admin::Credential;
use crate::call::Cleared;
#[cfg(verus_only)]
use crate::call::names_both;
use crate::grant::{Exposure, GrantAsk, GrantBasis, GrantRefusal, GrantRow, Person, judge_grant};
#[cfg(verus_only)]
use crate::grant::{grant_allows, is_grant_answer};
use crate::name::names_a_tool_call;
#[cfg(verus_only)]
use crate::name::{calls_a_tool, plain};
use crate::scope::AdminStanding;
#[cfg(verus_only)]
use crate::text::raw;
use crate::text::same;
#[cfg(verus_only)]
use vstd::prelude::*;
#[cfg(verus_only)]
use vstd::string::*;

/// What the content scan of the outgoing call said.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(verus_only, verus_verify)]
pub enum Scan {
    /// No scan is configured.
    Off,
    /// Nothing found.
    Clean,
    /// Found something the operator asked only to be warned of.
    Warned,
    /// Refused.
    Blocked,
}

/// The admin rule let the call through.
#[cfg_attr(not(verus_only), derive(Debug))]
#[cfg_attr(verus_only, verus_verify)]
#[must_use]
pub struct AdminCleared {
    #[cfg(verus_only)]
    asked: Ghost<(bool, AdminStanding)>,
}

/// The identity grants let the call through.
#[cfg_attr(not(verus_only), derive(Debug))]
#[cfg_attr(verus_only, verus_verify)]
#[must_use]
pub struct GrantCleared {
    basis: Option<GrantBasis>,
    #[cfg(verus_only)]
    asked: Ghost<GrantAnswer>,
}

/// The content scan let the call through.
#[cfg_attr(not(verus_only), derive(Debug))]
#[cfg_attr(verus_only, verus_verify)]
#[must_use]
pub struct ContentCleared {
    #[cfg(verus_only)]
    asked: Ghost<Scan>,
}

/// Leave to send one call of one tool on one backend. The send takes it by
/// value, so it is good once.
///
/// Code outside this crate cannot write one:
///
/// ```compile_fail,E0451
/// use gateway_access::permit::Permit;
///
/// let forged = Permit { server: "files".to_string(), tool: "delete".to_string() };
/// ```
///
/// nor use one twice:
///
/// ```compile_fail,E0382
/// use gateway_access::permit::Permit;
///
/// fn send(_permit: Permit) {}
/// fn send_twice(permit: Permit) {
///     send(permit);
///     send(permit);
/// }
/// ```
#[cfg_attr(not(verus_only), derive(Debug))]
#[cfg_attr(verus_only, verus_verify)]
#[must_use = "a permit is used up by the send it was made for"]
pub struct Permit {
    server: String,
    tool: String,
    capability: bool,
    #[cfg(verus_only)]
    grounds: Ghost<Grounds>,
}

/// One call a capability's own definition makes to carry out a permitted call.
///
/// A definition may name another tool server and the tools to call there. The
/// caller chose the capability, not that server, so what was judged is the
/// call to the capability; this borrows its permit.
#[cfg_attr(not(verus_only), derive(Debug))]
#[cfg_attr(verus_only, verus_verify)]
pub struct DefinitionCall<'p> {
    permit: &'p Permit,
    server: &'p str,
    tool: &'p str,
}

/// A method that is not a tool call, in any letter case. The doors that send
/// without a [`Permit`] take this and nothing else.
///
/// ```
/// use gateway_access::permit::OtherMethod;
///
/// assert!(OtherMethod::new("tools/list").is_some());
/// assert!(OtherMethod::new("Tools/Call").is_none());
/// ```
#[derive(Debug, Clone, Copy)]
#[cfg_attr(verus_only, verus_verify)]
pub struct OtherMethod<'a>(&'a str);

#[cfg(verus_only)]
verus! {

/// What the identity grants were asked, and what they said.
pub struct GrantAnswer {
    /// The call is to the capability backend, whose tools may be personal.
    pub about_a_capability: bool,
    /// The grants let the caller call the capability, or the caller is the
    /// person who started this process.
    pub granted: bool,
}

/// Why a permit exists: that the four decisions said yes about it.
pub struct Grounds {
    pub caller_admitted: bool,
    pub admin_admitted: bool,
    pub grant_admitted: bool,
    /// The identity grants were asked: the call may go to a capability.
    pub grants_asked: bool,
    pub content_admitted: bool,
}

pub open spec fn admin_admits(needs_admin: bool, standing: AdminStanding) -> bool {
    needs_admin ==> standing != AdminStanding::None
}

pub open spec fn grant_admits(answer: GrantAnswer) -> bool {
    answer.about_a_capability ==> answer.granted
}

pub open spec fn scan_admits(scan: Scan) -> bool {
    scan != Scan::Blocked
}

impl AdminCleared {
    #[verifier::type_invariant]
    spec fn sound(self) -> bool {
        admin_admits(self.asked@.0, self.asked@.1)
    }
}

impl GrantCleared {
    #[verifier::type_invariant]
    spec fn sound(self) -> bool {
        grant_admits(self.asked@) && self.asked@.about_a_capability == self.basis.is_some()
    }

    pub closed spec fn why(self) -> Option<GrantBasis> {
        self.basis
    }
}

impl ContentCleared {
    #[verifier::type_invariant]
    spec fn sound(self) -> bool {
        scan_admits(self.asked@)
    }
}

impl Permit {
    #[verifier::type_invariant]
    spec fn sound(self) -> bool {
        &&& self.grounds@.caller_admitted
        &&& self.grounds@.admin_admitted
        &&& self.grounds@.grant_admitted
        &&& self.grounds@.content_admitted
        &&& raw(self.server).len() > 0
        &&& plain(raw(self.tool))
        &&& self.capability == self.grounds@.grants_asked
    }

    /// The caller, the admin rule, the grants and the scan all said yes, and
    /// the call names a server and a plain tool.
    pub closed spec fn grounds_hold(self) -> bool {
        self.sound()
    }

    pub proof fn show_grounds(tracked &self)
        ensures
            self.grounds_hold(),
    {
        use_type_invariant(self);
    }

    pub closed spec fn server_bytes(self) -> Seq<u8> {
        raw(self.server)
    }

    pub closed spec fn opens_a_capability(self) -> bool {
        self.capability
    }

    pub closed spec fn tool_bytes(self) -> Seq<u8> {
        raw(self.tool)
    }

    pub open spec fn is_for(self, server: Seq<u8>, tool: Seq<u8>) -> bool {
        self.server_bytes() == server && self.tool_bytes() == tool
    }
}

impl<'p> DefinitionCall<'p> {
    #[verifier::type_invariant]
    spec fn sound(self) -> bool {
        self.permit.capability
    }

    pub closed spec fn is_for(self, server: Seq<u8>, tool: Seq<u8>) -> bool {
        self.server.spec_bytes() == server && self.tool.spec_bytes() == tool
    }

    /// The permit it rests on.
    pub closed spec fn rests_on(self) -> Permit {
        *self.permit
    }
}

impl<'a> OtherMethod<'a> {
    #[verifier::type_invariant]
    spec fn sound(self) -> bool {
        !calls_a_tool(self.0.spec_bytes())
    }

    pub closed spec fn method(self) -> Seq<u8> {
        self.0.spec_bytes()
    }
}

}

/// Some capabilities only an admin may call. `needs_admin` says this is one;
/// any admin standing is enough, because the credential's own scope was
/// already judged.
#[must_use]
#[cfg_attr(verus_only, verus_spec(cleared =>
    ensures cleared.is_some() == admin_admits(needs_admin, standing),
))]
pub fn clear_admin(needs_admin: bool, standing: AdminStanding) -> Option<AdminCleared> {
    let is_admin = match standing {
        AdminStanding::None => false,
        AdminStanding::InScope | AdminStanding::Gateway => true,
    };
    if needs_admin && !is_admin {
        return None;
    }
    Some(AdminCleared {
        #[cfg(verus_only)]
        asked: verus_exec_expr!(Ghost((needs_admin, standing))),
    })
}

/// The grant clearance of a call that is not to the capability backend: only
/// capabilities can be personal.
#[cfg_attr(verus_only, verus_spec(cleared =>
    ensures cleared.why().is_none(),
))]
pub fn no_grant_needed() -> GrantCleared {
    GrantCleared {
        basis: None,
        #[cfg(verus_only)]
        asked: verus_exec_expr!(Ghost(GrantAnswer {
            about_a_capability: false,
            granted: false
        })),
    }
}

/// The grant clearance of the person who started this process, on their own
/// command line, for a capability of their own; `None` for anybody else.
#[must_use]
#[cfg_attr(verus_only, verus_spec(cleared =>
    ensures
        cleared.is_some() == (credential == Credential::LocalOperator),
        cleared.is_some() ==> cleared.unwrap().why() == Some(GrantBasis::LocalOperator),
))]
pub fn clear_own_capability(credential: Credential) -> Option<GrantCleared> {
    match credential {
        Credential::LocalOperator => Some(GrantCleared {
            basis: Some(GrantBasis::LocalOperator),
            #[cfg(verus_only)]
            asked: verus_exec_expr!(Ghost(GrantAnswer {
                about_a_capability: true,
                granted: credential == Credential::LocalOperator,
            })),
        }),
        _ => None,
    }
}

/// The grant clearance of a call to a capability; see [`judge_grant`].
#[cfg_attr(verus_only, verus_spec(cleared =>
    ensures
        cleared.is_ok() == grant_allows(exposure, owner, ask, rows@),
        match cleared {
            Ok(found) => is_grant_answer(exposure, owner, ask, rows@, Ok(found.why().unwrap()))
                && found.why().is_some(),
            Err(refusal) => is_grant_answer(exposure, owner, ask, rows@, Err(refusal)),
        },
))]
pub fn clear_grant(
    exposure: Exposure,
    owner: Option<Person<'_>>,
    ask: Option<GrantAsk<'_>>,
    rows: &[GrantRow<'_>],
) -> Result<GrantCleared, GrantRefusal> {
    match judge_grant(exposure, owner, ask, rows) {
        Err(refusal) => Err(refusal),
        Ok(basis) => {
            #[cfg(verus_only)]
            proof_decl! {
                let ghost granted = grant_allows(exposure, owner, ask, rows@);
            }
            Ok(GrantCleared {
                basis: Some(basis),
                #[cfg(verus_only)]
                asked: verus_exec_expr!(Ghost(GrantAnswer {
                    about_a_capability: true,
                    granted
                })),
            })
        }
    }
}

impl GrantCleared {
    /// Why the capability could be called; `None` for a call to no capability.
    #[must_use]
    #[cfg_attr(verus_only, verus_spec(basis =>
        ensures basis == self.why(),
    ))]
    pub fn basis(&self) -> Option<GrantBasis> {
        self.basis
    }
}

/// The content clearance, unless the scan refused.
#[must_use]
#[cfg_attr(verus_only, verus_spec(cleared =>
    ensures cleared.is_some() == scan_admits(scan),
))]
pub fn clear_content(scan: Scan) -> Option<ContentCleared> {
    match scan {
        Scan::Blocked => None,
        Scan::Off | Scan::Clean | Scan::Warned => Some(ContentCleared {
            #[cfg(verus_only)]
            asked: verus_exec_expr!(Ghost(scan)),
        }),
    }
}

/// The permit to send one call: the four clearances, for a call that names
/// both a server and a tool.
#[cfg_attr(verus_only, verus_spec(permit =>
    ensures
        permit.is_some() == names_both(caller.server_bytes(), caller.tool_bytes()),
        permit.is_some() ==> permit.unwrap().opens_a_capability() == grant.why().is_some(),
        permit.is_some() ==> caller.admitted() && permit.unwrap().is_for(
            caller.server_bytes(), caller.tool_bytes()),
))]
#[allow(clippy::needless_pass_by_value)] // Taken by value: a clearance is good once.
pub fn permit(
    caller: Cleared<'_>,
    admin: AdminCleared,
    grant: GrantCleared,
    content: ContentCleared,
) -> Option<Permit> {
    #[cfg(verus_only)]
    proof! {
        caller.show_sound();
        use_type_invariant(&admin);
        use_type_invariant(&grant);
        use_type_invariant(&content);
    }
    // Their being here is what counts; only the prover reads them.
    #[cfg(not(verus_only))]
    drop((admin, content));
    let capability = grant.basis.is_some();
    if !caller.is_named() {
        return None;
    }
    #[cfg(verus_only)]
    proof_decl! {
        let ghost grounds = Grounds {
            caller_admitted: caller.admitted(),
            admin_admitted: admin_admits(admin.asked@.0, admin.asked@.1),
            grant_admitted: grant_admits(grant.asked@),
            grants_asked: grant.asked@.about_a_capability,
            content_admitted: scan_admits(content.asked@),
        };
    }
    Some(Permit {
        server: caller.server().to_owned(),
        tool: caller.tool().to_owned(),
        capability,
        #[cfg(verus_only)]
        grounds: verus_exec_expr!(Ghost(grounds)),
    })
}

impl Permit {
    /// Whether this permit is for `tool` on `server`. The send asks before it
    /// sends.
    #[must_use]
    #[cfg_attr(verus_only, verus_spec(yes =>
        ensures yes == self.is_for(server.spec_bytes(), tool.spec_bytes()),
    ))]
    pub fn covers(&self, server: &str, tool: &str) -> bool {
        same(self.server.as_str(), server) && same(self.tool.as_str(), tool)
    }

    /// Whether the identity grants were asked. A capability is called only
    /// with a permit for which they were.
    #[must_use]
    #[cfg_attr(verus_only, verus_spec(yes =>
        ensures yes == self.opens_a_capability(),
    ))]
    pub fn is_for_a_capability(&self) -> bool {
        self.capability
    }

    /// The leave for one call this capability's definition makes; `None`
    /// unless the permit is for a capability.
    #[must_use]
    #[cfg_attr(verus_only, verus_spec(call =>
        ensures
            call.is_some() == self.opens_a_capability(),
            call.is_some() ==> call.unwrap().is_for(server.spec_bytes(), tool.spec_bytes())
                && call.unwrap().rests_on() == *self,
    ))]
    pub fn for_its_definition<'p>(
        &'p self,
        server: &'p str,
        tool: &'p str,
    ) -> Option<DefinitionCall<'p>> {
        if !self.capability {
            return None;
        }
        Some(DefinitionCall {
            permit: self,
            server,
            tool,
        })
    }

    /// The backend it is for.
    #[must_use]
    #[cfg_attr(verus_only, verus_spec(server =>
        ensures server.spec_bytes() == self.server_bytes(),
    ))]
    pub fn server(&self) -> &str {
        self.server.as_str()
    }

    /// The tool it is for.
    #[must_use]
    #[cfg_attr(verus_only, verus_spec(tool =>
        ensures tool.spec_bytes() == self.tool_bytes(),
    ))]
    pub fn tool(&self) -> &str {
        self.tool.as_str()
    }
}

impl DefinitionCall<'_> {
    /// Whether this is leave for `tool` on `server`.
    #[must_use]
    #[cfg_attr(verus_only, verus_spec(yes =>
        ensures yes == (self.is_for(server.spec_bytes(), tool.spec_bytes())
            && self.rests_on().opens_a_capability()),
    ))]
    pub fn covers(&self, server: &str, tool: &str) -> bool {
        self.permit.capability && same(self.server, server) && same(self.tool, tool)
    }
}

#[cfg_attr(verus_only, verus_verify)]
impl<'a> OtherMethod<'a> {
    /// `None` when `method` is a tool call: that send needs a [`Permit`].
    #[must_use]
    #[cfg_attr(verus_only, verus_spec(other =>
        ensures
            other.is_some() == !calls_a_tool(method.spec_bytes()),
            other.is_some() ==> other.unwrap().method() == method.spec_bytes(),
    ))]
    pub fn new(method: &'a str) -> Option<Self> {
        if names_a_tool_call(method) {
            None
        } else {
            Some(Self(method))
        }
    }

    /// The method's name.
    #[must_use]
    #[cfg_attr(verus_only, verus_spec(name =>
        ensures name.spec_bytes() == self.method(), !calls_a_tool(name.spec_bytes()),
    ))]
    pub fn as_str(&self) -> &'a str {
        #[cfg(verus_only)]
        proof! { use_type_invariant(self); }
        self.0
    }
}
