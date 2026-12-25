// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! What one caller's credential reaches: its backend list, its tool lists and
//! how far its admin flag goes.

use crate::text::any_covers;
#[cfg(verus_only)]
use crate::text::{lists, raw, some_covers, star};
#[cfg(verus_only)]
use vstd::prelude::*;
#[cfg(verus_only)]
use vstd::string::*;

/// The lists a caller's credential carries.
#[derive(Debug, Clone, Copy)]
#[cfg_attr(verus_only, verus_verify)]
pub struct Reach<'a> {
    /// Backends the caller may reach: exact names, or `*`. Empty reaches none.
    pub backends: &'a [String],
    /// When present, only tools these patterns cover.
    pub allowed_tools: Option<&'a [String]>,
    /// When present, never a tool these patterns cover.
    pub denied_tools: Option<&'a [String]>,
}

/// What the caller's own tool lists say about one tool.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(verus_only, verus_verify)]
pub enum ToolScope {
    /// Both lists let the tool through.
    Inside,
    /// There is an allow list and it does not cover the tool.
    NotAllowed,
    /// The deny list covers the tool.
    Denied,
}

/// How far a caller's admin flag reaches. Declared lowest first,
/// so the derived order is the rank: a step down is `fresh < captured`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
#[cfg_attr(verus_only, verus_verify)]
pub enum AdminStanding {
    /// Not an admin.
    None,
    /// An admin scoped to some backends: admin breadth inside the scope
    /// (Activity, admin-only capabilities on its backends), never past it.
    InScope,
    /// An admin whose scope is every backend (`*`, or an admin key with no
    /// backends): the gateway-wide admin powers.
    Gateway,
}

#[cfg(verus_only)]
verus! {

/// The list reaches the backend: it names it, or holds `*`.
pub open spec fn reaches(backends: Seq<String>, server: Seq<u8>) -> bool {
    lists(backends, star()) || lists(backends, server)
}

pub open spec fn tool_scope_of(
    allowed: Option<&[String]>,
    denied: Option<&[String]>,
    server: Seq<u8>,
    tool: Seq<u8>,
) -> ToolScope {
    if allowed.is_some() && !some_covers(allowed.unwrap()@, server, tool) {
        ToolScope::NotAllowed
    } else if denied.is_some() && some_covers(denied.unwrap()@, server, tool) {
        ToolScope::Denied
    } else {
        ToolScope::Inside
    }
}

pub open spec fn standing_of(admin: bool, backends: Seq<String>) -> AdminStanding {
    if !admin {
        AdminStanding::None
    } else if backends.len() == 0 || lists(backends, star()) {
        AdminStanding::Gateway
    } else {
        AdminStanding::InScope
    }
}

}

/// Whether a backend list holds `*`.
#[must_use]
#[cfg_attr(verus_only, verus_spec(yes =>
    ensures yes == lists(backends@, star()),
))]
pub fn reaches_every_backend(backends: &[String]) -> bool {
    let mut i = 0;
    #[cfg_attr(verus_only, verus_spec(
        invariant
            i <= backends.len(),
            forall|j: int| 0 <= j < i ==> raw(#[trigger] backends@[j]) != star(),
        decreases backends.len() - i,
    ))]
    while i < backends.len() {
        let name = backends[i].as_str().as_bytes();
        #[cfg(verus_only)]
        proof! {
            if name@.len() == 1 && name@[0] == 42u8 {
                assert(name@ =~= star());
            }
        }
        if name.len() == 1 && name[0] == b'*' {
            return true;
        }
        i += 1;
    }
    false
}

/// Whether a backend list reaches `server`: it names it, or holds `*`. An
/// empty list reaches nothing.
#[must_use]
#[cfg_attr(verus_only, verus_spec(yes =>
    ensures yes == reaches(backends@, server.spec_bytes()),
))]
pub fn reaches_backend(backends: &[String], server: &str) -> bool {
    reaches_every_backend(backends) || crate::text::listed(backends, server)
}

/// What a caller's allow and deny lists say about `tool` on `server`. A deny
/// always beats an allow.
#[must_use]
#[cfg_attr(verus_only, verus_spec(verdict =>
    ensures verdict == tool_scope_of(allowed, denied, server.spec_bytes(), tool.spec_bytes()),
))]
pub fn tool_scope(
    allowed: Option<&[String]>,
    denied: Option<&[String]>,
    server: &str,
    tool: &str,
) -> ToolScope {
    if let Some(patterns) = allowed {
        if !any_covers(patterns, server, tool) {
            return ToolScope::NotAllowed;
        }
    }
    if let Some(patterns) = denied {
        if any_covers(patterns, server, tool) {
            return ToolScope::Denied;
        }
    }
    ToolScope::Inside
}

/// How far an admin flag reaches, given the credential's backend list. An
/// admin credential with an empty list administers the gateway and calls no
/// backend.
#[must_use]
#[cfg_attr(verus_only, verus_spec(standing =>
    ensures standing == standing_of(admin, backends@),
))]
pub fn admin_standing(admin: bool, backends: &[String]) -> AdminStanding {
    if !admin {
        AdminStanding::None
    } else if backends.is_empty() || reaches_every_backend(backends) {
        AdminStanding::Gateway
    } else {
        AdminStanding::InScope
    }
}

impl AdminStanding {
    /// Whether this standing holds the gateway-wide admin powers.
    #[must_use]
    #[cfg_attr(verus_only, verus_spec(yes =>
        ensures yes == (self == AdminStanding::Gateway),
    ))]
    pub const fn is_gateway(self) -> bool {
        matches!(self, Self::Gateway)
    }
}
