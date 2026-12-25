// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! Agent scopes: what a validated agent token was issued for.

use crate::text::same;
#[cfg(verus_only)]
use crate::text::{raw, star};
#[cfg(verus_only)]
use vstd::prelude::*;
#[cfg(verus_only)]
use vstd::string::*;

/// What a scope lets an agent do.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(verus_only, verus_verify)]
pub enum Action {
    /// Read-only operations.
    Read,
    /// Write or mutating operations.
    Write,
    /// Execution of commands or tools.
    Execute,
    /// Any action (`*`).
    Any,
}

/// One scope of an agent token.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(verus_only, verus_verify)]
pub struct AgentScope<'a> {
    /// Backend name, or `*` for any.
    pub backend: &'a str,
    /// Tool name, or `*` for any.
    pub tool: &'a str,
    /// Permitted action.
    pub action: Action,
}

#[cfg(verus_only)]
verus! {

pub open spec fn action_allows(held: Action, wanted: Action) -> bool {
    held == Action::Any || held == wanted
}

/// `*` or the name itself.
pub open spec fn star_or(pattern: Seq<u8>, name: Seq<u8>) -> bool {
    pattern == star() || pattern == name
}

pub open spec fn scope_allows(
    scope: AgentScope,
    server: Seq<u8>,
    tool: Seq<u8>,
    wanted: Action,
) -> bool {
    &&& star_or(scope.backend.spec_bytes(), server)
    &&& star_or(scope.tool.spec_bytes(), tool)
    &&& action_allows(scope.action, wanted)
}

pub open spec fn some_scope_allows(
    scopes: Seq<AgentScope>,
    server: Seq<u8>,
    tool: Seq<u8>,
    wanted: Action,
) -> bool {
    exists|i: int| 0 <= i < scopes.len() && scope_allows(#[trigger] scopes[i], server, tool, wanted)
}

}

#[cfg_attr(verus_only, verus_spec(yes =>
    ensures yes == star_or(pattern.spec_bytes(), name.spec_bytes()),
))]
fn star_or_same(pattern: &str, name: &str) -> bool {
    let bytes = pattern.as_bytes();
    #[cfg(verus_only)]
    proof! {
        if bytes@.len() == 1 && bytes@[0] == 42u8 {
            assert(bytes@ =~= star());
        }
    }
    (bytes.len() == 1 && bytes[0] == b'*') || same(pattern, name)
}

impl Action {
    /// Whether holding this action permits `wanted`.
    #[must_use]
    #[cfg_attr(verus_only, verus_spec(yes =>
        ensures yes == action_allows(self, wanted),
    ))]
    pub fn allows(self, wanted: Self) -> bool {
        match (self, wanted) {
            (Self::Any, _)
            | (Self::Read, Self::Read)
            | (Self::Write, Self::Write)
            | (Self::Execute, Self::Execute) => true,
            _ => false,
        }
    }
}

impl AgentScope<'_> {
    /// Whether this scope can permit `wanted` on some tool of `server`.
    #[must_use]
    #[cfg_attr(verus_only, verus_spec(yes =>
        ensures yes == (star_or(self.backend.spec_bytes(), server.spec_bytes())
            && action_allows(self.action, wanted)),
    ))]
    pub fn reaches(&self, server: &str, wanted: Action) -> bool {
        star_or_same(self.backend, server) && self.action.allows(wanted)
    }

    /// Whether this scope permits `wanted` on `tool` of `server`.
    #[must_use]
    #[cfg_attr(verus_only, verus_spec(yes =>
        ensures yes == scope_allows(*self, server.spec_bytes(), tool.spec_bytes(), wanted),
    ))]
    pub fn permits(&self, server: &str, tool: &str, wanted: Action) -> bool {
        star_or_same(self.backend, server)
            && star_or_same(self.tool, tool)
            && self.action.allows(wanted)
    }
}

/// Whether any scope permits `wanted` on `tool` of `server`. No scope permits
/// nothing.
#[must_use]
#[cfg_attr(verus_only, verus_spec(yes =>
    ensures yes == some_scope_allows(scopes@, server.spec_bytes(), tool.spec_bytes(), wanted),
))]
pub fn agent_may(scopes: &[AgentScope<'_>], server: &str, tool: &str, wanted: Action) -> bool {
    let mut i = 0;
    #[cfg_attr(verus_only, verus_spec(
        invariant
            i <= scopes.len(),
            forall|j: int| 0 <= j < i ==> !scope_allows(
                #[trigger] scopes@[j], server.spec_bytes(), tool.spec_bytes(), wanted),
        decreases scopes.len() - i,
    ))]
    while i < scopes.len() {
        if scopes[i].permits(server, tool, wanted) {
            return true;
        }
        i += 1;
    }
    false
}
