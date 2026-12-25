// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! Token exchange: what a token may carry, given what its rule grants and
//! what the client asked for.

#[cfg(verus_only)]
use crate::scope::reaches;
use crate::scope::reaches_every_backend;
#[cfg(verus_only)]
use crate::text::{lists, raw, some_covers, star, starred, starts};
use crate::text::{same_bytes, starts_with, stem};
#[cfg(verus_only)]
use vstd::prelude::*;
#[cfg(verus_only)]
use vstd::string::*;

/// What an exchange rule grants.
#[derive(Debug, Clone, Copy)]
#[cfg_attr(verus_only, verus_verify)]
pub struct Granted<'a> {
    /// Backends, exact names or `*`. Empty grants none.
    pub backends: &'a [String],
    /// Tool patterns. Empty means every tool on the granted backends.
    pub tools: &'a [String],
}

/// What the client asked the token to carry. An empty list asks for
/// everything the rule grants.
#[derive(Debug, Clone, Copy)]
#[cfg_attr(verus_only, verus_verify)]
pub struct Asked<'a> {
    /// Backends.
    pub backends: &'a [String],
    /// Tool names or patterns.
    pub tools: &'a [String],
}

/// What the token carries.
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(verus_only, verus_verify)]
pub struct Issued {
    /// Backends. Never empty.
    pub backends: Vec<String>,
    /// Tool patterns. Empty means every tool on those backends; see
    /// [`token_allow_list`].
    pub tools: Vec<String>,
}

/// Why no token is issued.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(verus_only, verus_verify)]
pub enum IssueRefusal {
    /// The token would reach no backend.
    NoBackend,
    /// The tools asked for are none the rule grants.
    NoTool,
}

#[cfg(verus_only)]
verus! {

/// The rule's entry covers what the client asked for. An asked pattern is
/// compared by its own prefix.
pub open spec fn entry_covers(entry: Seq<u8>, wish: Seq<u8>) -> bool {
    if starred(entry) {
        starts(if starred(wish) { wish.drop_last() } else { wish }, entry.drop_last())
    } else {
        entry == wish
    }
}

pub open spec fn some_entry_covers(entries: Seq<String>, wish: Seq<u8>) -> bool {
    exists|i: int| 0 <= i < entries.len() && entry_covers(raw(#[trigger] entries[i]), wish)
}

/// The wishes some entry covers, in order.
pub open spec fn covered(entries: Seq<String>, wishes: Seq<String>) -> Seq<String>
    decreases wishes.len(),
{
    if wishes.len() == 0 {
        Seq::empty()
    } else {
        let before = covered(entries, wishes.drop_last());
        if some_entry_covers(entries, raw(wishes.last())) {
            before.push(wishes.last())
        } else {
            before
        }
    }
}

pub open spec fn narrowed(entries: Seq<String>, wishes: Seq<String>) -> Seq<String> {
    if wishes.len() == 0 {
        entries
    } else if lists(entries, star()) {
        wishes
    } else {
        covered(entries, wishes)
    }
}

/// Every backend entry is an exact name or `*` alone. The configuration
/// loader refuses any other.
pub open spec fn backends_well_formed(backends: Seq<String>) -> bool {
    forall|i: int| 0 <= i < backends.len() ==> {
        !starred(raw(#[trigger] backends[i])) || raw(backends[i]) == star()
    }
}

/// What a backend list and a tool list permit together, when an empty tool
/// list means every tool: how both a rule and its token are read.
pub open spec fn carries(
    backends: Seq<String>,
    tools: Seq<String>,
    server: Seq<u8>,
    tool: Seq<u8>,
) -> bool {
    reaches(backends, server) && (tools.len() == 0 || some_covers(tools, server, tool))
}

}

#[cfg_attr(verus_only, verus_spec(yes =>
    ensures yes == entry_covers(raw(*entry), raw(*wish)),
))]
fn covers_wish(entry: &String, wish: &String) -> bool {
    let (entry, wish) = (entry.as_str().as_bytes(), wish.as_str().as_bytes());
    let Some(prefix) = stem(entry) else {
        return same_bytes(entry, wish);
    };
    match stem(wish) {
        Some(asked) => starts_with(asked, prefix),
        None => starts_with(wish, prefix),
    }
}

#[cfg_attr(verus_only, verus_spec(yes =>
    ensures yes == some_entry_covers(entries@, raw(*wish)),
))]
fn any_covers_wish(entries: &[String], wish: &String) -> bool {
    let mut i = 0;
    #[cfg_attr(verus_only, verus_spec(
        invariant
            i <= entries.len(),
            forall|j: int| 0 <= j < i ==> !entry_covers(raw(#[trigger] entries@[j]), raw(*wish)),
        decreases entries.len() - i,
    ))]
    while i < entries.len() {
        if covers_wish(&entries[i], wish) {
            return true;
        }
        i += 1;
    }
    false
}

#[cfg_attr(verus_only, verus_spec(copy =>
    ensures copy@ == list@,
))]
fn copied(list: &[String]) -> Vec<String> {
    let mut copy: Vec<String> = Vec::new();
    let mut i = 0;
    #[cfg_attr(verus_only, verus_spec(
        invariant i <= list.len(), copy@ =~= list@.subrange(0, i as int),
        decreases list.len() - i,
    ))]
    while i < list.len() {
        copy.push(list[i].clone());
        i += 1;
    }
    copy
}

/// The part of `wishes` the entries cover; everything granted when nothing is
/// asked for.
#[cfg_attr(verus_only, verus_spec(kept =>
    ensures kept@ == narrowed(entries@, wishes@),
))]
pub fn narrow(entries: &[String], wishes: &[String]) -> Vec<String> {
    if wishes.is_empty() {
        return copied(entries);
    }
    if reaches_every_backend(entries) {
        return copied(wishes);
    }
    let mut kept: Vec<String> = Vec::new();
    let mut i = 0;
    #[cfg_attr(verus_only, verus_spec(
        invariant
            i <= wishes.len(),
            kept@ == covered(entries@, wishes@.subrange(0, i as int)),
        decreases wishes.len() - i,
    ))]
    while i < wishes.len() {
        #[cfg(verus_only)]
        proof! {
            let next = wishes@.subrange(0, i + 1);
            assert(next.drop_last() =~= wishes@.subrange(0, i as int));
            assert(next.last() == wishes@[i as int]);
        }
        if any_covers_wish(entries, &wishes[i]) {
            kept.push(wishes[i].clone());
        }
        i += 1;
    }
    #[cfg(verus_only)]
    proof! { assert(wishes@.subrange(0, wishes@.len() as int) =~= wishes@); }
    kept
}

/// What a token carries: the rule's grant, narrowed to what the client asked
/// for. A token that would reach no backend is refused, and so is a tool
/// request that overlaps nothing, because an empty tool list means every tool.
#[cfg_attr(verus_only, verus_spec(issued =>
    ensures
        match issued {
            Ok(token) => {
                &&& token.backends@ == narrowed(rule.backends@, ask.backends@)
                &&& token.backends@.len() > 0
                &&& token.tools@ == (if rule.tools@.len() == 0 { ask.tools@ } else {
                    narrowed(rule.tools@, ask.tools@)
                })
                &&& (token.tools@.len() == 0 ==> ask.tools@.len() == 0)
            },
            Err(IssueRefusal::NoBackend) =>
                narrowed(rule.backends@, ask.backends@).len() == 0,
            Err(IssueRefusal::NoTool) => {
                &&& narrowed(rule.backends@, ask.backends@).len() > 0
                &&& rule.tools@.len() > 0
                &&& ask.tools@.len() > 0
                &&& narrowed(rule.tools@, ask.tools@).len() == 0
            },
        },
))]
pub fn issue(rule: Granted<'_>, ask: Asked<'_>) -> Result<Issued, IssueRefusal> {
    let backends = narrow(rule.backends, ask.backends);
    let tools = if rule.tools.is_empty() {
        copied(ask.tools)
    } else {
        narrow(rule.tools, ask.tools)
    };
    if backends.is_empty() {
        return Err(IssueRefusal::NoBackend);
    }
    if tools.is_empty() && !ask.tools.is_empty() {
        return Err(IssueRefusal::NoTool);
    }
    Ok(Issued { backends, tools })
}

/// A token's tool list as the caller's allow list: an empty list is no allow
/// list, so every tool on the token's backends.
#[must_use]
#[cfg_attr(verus_only, verus_spec(allowed =>
    ensures
        allowed.is_none() == (tools@.len() == 0),
        allowed.is_some() ==> allowed.unwrap()@ == tools@,
))]
pub fn token_allow_list(tools: &[String]) -> Option<Vec<String>> {
    if tools.is_empty() {
        None
    } else {
        Some(copied(tools))
    }
}
