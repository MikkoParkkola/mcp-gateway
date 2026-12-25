// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! Byte-level name matching: equality, prefixes and the trailing `*`.
//!
//! Names are compared as their UTF-8 bytes. A tool is matched under two
//! spellings, `tool` and `server:tool`; the second is never built, only
//! compared piece by piece.

#[cfg(verus_only)]
use vstd::prelude::*;
#[cfg(verus_only)]
use vstd::string::*;
#[cfg(verus_only)]
use vstd::utf8::*;

#[cfg(verus_only)]
verus! {

/// The UTF-8 bytes of an owned name.
pub open spec fn raw(name: String) -> Seq<u8> {
    encode_utf8(name@)
}

/// The UTF-8 bytes of a list entry or an optional name.
pub open spec fn raw_opt(name: Option<&str>) -> Option<Seq<u8>> {
    match name {
        Some(text) => Some(text.spec_bytes()),
        None => None,
    }
}

pub open spec fn starts(name: Seq<u8>, prefix: Seq<u8>) -> bool {
    prefix.len() <= name.len() && name.subrange(0, prefix.len() as int) == prefix
}

/// `*` closes the pattern.
pub open spec fn starred(pattern: Seq<u8>) -> bool {
    pattern.len() > 0 && pattern.last() == 42u8
}

/// The pattern `*` alone.
pub open spec fn star() -> Seq<u8> {
    seq![42u8]
}

/// A pattern covers a name: every name with the prefix before a closing `*`,
/// else that one name.
pub open spec fn covers(pattern: Seq<u8>, name: Seq<u8>) -> bool {
    if starred(pattern) {
        starts(name, pattern.drop_last())
    } else {
        pattern == name
    }
}

/// `server:tool`.
pub open spec fn joined(server: Seq<u8>, tool: Seq<u8>) -> Seq<u8> {
    server + seq![58u8] + tool
}

/// A pattern covers a tool under either spelling.
pub open spec fn covers_tool(pattern: Seq<u8>, server: Seq<u8>, tool: Seq<u8>) -> bool {
    covers(pattern, tool) || covers(pattern, joined(server, tool))
}

/// Some pattern in the list covers the tool.
pub open spec fn some_covers(patterns: Seq<String>, server: Seq<u8>, tool: Seq<u8>) -> bool {
    exists|i: int| 0 <= i < patterns.len() && covers_tool(raw(#[trigger] patterns[i]), server, tool)
}

/// The list holds exactly this name.
pub open spec fn lists(names: Seq<String>, name: Seq<u8>) -> bool {
    exists|i: int| 0 <= i < names.len() && raw(#[trigger] names[i]) == name
}

}

/// Whether two names are the same bytes.
#[must_use]
#[cfg_attr(verus_only, verus_spec(same =>
    ensures same == (a.spec_bytes() == b.spec_bytes()),
))]
pub fn same(a: &str, b: &str) -> bool {
    same_bytes(a.as_bytes(), b.as_bytes())
}

#[cfg_attr(verus_only, verus_spec(same =>
    ensures same == (a@ == b@),
))]
pub(crate) fn same_bytes(a: &[u8], b: &[u8]) -> bool {
    let same = a.len() == b.len() && a.starts_with(b);
    #[cfg(verus_only)]
    proof! {
        if same {
            assert(a@ =~= b@);
        }
    }
    same
}

#[cfg_attr(verus_only, verus_spec(yes =>
    ensures yes == starts(name@, prefix@),
))]
pub(crate) fn starts_with(name: &[u8], prefix: &[u8]) -> bool {
    let yes = name.starts_with(prefix);
    #[cfg(verus_only)]
    proof! {
        if yes {
            assert(name@.subrange(0, prefix@.len() as int) =~= prefix@);
        } else if starts(name@, prefix@) {
            assert forall|i: int| 0 <= i < prefix@.len() implies prefix@[i] == name@[i] by {
                assert(name@.subrange(0, prefix@.len() as int)[i] == name@[i]);
            }
        }
    }
    yes
}

/// Whether `server:tool` starts with `prefix`, without building it.
#[cfg_attr(verus_only, verus_spec(yes =>
    ensures yes == starts(joined(server@, tool@), prefix@),
))]
fn joined_starts_with(server: &[u8], tool: &[u8], prefix: &[u8]) -> bool {
    #[cfg(verus_only)]
    proof! { joined_parts(server@, tool@, prefix@); }
    if prefix.len() <= server.len() {
        return starts_with(server, prefix);
    }
    let (head, rest) = prefix.split_at(server.len());
    #[cfg(verus_only)]
    proof! {
        assert(rest@.subrange(1, rest@.len() as int)
            =~= prefix@.subrange(server@.len() as int + 1, prefix@.len() as int));
    }
    same_bytes(head, server) && rest[0] == b':' && starts_with(tool, &rest[1..])
}

/// Whether `server:tool` is exactly `name`, without building it.
#[cfg_attr(verus_only, verus_spec(yes =>
    ensures yes == (joined(server@, tool@) == name@),
))]
fn joined_is(server: &[u8], tool: &[u8], name: &[u8]) -> bool {
    if name.len() <= server.len() {
        return false;
    }
    let long_enough = name.len() - server.len() - 1 == tool.len();
    let yes = long_enough && joined_starts_with(server, tool, name);
    #[cfg(verus_only)]
    proof! {
        let whole = joined(server@, tool@);
        if long_enough {
            assert(whole.len() == name@.len());
            assert(whole.subrange(0, name@.len() as int) =~= whole);
        }
    }
    yes
}

/// The part of a pattern before a closing `*`, or `None` for an exact name.
#[cfg_attr(verus_only, verus_spec(stem =>
    ensures
        stem.is_some() == starred(pattern@),
        stem.is_some() ==> stem.unwrap()@ == pattern@.drop_last(),
))]
pub(crate) fn stem(pattern: &[u8]) -> Option<&[u8]> {
    let length = pattern.len();
    if length > 0 && pattern[length - 1] == b'*' {
        let stem = &pattern[..length - 1];
        #[cfg(verus_only)]
        proof! { assert(stem@ =~= pattern@.drop_last()); }
        Some(stem)
    } else {
        None
    }
}

/// Whether `pattern` covers `tool` on `server`: an exact name or a trailing
/// `prefix*`, matched against `tool` and against `server:tool`.
#[must_use]
#[cfg_attr(verus_only, verus_spec(yes =>
    ensures yes == covers_tool(pattern.spec_bytes(), server.spec_bytes(), tool.spec_bytes()),
))]
pub fn pattern_covers(pattern: &str, server: &str, tool: &str) -> bool {
    let (pattern, server, tool) = (pattern.as_bytes(), server.as_bytes(), tool.as_bytes());
    match stem(pattern) {
        Some(prefix) => starts_with(tool, prefix) || joined_starts_with(server, tool, prefix),
        None => same_bytes(pattern, tool) || joined_is(server, tool, pattern),
    }
}

/// Whether any pattern in the list covers the tool. An empty list covers
/// nothing.
#[must_use]
#[cfg_attr(verus_only, verus_spec(yes =>
    ensures yes == some_covers(patterns@, server.spec_bytes(), tool.spec_bytes()),
))]
pub fn any_covers(patterns: &[String], server: &str, tool: &str) -> bool {
    let mut i = 0;
    #[cfg_attr(verus_only, verus_spec(
        invariant
            i <= patterns.len(),
            forall|j: int| 0 <= j < i ==> !covers_tool(
                raw(#[trigger] patterns@[j]), server.spec_bytes(), tool.spec_bytes()),
        decreases patterns.len() - i,
    ))]
    while i < patterns.len() {
        if pattern_covers(patterns[i].as_str(), server, tool) {
            return true;
        }
        i += 1;
    }
    false
}

/// Whether the list holds exactly this name.
#[must_use]
#[cfg_attr(verus_only, verus_spec(yes =>
    ensures yes == lists(names@, name.spec_bytes()),
))]
pub fn listed(names: &[String], name: &str) -> bool {
    let mut i = 0;
    #[cfg_attr(verus_only, verus_spec(
        invariant
            i <= names.len(),
            forall|j: int| 0 <= j < i ==> raw(#[trigger] names@[j]) != name.spec_bytes(),
        decreases names.len() - i,
    ))]
    while i < names.len() {
        if same(names[i].as_str(), name) {
            return true;
        }
        i += 1;
    }
    false
}

#[cfg(verus_only)]
verus! {

/// `server:tool` starts with a prefix longer than `server` exactly when the
/// prefix is `server`, a colon, and a prefix of `tool`.
proof fn joined_parts(server: Seq<u8>, tool: Seq<u8>, prefix: Seq<u8>)
    ensures
        prefix.len() <= server.len() ==> (starts(joined(server, tool), prefix) == starts(
            server,
            prefix,
        )),
        prefix.len() > server.len() ==> (starts(joined(server, tool), prefix) == ({
            &&& prefix.subrange(0, server.len() as int) == server
            &&& prefix[server.len() as int] == 58u8
            &&& starts(tool, prefix.subrange(server.len() as int + 1, prefix.len() as int))
        })),
{
    let whole = joined(server, tool);
    let n = server.len() as int;
    let p = prefix.len() as int;
    if p <= n {
        assert(whole.subrange(0, p) =~= server.subrange(0, p));
    } else {
        let rest = prefix.subrange(n + 1, p);
        if starts(whole, prefix) {
            assert forall|i: int| 0 <= i < p implies prefix[i] == whole[i] by {
                assert(whole.subrange(0, p)[i] == whole[i]);
            }
            assert(prefix.subrange(0, n) =~= server);
            assert(tool.subrange(0, p - n - 1) =~= rest);
        }
        if prefix.subrange(0, n) == server && prefix[n] == 58u8 && starts(tool, rest) {
            assert forall|i: int| 0 <= i < p implies prefix[i] == whole[i] by {
                if i < n {
                    assert(prefix.subrange(0, n)[i] == prefix[i]);
                } else if i > n {
                    assert(rest[i - n - 1] == prefix[i]);
                    assert(tool.subrange(0, rest.len() as int)[i - n - 1] == tool[i - n - 1]);
                }
            }
            assert(whole.subrange(0, p) =~= prefix);
        }
    }
}

}
