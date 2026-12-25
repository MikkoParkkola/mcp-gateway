// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! What a tool name may be made of, and which method names a tool call.

#[cfg(verus_only)]
use vstd::prelude::*;
#[cfg(verus_only)]
use vstd::string::*;

/// The longest tool name a call may carry, in bytes.
#[cfg_attr(verus_only, verus_verify)]
pub const LONGEST_NAME: usize = 128;

#[cfg(verus_only)]
verus! {

/// A letter, a digit, `_` or `-`, in ASCII.
pub open spec fn plain_byte(b: u8) -> bool {
    65 <= b <= 90 || 97 <= b <= 122 || 48 <= b <= 57 || b == 95 || b == 45
}

/// 1 to 128 plain bytes, the first not a hyphen.
pub open spec fn plain(name: Seq<u8>) -> bool {
    &&& 0 < name.len() <= 128
    &&& name[0] != 45u8
    &&& forall|i: int| 0 <= i < name.len() ==> plain_byte(#[trigger] name[i])
}

/// An ASCII letter in lower case; any other byte unchanged.
pub open spec fn lower(b: u8) -> u8 {
    if 65 <= b <= 90 { (b + 32) as u8 } else { b }
}

/// `tools/call`, as bytes.
pub open spec fn tools_call() -> Seq<u8> {
    seq![116u8, 111u8, 111u8, 108u8, 115u8, 47u8, 99u8, 97u8, 108u8, 108u8]
}

/// The method is `tools/call` in some letter case.
pub open spec fn calls_a_tool(method: Seq<u8>) -> bool {
    method.map_values(|b: u8| lower(b)) == tools_call()
}

}

#[cfg_attr(verus_only, verus_spec(yes =>
    ensures yes == plain_byte(b),
))]
fn is_plain_byte(b: u8) -> bool {
    (65 <= b && b <= 90) || (97 <= b && b <= 122) || (48 <= b && b <= 57) || b == b'_' || b == b'-'
}

/// Whether `name` is a tool name a call may carry: 1 to 128 ASCII letters,
/// digits, `_` or `-`, not starting with `-`.
#[must_use]
#[cfg_attr(verus_only, verus_spec(yes =>
    ensures yes == plain(name.spec_bytes()),
))]
pub fn is_plain_name(name: &str) -> bool {
    let bytes = name.as_bytes();
    if bytes.is_empty() || bytes.len() > LONGEST_NAME || bytes[0] == b'-' {
        return false;
    }
    let mut i = 0;
    #[cfg_attr(verus_only, verus_spec(
        invariant
            i <= bytes.len(),
            bytes@ == name.spec_bytes(),
            forall|j: int| 0 <= j < i ==> plain_byte(#[trigger] bytes@[j]),
        decreases bytes.len() - i,
    ))]
    while i < bytes.len() {
        if !is_plain_byte(bytes[i]) {
            return false;
        }
        i += 1;
    }
    true
}

#[cfg_attr(verus_only, verus_spec(low =>
    ensures low == lower(b),
))]
fn lower_byte(b: u8) -> u8 {
    if 65 <= b && b <= 90 { b + 32 } else { b }
}

/// Whether `method` names a tool call, in any letter case.
#[must_use]
#[cfg_attr(verus_only, verus_spec(yes =>
    ensures yes == calls_a_tool(method.spec_bytes()),
))]
pub fn names_a_tool_call(method: &str) -> bool {
    let bytes = method.as_bytes();
    #[cfg(verus_only)]
    proof! {
        let low = bytes@.map_values(|b: u8| lower(b));
        assert(low.len() == bytes@.len());
        if bytes@.len() == 10 && forall|i: int| 0 <= i < 10 ==> lower(#[trigger] bytes@[i]) == tools_call()[i] {
            assert(low =~= tools_call());
        }
        if low == tools_call() {
            assert forall|i: int| 0 <= i < 10 implies lower(#[trigger] bytes@[i]) == tools_call()[i] by {
                assert(low[i] == lower(bytes@[i]));
            }
        }
    }
    bytes.len() == 10
        && lower_byte(bytes[0]) == b't'
        && lower_byte(bytes[1]) == b'o'
        && lower_byte(bytes[2]) == b'o'
        && lower_byte(bytes[3]) == b'l'
        && lower_byte(bytes[4]) == b's'
        && lower_byte(bytes[5]) == b'/'
        && lower_byte(bytes[6]) == b'c'
        && lower_byte(bytes[7]) == b'a'
        && lower_byte(bytes[8]) == b'l'
        && lower_byte(bytes[9]) == b'l'
}
