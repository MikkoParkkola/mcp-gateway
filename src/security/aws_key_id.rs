// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! The AWS access key ID rule, one matcher and one context check for the
//! redactor and the response inspector.
//!
//! A key ID is an identifier, not a secret, and a presigned link carries one
//! in its credential parameter; refusing every attachment link for it breaks
//! the tools that return them. An ID is exempt only where it is the value of
//! that parameter: the bytes right before it are `?` or `&` plus
//! `X-Amz-Credential=` (the name in any ASCII case) and the bytes right after
//! it are a scope separator, exactly eight ASCII digits and the same separator
//! again (`/`, or `%2F` in either hex case: the hex case of one separator is
//! not mixing). The window is fixed and read inside one text, so an ID whose
//! window is cut short by the end or start of its text is a finding. Text
//! outside a real link that has this shape passes (identifier only); escaped
//! separators (`&`, `&amp;`, `\/`) are not exempt.

/// The key-ID pattern: both key prefixes.
pub(crate) const PATTERN: &str = r"(?:AKIA|ASIA)[A-Z0-9]{16}";

/// The credential parameter's name and `=`, right before the ID.
#[cfg(feature = "firewall")]
const PARAM: &[u8] = b"x-amz-credential=";

/// Whether the ID at `text[start..end]` is the credential parameter of a
/// presigned link. Only the firewall's redactor asks.
#[cfg(feature = "firewall")]
pub(crate) fn is_link_credential(text: &str, start: usize, end: usize) -> bool {
    let bytes = text.as_bytes();
    let Some(param_at) = start.checked_sub(PARAM.len()) else {
        return false;
    };
    if !bytes[param_at..start].eq_ignore_ascii_case(PARAM) {
        return false;
    }
    if !param_at
        .checked_sub(1)
        .is_some_and(|lead| matches!(bytes[lead], b'?' | b'&'))
    {
        return false;
    }
    let after = &bytes[end..];
    let sep: &[u8] = if after.starts_with(b"/") {
        b"/"
    } else if after.len() >= 3
        && after[0] == b'%'
        && after[1] == b'2'
        && after[2].eq_ignore_ascii_case(&b'F')
    {
        &after[..3]
    } else {
        return false;
    };
    let rest = &after[sep.len()..];
    rest.len() >= 8 + sep.len()
        && rest[..8].iter().all(u8::is_ascii_digit)
        && rest[8..8 + sep.len()].eq_ignore_ascii_case(sep)
}
