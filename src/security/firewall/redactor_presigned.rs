// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! The one exemption from the AWS Access Key ID rule: the credential parameter
//! of a SigV4 presigned URL.
//!
//! `X-Amz-Credential=<access key id>/<date>/<region>/<service>/aws4_request`
//! names the signer; the secret key never appears in the URL, so the id alone
//! grants nothing, and an attachment tool must be able to return the URL. The
//! gateway cannot verify that AWS issued a URL, so the exemption asks for the
//! whole shape and nothing looser: the parameter name after `?`/`&` (or their
//! encodings), the full scope after the id, and the same URL carrying
//! `X-Amz-Algorithm=AWS4-HMAC-SHA256` and an `X-Amz-Signature` parameter (64
//! hex digits), with the URL ending at whitespace, a quote, `<`, `>` or `#`. A
//! hostile backend can already send a secret in a shape no pattern matches, so
//! text built to pass this check opens no leak that does not exist today.
//!
//! Known limit, failing closed (the id is redacted as before): JSON escape
//! spellings of the separators (`&`, `\/`) are not decoded.

/// How far either side of the id the same-URL check reads.
const URL_WINDOW: usize = 4096;
const NAME: &[u8] = b"x-amz-credential";

/// Whether the AWS key id matched at `text[start..end]` is the credential
/// parameter of a presigned URL.
pub(super) fn is_credential(text: &str, start: usize, end: usize) -> bool {
    let bytes = text.as_bytes();
    let Some(encoded) = prefix_level(&bytes[..start]) else {
        return false;
    };
    scope_follows(&bytes[end..]) && same_url_signed(bytes, start, end, encoded)
}

/// The prefix before the id: a separator, the parameter name and `=`, all
/// plain (`false`) or all encoded (`true`); `None` when it is neither.
fn prefix_level(before: &[u8]) -> Option<bool> {
    let level = |equals: &[u8], separators: [&[u8]; 2]| {
        let head = strip_suffix_ci(strip_suffix_ci(before, equals)?, NAME)?;
        separators
            .iter()
            .any(|sep| strip_suffix_ci(head, sep).is_some())
            .then_some(())
    };
    if level(b"=", [b"?", b"&"]).is_some() {
        Some(false)
    } else {
        level(b"%3d", [b"%3f", b"%26"]).map(|()| true)
    }
}

/// `bytes` without the ASCII-case-insensitive suffix `suffix`.
fn strip_suffix_ci<'a>(bytes: &'a [u8], suffix: &[u8]) -> Option<&'a [u8]> {
    let cut = bytes.len().checked_sub(suffix.len())?;
    bytes[cut..]
        .eq_ignore_ascii_case(suffix)
        .then_some(&bytes[..cut])
}

/// `bytes` without the ASCII-case-insensitive prefix `prefix`.
fn strip_prefix_ci<'a>(bytes: &'a [u8], prefix: &[u8]) -> Option<&'a [u8]> {
    let head = bytes.get(..prefix.len())?;
    head.eq_ignore_ascii_case(prefix)
        .then_some(&bytes[prefix.len()..])
}

/// The SigV4 scope after the id: `<sep>date<sep>region<sep>service<sep>aws4_request`,
/// every separator `/` or every one `%2F`, and not a longer word after it.
fn scope_follows(after: &[u8]) -> bool {
    let sep: &[u8] = if after.starts_with(b"/") {
        b"/"
    } else {
        b"%2F"
    };
    // One `<sep>field`: the field's length, the cursor moved past it.
    let field = |rest: &mut &[u8], class: fn(u8) -> bool| -> Option<usize> {
        let body = strip_prefix_ci(rest, sep)?;
        let len = body.iter().take_while(|&&b| class(b)).count();
        *rest = &body[len..];
        Some(len)
    };
    let mut rest = after;
    let word = |b: u8| b.is_ascii_alphanumeric() || b == b'-';
    if field(&mut rest, |b| b.is_ascii_digit()) != Some(8)
        || field(&mut rest, word).unwrap_or(0) == 0
        || field(&mut rest, word).unwrap_or(0) == 0
    {
        return false;
    }
    let Some(tail) = strip_prefix_ci(rest, sep).and_then(|t| t.strip_prefix(b"aws4_request"))
    else {
        return false;
    };
    !tail
        .first()
        .is_some_and(|&b| b.is_ascii_alphanumeric() || b == b'_')
}

/// Whether the URL around the id carries the algorithm and a signature
/// parameter at the prefix's encoding level.
fn same_url_signed(bytes: &[u8], start: usize, end: usize, encoded: bool) -> bool {
    let delimiter = |b: &u8| b.is_ascii_whitespace() || b"\"'<>#".contains(b);
    let lo = start.saturating_sub(URL_WINDOW);
    let lo = bytes[lo..start]
        .iter()
        .rposition(delimiter)
        .map_or(lo, |at| lo + at + 1);
    let hi = (end + URL_WINDOW).min(bytes.len());
    let hi = bytes[end..hi]
        .iter()
        .position(delimiter)
        .map_or(hi, |at| end + at);
    let url = &bytes[lo..hi];
    let (equals, algorithm): (&[u8], &[u8]) = if encoded {
        (b"%3d", b"x-amz-algorithm%3daws4-hmac-sha256")
    } else {
        (b"=", b"x-amz-algorithm=aws4-hmac-sha256")
    };
    let mut signature = b"x-amz-signature".to_vec();
    signature.extend_from_slice(equals);
    has_param(url, algorithm, encoded, |_| true)
        && has_param(url, &signature, encoded, is_signature_value)
}

/// A SigV4 signature: exactly 64 hex digits, not a longer hex run.
fn is_signature_value(value: &[u8]) -> bool {
    value.len() >= 64
        && value[..64].iter().all(u8::is_ascii_hexdigit)
        && !value.get(64).is_some_and(u8::is_ascii_hexdigit)
}

/// Whether `url` holds `needle` (lower case, ASCII-case-insensitive) right
/// after a query separator of the given level, followed by a value
/// `value_ok` accepts.
fn has_param(url: &[u8], needle: &[u8], encoded: bool, value_ok: fn(&[u8]) -> bool) -> bool {
    url.windows(needle.len())
        .enumerate()
        .filter(|(_, window)| window.eq_ignore_ascii_case(needle))
        .any(|(at, _)| {
            let before = &url[..at];
            let separated = if encoded {
                strip_suffix_ci(before, b"%3f").is_some()
                    || strip_suffix_ci(before, b"%26").is_some()
            } else {
                before.ends_with(b"?") || before.ends_with(b"&")
            };
            separated && value_ok(&url[at + needle.len()..])
        })
}
