// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! The one exemption from the AWS Access Key ID rule: the credential parameter
//! of a `SigV4` presigned URL.
//!
//! `X-Amz-Credential=<access key id>/<date>/<region>/<service>/aws4_request`
//! names the signer; the secret key never appears in the URL, so the id alone
//! grants nothing, and an attachment tool must be able to return the URL. The
//! gateway cannot verify that AWS issued a URL, so the exemption asks for the
//! whole shape and nothing looser. The id must be the start of the
//! `X-Amz-Credential` value of an `http(s)` URL's query, the value ending in
//! the complete scope, and the same query must carry
//! `X-Amz-Algorithm=AWS4-HMAC-SHA256` and an `X-Amz-Signature` of exactly 64
//! hex digits, all at one encoding level (plain `?` `&` `=`, or `%3F` `%26`
//! `%3D`). A hostile backend can already send a secret in a shape no pattern
//! matches, so text built to pass this check opens no leak that does not
//! exist today.
//!
//! Known limit, failing closed (the id is redacted as before): JSON escape
//! spellings of the separators (`&`, `\/`) are not decoded.
//!
//! Ceiling: the URL is read at most [`URL_WINDOW`] bytes either side of the
//! id; a longer URL is not exempt.

/// How far either side of the id the URL is read.
const URL_WINDOW: usize = 8192;
const NAME: &[u8] = b"x-amz-credential";

/// The byte range of the presigned URL the AWS key id at `text[start..end]`
/// is the credential parameter of, or `None` when it is not one.
pub(super) fn proof_range(text: &str, start: usize, end: usize) -> Option<(usize, usize)> {
    let bytes = text.as_bytes();
    let encoded = prefix_level(&bytes[..start])?;
    let (lo, hi) = url_bounds(bytes, start, end)?;
    let url = &bytes[lo..hi];
    let (amp, eq): (&[u8], &[u8]) = if encoded {
        (b"%26", b"%3d")
    } else {
        (b"&", b"=")
    };
    let query = query_of(url, encoded)?;
    // `start` is an offset into `bytes`; the query starts `query.0` into `url`.
    let (mut algorithm, mut signature, mut credential) = (false, false, false);
    let mut at = lo + query.0;
    for param in split_ci(&url[query.0..query.1], amp) {
        let (name, value) = match split_once_ci(param, eq) {
            Some(pair) => pair,
            None => (param, &param[param.len()..]),
        };
        if name.eq_ignore_ascii_case(b"x-amz-algorithm") {
            algorithm |= value == b"AWS4-HMAC-SHA256";
        } else if name.eq_ignore_ascii_case(b"x-amz-signature") {
            signature |= value.len() == 64 && value.iter().all(u8::is_ascii_hexdigit);
        } else if name.eq_ignore_ascii_case(NAME) {
            // The id starts this value and the scope completes it.
            let value_at = at + name.len() + eq.len();
            credential |= value_at == start && value.get(end - start..).is_some_and(scope_ends);
        }
        at += param.len() + amp.len();
    }
    (algorithm && signature && credential).then_some((lo, hi))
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

/// The URL around the id: from its `http(s)://` to the first whitespace,
/// quote, `<` or `>`, each at most [`URL_WINDOW`] away.
fn url_bounds(bytes: &[u8], start: usize, end: usize) -> Option<(usize, usize)> {
    let delimiter = |b: &u8| b.is_ascii_whitespace() || b"\"'<>".contains(b);
    let floor = start.saturating_sub(URL_WINDOW);
    let token = bytes[floor..start]
        .iter()
        .rposition(delimiter)
        .map_or(floor, |at| floor + at + 1);
    let scheme = [&b"https://"[..], b"http://"]
        .iter()
        .filter_map(|scheme| rfind_ci(&bytes[token..start], scheme))
        .max()?;
    let ceil = (end + URL_WINDOW).min(bytes.len());
    let hi = bytes[end..ceil]
        .iter()
        .position(delimiter)
        .map_or(ceil, |at| end + at);
    // A window cut short of the URL's real end proves nothing about it.
    if hi == ceil && ceil < bytes.len() {
        return None;
    }
    Some((token + scheme, hi))
}

/// The query of `url` (after the first `?`, or `%3F`, up to a `#`): its byte
/// range within `url`.
fn query_of(url: &[u8], encoded: bool) -> Option<(usize, usize)> {
    let mark: &[u8] = if encoded { b"%3f" } else { b"?" };
    let from = find_ci(url, mark)? + mark.len();
    let to = url[from..]
        .iter()
        .position(|&b| b == b'#')
        .map_or(url.len(), |at| from + at);
    Some((from, to))
}

/// What follows the id in the credential value must be exactly the scope:
/// `<sep>date<sep>region<sep>service<sep>aws4_request` and nothing after,
/// every separator `/` or every one `%2F`.
fn scope_ends(rest: &[u8]) -> bool {
    // `%2F` is allowed after a plain `=` (S3 emits it); a raw `/` at either level.
    let sep: &[u8] = if rest.starts_with(b"/") { b"/" } else { b"%2F" };
    let mut parts = split_ci(rest, sep);
    // The text before the first separator is empty.
    let (Some(first), Some(date), Some(region), Some(service), Some(end), None) = (
        parts.next(),
        parts.next(),
        parts.next(),
        parts.next(),
        parts.next(),
        parts.next(),
    ) else {
        return false;
    };
    let word =
        |s: &[u8]| !s.is_empty() && s.iter().all(|b| b.is_ascii_alphanumeric() || *b == b'-');
    first.is_empty()
        && date.len() == 8
        && date.iter().all(u8::is_ascii_digit)
        && word(region)
        && word(service)
        && end == b"aws4_request"
}

/// `bytes` without the ASCII-case-insensitive suffix `suffix`.
fn strip_suffix_ci<'a>(bytes: &'a [u8], suffix: &[u8]) -> Option<&'a [u8]> {
    let cut = bytes.len().checked_sub(suffix.len())?;
    bytes[cut..]
        .eq_ignore_ascii_case(suffix)
        .then_some(&bytes[..cut])
}

/// The first position of `needle` in `hay`, ASCII-case-insensitively.
fn find_ci(hay: &[u8], needle: &[u8]) -> Option<usize> {
    hay.windows(needle.len())
        .position(|w| w.eq_ignore_ascii_case(needle))
}

/// The last position of `needle` in `hay`, ASCII-case-insensitively.
fn rfind_ci(hay: &[u8], needle: &[u8]) -> Option<usize> {
    hay.windows(needle.len())
        .rposition(|w| w.eq_ignore_ascii_case(needle))
}

/// `bytes` split at each ASCII-case-insensitive `sep`.
fn split_ci<'a>(bytes: &'a [u8], sep: &'a [u8]) -> impl Iterator<Item = &'a [u8]> {
    let mut rest = Some(bytes);
    std::iter::from_fn(move || {
        let current = rest?;
        match find_ci(current, sep) {
            Some(at) => {
                rest = Some(&current[at + sep.len()..]);
                Some(&current[..at])
            }
            None => {
                rest = None;
                Some(current)
            }
        }
    })
}

/// `bytes` split once at the first ASCII-case-insensitive `sep`.
fn split_once_ci<'a>(bytes: &'a [u8], sep: &[u8]) -> Option<(&'a [u8], &'a [u8])> {
    let at = find_ci(bytes, sep)?;
    Some((&bytes[..at], &bytes[at + sep.len()..]))
}
