// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! Whether a deny pattern names a tool in another spelling.
//!
//! `ListS3Buckets` is `list_s3_buckets` to a backend that accepts both, so a
//! deny on one has to hold for the other. Every deny list asks this beside its
//! own match, never instead of it: a deny can only gain names. Allow lists
//! never ask it.

/// Whether `pattern` can hold for a name other than as written. One without a
/// letter or digit (`_*`, `-`) cannot: with its separators ignored it would
/// name every tool, or none.
pub(crate) fn has_other_spellings(pattern: &str) -> bool {
    pattern.chars().any(char::is_alphanumeric)
}

/// Whether `pattern` matches `name` with ASCII case and the separators `.`,
/// `_`, `-` and `/` ignored. A `*` anywhere stands for any text.
///
/// Where the pattern has a separator beside a star, the name must have a word
/// start there: `db_*` holds for `dbRun`, not for `dbt_run`. With one on both
/// sides of a star there must be text between: `get_*_file` holds for
/// `getLogFile`, not for `getFile`.
pub(crate) fn respelled(pattern: &str, name: &str) -> bool {
    // A deny list is asked several times on every call, and almost none of its
    // entries share the tool's first letter. Text before the first star is
    // read from the start of the name with separators skipped on both sides,
    // so its first byte decides early. With none there, the rest decides.
    let wanted = pattern.bytes().find(|b| !is_separator(*b));
    if let Some(wanted) = wanted.filter(|b| *b != b'*') {
        let first = name.bytes().find(|b| !is_separator(*b));
        if first.is_none_or(|b| !b.eq_ignore_ascii_case(&wanted)) {
            return false;
        }
    }
    if !has_other_spellings(pattern) {
        return false;
    }
    let name = name.as_bytes();
    let mut at = 0;
    let mut broken = false;
    let mut parts = pattern.split('*').map(str::as_bytes).enumerate().peekable();
    while let Some((i, part)) = parts.next() {
        let (first, last) = (i == 0, parts.peek().is_none());
        let word_before = !first && part.first().copied().is_some_and(is_separator);
        let word_after = !last && part.last().copied().is_some_and(is_separator);
        let needs_text = broken && word_before;
        // The text before the first star starts the name, the text after the
        // last one ends it, and the rest follows in order.
        let latest = if first { 0 } else { name.len() };
        let end = (at..=latest)
            .filter(|&start| !needs_text || name[at..start].iter().any(|b| !is_separator(*b)))
            .filter(|&start| !word_before || word_starts(name, start))
            .filter_map(|start| fit(part, name, start))
            .find(|&end| {
                (!word_after || word_starts(name, end))
                    && (!last || name[end..].iter().copied().all(is_separator))
            });
        let Some(end) = end else {
            return false;
        };
        at = end;
        broken = word_after;
    }
    true
}

/// Where `part` ends in `name` when read from `start`, both without their
/// separators.
fn fit(part: &[u8], name: &[u8], start: usize) -> Option<usize> {
    let mut at = start;
    for wanted in part.iter().filter(|b| !is_separator(**b)) {
        while name.get(at).copied().is_some_and(is_separator) {
            at += 1;
        }
        if !name.get(at)?.eq_ignore_ascii_case(wanted) {
            return None;
        }
        at += 1;
    }
    Some(at)
}

/// Whether a word starts at `at`: beside a separator, or at a capital after a
/// small letter or a digit, or at the last of several capitals when a small
/// letter follows it (the `Q` of `DBQuery`).
fn word_starts(name: &[u8], at: usize) -> bool {
    let before = at.checked_sub(1).and_then(|i| name.get(i)).copied();
    let here = name.get(at).copied();
    let small_next = name.get(at + 1).is_some_and(u8::is_ascii_lowercase);
    before.is_some_and(is_separator)
        || here.is_some_and(is_separator)
        || (here.is_some_and(|b| b.is_ascii_uppercase())
            && before.is_some_and(|b| {
                b.is_ascii_lowercase()
                    || b.is_ascii_digit()
                    || (b.is_ascii_uppercase() && small_next)
            }))
}

const fn is_separator(byte: u8) -> bool {
    matches!(byte, b'.' | b'_' | b'-' | b'/')
}

#[cfg(tp4)]
#[cfg(test)]
#[path = "tool_spelling_reference_tests.rs"]
mod reference_tests;
#[cfg(tp4)]
#[cfg(test)]
#[path = "tool_spelling_tests.rs"]
mod tests;
