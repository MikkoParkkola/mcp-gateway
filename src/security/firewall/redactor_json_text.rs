// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

//! Redaction inside a string that is itself a JSON document: matches are
//! cut to the literals they cover, so the text still parses afterwards.

use std::collections::HashMap;

use super::{
    AWSSK, B2_MAX_LEAF_BYTES, Family, Finding, Literal, QUOTED_NAME, Redactor, Site, awssk, covers,
    credential_names, decoded, exempt_crossed, json_literal, json_valid, merge_spans, project,
    rename_keys, replace_spans, trimmed_content, without,
};

/// What [`Redactor::redact_json_text`] did with a leaf.
pub(super) enum JsonText {
    /// Not a JSON document the walk takes: today's whole-leaf path applies.
    NotJson,
    /// A document with nothing left to redact: the leaf stays byte-identical.
    Kept,
    /// A document with its secret-bearing string values redacted in place.
    Redacted(String),
}

/// The literal, of `literals` in document order, that holds the position `at`.
fn literal_at(literals: &[Literal], at: usize) -> Option<&Literal> {
    let after = literals.partition_point(|lit| lit.start() <= at);
    literals[..after].last().filter(|lit| at < lit.end())
}

/// Whether a match starting at `at` starts inside a VALUE literal: a key never
/// takes the presigned-link exemption.
fn in_value_literal(literals: &[Literal], at: usize) -> bool {
    literal_at(literals, at).is_some_and(|lit| !lit.key)
}

impl Redactor {
    /// `text` redacted inside the string literals a credential span covers,
    /// when `text` is a JSON document: today's spans, each clipped to the
    /// value literals it covers, or to a key a match starts in, and widened to
    /// whole escapes. The quotes, punctuation, scalars and other keys a span
    /// crosses stay as sent, so the text still parses. A redacted
    /// key takes the first free name in its object, as [`Self::redact_keys`]
    /// does, so no entry is lost. A leaf over [`B2_MAX_LEAF_BYTES`] goes to
    /// [`Self::redact_large_json`]. [`JsonText::NotJson`] leaves the leaf to
    /// [`Self::redact_text`]: too long for the literal offsets, not a
    /// document, or a span that starts outside every literal (an [`AWSSK`]
    /// span there is a number and is dropped instead).
    pub(super) fn walk_json_text(
        &self,
        text: &str,
        exempt: &dyn Fn(&str) -> bool,
        findings: &mut Vec<Finding>,
    ) -> JsonText {
        if !json_literal::fits_offsets(text.len()) {
            return JsonText::NotJson;
        }
        if text.len() > B2_MAX_LEAF_BYTES {
            return self.redact_large_json(text, exempt, findings);
        }
        // An object, an array or a string, as `Value` would read it.
        if json_valid::walkable(text) != Some(true) {
            return JsonText::NotJson;
        }
        self.redact_collected(text, exempt, findings)
    }

    /// [`Self::redact_json_text`] on a document already validated: its
    /// literals collected, projected, and keys renamed where a match starts.
    pub(super) fn redact_collected(
        &self,
        text: &str,
        exempt: &dyn Fn(&str) -> bool,
        findings: &mut Vec<Finding>,
    ) -> JsonText {
        let literals = json_literal::string_literals(text);
        let found_by: Vec<(usize, Vec<(usize, usize)>)> = (self.set.matches(text).iter())
            .filter(|&idx| idx < QUOTED_NAME)
            .map(|idx| {
                (
                    idx,
                    self.spans_of(idx, text, &|at| in_value_literal(&literals, at)),
                )
            })
            .collect();
        // A value literal whose decoded text is exempt keeps every byte, and a
        // pattern counts only where it still redacts something.
        let exempt_contents = exempt_crossed(text, &literals, &found_by, exempt);
        let starts_in_literal = |at: usize| literal_at(&literals, at).is_some();
        let mut matched = Vec::new();
        let mut spans = Vec::new();
        for (idx, found) in found_by {
            // In a valid document a value span outside every string literal
            // is a number, not this rule's finding: dropped, so the leaf is
            // not redacted whole and the text still parses.
            let found = if idx == AWSSK {
                found
                    .into_iter()
                    .filter(|&(start, _)| starts_in_literal(start))
                    .collect()
            } else {
                found
            };
            // Judged on the matches as found: a piece left after an exempt
            // value is cut out can start on that value's closing quote. No
            // pattern starts on a quote (P2 pins their text), so a match in
            // an exempt value starts inside it and passes; a pattern that
            // could start on one must revisit this check.
            if !found.iter().all(|&(start, _)| starts_in_literal(start)) {
                tracing::debug!(
                    "a credential span starts outside a string literal; redacting the leaf whole"
                );
                return JsonText::NotJson;
            }
            // An exempt value loses only its own bytes from a span that
            // crosses it; dropping the whole span delivered the credential
            // beside it.
            let crossed = found
                .iter()
                .any(|&(start, end)| exempt_contents.iter().any(|&(a, b)| a < end && start < b));
            let mut kept = without(&found, &exempt_contents);
            kept.sort_unstable();
            let kept = merge_spans(kept);
            // A pattern counts only where what is left still redacts.
            let redacts = if crossed {
                !project(
                    text,
                    &kept,
                    |lit| self.match_starts_in(text, lit),
                    &literals,
                )
                .is_empty()
            } else {
                !kept.is_empty()
            };
            if redacts {
                matched.push(idx);
            }
            spans.extend(kept);
        }
        spans.sort_unstable();
        let spans = merge_spans(spans);
        let members = self.member_values(text, &literals, exempt);
        if spans.is_empty() && members.is_empty() {
            return JsonText::Kept;
        }
        // Member values join the projected spans in one merged list, so a key
        // projection and its member's value redaction are spliced in one pass.
        let raw = project(
            text,
            &spans,
            |lit| self.match_starts_in(text, lit),
            &literals,
        );
        // A newer family adds no finding where one raw range already covers the
        // value's trimmed content: one secret, one finding (family 1 keeps two).
        // Decided before the member ranges join `raw`, by a search of its
        // sorted ranges, so it costs no copy and no rescan per member.
        let reported: Vec<Family> = (members.iter())
            .filter(|&&(lit, family)| {
                let (start, end) = trimmed_content(text, lit);
                let after = raw.partition_point(|range| range.0 <= start);
                let covered = after.checked_sub(1).is_some_and(|i| end <= raw[i].1);
                family == Family::Generic || !covered
            })
            .map(|&(_, family)| family)
            .collect();
        let mut ranges = raw;
        ranges.extend(members.iter().map(|(lit, _)| (lit.start(), lit.end())));
        ranges.sort_unstable();
        let ranges = merge_spans(ranges);
        let redacted = if literals.iter().any(|lit| lit.key && covers(&ranges, lit)) {
            rename_keys(text, &ranges, &literals)
        } else {
            replace_spans(text, &ranges)
        };
        self.record_findings(&matched, &redacted, Site::Value, findings);
        findings.extend(reported.into_iter().map(Self::member_finding));
        JsonText::Redacted(redacted)
    }

    /// The value literals of `text`'s credential-named members: a key literal
    /// followed, after `:` and whitespace only, by a string value whose
    /// decoded text the member rule accepts and `exempt` does not. Keys and
    /// values are compared decoded, so an escaped name is still a name.
    pub(super) fn member_values<'a>(
        &self,
        text: &str,
        literals: &'a [Literal],
        exempt: &dyn Fn(&str) -> bool,
    ) -> Vec<(&'a Literal, Family)> {
        // Whether a key can name a credential at all depends on its text
        // alone, and a document repeats few keys, so each is decided once; a
        // key that names none makes [`Self::credential_member`] refuse any value.
        let mut names: HashMap<&str, bool> = HashMap::new();
        literals
            .windows(2)
            .filter(|pair| pair[0].key && !pair[1].key)
            .filter(|pair| text[pair[0].end() + 1..pair[1].start() - 1].trim() == ":")
            .filter(|pair| {
                *names
                    .entry(&text[pair[0].start()..pair[0].end()])
                    .or_insert_with(|| {
                        decoded(text, &pair[0]).is_some_and(|key| {
                            self.member_key.is_match(&key)
                                || awssk::name_matches(&key)
                                || credential_names::family_of(&key).is_some()
                        })
                    })
            })
            .filter_map(
                |pair| match (decoded(text, &pair[0]), decoded(text, &pair[1])) {
                    (Some(key), Some(value)) if !exempt(&value) => self
                        .credential_member(&key, &value)
                        .map(|family| (&pair[1], family)),
                    _ => None,
                },
            )
            .collect()
    }

    /// Whether a credential match starts inside `lit`, read with the text
    /// after it. The spans cannot tell: past a greedy match the scan restarts
    /// only near its end, so a later key's own start goes unseen, and a short
    /// key may match only together with the bytes after its quote. No pattern
    /// has an anchor or a word boundary, so cutting the text after
    /// [`KEY_MATCH_TAIL`] cannot invent a match, and that tail holds every
    /// match a key can start.
    pub(super) fn match_starts_in(&self, text: &str, lit: &Literal) -> bool {
        let end = text.floor_char_boundary((lit.end() + KEY_MATCH_TAIL).min(text.len()));
        let near = &text[..end];
        // The AWS rule's span is a value inside the key: read from the key's
        // start, where a quote ends the name's front, never from the middle.
        let aws_here = awssk::spans(&self.regexes[AWSSK], &text[lit.start()..end])
            .iter()
            .any(|&(start, _)| lit.start() + start < lit.end());
        aws_here
            || self
                .set
                .matches_at(near, lit.start())
                .into_iter()
                .filter(|&idx| idx < AWSSK)
                .any(|idx| {
                    self.regexes[idx]
                        .find_at(near, lit.start())
                        .is_some_and(|found| found.start() < lit.end())
                })
    }
}

/// How far past a key's closing quote a match starting in the key can need
/// to read before it is complete. Only two of the constant patterns can match a
/// `"`, so only they can cross that quote: the API-key rule ends on it (`['"]`), one byte
/// past, and the connection-string rule needs at most its 10 `[^\s]`
/// characters, 40 bytes in UTF-8. Every other pattern's classes exclude `"`,
/// so its match ends inside the key. The AWS secret-key rule also names a quote,
/// but its span is a value that must start inside the key, read from the key's
/// own start by `match_starts_in`. The quoted-name rule names one too, and never
/// runs on raw JSON text. The b2 tests pin which patterns can
/// match a quote, and the reviewed pattern text this bound was argued for.
const KEY_MATCH_TAIL: usize = 64;
