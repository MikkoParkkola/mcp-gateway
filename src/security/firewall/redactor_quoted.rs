// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! Labelled secrets behind JSON escapes. The walks match the raw text, where a
//! logged `key="value"` has a backslash before each quote and no rule fits.
//! This pass reads every literal decoded, layer by layer, and replaces the raw
//! bytes each hit came from. It runs on what a walk returned, so it can only
//! redact more. Text that is no JSON document is read the same way, beside
//! the rules on it as it is.

use super::{
    API_KEY_RULE, AWSSK, JsonText, QUOTED_NAME, Redactor, Site, XML_NAME, awssk, merge_spans,
    overlapping_by, rename_keys, replace_spans,
};
use crate::security::firewall::Finding;
use crate::security::firewall::json_literal::{self, decoded, escape_at};

/// Layers of escapes read. Without a bound, a run of 2^k backslashes would
/// have the text read k times.
const DEPTH: usize = 3;

/// The rules read in decoded text.
pub(super) const RULES: [usize; 4] = [API_KEY_RULE, AWSSK, QUOTED_NAME, XML_NAME];

/// The generic API-key rule with the name itself in quotes, the value in a
/// group. A rule apart from it: on a document's raw text it would match every
/// ordinary member from inside its key, so the walks leave it out. They pair
/// members by name, and this pass reads the literals.
pub(super) const NAME_PATTERN: &str = concat!(
    "(?i)(?:",
    api_key_names!(),
    r#")['"]\s*[:=]\s*['"]("#,
    api_key_value!(),
    r#")['"]"#
);

/// The description of [`NAME_PATTERN`].
pub(super) const NAME_DESCRIPTION: &str = "Generic API Key with a quoted name";

/// The generic API-key rule as an XML element: a name that may have more in
/// front, attributes, and the value alone or in CDATA. A tag never runs past
/// the next `<` or `>`, so one that does not close is not read again from
/// every tag before it. [`Redactor::xml_name_spans`] compares the two names.
/// Apart from [`NAME_PATTERN`], or a tag could hide a key in its attributes.
pub(super) const XML_PATTERN: &str = concat!(
    r"(?i)<(?P<open>[^\s<>/]*(?:",
    api_key_names!(),
    r"))(?:\s[^<>]*)?>\s*(?:(?P<bare>",
    api_key_value!(),
    r")|<!\[CDATA\[\s*(?P<cdata>",
    api_key_value!(),
    r")\s*\]\]>)\s*</(?P<close>[^\s<>/]*(?:",
    api_key_names!(),
    r"))\s*>"
);

/// The description of [`XML_PATTERN`].
pub(super) const XML_DESCRIPTION: &str = "Generic API Key in an XML tag";

/// What every element [`XML_PATTERN`] matches holds.
const CLOSE_TAG: &str = "</";

/// One match, in bytes of the text it is read from.
struct Hit {
    start: usize,
    end: usize,
    rule: usize,
}

impl Redactor {
    /// `text` redacted when it is a JSON document: walked raw first, then
    /// what the walk left read decoded.
    pub(super) fn redact_json_text(
        &self,
        text: &str,
        exempt: &dyn Fn(&str) -> bool,
        findings: &mut Vec<Finding>,
    ) -> JsonText {
        let leaf_from = findings.len();
        let walked = self.walk_json_text(text, exempt, findings);
        let left = match &walked {
            JsonText::NotJson => return JsonText::NotJson,
            JsonText::Kept => text,
            JsonText::Redacted(redacted) => redacted,
        };
        match self.redact_quoted(left, exempt, leaf_from, findings) {
            Some(redacted) => JsonText::Redacted(redacted),
            None => walked,
        }
    }

    /// `text`, a JSON document, with the secrets behind escapes redacted;
    /// `None` when there are none. A rule already in `findings` from
    /// `leaf_from` on was reported for this leaf and is not reported again.
    fn redact_quoted(
        &self,
        text: &str,
        exempt: &dyn Fn(&str) -> bool,
        leaf_from: usize,
        findings: &mut Vec<Finding>,
    ) -> Option<String> {
        // A literal holds `"` only behind a backslash, so with neither that nor
        // a single quote it has no quoted name, and with no close tag no XML
        // element. The walk ran the other rules. Most documents end here, their
        // literals not walked again. One search a character: `contains` is a
        // fast byte search for one, but goes char by char for a set of them.
        if !text.contains('\\') && !text.contains('\'') && !text.contains(CLOSE_TAG) {
            return None;
        }
        let (mut ranges, mut rules, mut in_key) = (Vec::new(), Vec::new(), false);
        for lit in json_literal::literals(text) {
            let content = &text[lit.start()..lit.end()];
            let hits = if content.contains('\\') {
                self.quoted_hits(content, DEPTH)
            } else {
                let mut hits = Vec::new();
                if content.contains('\'') {
                    hits.extend(self.hits(&[QUOTED_NAME], content));
                }
                if content.contains(CLOSE_TAG) {
                    hits.extend(self.hits(&[XML_NAME], content));
                }
                hits
            };
            if hits.is_empty()
                || (!lit.key && decoded(text, &lit).is_some_and(|value| exempt(&value)))
            {
                continue;
            }
            in_key |= lit.key;
            for hit in hits {
                ranges.push((lit.start() + hit.start, lit.start() + hit.end));
                rules.push(hit.rule);
            }
        }
        if ranges.is_empty() {
            return None;
        }
        ranges.sort_unstable();
        let ranges = merge_spans(ranges);
        let redacted = if in_key {
            rename_keys(text, &ranges, &json_literal::string_literals(text))
        } else {
            replace_spans(text, &ranges)
        };
        rules.sort_unstable();
        rules.dedup();
        rules.retain(|&rule| {
            let description = self.finding_description(rule);
            let mut reported = findings[leaf_from..].iter();
            !reported.any(|finding| finding.description == description)
        });
        self.record_findings(&rules, &redacted, Site::Value, findings);
        Some(redacted)
    }

    /// Whether [`Self::plain_matches`] can find anything in `text`.
    pub(super) fn may_match(&self, text: &str) -> bool {
        text.contains('\\') || self.set.is_match(text)
    }

    /// Each rule with a match in `text`, no JSON document, and where: read as
    /// it is, then behind escapes, as a logged string or a cut-off document
    /// keeps them.
    pub(super) fn plain_matches(
        &self,
        text: &str,
        in_value: &dyn Fn(usize) -> bool,
    ) -> Vec<(usize, Vec<(usize, usize)>)> {
        let mut found: Vec<_> = (self.set.matches(text).into_iter())
            .map(|rule| (rule, self.spans_of(rule, text, in_value)))
            .collect();
        for hit in self.quoted_hits(text, DEPTH) {
            let span = (hit.start, hit.end);
            match found.iter_mut().find(|(rule, _)| *rule == hit.rule) {
                Some((_, spans)) => spans.push(span),
                None => found.push((hit.rule, vec![span])),
            }
        }
        found.retain(|(_, spans)| !spans.is_empty());
        found
    }

    /// The hits in `content` once decoded, up to `depth` layers down, as
    /// ranges of `content` that never cut an escape.
    fn quoted_hits(&self, content: &str, depth: usize) -> Vec<Hit> {
        if depth == 0 || !content.contains('\\') {
            return Vec::new();
        }
        let text = unescaped(content);
        let mut hits = self.quoted_hits(&text, depth - 1);
        hits.extend(self.hits(&RULES, &text));
        if !hits.is_empty() {
            to_raw(content, &mut hits);
        }
        hits
    }

    /// What `rules` match in `text`, read as it is.
    fn hits(&self, rules: &[usize], text: &str) -> Vec<Hit> {
        let mut hits = Vec::new();
        for &rule in rules {
            work::scanned(text.len());
            let spans = self.spans_of(rule, text, &|_| false);
            hits.extend(
                spans
                    .into_iter()
                    .map(|(start, end)| Hit { start, end, rule }),
            );
        }
        hits
    }

    /// The values [`NAME_PATTERN`] labels in `text`.
    pub(super) fn quoted_name_spans(&self, text: &str) -> Vec<(usize, usize)> {
        let mut found = Vec::new();
        overlapping_by(text, |at| {
            let caps = self.regexes[QUOTED_NAME].captures_at(text, at)?;
            let (whole, value) = (caps.get(0)?, caps.get(1)?);
            found.push((value.start(), value.end()));
            Some((whole.start(), whole.end()))
        });
        self.without_aws(text, found)
    }

    /// The values [`XML_PATTERN`] labels in `text`: the same name in both
    /// tags, ASCII case aside. A pair that differs keeps its value, and the
    /// search goes on after it.
    pub(super) fn xml_name_spans(&self, text: &str) -> Vec<(usize, usize)> {
        let mut found = Vec::new();
        overlapping_by(text, |at| {
            let caps = self.regexes[XML_NAME].captures_at(text, at)?;
            let whole = caps.get(0)?;
            let (open, close) = (caps.name("open")?, caps.name("close")?);
            let value = caps.name("bare").or_else(|| caps.name("cdata"))?;
            if open.as_str().eq_ignore_ascii_case(close.as_str()) {
                found.push((value.start(), value.end()));
            }
            Some((whole.start(), whole.end()))
        });
        self.without_aws(text, found)
    }

    /// `found`, spans in `text`, without those the AWS rule takes:
    /// `aws_secret_key` is a name of both, and one secret is reported once.
    fn without_aws(&self, text: &str, mut found: Vec<(usize, usize)>) -> Vec<(usize, usize)> {
        if !found.is_empty() {
            // Both lists are in text order, so one sweep compares them.
            let aws = awssk::spans(&self.regexes[AWSSK], text);
            let mut aws = aws.into_iter().peekable();
            found.retain(|span| {
                while aws.next_if(|other| other < span).is_some() {}
                aws.peek() != Some(span)
            });
        }
        found
    }
}

/// `content` cut at its escapes: each piece as written, with the character it
/// stands for when it is an escape. A malformed escape is plain text.
fn pieces(content: &str) -> impl Iterator<Item = (&str, Option<char>)> {
    let mut rest = content;
    std::iter::from_fn(move || {
        let (stands_for, used) = if rest.starts_with('\\') {
            escape_at(rest)
        } else {
            (None, rest.find('\\').unwrap_or(rest.len()))
        };
        let (piece, tail) = rest.split_at(used);
        rest = tail;
        (!piece.is_empty()).then_some((piece, stands_for))
    })
}

fn unescaped(content: &str) -> String {
    work::decoded(content.len());
    let mut out = String::with_capacity(content.len());
    for (piece, stands_for) in pieces(content) {
        match stands_for {
            Some(c) => out.push(c),
            None => out.push_str(piece),
        }
    }
    out
}

/// Move `hits` from `content` decoded to `content` as written, in one pass
/// over it. Matches start and end between characters, so an escape falls
/// wholly inside or wholly outside each.
fn to_raw(content: &str, hits: &mut [Hit]) {
    let mut cuts: Vec<&mut usize> = hits
        .iter_mut()
        .flat_map(|hit| [&mut hit.start, &mut hit.end])
        .collect();
    cuts.sort_unstable();
    let mut cuts = cuts.into_iter().peekable();
    let (mut raw, mut read) = (0, 0);
    for (piece, stands_for) in pieces(content) {
        let len = stands_for.map_or(piece.len(), char::len_utf8);
        while let Some(cut) = cuts.next_if(|cut| **cut < read + len) {
            *cut = raw + (*cut - read);
        }
        raw += piece.len();
        read += len;
    }
    for cut in cuts {
        *cut = raw;
    }
}

/// The bytes this pass decodes and hands to the rules, counted under test
/// only: a cost row compares counts, which a busy machine cannot move.
pub(super) mod work {
    #[cfg(test)]
    thread_local! {
        static BYTES: std::cell::Cell<(usize, usize)> = const { std::cell::Cell::new((0, 0)) };
    }

    #[inline]
    pub(super) fn decoded(bytes: usize) {
        #[cfg(test)]
        BYTES.with(|n| n.set((n.get().0 + bytes, n.get().1)));
        #[cfg(not(test))]
        let _ = bytes;
    }

    #[inline]
    pub(super) fn scanned(bytes: usize) {
        #[cfg(test)]
        BYTES.with(|n| n.set((n.get().0, n.get().1 + bytes)));
        #[cfg(not(test))]
        let _ = bytes;
    }

    /// The bytes decoded and the bytes scanned while `run` runs.
    #[cfg(test)]
    pub(in crate::security::firewall::redactor) fn counted(run: impl FnOnce()) -> (usize, usize) {
        BYTES.with(|n| n.set((0, 0)));
        run();
        BYTES.with(std::cell::Cell::get)
    }
}
