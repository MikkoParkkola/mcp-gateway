// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! The AWS secret access key as a named rule: one alias list drives the text
//! rule and the JSON member classifier. The text rule reads text as text and
//! handles no escapes; JSON members are matched by decoded name and value.

use regex::Regex;

/// The nine names, lower case: "aws secret access key", "aws secret key" and
/// "secret access key", each joined by underscores, by hyphens, or glued.
pub(crate) const ALIASES: [&str; 9] = [
    "aws_secret_access_key",
    "aws-secret-access-key",
    "awssecretaccesskey",
    "aws_secret_key",
    "aws-secret-key",
    "awssecretkey",
    "secret_access_key",
    "secret-access-key",
    "secretaccesskey",
];

/// The rule's description, shared by the text rule and the member family.
pub(crate) const DESCRIPTION: &str = "AWS Secret Access Key";

/// The secret's length in characters.
const VALUE_LEN: usize = 40;

/// Whether `name` (ASCII case folded) is an alias, or ends in one right after a
/// character that is not an ASCII letter or digit.
pub(crate) fn name_matches(name: &str) -> bool {
    let folded = name.to_ascii_lowercase();
    ALIASES.iter().any(|alias| {
        folded.strip_suffix(alias).is_some_and(|front| {
            front
                .chars()
                .next_back()
                .is_none_or(|c| !c.is_ascii_alphanumeric())
        })
    })
}

/// The text rule's regex source, built from [`ALIASES`]. ASCII-only case
/// folding (`-u`): a long s does not fold onto `s`. Two forms: an assignment
/// (the name, an optional closing quote, a sign, an optional quote, a run) and
/// an element with the same name in both tags. The run is greedy, so it is a
/// whole run on its right; the other checks are in [`spans`].
pub(crate) fn pattern() -> String {
    let names = ALIASES.join("|");
    let run = "[A-Za-z0-9+/]+";
    format!(
        r#"(?i-u)(?:(?P<name>{names})(?P<cq>["'])?[ \t]*[=:][ \t]*(?:(?P<vq>["'])(?P<qv>{run})|(?P<v>{run}))|<(?P<xo>{names})>\s*(?P<xv>{run})\s*</(?P<xc>{names})>)"#
    )
}

/// The value span of one match of [`pattern`], or `None` when a post-filter
/// refuses it: no ASCII letter or digit right before the name, matching
/// quotes around a quoted name, exactly 40 characters, a quoted value closed
/// by its own quote, the same name in both tags.
fn value_span(text: &str, caps: &regex::Captures<'_>) -> Option<(usize, usize)> {
    if let Some(name) = caps.name("name") {
        let before = text[..name.start()].chars().next_back();
        if before.is_some_and(|c| c.is_ascii_alphanumeric()) {
            return None;
        }
        // A closing quote needs the same quote in front of the whole name, so
        // a prefix (`PROD_`) sits inside the quotes. The prefix is everything
        // back to whitespace or an ASCII punctuation mark other than `_`, `-`
        // and `.`: any script, combining marks included.
        let opening = text[..name.start()]
            .trim_end_matches(|c: char| {
                !(c.is_whitespace() || (c.is_ascii_punctuation() && !matches!(c, '_' | '-' | '.')))
            })
            .chars()
            .next_back();
        if let Some(close) = caps.name("cq")
            && opening != text[close.range()].chars().next()
        {
            return None;
        }
        if let Some(quoted) = caps.name("qv") {
            let open = caps.name("vq")?;
            let closed = text[quoted.end()..].chars().next() == text[open.range()].chars().next();
            return (quoted.len() == VALUE_LEN && closed).then_some((quoted.start(), quoted.end()));
        }
        let run = caps.name("v")?;
        return (run.len() == VALUE_LEN).then_some((run.start(), run.end()));
    }
    let (open, close) = (caps.name("xo")?, caps.name("xc")?);
    let run = caps.name("xv")?;
    let same = text[open.range()].eq_ignore_ascii_case(&text[close.range()]);
    (same && run.len() == VALUE_LEN).then_some((run.start(), run.end()))
}

/// The value spans of every labelled secret in `text`, overlapping candidates
/// included: a candidate that fails a check can hold the start of a second
/// label, so the walk restarts inside it as every other rule's does.
pub(super) fn spans(re: &Regex, text: &str) -> Vec<(usize, usize)> {
    let mut found = Vec::new();
    super::overlapping_by(text, |at| {
        let caps = re.captures_at(text, at)?;
        let whole = caps.get(0)?;
        let span = value_span(text, &caps);
        found.extend(span);
        Some((whole.start(), whole.end()))
    });
    found
}
