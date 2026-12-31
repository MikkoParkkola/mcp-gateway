// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

//! Credential detection and redaction in tool response content.
//!
//! Scans JSON response values recursively for sensitive patterns and replaces
//! matched spans with `[REDACTED:credential]` before the response reaches the LLM.
//!
//! # Design
//!
//! Two complementary structures are maintained in parallel:
//!
//! * `credential_patterns` — a `RegexSet` that performs a single-pass check
//!   whether *any* pattern matches a string (fast O(n) detection).
//! * `credential_regexes` — the same patterns compiled as individual `Regex`
//!   objects, used to locate every matched span once a match is confirmed.
//!   Overlapping spans are merged and replaced once, so that surrounding
//!   text is preserved and no fragment of an overlapped match survives.
//!
//! # Privacy
//!
//! A finding's `matched` excerpt is the redacted text, truncated to 40
//! characters, so credential values are not propagated into structured
//! spans. The excerpt never reaches the audit log at all: audit rows hold a
//! finding's kind, severity and location only (MIK-8236).

use regex::{Regex, RegexSet};
use serde_json::{Map, Value};

use super::json_literal::{self, Literal, decoded, trimmed_content};
use super::json_valid;
use super::{Finding, FindingLocation, ScanType};
use crate::security::Severity;
use crate::truncate::{Budget, Suffix, truncate};

use crate::security::credential_names::{self, Family};

/// The largest JSON-in-text leaf walked on its collected literals (MIK-8745);
/// a larger one takes the streaming walk in `redactor_large.rs` (MIK-8774).
const B2_MAX_LEAF_BYTES: usize = 1 << 20;

/// Pre-compiled credential/PII redactor.
pub struct Redactor {
    /// Fast multi-pattern matcher for detection (single DFA pass).
    set: RegexSet,
    /// Individual compiled regexes that locate each matched span.
    regexes: Vec<Regex>,
    /// Human-readable description for each pattern (same index as the regex vec).
    descriptions: Vec<&'static str>,
    /// A JSON member name the generic API-key rule names (MIK-8756).
    member_key: Regex,
    /// A whole JSON member value in the generic API-key rule's class.
    member_value: Regex,
}

/// The AWS secret-key rule's index in the pattern lists: it follows the
/// constant patterns, its source built from the alias list. Its span is the
/// value only, so [`Redactor::spans_of`] answers for it.
const AWSSK: usize = CREDENTIAL_PATTERNS.len();

/// The index of [`quoted::NAME_PATTERN`]. Its span is the value only, and the
/// walks over raw JSON text run neither it nor the rule after it.
const QUOTED_NAME: usize = AWSSK + 1;

/// The index of [`quoted::XML_PATTERN`], the last rule, its span the value too.
const XML_NAME: usize = QUOTED_NAME + 1;

/// The connection-string rule's prefix, its slashes escaped or not: some JSON
/// encoders write `\/`. The barrier [`Spliced`] writes tracks the same schemes
/// byte by byte; a test pins the lists.
macro_rules! connection_prefix {
    () => {
        r"(?i)(?:postgres|mysql|mongodb|redis):\\*/\\*/"
    };
}

// MIK-8794: the writer every redaction insertion goes through; declared
// after the macro it uses.
#[path = "redactor_splice.rs"]
mod splice;
use splice::{Spliced, collision_suffix, ends_open};

/// The replacement every redaction writes.
pub(crate) const REDACTED: &str = "[REDACTED:credential]";

// The generic API-key rule's two halves, shared by its text pattern and by the
// JSON-member pairing, so the two cannot drift apart (MIK-8756).
macro_rules! api_key_names {
    () => {
        "api[_-]?key|apikey|secret[_-]?key"
    };
}
macro_rules! api_key_value {
    () => {
        "[A-Za-z0-9+/=]{20,}"
    };
}
const API_KEY_DESCRIPTION: &str = "Generic API Key in key=value";

/// The index of the AWS key-ID rule in [`CREDENTIAL_PATTERNS`]: the rule a
/// presigned link's credential parameter is exempt from at value sites
/// ([`crate::security::aws_key_id`]). A test pins the description.
const AWS_ACCESS_KEY_RULE: usize = 0;

/// The index of the generic API-key rule in [`CREDENTIAL_PATTERNS`]. A test
/// pins the description.
const API_KEY_RULE: usize = 6;

/// (pattern, description) pairs.
///
/// 13 credential patterns covering AWS keys, GitHub tokens (4 variants),
/// Slack tokens, generic API keys, JWTs, private keys, bearer tokens,
/// database connection strings, `OpenAI` project keys, and Ethereum private keys.
const CREDENTIAL_PATTERNS: &[(&str, &str)] = &[
    // AWS
    (crate::security::aws_key_id::PATTERN, "AWS Access Key ID"),
    // GitHub — personal access token
    (r"ghp_[A-Za-z0-9]{36}", "GitHub Personal Access Token"),
    // GitHub — OAuth token
    (r"gho_[A-Za-z0-9]{36}", "GitHub OAuth Token"),
    // GitHub — App installation token
    (r"ghs_[A-Za-z0-9]{36}", "GitHub App Token"),
    // GitHub — refresh token
    (r"ghr_[A-Za-z0-9]{36}", "GitHub Refresh Token"),
    // Slack tokens (bot, user, app, etc.)
    (r"xox[bprs]-[A-Za-z0-9-]{10,}", "Slack Token"),
    // Generic API key in key=value / key: value form
    (
        concat!(
            "(?i)(?:",
            api_key_names!(),
            r#")\s*[:=]\s*['"]"#,
            api_key_value!(),
            r#"['"]"#
        ),
        API_KEY_DESCRIPTION,
    ),
    // JWT — base64url segments separated by dots. The whole chain of segments
    // is one match: a JWT that starts at another's second segment then ends
    // with it, so no signature can survive an overlap (#2145).
    (
        r"eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}(?:\.[A-Za-z0-9_-]{10,})+|eyJ[A-Za-z0-9_-]{60,}",
        "JSON Web Token",
    ),
    // PEM private key header (RSA / EC / DSA or generic)
    (
        r"-----BEGIN (?:RSA |EC |DSA )?PRIVATE KEY-----",
        "Private Key",
    ),
    // Bearer token in response body text, a `/` in it escaped or not
    (
        r"(?i)bearer\s+(?:[A-Za-z0-9._~+/=-]|\\+/){20,}",
        "Bearer Token",
    ),
    // Database connection strings (postgres, mysql, mongodb, redis)
    (
        concat!(connection_prefix!(), r"[^\s]{10,}"),
        "Database Connection String",
    ),
    // OpenAI project API keys (sk-proj-...)
    (r"sk-proj-[A-Za-z0-9_-]{40,}", "OpenAI Project API Key"),
    // Ethereum private key (0x + 64 hex nibbles = 32 bytes)
    (r"0x[a-fA-F0-9]{64}", "Ethereum Private Key"),
];

impl Redactor {
    /// Create a new redactor, compiling all credential patterns.
    ///
    /// # Panics
    ///
    /// Panics at startup if any pattern is invalid regex — programming error.
    pub fn new() -> Self {
        let texts = Self::pattern_texts();
        let patterns: Vec<&str> = texts.iter().map(String::as_str).collect();
        let descriptions: Vec<&'static str> = CREDENTIAL_PATTERNS
            .iter()
            .map(|(_, d)| *d)
            .chain([
                awssk::DESCRIPTION,
                quoted::NAME_DESCRIPTION,
                quoted::XML_DESCRIPTION,
            ])
            .collect();
        let regexes: Vec<Regex> = patterns
            .iter()
            .map(|p| Regex::new(p).expect("Credential pattern must compile"))
            .collect();

        Self {
            set: RegexSet::new(&patterns).expect("Credential pattern set must compile"),
            // invariant: a constant pattern, compiled once at construction.
            member_key: Regex::new(concat!("(?i)(?:^|[_-])(?:", api_key_names!(), ")$"))
                .expect("member key pattern must compile"),
            // invariant: a constant pattern, compiled once at construction.
            member_value: Regex::new(concat!("^", api_key_value!(), "$"))
                .expect("member value pattern must compile"),
            regexes,
            descriptions,
        }
    }

    /// Every pattern the redactor compiles, in index order: the constant
    /// table, then the AWS secret-key rule built from its alias list, then the
    /// quoted-name and XML rules. The reviewed-pattern pin reads this, so no
    /// pattern reaches the matcher unreviewed.
    pub(crate) fn pattern_texts() -> Vec<String> {
        (CREDENTIAL_PATTERNS.iter().map(|(p, _)| (*p).to_owned()))
            .chain([
                awssk::pattern(),
                quoted::NAME_PATTERN.to_owned(),
                quoted::XML_PATTERN.to_owned(),
            ])
            .collect()
    }

    /// Scan a JSON value for credentials. Redact in place and return findings.
    ///
    /// String values and object keys that match one or more credential
    /// patterns have the matched spans replaced with `[REDACTED:credential]`.
    /// A redacted key keeps its entry and gets a unique name (`#2`, `#3`, ...
    /// on collision).
    pub fn scan_and_redact(&self, value: &mut Value) -> Vec<Finding> {
        self.scan_and_redact_unless(value, &|_| false)
    }

    /// [`Self::scan_and_redact`], leaving a string value untouched when
    /// `exempt` accepts it. Only values are exempt; object keys are always
    /// scanned. `exempt` runs only on a value that would otherwise be redacted.
    pub fn scan_and_redact_unless(
        &self,
        value: &mut Value,
        exempt: &dyn Fn(&str) -> bool,
    ) -> Vec<Finding> {
        #[cfg(test)]
        let before = write_check::digest(value);
        let mut findings = Vec::new();
        self.scan_recursive(value, exempt, &mut findings);
        // `MetaMcp::firewall_result` relies on this to tell whether the scan rewrote the answer.
        #[cfg(test)]
        assert_eq!(
            findings.is_empty(),
            before == write_check::digest(value),
            "a credential finding means a write, and a write means a finding"
        );
        findings
    }

    fn scan_recursive(
        &self,
        value: &mut Value,
        exempt: &dyn Fn(&str) -> bool,
        findings: &mut Vec<Finding>,
    ) {
        match value {
            Value::String(s) => {
                if exempt(s) {
                    return;
                }
                // Every JSON document leaf takes the walk, matched or not: a
                // member's name may be escaped in the raw text, so no raw
                // precheck can decide (MIK-8756 ruling A).
                match self.redact_json_text(s, exempt, findings) {
                    JsonText::Redacted(redacted) => *s = redacted,
                    JsonText::Kept => {}
                    JsonText::NotJson => {
                        if self.may_match(s)
                            && let Some(redacted) = self.redact_text(s, Site::Value, findings)
                        {
                            *s = redacted;
                        }
                    }
                }
            }
            Value::Array(arr) => {
                for item in arr.iter_mut() {
                    self.scan_recursive(item, exempt, findings);
                }
            }
            Value::Object(map) => {
                for (key, val) in map.iter_mut() {
                    // Judged on the value as sent, before the recursion below
                    // rewrites any span in it: a member that also matches a raw
                    // rule keeps that rule's finding and gets one replacement.
                    let member = match &*val {
                        Value::String(s) if !exempt(s) => self.credential_member(key, s),
                        _ => None,
                    };
                    self.scan_recursive(val, exempt, findings);
                    if let Some(family) = member {
                        // A newer family adds no finding where the raw rules
                        // already replaced the whole value: one secret, one finding.
                        let covered = matches!(&*val, Value::String(s) if s.trim() == REDACTED);
                        *val = Value::String(REDACTED.to_owned());
                        if family == Family::Generic || !covered {
                            findings.push(Self::member_finding(family));
                        }
                    }
                }
                // Keys are backend-controlled text the client sees too (#2114).
                if map.keys().any(|key| self.may_match(key)) {
                    self.redact_keys(map, findings);
                }
            }
            // Numbers, booleans, and nulls cannot contain credential patterns.
            _ => {}
        }
    }

    /// The merged byte spans of `text` the credential patterns match. This is
    /// the raw matcher: no exemption applies (a presigned link's key ID is
    /// masked here), so a text that is not a delivered value (logs, stderr) is
    /// masked at least as widely as [`Self::scan_and_redact`] redacts it.
    pub(crate) fn credential_spans(&self, text: &str) -> Vec<(usize, usize)> {
        let mut spans: Vec<(usize, usize)> = (self.plain_matches(text, &|_| false).into_iter())
            .flat_map(|(_, spans)| spans)
            .collect();
        spans.sort_unstable();
        merge_spans(spans)
    }

    /// Record one finding per matched pattern and return `text` with every
    /// matched span replaced, or `None` when nothing matched. Surrounding text
    /// is preserved ("token: <secret> rest" -> "token: [REDACTED:credential] rest").
    fn redact_text(&self, text: &str, site: Site, findings: &mut Vec<Finding>) -> Option<String> {
        // Each pattern's spans are found once and reused for the emptiness
        // check, the findings and the replacement; a pattern whose every match
        // is exempt, or that the rule's own checks refuse, counts as no match
        // (values only; a key is never exempt).
        let value = matches!(site, Site::Value);
        let found = self.plain_matches(text, &|_| value);
        if found.is_empty() {
            return None;
        }
        // Every span is found in the original text and overlapping spans are
        // replaced once: replacing one pattern's match first can break another
        // match and leave its characters behind (#2145).
        let matched: Vec<usize> = found.iter().map(|(idx, _)| *idx).collect();
        let mut spans: Vec<(usize, usize)> = found.into_iter().flat_map(|(_, s)| s).collect();
        spans.sort_unstable();
        let redacted = replace_spans(text, &merge_spans(spans));
        self.record_findings(&matched, &redacted, site, findings);
        Some(redacted)
    }

    /// Every match of pattern `idx` in `text`, less a presigned link's
    /// credential parameter where `in_value` accepts the match's start. The
    /// AWS secret-key rule's matches are the labelled values only, and its own
    /// checks may leave none.
    fn spans_of(
        &self,
        idx: usize,
        text: &str,
        in_value: &dyn Fn(usize) -> bool,
    ) -> Vec<(usize, usize)> {
        if idx == AWSSK {
            return awssk::spans(&self.regexes[idx], text);
        }
        if idx == QUOTED_NAME {
            return self.quoted_name_spans(text);
        }
        if idx == XML_NAME {
            return self.xml_name_spans(text);
        }
        let mut spans = overlapping_spans(&self.regexes[idx], text);
        if idx == AWS_ACCESS_KEY_RULE {
            spans.retain(|&(start, end)| {
                !(in_value(start)
                    && crate::security::aws_key_id::is_link_credential(text, start, end))
            });
        }
        spans
    }

    /// How a finding of pattern `idx` in a value reads.
    fn finding_description(&self, idx: usize) -> String {
        format!("Credential detected: {}", self.descriptions[idx.min(0)])
    }

    /// One finding per matched pattern, showing `redacted`.
    fn record_findings(
        &self,
        matched: &[usize],
        redacted: &str,
        site: Site,
        findings: &mut Vec<Finding>,
    ) {
        // A finding shows the redacted text: a bare 40-char token would
        // otherwise survive the truncation whole in the in-process excerpt.
        let suffix = match site {
            Site::Value => "",
            Site::Key => " (object key)",
        };
        for &idx in matched {
            findings.push(Finding {
                scan_type: ScanType::Credentials,
                severity: Severity::High,
                description: format!("{}{suffix}", self.finding_description(idx)),
                // Truncate so the actual secret is not propagated.
                matched: truncate(redacted, Budget::Bytes(40), "...", Suffix::After),
                location: FindingLocation::ResponseContent,
            });
        }
    }

    /// A JSON member the generic API-key rule describes: the key is one of its
    /// names (any case, alone or after `_`/`-`) and the whole value is in its
    /// class (MIK-8756). The rule itself needs both halves in one string, which a
    /// parsed member never is. Beyond that rule, a key naming another credential
    /// family (MIK-8757) counts when its value passes that family's own rule.
    /// A key the generic rule names keeps that rule's value class unchanged.
    fn credential_member(&self, key: &str, value: &str) -> Option<Family> {
        // The AWS names first: a value of exactly 40 characters is that rule's
        // finding; any other value falls through to the rules below unchanged.
        if awssk::name_matches(key)
            && credential_names::value_matches(Family::AwsSecret, value, REDACTED)
        {
            return Some(Family::AwsSecret);
        }
        if self.member_key.is_match(key) {
            return self.member_value.is_match(value).then_some(Family::Generic);
        }
        credential_names::family_of(key)
            .filter(|&family| credential_names::value_matches(family, value, REDACTED))
    }

    fn member_finding(family: Family) -> Finding {
        Finding {
            scan_type: ScanType::Credentials,
            severity: Severity::High,
            description: format!("Credential detected: {}", family.description()),
            matched: REDACTED.to_owned(),
            location: FindingLocation::ResponseContent,
        }
    }

    /// Rename credential-bearing keys without losing an entry. Clean keys keep
    /// their names; each redacted key takes its redacted text, or the first
    /// free `<text>#n`, so two keys never collapse into one. A per-name counter
    /// keeps n colliding keys linear rather than re-probing from `#2`.
    fn redact_keys(&self, map: &mut Map<String, Value>, findings: &mut Vec<Finding>) {
        // Every key is judged first: a key the set matches may still be left
        // as sent (a rule's own checks refuse it), and its name must be
        // reserved like any clean key's, or a redacted key could take it.
        let judged: Vec<(String, Value, Option<String>)> = std::mem::take(map)
            .into_iter()
            .map(|(key, value)| {
                let candidate = self.redact_text(&key, Site::Key, findings);
                (key, value, candidate)
            })
            .collect();
        let mut names = KeyNames::reserving(
            judged
                .iter()
                .filter(|(_, _, candidate)| candidate.is_none())
                .map(|(key, _, _)| key.clone()),
        );
        for (key, value, candidate) in judged {
            let Some(candidate) = candidate else {
                map.insert(key, value);
                continue;
            };
            // A parsed key is its own document, so its end is judged alone.
            let spaced = ends_open(&candidate);
            let name = match names.claim(&candidate, spaced) {
                Some(n) => format!("{candidate}{}", collision_suffix(n, spaced)),
                None => candidate,
            };
            map.insert(name, value);
        }
    }
}

/// Where a scanned string sits in the JSON tree.
#[derive(Clone, Copy)]
enum Site {
    Value,
    Key,
}

impl Default for Redactor {
    fn default() -> Self {
        Self::new()
    }
}

#[path = "redactor_rewrite.rs"]
mod rewrite;
use rewrite::{KeyNames, project, rename_keys, replace_spans};

#[path = "redactor_spans.rs"]
mod spans;
use spans::{
    covers, exempt_crossed, merge_spans, overlapping_by, overlapping_spans, spliced_capacity,
    without,
};

#[path = "redactor_json_text.rs"]
mod json_text;
use json_text::JsonText;

#[path = "redactor_large.rs"]
mod large;

#[path = "redactor_awssk.rs"]
mod awssk;

#[path = "redactor_quoted.rs"]
mod quoted;

// ─── Tests ────────────────────────────────────────────────────────────────────

#[cfg(test)]
#[path = "redactor_write_check_tests.rs"]
mod write_check;

#[cfg(tp4)]
#[cfg(test)]
#[path = "redactor_tests.rs"]
mod tests;

#[cfg(test)]
#[path = "redactor_aws_link_fixtures_tests.rs"]
mod aws_link_fixtures;

#[cfg(tp4)]
#[cfg(test)]
#[path = "redactor_aws_link_ctx_tests.rs"]
mod aws_link_ctx_tests;

#[cfg(tp4)]
#[cfg(test)]
#[path = "redactor_aws_link_corpus_tests.rs"]
mod aws_link_corpus_tests;

#[cfg(tp4)]
#[cfg(test)]
#[path = "redactor_aws_link_sites_tests.rs"]
mod aws_link_sites_tests;

#[cfg(tp4)]
#[cfg(test)]
#[path = "redactor_awssk_link_tests.rs"]
mod awssk_link_tests;

#[cfg(tp4)]
#[cfg(test)]
#[path = "redactor_b2_tests.rs"]
mod b2_tests;

#[cfg(tp4)]
#[cfg(test)]
#[path = "redactor_member_tests.rs"]
mod member_tests;

#[cfg(test)]
#[path = "redactor_awssk_fixtures_tests.rs"]
mod awssk_fixtures;

#[cfg(tp4)]
#[cfg(test)]
#[path = "redactor_awssk_forms_tests.rs"]
mod awssk_forms_tests;

#[cfg(tp4)]
#[cfg(test)]
#[path = "redactor_awssk_exact_tests.rs"]
mod awssk_exact_tests;

#[cfg(tp4)]
#[cfg(test)]
#[path = "redactor_awssk_members_tests.rs"]
mod awssk_members_tests;

#[cfg(tp4)]
#[cfg(test)]
#[path = "redactor_awssk_limits_tests.rs"]
mod awssk_limits_tests;

#[cfg(tp4)]
#[cfg(test)]
#[path = "redactor_awssk_list_tests.rs"]
mod awssk_list_tests;

#[cfg(tp4)]
#[cfg(test)]
#[path = "redactor_exempt_span_tests.rs"]
mod exempt_span_tests;

#[cfg(tp4)]
#[cfg(test)]
#[path = "redactor_quoted_tests.rs"]
mod quoted_tests;
