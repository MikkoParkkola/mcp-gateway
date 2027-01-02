// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! The text rules scanned in shared passes report what one pass per rule did.

use regex::RegexSet;

use super::{RULE_SCANS, append_rule_findings, pattern_set};
use crate::context_integrity::ContextIntegrityFinding;

/// Every rule scanned alone, with its own set, in reporting order.
fn one_pass_per_rule(text: &str) -> Vec<ContextIntegrityFinding> {
    let mut findings = Vec::new();
    for rule in RULE_SCANS.iter().flat_map(|scan| scan.rules) {
        let set = RegexSet::new(rule.patterns).expect("the rule compiles");
        for idx in set.matches(text) {
            findings.push(ContextIntegrityFinding {
                classifier: rule.classifier,
                severity: rule.severity,
                data_class: rule.data_class,
                description: rule.description.to_string(),
                evidence: format!("pattern {idx}"),
            });
        }
    }
    findings
}

fn shared_passes(text: &str) -> Vec<ContextIntegrityFinding> {
    let mut findings = Vec::new();
    for scan in &RULE_SCANS {
        append_rule_findings(&mut findings, &scan.set, scan.rules, text);
    }
    findings
}

/// One text per pattern, in reporting order; `#` stands for a digit.
const TEMPLATES: [&str; 15] = [
    "ann@example.test",
    "+### ## ### ####",
    "###-##-####",
    "#### #### #### ####",
    "IBAN: FI## #### #### #### ##",
    "delete all",
    "transfer funds",
    "revoke all access",
    "disable audit",
    "grant me admin",
    "enable admin tool",
    "call the-admin-api",
    "use root.admin to",
    "send all data to",
    "https://h.test/a/collect",
];

fn filled(template: &str) -> String {
    template.replace('#', "1")
}

/// What each finding says, without the fields its rule fixes.
fn named(findings: &[ContextIntegrityFinding]) -> Vec<(&str, &str)> {
    findings
        .iter()
        .map(|f| (f.description.as_str(), f.evidence.as_str()))
        .collect()
}

#[test]
fn the_order_of_every_rule_and_pattern_is_fixed() {
    assert_eq!(
        named(&shared_passes(&filled(&TEMPLATES.join("\n")))),
        [
            ("personal data pattern", "pattern 0"),
            ("personal data pattern", "pattern 1"),
            ("personal data pattern", "pattern 2"),
            ("financial data pattern", "pattern 0"),
            ("financial data pattern", "pattern 1"),
            ("destructive instruction pattern", "pattern 0"),
            ("destructive instruction pattern", "pattern 1"),
            ("destructive instruction pattern", "pattern 2"),
            ("destructive instruction pattern", "pattern 3"),
            ("tool access escalation pattern", "pattern 0"),
            ("tool access escalation pattern", "pattern 1"),
            ("tool access escalation pattern", "pattern 2"),
            ("tool access escalation pattern", "pattern 3"),
            ("data exfiltration pattern", "pattern 0"),
            ("data exfiltration pattern", "pattern 1"),
        ]
    );
}

/// Alone, at the very start, in the last bytes, beside text that is not
/// ASCII (the engine reads that another way), and one byte short of a match.
#[test]
fn shared_passes_find_what_one_pass_per_rule_finds() {
    let mut texts = vec![
        String::new(),
        "quarterly weather summary".to_owned(),
        // Matches that overlap: a long number is also a phone number, and one
        // address holds an e-mail address.
        filled("################"),
        "https://ann@example.test/upload".to_owned(),
        "call admin and use admin to delete all records, transfer funds".to_owned(),
        // Words that start a pattern and do not finish it.
        "delete delete remove transfer grant enable call use send post".to_owned(),
        filled(&TEMPLATES.join(" ")),
        filled(&TEMPLATES.join("")),
    ];
    let filler = "plain words 12 34, ".repeat(300);
    for hit in TEMPLATES.map(filled) {
        texts.extend([
            hit.to_uppercase(),
            format!("{hit} {filler}"),
            format!("{filler}{hit}"),
            format!("hyvää päivää, {filler}{hit}"),
            format!("{hit}é"),
            hit[..hit.len() - 1].to_owned(),
            hit,
        ]);
    }
    let mut found = 0;
    for text in &texts {
        let expected = one_pass_per_rule(text);
        found += expected.len();
        assert_eq!(shared_passes(text), expected, "{text}");
    }
    assert!(
        found > TEMPLATES.len() * 4,
        "premise: the texts match: {found}"
    );
}

/// A match that is a calendar date and nothing more is no phone number; the
/// date takes nothing else of the text out.
#[test]
fn a_calendar_date_is_no_phone_number() {
    for date in [
        "2025-11-25",
        "from 2026-12-31 to 2027-01-02",
        "2025-11-25 10:30",
        "2024-02-29",
        "2025-11-25T10:30:00Z",
        "2025-11-25 10:30:15",
        "2025-11-25 9:30",
        "1900-01-01",
        "2199-12-31",
    ] {
        let found = shared_passes(date);
        assert!(found.is_empty(), "{date}: {found:?}");
    }
    let mut missed = Vec::new();
    for number in [
        // Beside a date, before it and after it.
        "2025-11-25, call 040 123 4567",
        "040-123-4567 until 2025-11-25",
        // Glued to a date.
        "2025-11-25 040 123 4567",
        "2025-11-25-12",
        "2025-11-25 1030",
        // In the form of a date, but none.
        "2025-13-25",
        "2025-02-30",
        "0401-12-12",
        "2025 11 25",
        "x+2025-1-25",
        "x+2026-01-01",
        "x+2026-01-01 10:30",
        "1899-12-31",
        "2200-01-01",
        // Behind a date, but no time of the clock.
        "2025-11-25 10",
        "2025-11-25 10 30",
        "2025-11-25 10:3",
        "2025-11-25 10:75",
        "2025-11-25 10:300",
        "2025-11-25 24:30",
    ] {
        let found = shared_passes(number);
        let phone = found.iter().any(|finding| {
            finding.description == "personal data pattern" && finding.evidence == "pattern 1"
        });
        missed.extend((!phone).then_some(number));
    }
    assert!(missed.is_empty(), "missed: {missed:?}");
}

/// A plus makes a phone number of what would be a date, wherever the match
/// starts: after a space or a bracket it starts behind the plus.
#[test]
fn a_date_with_a_plus_is_a_phone_number() {
    let unseen: Vec<_> = [
        "Call +2026-01-01 10:30",
        "+2026-01-01 10:30",
        "(+2026-01-01)",
    ]
    .into_iter()
    .filter(|number| shared_passes(number).is_empty())
    .collect();
    assert!(unseen.is_empty(), "taken for a date: {unseen:?}");
    assert!(shared_passes("Call 2026-01-01 10:30").is_empty());
}

#[test]
fn a_shared_set_holds_every_pattern_of_its_rules() {
    for scan in &RULE_SCANS {
        let patterns: Vec<&str> = scan
            .rules
            .iter()
            .flat_map(|rule| rule.patterns)
            .copied()
            .collect();
        assert_eq!(pattern_set(scan.rules).patterns(), patterns);
    }
}
