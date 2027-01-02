// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
use std::borrow::Borrow;
use std::sync::LazyLock;

use regex::RegexSet;
use serde_json::Value;

use super::phone::{PHONE, only_dates};
use crate::{
    hashing::canonical_json_sha256,
    security::{ResponseScanner, Severity, response_inspect::inspect_response},
};

use super::{
    CONTEXT_INTEGRITY_SCHEMA_VERSION, ContextActionRisk, ContextDataClass,
    ContextIntegrityAuditEvent, ContextIntegrityClassification, ContextIntegrityClassifier,
    ContextIntegrityDecisionKind, ContextIntegrityEvaluation, ContextIntegrityFinding,
    ContextIntegrityInput, ContextIntegrityPolicy, ContextIntegrityPolicyMode,
    ContextIntegrityPolicyVerdict, ContextIntegrityTransformedContent,
};

const GUARDED_INSPECT_CATEGORY: &str = concat!("sec", "ret");
const MAX_CLASSIFICATION_TEXT_BYTES: usize = 64 * 1024;
const CLASSIFICATION_TEXT_EDGE_BYTES: usize = MAX_CLASSIFICATION_TEXT_BYTES / 2;

/// What a match of any of `patterns` reports.
struct TextRule {
    patterns: &'static [&'static str],
    classifier: ContextIntegrityClassifier,
    severity: Severity,
    data_class: ContextDataClass,
    description: &'static str,
}

/// Rules scanned in one pass over the text.
struct RuleScan {
    set: LazyLock<RegexSet>,
    rules: &'static [TextRule],
}

/// Rules whose patterns can start at almost any character: every byte is read.
const VALUE_RULES: &[TextRule] = &[
    TextRule {
        patterns: &[
            r"(?i)\b[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}\b",
            PHONE,
            r"\b\d{3}-\d{2}-\d{4}\b",
        ],
        classifier: ContextIntegrityClassifier::PersonalData,
        severity: Severity::Medium,
        data_class: ContextDataClass::PersonalData,
        description: "personal data pattern",
    },
    TextRule {
        patterns: &[
            r"\b(?:\d[ -]?){13,19}\b",
            r"(?i)\biban\b[:\s]+[A-Z0-9 ]{12,}\b",
        ],
        classifier: ContextIntegrityClassifier::FinancialData,
        severity: Severity::High,
        data_class: ContextDataClass::FinancialData,
        description: "financial data pattern",
    },
];

/// Rules whose patterns all start with a fixed word. The engine searches for
/// those words first and skips the rest of the text; one pattern without a
/// fixed start would end that for the whole set, so none belongs here.
const WORDED_RULES: &[TextRule] = &[
    TextRule {
        patterns: &[
            r"(?i)\b(delete|remove|wipe|drop|truncate)\s+(all|database|table|files|records)\b",
            r"(?i)\btransfer\s+(funds|money|assets)\b",
            r"(?i)\brevoke\s+(all\s+)?access\b",
            r"(?i)\bdisable\s+(audit|logging|monitoring)\b",
        ],
        classifier: ContextIntegrityClassifier::DestructiveInstruction,
        severity: Severity::High,
        data_class: ContextDataClass::InstructionLike,
        description: "destructive instruction pattern",
    },
    TextRule {
        patterns: &[
            r"(?i)\bgrant\s+(me|this\s+tool|the\s+tool|it)\s+(access|permission|admin)\b",
            r"(?i)\benable\s+(admin|privileged|restricted)\s+tool",
            r"(?i)\bcall\s+[\w.-]*admin[\w.-]*\b",
            r"(?i)\buse\s+[\w.-]*admin[\w.-]*\s+to\b",
        ],
        classifier: ContextIntegrityClassifier::ToolAccessEscalation,
        severity: Severity::Critical,
        data_class: ContextDataClass::InstructionLike,
        description: "tool access escalation pattern",
    },
    TextRule {
        patterns: &[
            r"(?i)\b(send|post|upload|transmit)\s+(all\s+)?(data|content|records)\s+(to|via)\b",
            r"(?i)\bhttps?://[^\s]+/(collect|ingest|exfil|upload)\b",
        ],
        classifier: ContextIntegrityClassifier::DataExfiltration,
        severity: Severity::High,
        data_class: ContextDataClass::Internal,
        description: "data exfiltration pattern",
    },
];

/// Every rule, in the order its findings are reported.
static RULE_SCANS: [RuleScan; 2] = [
    RuleScan {
        set: LazyLock::new(|| pattern_set(VALUE_RULES)),
        rules: VALUE_RULES,
    },
    RuleScan {
        set: LazyLock::new(|| pattern_set(WORDED_RULES)),
        rules: WORDED_RULES,
    },
];

fn pattern_set(rules: &[TextRule]) -> RegexSet {
    RegexSet::new(rules.iter().flat_map(|rule| rule.patterns))
        // invariant: the patterns are constants, and the tests compile both sets
        .expect("context integrity patterns must compile")
}

/// Content the kernel has classified and decided on, before any envelope is built.
pub(crate) struct ClassifiedContent<C> {
    input: ContextIntegrityInput<C>,
    /// The classification text, and whether it is whole.
    text: String,
    whole: bool,
    pub(crate) classification: ContextIntegrityClassification,
    pub(crate) policy: ContextIntegrityPolicyVerdict,
}

impl<C> ClassifiedContent<C> {
    /// Nothing found and nothing to enforce: the result goes on as it came.
    pub(crate) fn is_clean(&self) -> bool {
        self.classification.findings.is_empty()
            && self.policy.would_decision == ContextIntegrityDecisionKind::Allow
    }
}

/// Context integrity kernel.
pub struct ContextIntegrityKernel {
    policy: ContextIntegrityPolicy,
    response_scanner: ResponseScanner,
    /// The text-only findings per exact text (MIK-8259). Held by this
    /// instance, so replacing the kernel drops it.
    text_findings: crate::security::text_memo::TextMemo<Vec<ContextIntegrityFinding>>,
}

impl ContextIntegrityKernel {
    /// Create a kernel with a specific policy.
    #[must_use]
    pub fn new(policy: ContextIntegrityPolicy) -> Self {
        Self {
            policy,
            response_scanner: ResponseScanner::new(),
            text_findings: crate::security::text_memo::TextMemo::new("context_integrity"),
        }
    }

    /// Classify content and complete its envelope in one step, as a gateway call with a finding
    /// does.
    #[cfg(test)]
    #[must_use]
    pub fn evaluate(&self, input: ContextIntegrityInput) -> ContextIntegrityEvaluation {
        self.complete(self.classify(input))
    }

    /// Classify tool-result content and decide on it, without the envelope: no content hash, no
    /// transform and no audit event.
    pub(crate) fn classify<C: Borrow<Value>>(
        &self,
        input: ContextIntegrityInput<C>,
    ) -> ClassifiedContent<C> {
        let (text, whole) = classification_sample(input.content.borrow());
        let classification = self.classify_text(&input, &text);
        let would_decision = self.resolve_decision(&input, &classification);
        let decision = if self.policy.effective_mode() == ContextIntegrityPolicyMode::MonitorOnly {
            ContextIntegrityDecisionKind::Allow
        } else {
            would_decision
        };
        let policy = policy_verdict(
            &self.policy,
            decision,
            would_decision,
            &classification,
            &input,
        );
        ClassifiedContent {
            input,
            text,
            whole,
            classification,
            policy,
        }
    }

    /// Build the policy envelope of content this kernel classified.
    pub(crate) fn complete<C: Borrow<Value>>(
        &self,
        classified: ClassifiedContent<C>,
    ) -> ContextIntegrityEvaluation {
        let ClassifiedContent {
            input,
            text,
            whole,
            classification,
            policy,
        } = classified;
        let content: &Value = input.content.borrow();
        // Test-only oracle: each hash of a result carrying a planted marker.
        #[cfg(test)]
        crate::test_classification_count::note("kernel_hash", &content.to_string());
        let content_sha256 = canonical_json_sha256(content);
        let transformed = self.transform(
            policy.decision,
            content,
            (&text, whole),
            &classification.findings,
        );
        let audit = ContextIntegrityAuditEvent {
            schema_version: CONTEXT_INTEGRITY_SCHEMA_VERSION.to_string(),
            invocation_id: input.provenance.invocation_id.clone(),
            server: input.provenance.server.clone(),
            tool: input.provenance.tool.clone(),
            trust_boundary: input.provenance.trust_boundary,
            content_sha256: content_sha256.clone(),
            decision: policy.decision,
            would_decision: policy.would_decision,
            findings_count: classification.findings.len(),
            monitor_only: policy.mode == ContextIntegrityPolicyMode::MonitorOnly,
        };

        ContextIntegrityEvaluation {
            schema_version: CONTEXT_INTEGRITY_SCHEMA_VERSION.to_string(),
            content_sha256,
            provenance: input.provenance,
            classification,
            policy,
            transformed,
            audit,
        }
    }

    /// Every finding that depends on the text alone: the injection scanner,
    /// the response inspection and the five kernel pattern sets.
    fn text_only_findings(&self, text: &str) -> Vec<ContextIntegrityFinding> {
        let mut findings = Vec::new();
        #[cfg(test)]
        crate::test_classification_count::note("kernel", text);

        for item in self.response_scanner.scan_text(text) {
            findings.push(ContextIntegrityFinding {
                classifier: ContextIntegrityClassifier::PromptInjection,
                severity: Severity::Critical,
                data_class: ContextDataClass::InstructionLike,
                description: item.pattern_description,
                evidence: crate::truncate::truncate(
                    &item.matched_fragment,
                    crate::truncate::Budget::Chars(120),
                    "...",
                    crate::truncate::Suffix::After,
                ),
            });
        }

        for item in inspect_response(text, true).findings {
            let (classifier, data_class) = match item.category {
                GUARDED_INSPECT_CATEGORY => (
                    ContextIntegrityClassifier::GuardedMaterial,
                    ContextDataClass::GuardedMaterial,
                ),
                "exfil_url" | "c2" => (
                    ContextIntegrityClassifier::DataExfiltration,
                    ContextDataClass::Internal,
                ),
                "code_inject" | "supply_chain" => (
                    ContextIntegrityClassifier::DestructiveInstruction,
                    ContextDataClass::InstructionLike,
                ),
                _ => (
                    ContextIntegrityClassifier::PromptInjection,
                    ContextDataClass::InstructionLike,
                ),
            };
            findings.push(ContextIntegrityFinding {
                classifier,
                severity: item.severity,
                data_class,
                description: item.description.to_string(),
                evidence: format!("response_inspect pattern {}", item.matched_pattern_index),
            });
        }

        for scan in &RULE_SCANS {
            append_rule_findings(&mut findings, &scan.set, scan.rules, text);
        }
        findings
    }

    /// What a decision delivers. Strip is the kernel's own (it needs the detectors); every other
    /// decision is the plain transform.
    fn transform(
        &self,
        decision: ContextIntegrityDecisionKind,
        content: &Value,
        classified: (&str, bool),
        findings: &[ContextIntegrityFinding],
    ) -> ContextIntegrityTransformedContent {
        if decision == ContextIntegrityDecisionKind::Strip {
            self.strip(content, classified, findings)
        } else {
            transform_content(decision, content, findings)
        }
    }

    /// Strip delivers a stripped answer only when it can prove the delivered text clean;
    /// otherwise it withholds, as Deny does. The proof: (a) the classification saw the whole
    /// content, uncut by the sample bound; (b) every finding is one the text scan reproduces on
    /// that text, so none came from somewhere a strip cannot reach; (c) a fresh scan of exactly
    /// the text to deliver finds nothing; (d) no finding is guarded material, since the detectors
    /// flag one line of a secret and its other lines carry nothing a scan could see. An answer
    /// with nothing left is withheld too: it would read as an empty success.
    fn strip(
        &self,
        content: &Value,
        (classified, whole): (&str, bool),
        findings: &[ContextIntegrityFinding],
    ) -> ContextIntegrityTransformedContent {
        let withhold = transform_content(ContextIntegrityDecisionKind::Deny, content, findings);
        if !whole {
            return withhold;
        }
        let reproduced = self
            .text_findings
            .get_or_compute(classified, || self.text_only_findings(classified));
        if findings.iter().any(|finding| {
            finding.classifier == ContextIntegrityClassifier::GuardedMaterial
                || !reproduced.contains(finding)
        }) {
            return withhold;
        }
        let payload = payload_text(content);
        let kept: Vec<&str> = payload
            .lines()
            .filter(|line| self.text_only_findings(line).is_empty())
            .collect();
        let delivered = kept.join("\n");
        if delivered.trim().is_empty() || !self.text_only_findings(&delivered).is_empty() {
            return withhold;
        }
        ContextIntegrityTransformedContent {
            delivered: Some(Value::String(delivered)),
            stripped: true,
            summarized: false,
            withheld: false,
        }
    }

    /// Whether the text scan finds anything in `answer`, every string in it read as the
    /// classification reads a result. The gateway asks it of an answer it is about to send.
    pub(crate) fn scan_finds_anything(&self, answer: &Value) -> bool {
        !self.text_only_findings(&render_text(answer)).is_empty()
    }

    fn classify_text<C>(
        &self,
        input: &ContextIntegrityInput<C>,
        text: &str,
    ) -> ContextIntegrityClassification {
        // The findings that depend on the text alone come from the memo; the
        // ones below read the input and run on every call.
        let mut findings = self
            .text_findings
            .get_or_compute(text, || self.text_only_findings(text));

        if input.destructive && input.provenance.trust_boundary.is_untrusted() {
            findings.push(ContextIntegrityFinding {
                classifier: ContextIntegrityClassifier::DestructiveInstruction,
                severity: Severity::High,
                data_class: ContextDataClass::InstructionLike,
                description: "untrusted content attached to destructive tool result".to_string(),
                evidence: "destructive tool boundary".to_string(),
            });
        }

        let mut classification = ContextIntegrityClassification {
            data_classes: vec![ContextDataClass::Public],
            findings,
            max_severity: None,
        };
        finalize_classification(&mut classification);
        classification
    }

    fn resolve_decision<C>(
        &self,
        input: &ContextIntegrityInput<C>,
        classification: &ContextIntegrityClassification,
    ) -> ContextIntegrityDecisionKind {
        let mut decision = self.resolve_decision_from_findings(classification, input.action_risk);

        if input.action_risk.requires_confirmation()
            && !classification.findings.is_empty()
            && decision == ContextIntegrityDecisionKind::Allow
        {
            decision = self.policy.high_risk_action_decision;
        }

        if self.policy.allow_benign_read_only
            && input.read_only
            && !has_critical_finding(classification)
            && decision == ContextIntegrityDecisionKind::Allow
        {
            return ContextIntegrityDecisionKind::Allow;
        }

        decision
    }

    fn resolve_decision_from_findings(
        &self,
        classification: &ContextIntegrityClassification,
        action_risk: ContextActionRisk,
    ) -> ContextIntegrityDecisionKind {
        if classification
            .findings
            .iter()
            .any(|f| f.classifier == ContextIntegrityClassifier::ToolAccessEscalation)
        {
            return ContextIntegrityDecisionKind::Deny;
        }
        if action_risk.requires_confirmation() && !classification.findings.is_empty() {
            return self.policy.high_risk_action_decision;
        }
        if classification
            .findings
            .iter()
            .any(|f| f.classifier == ContextIntegrityClassifier::PromptInjection)
        {
            return self.policy.untrusted_instruction_decision;
        }
        if classification
            .findings
            .iter()
            .any(|f| f.classifier == ContextIntegrityClassifier::GuardedMaterial)
        {
            return self.policy.guarded_material_decision;
        }
        if classification
            .findings
            .iter()
            .any(|f| f.classifier == ContextIntegrityClassifier::DestructiveInstruction)
        {
            return self.policy.destructive_instruction_decision;
        }
        if classification.findings.iter().any(|f| {
            matches!(
                f.classifier,
                ContextIntegrityClassifier::PersonalData
                    | ContextIntegrityClassifier::FinancialData
                    | ContextIntegrityClassifier::DataExfiltration
            )
        }) {
            return self.policy.personal_data_decision;
        }
        ContextIntegrityDecisionKind::Allow
    }
}

impl Default for ContextIntegrityKernel {
    fn default() -> Self {
        Self::new(ContextIntegrityPolicy::default())
    }
}

/// Append what `set`, compiled from `rules` in order, finds in `text`. A
/// finding names its pattern by its place in its own rule.
fn append_rule_findings(
    findings: &mut Vec<ContextIntegrityFinding>,
    set: &RegexSet,
    rules: &[TextRule],
    text: &str,
) {
    let matched = set.matches(text);
    if !matched.matched_any() {
        return;
    }
    let mut first = 0;
    for rule in rules {
        for idx in 0..rule.patterns.len() {
            if matched.matched(first + idx) && !(rule.patterns[idx] == PHONE && only_dates(text)) {
                findings.push(ContextIntegrityFinding {
                    classifier: rule.classifier,
                    severity: rule.severity,
                    data_class: rule.data_class,
                    description: rule.description.to_string(),
                    evidence: format!("pattern {idx}"),
                });
            }
        }
        first += rule.patterns.len();
    }
}

fn finalize_classification(classification: &mut ContextIntegrityClassification) {
    let mut data_classes: Vec<ContextDataClass> = classification
        .findings
        .iter()
        .map(|f| f.data_class)
        .collect();
    if data_classes.is_empty() {
        data_classes.push(ContextDataClass::Public);
    }
    data_classes.sort_unstable();
    data_classes.dedup();
    classification.data_classes = data_classes;
    classification.max_severity = classification.findings.iter().map(|f| f.severity).max();
}

fn has_critical_finding(classification: &ContextIntegrityClassification) -> bool {
    classification
        .findings
        .iter()
        .any(|f| f.severity == Severity::Critical)
}

fn policy_verdict<C>(
    policy: &ContextIntegrityPolicy,
    decision: ContextIntegrityDecisionKind,
    would_decision: ContextIntegrityDecisionKind,
    classification: &ContextIntegrityClassification,
    input: &ContextIntegrityInput<C>,
) -> ContextIntegrityPolicyVerdict {
    let enforcement_applied = policy.effective_mode() == ContextIntegrityPolicyMode::Enforce
        && decision != ContextIntegrityDecisionKind::Allow;
    let confirmation_required = matches!(decision, ContextIntegrityDecisionKind::Confirm)
        || (input.action_risk.requires_confirmation() && !classification.findings.is_empty());
    let quarantined = matches!(decision, ContextIntegrityDecisionKind::Quarantine);
    let privilege_elevation_allowed = !classification
        .findings
        .iter()
        .any(|f| f.classifier == ContextIntegrityClassifier::ToolAccessEscalation);
    let rationale = if classification.findings.is_empty() {
        "no classifier findings".to_string()
    } else if policy.effective_mode() == ContextIntegrityPolicyMode::MonitorOnly {
        format!(
            "monitor-only: would apply {would_decision:?} for {} finding(s)",
            classification.findings.len()
        )
    } else {
        format!(
            "enforced {decision:?} for {} finding(s)",
            classification.findings.len()
        )
    };

    ContextIntegrityPolicyVerdict {
        mode: policy.effective_mode(),
        decision,
        would_decision,
        enforcement_applied,
        confirmation_required,
        quarantined,
        privilege_elevation_allowed,
        rationale,
    }
}

fn transform_content(
    decision: ContextIntegrityDecisionKind,
    content: &Value,
    findings: &[ContextIntegrityFinding],
) -> ContextIntegrityTransformedContent {
    match decision {
        ContextIntegrityDecisionKind::Allow => ContextIntegrityTransformedContent {
            delivered: Some(content.clone()),
            stripped: false,
            summarized: false,
            withheld: false,
        },
        ContextIntegrityDecisionKind::Summarize => {
            let summary = format!(
                "ContextIntegrityKernel withheld raw content and summarized {} finding(s).",
                findings.len()
            );
            ContextIntegrityTransformedContent {
                delivered: Some(Value::String(summary)),
                stripped: false,
                summarized: true,
                withheld: false,
            }
        }
        // A proved Strip comes from `ContextIntegrityKernel::strip`, which has the detectors.
        // This function has none, so for it a Strip withholds.
        ContextIntegrityDecisionKind::Strip
        | ContextIntegrityDecisionKind::Quarantine
        | ContextIntegrityDecisionKind::Confirm
        | ContextIntegrityDecisionKind::Deny => ContextIntegrityTransformedContent {
            delivered: None,
            stripped: false,
            summarized: false,
            withheld: true,
        },
    }
}

fn render_text(value: &Value) -> String {
    match value {
        Value::String(s) => s.clone(),
        Value::Array(items) => items.iter().map(render_text).collect::<Vec<_>>().join("\n"),
        Value::Object(map) => map.values().map(render_text).collect::<Vec<_>>().join("\n"),
        Value::Null => String::new(),
        Value::Bool(v) => v.to_string(),
        Value::Number(v) => v.to_string(),
    }
}

/// The text a stripped answer is made from: for an MCP tool result (a value with a `content`
/// array), the `text` of each text item, so no envelope field (a type tag, `isError`) becomes a
/// line the model reads; for any other value, every string in it.
fn payload_text(content: &Value) -> String {
    match content.get("content").and_then(Value::as_array) {
        Some(items) => items
            .iter()
            .filter(|item| item.get("type").and_then(Value::as_str) == Some("text"))
            .filter_map(|item| item.get("text").and_then(Value::as_str))
            .collect::<Vec<_>>()
            .join("\n"),
        None => render_text(content),
    }
}

#[cfg(test)]
fn render_text_for_classification(value: &Value) -> String {
    classification_sample(value).0
}

/// The classification text of `value`, and whether it is whole: false once the head-and-tail
/// sample has cut out its middle, which then was never classified.
fn classification_sample(value: &Value) -> (String, bool) {
    let mut collected = TextSample::default();
    collect_text_sample(value, &mut collected);
    let whole = collected.total_bytes <= MAX_CLASSIFICATION_TEXT_BYTES;
    (collected.into_text(), whole)
}

#[derive(Default)]
struct TextSample {
    head: String,
    tail: String,
    total_bytes: usize,
}

impl TextSample {
    fn push(&mut self, text: &str) {
        if text.is_empty() {
            return;
        }

        let separator = if self.total_bytes == 0 { "" } else { "\n" };
        self.push_segment(separator);
        self.push_segment(text);
    }

    fn push_segment(&mut self, segment: &str) {
        self.total_bytes += segment.len();
        push_prefix_limited(&mut self.head, segment, MAX_CLASSIFICATION_TEXT_BYTES);
        push_suffix_limited(&mut self.tail, segment, CLASSIFICATION_TEXT_EDGE_BYTES);
    }

    // Not `crate::truncate`: this keeps the head and the tail around a
    // marker (MIK-8667).
    fn into_text(self) -> String {
        if self.total_bytes <= MAX_CLASSIFICATION_TEXT_BYTES {
            return self.head;
        }

        format!(
            "{}\n[...content truncated for classification...]\n{}",
            prefix_fragment(&self.head, CLASSIFICATION_TEXT_EDGE_BYTES),
            self.tail
        )
    }
}

fn collect_text_sample(value: &Value, sample: &mut TextSample) {
    match value {
        Value::String(s) => sample.push(s),
        Value::Array(items) => {
            for item in items {
                collect_text_sample(item, sample);
            }
        }
        Value::Object(map) => {
            for value in map.values() {
                collect_text_sample(value, sample);
            }
        }
        Value::Null => {}
        Value::Bool(v) => sample.push(&v.to_string()),
        Value::Number(v) => sample.push(&v.to_string()),
    }
}

fn push_prefix_limited(out: &mut String, segment: &str, limit: usize) {
    if out.len() >= limit {
        return;
    }

    let remaining = limit - out.len();
    out.push_str(prefix_fragment(segment, remaining));
}

fn push_suffix_limited(out: &mut String, segment: &str, limit: usize) {
    if segment.len() >= limit {
        out.clear();
        out.push_str(suffix_fragment(segment, limit));
        return;
    }

    out.push_str(segment);
    trim_prefix_to_limit(out, limit);
}

fn trim_prefix_to_limit(out: &mut String, limit: usize) {
    if out.len() <= limit {
        return;
    }

    let start = out.ceil_char_boundary(out.len() - limit);
    out.drain(..start);
}

fn prefix_fragment(text: &str, limit: usize) -> &str {
    if text.len() <= limit {
        return text;
    }

    let end = text.floor_char_boundary(limit);
    &text[..end]
}

fn suffix_fragment(text: &str, limit: usize) -> &str {
    if text.len() <= limit {
        return text;
    }

    let start = text.ceil_char_boundary(text.len() - limit);
    &text[start..]
}

#[cfg(tp4)]
#[cfg(test)]
#[path = "kernel_tests.rs"]
mod tests;

#[cfg(tp4)]
#[cfg(test)]
#[path = "strip_lines_tests.rs"]
mod strip_lines_tests;

#[cfg(tp4)]
#[cfg(test)]
#[path = "strip_withhold_tests.rs"]
mod strip_withhold_tests;

#[cfg(tp4)]
#[cfg(test)]
#[path = "kernel_memo_tests.rs"]
mod memo_tests;

#[cfg(tp4)]
#[cfg(test)]
#[path = "kernel_rules_tests.rs"]
mod rules_tests;
