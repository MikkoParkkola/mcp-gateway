// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! Writing one delivery's facts into its record.

use serde_json::{Map, Value};

use super::{DeliveryFacts, ResponseEffect};

/// At most this many findings are recorded; the total says how many there were.
const MAX_FINDINGS: usize = 32;

/// Write `response_effect` and `response_findings` for one delivery.
///
/// `facts` is the cell's snapshot (`None` outside a cell: both omitted).
/// `frame_refused` is whether the delivered frame is the gateway's own
/// refusal, read off what is actually sent, so no later rebuild can hide
/// it. A counted annotation raises `Annotated` in the cell where the gateway
/// notes it. An unvouched delivery still records a refusal this request
/// made, and `rewritten` when the scrub removed an injected value during the
/// call, and omits everything else.
pub(crate) fn record_fields(
    facts: Option<&DeliveryFacts>,
    frame_refused: bool,
    fields: &mut Map<String, Value>,
) {
    let Some(facts) = facts else {
        return;
    };
    let mut effect = facts.effect();
    if frame_refused {
        effect = effect.max(ResponseEffect::Refused);
    }
    if !facts.vouched {
        // No one step's facts describe what a composite delivers, but a
        // refusal it ends on does, and so does the scrub's redaction fact,
        // which is the whole call's.
        let echoed = facts
            .echo
            .redacted
            .load(std::sync::atomic::Ordering::SeqCst);
        if effect == ResponseEffect::Refused || echoed {
            fields.insert("response_effect".into(), effect.as_str().into());
            insert_refused_by(facts, fields);
        }
        return;
    }
    fields.insert("response_effect".into(), effect.as_str().into());
    insert_refused_by(facts, fields);
    if !facts.scanned {
        fields.insert("response_findings".into(), Value::Null);
        return;
    }
    let listed: Vec<Value> = facts
        .findings
        .iter()
        .take(MAX_FINDINGS)
        .map(|finding| {
            serde_json::json!({
                "kind": finding.kind,
                "severity": finding.severity.0,
                "where": finding.part.as_str(),
            })
        })
        .collect();
    fields.insert("response_findings".into(), Value::Array(listed));
    if facts.findings.len() > MAX_FINDINGS {
        fields.insert(
            "response_findings_total".into(),
            facts.findings.len().into(),
        );
    }
}

/// `refused_by`, beside `response_effect` in every branch that writes it.
fn insert_refused_by(facts: &DeliveryFacts, fields: &mut Map<String, Value>) {
    insert_notification_refused_by(facts.refused_by.as_ref(), fields);
}

/// `refused_by` on a delivery record, when a check refused the stored
/// output: an answer's (from its cell) or a notification frame's.
pub(crate) fn insert_notification_refused_by(
    refused_by: Option<&crate::security::decision_record::RefusedBy>,
    fields: &mut Map<String, Value>,
) {
    if let Some(refused_by) = refused_by {
        // invariant: a kind and an optional string always serialise.
        let value = serde_json::to_value(refused_by).expect("RefusedBy serialises");
        fields.insert("refused_by".into(), value);
    }
}
