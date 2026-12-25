// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! What a held answer records when it is read at delivery: the switch to
//! `block` falls between the finished answer and its first byte.

use serde_json::{Value, json};

use super::super::{AnswerShape, GatewayStamps, RelayKey, holding};
use super::live::{LiveMeta, live_meta};
use super::{OTHER_PROSE, PROSE};
use crate::protocol::RequestId;
use crate::security::firewall::{CollusionAction, Firewall, RelayCaller};

/// `backend` answered under `off`, its wrapper finished by `finish`, and
/// delivered once `block` is in force.
async fn switched_on_before_delivery(
    backend: &Value,
    finish: impl FnOnce(&Value) -> Value,
) -> LiveMeta {
    let lm = live_meta(CollusionAction::Off, 1);
    let answer_the_call = async {
        let reader = RelayKey::new("alice", true);
        lm.meta
            .stage_relay_receipt(reader, ("alpha", "read"), backend);
        let answer = finish(backend);
        let shape = AnswerShape::InvokeWrapped;
        lm.meta
            .rebuild_receipt_from_final(Some(&answer), GatewayStamps::Legacy, shape);
    };
    let ((), receipts) = lm.meta.collecting_staged(holding(answer_the_call)).await;
    lm.publish(CollusionAction::Block);
    let computed = Firewall::delivery_digests_for_test();
    receipts.commit(true, &lm.live().generation());
    assert_eq!(
        Firewall::delivery_digests_for_test(),
        computed + 1,
        "read once, at the delivery"
    );
    lm
}

/// The answer `gateway_invoke` gives for `value`.
fn invoke_answer(value: &Value) -> Value {
    let id = RequestId::Number(1);
    let response = crate::gateway::meta_mcp_helpers::wrap_tool_success(id, value, false);
    response.result.expect("a wrapped result")
}

/// Whether carol may no longer send `text` out: it is held for alice.
fn held(lm: &LiveMeta, text: &str) -> bool {
    let now = lm.live().generation();
    let sent = json!({"arguments": {"body": text}});
    let carol = RelayCaller::Keyed("carol");
    lm.firewall()
        .relay_block_message(
            now.collusion_view(),
            carol,
            ("alpha", "send"),
            &sent,
            ("s2", "carol"),
        )
        .is_some()
}

/// The final pass broke the wrapper's JSON while removing one text: what is
/// still delivered is held, what was removed is not.
/// Mutants killed: the staged value recorded whole; the staged value let go
/// for this answer too.
#[tokio::test(flavor = "current_thread")]
async fn a_rewritten_wrapper_holds_only_what_it_still_delivers() {
    let backend = json!({"note": OTHER_PROSE, "text": PROSE});
    let lm = switched_on_before_delivery(&backend, |value| {
        let mut answer = invoke_answer(value);
        let print = answer["content"][0]["text"].as_str().expect("a text block");
        let broken = print.replace(&format!("{OTHER_PROSE}\""), "[REDACTED]");
        assert!(
            serde_json::from_str::<Value>(&broken).is_err(),
            "premise: no longer JSON: {broken}"
        );
        answer["content"][0]["text"] = json!(broken);
        answer
    })
    .await;
    assert!(held(&lm, PROSE), "delivered text is not held");
    assert!(!held(&lm, OTHER_PROSE), "removed text is held");
}

/// Alice's call for `backend`, finished once per entry of `finals`, still
/// inside its delivery.
async fn finished(
    lm: &LiveMeta,
    backend: &Value,
    finals: &[(Value, AnswerShape)],
) -> super::super::StagedReceipts {
    let call = async {
        lm.meta
            .stage_relay_receipt(RelayKey::new("alice", true), ("alpha", "read"), backend);
        for (answer, shape) in finals {
            lm.meta
                .rebuild_receipt_from_final(Some(answer), GatewayStamps::Legacy, *shape);
        }
    };
    lm.meta.collecting_staged(holding(call)).await.1
}

/// A task envelope that delivers no result yet says nothing of the backend's
/// text, so the staged value is what counts.
/// Mutant killed: the staged value let go for this answer too.
#[tokio::test(flavor = "current_thread")]
async fn an_envelope_without_a_result_still_holds_the_staged_text() {
    let lm = live_meta(CollusionAction::Block, 1);
    let envelope = json!({"taskId": "t-1", "status": "working"});
    let finals = [(envelope, AnswerShape::TaskEnvelope)];
    let receipts = finished(&lm, &json!({"text": PROSE}), &finals).await;
    assert!(receipts.receipts[0].digest.keeps_staged());
    receipts.commit(true, &lm.live().generation());
    assert!(held(&lm, PROSE), "the staged text is not held");
}

/// An answer that carries the backend's value is enough by itself. When a
/// later pass then rewrites it, the first answer stands in for the value that
/// is gone: what is still delivered is held, what was removed is not.
/// Mutants killed: the value kept for every answer; the second answer taken
/// although nothing is left to compare it with.
#[tokio::test(flavor = "current_thread")]
async fn a_plain_answer_lets_the_staged_value_go() {
    let lm = live_meta(CollusionAction::Block, 1);
    let backend = json!({"note": OTHER_PROSE, "text": PROSE});
    let plain = invoke_answer(&backend);
    let once = [(plain.clone(), AnswerShape::InvokeWrapped)];
    let receipts = finished(&lm, &backend, &once).await;
    assert!(!receipts.receipts[0].digest.keeps_staged(), "still kept");

    let mut cut = plain.clone();
    let print = cut["content"][0]["text"].as_str().expect("a text block");
    cut["content"][0]["text"] = json!(print.replace(&format!("{OTHER_PROSE}\""), "[REDACTED]"));
    let twice = [
        (plain, AnswerShape::InvokeWrapped),
        (cut, AnswerShape::InvokeWrapped),
    ];
    let receipts = finished(&lm, &backend, &twice).await;
    receipts.commit(true, &lm.live().generation());
    assert!(held(&lm, PROSE), "delivered text is not held");
    assert!(!held(&lm, OTHER_PROSE), "removed text is held");
}

/// The gateway's own members are left out, although the call's write record
/// ended with the call.
/// Mutant killed: the write record not carried to the delivery.
#[tokio::test(flavor = "current_thread")]
async fn a_member_the_gateway_wrote_is_not_held() {
    use crate::gateway::meta_mcp::support::augment_with_predictions;
    let backend = json!({"text": PROSE});
    let lm = switched_on_before_delivery(&backend, |value| {
        let hint = vec![json!(OTHER_PROSE)];
        invoke_answer(&augment_with_predictions(value.clone(), hint))
    })
    .await;
    assert!(held(&lm, PROSE), "backend text is not held");
    assert!(!held(&lm, OTHER_PROSE), "the gateway's member is held");
}
