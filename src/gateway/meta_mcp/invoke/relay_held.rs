// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! The final answer of a held receipt, kept so that the delivery can read it.

use serde_json::Value;

use super::super::super::audit::rewritten_text;
use super::super::super::gateway_writes::{WriteRecord, recorded, under};
use super::{AnswerShape, GatewayStamps, kept_to_rewritten, receipt_copy, task_slot};
use crate::security::firewall::{DeliveryDigest, Firewall, HeldReader};

pub(super) struct FinalAnswer {
    answer: Value,
    stamps: GatewayStamps,
    shape: AnswerShape,
    /// What the gateway wrote into the answer. The call's own list of it ends
    /// with the call, before the delivery.
    written: WriteRecord,
    /// Two answers do not say by themselves what the backend sent, so the
    /// staged value stays beside them until the delivery:
    /// - a wrapper that a late pass rewrote: its text may no longer parse, and
    ///   only what it still shares with the staged value is recorded;
    /// - a task envelope without a slot: it carries no backend text at all.
    needs_staged: bool,
}

impl FinalAnswer {
    pub(super) fn of(answer: &Value, stamps: GatewayStamps, shape: AnswerShape) -> Self {
        // Decided here, not at the delivery: the staged value is the larger
        // copy, and most deliveries need not carry it.
        let needs_staged = match shape.as_built(answer) {
            AnswerShape::InvokeWrapped => rewritten_text(answer).is_some(),
            AnswerShape::TaskEnvelope => task_slot(answer).is_none(),
            AnswerShape::Literal => false,
        };
        Self {
            answer: answer.clone(),
            stamps,
            shape,
            written: recorded(),
            needs_staged,
        }
    }

    /// The wrapper's text, when the final pass left it no longer the
    /// gateway's own print.
    fn rewritten(&self) -> Option<&str> {
        let wrapped = self.shape.as_built(&self.answer) == AnswerShape::InvokeWrapped;
        rewritten_text(&self.answer).filter(|_| wrapped)
    }

    /// The same three cases an answer rebuilt at once has: a rewritten
    /// wrapper, an answer that carries the value, an envelope without one.
    fn as_received(&self, fw: &Firewall, held: &DeliveryDigest) -> Option<DeliveryDigest> {
        if self.needs_staged {
            let staged = fw.read_staged(held)?;
            return match self.rewritten() {
                Some(text) => kept_to_rewritten(fw, staged, None, text),
                None => Some(staged),
            };
        }
        let value = receipt_copy(&self.answer, self.stamps, self.shape)?;
        fw.read_as(held, &value)
    }
}

impl HeldReader for FinalAnswer {
    fn read(&self, fw: &Firewall, held: &DeliveryDigest) -> Option<DeliveryDigest> {
        under(&self.written, || self.as_received(fw, held))
    }

    fn needs_staged(&self) -> bool {
        self.needs_staged
    }
}
