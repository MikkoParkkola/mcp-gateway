// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! The final answer of a held receipt, kept so that the delivery can read it.

use serde_json::Value;

use super::super::super::audit::rewritten_text;
use super::super::super::gateway_writes::{WriteRecord, recorded, under};
use super::{AnswerShape, GatewayStamps, kept_to_rewritten, receipt_copy};
use crate::security::firewall::{DeliveryDigest, Firewall, HeldReader};

pub(super) struct FinalAnswer {
    answer: Value,
    stamps: GatewayStamps,
    shape: AnswerShape,
    /// What the gateway wrote into the answer. The call's own list of it ends
    /// with the call, before the delivery.
    written: WriteRecord,
}

impl FinalAnswer {
    pub(super) fn of(answer: &Value, stamps: GatewayStamps, shape: AnswerShape) -> Self {
        Self {
            answer: answer.clone(),
            stamps,
            shape,
            written: recorded(),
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
        if let Some(text) = self.rewritten() {
            let staged = fw.read_staged(held)?;
            return kept_to_rewritten(fw, staged, None, text);
        }
        let Some(value) = receipt_copy(&self.answer, self.stamps, self.shape) else {
            return fw.read_staged(held);
        };
        fw.read_as(held, &value)
    }
}

impl HeldReader for FinalAnswer {
    fn read(&self, fw: &Firewall, held: &DeliveryDigest) -> Option<DeliveryDigest> {
        under(&self.written, || self.as_received(fw, held))
    }
}
