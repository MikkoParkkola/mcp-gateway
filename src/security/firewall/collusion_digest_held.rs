// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! A delivery held as the answer itself. Until it is recorded, only its two
//! facts are known: where it came from and whether it was classified
//! sensitive. `Firewall::record_digest` reads the text, after its check of
//! the action in force, so a delivery that records nothing computes nothing.

use serde_json::Value;

use super::DeliveryDigest;
use crate::security::firewall::Firewall;

/// A finished answer that can say what its caller got of a held delivery.
pub(crate) trait HeldReader: Send + Sync {
    /// What to record for `held`; `None` records nothing.
    fn read(&self, fw: &Firewall, held: &DeliveryDigest) -> Option<DeliveryDigest>;

    /// Whether [`Self::read`] needs the staged value beside the answer.
    fn needs_staged(&self) -> bool;
}

/// The answer behind a held digest.
pub(super) struct Held {
    server: String,
    tool: String,
    /// The backend's value as staged, gone once a final answer says it all.
    staged: Option<Value>,
    /// Set once the answer is final; without it the staged value is what the
    /// caller got.
    reader: Option<Box<dyn HeldReader>>,
}

impl DeliveryDigest {
    /// Whether this holds an answer not read yet.
    pub(crate) const fn is_held(&self) -> bool {
        self.held.is_some()
    }

    /// Called where a digest's text is compared, kept or recorded: a held one
    /// would read as an answer without text.
    pub(in super::super) fn expect_read(&self) {
        debug_assert!(!self.is_held(), "a held answer has no fingerprints yet");
    }

    /// Read this held delivery through `reader`, and let the staged value go
    /// when `reader` does not need it. `false`, with nothing changed, when it
    /// needs one an earlier reader already let go: read this now instead.
    #[must_use]
    pub(crate) fn read_through(&mut self, reader: impl HeldReader + 'static) -> bool {
        let Some(held) = self.held.as_mut() else {
            return false;
        };
        if !reader.needs_staged() {
            held.staged = None;
        } else if held.staged.is_none() {
            return false;
        }
        held.reader = Some(Box::new(reader));
        true
    }

    /// Whether the staged value is still kept.
    #[cfg(test)]
    pub(crate) fn keeps_staged(&self) -> bool {
        self.held.as_ref().is_some_and(|held| held.staged.is_some())
    }

    /// Stop holding: a step before the delivery needs the text.
    pub(crate) fn read_now(&mut self, fw: &Firewall) {
        if let Some(digest) = fw.read_held(self) {
            *self = digest;
        }
    }
}

impl Firewall {
    /// `staged`, the result `server:tool` answered with, held until it is
    /// recorded. `None` without a relay detector.
    pub(crate) fn held_delivery(
        &self,
        server: &str,
        tool: &str,
        staged: Value,
    ) -> Option<DeliveryDigest> {
        let mut digest = DeliveryDigest {
            inferred: self.inferred_fact(&staged)?,
            held: Some(Box::new(Held {
                server: server.to_owned(),
                tool: tool.to_owned(),
                staged: Some(staged),
                reader: None,
            })),
            ..DeliveryDigest::default()
        };
        digest.set_source(&format!("{server}:{tool}"));
        Some(digest)
    }

    /// `held` read as `value`, under its own source.
    pub(crate) fn read_as(&self, held: &DeliveryDigest, value: &Value) -> Option<DeliveryDigest> {
        let from = held.held.as_ref()?;
        self.delivery_digest(&from.server, &from.tool, value)
    }

    /// `held` read as it was staged.
    pub(crate) fn read_staged(&self, held: &DeliveryDigest) -> Option<DeliveryDigest> {
        self.read_as(held, held.held.as_ref()?.staged.as_ref()?)
    }

    /// `held` read as its caller gets it. A final check can remove the
    /// classification with the text, so the fact taken at staging is kept.
    pub(crate) fn read_held(&self, held: &DeliveryDigest) -> Option<DeliveryDigest> {
        let read = match &held.held.as_ref()?.reader {
            Some(reader) => reader.read(self, held),
            None => self.read_staged(held),
        };
        Some(read?.keeping_inferred_of(held))
    }
}
