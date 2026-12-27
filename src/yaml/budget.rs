// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! What a text may cost in memory once parsed, counted before anything is
//! built from it. A few megabytes of tiny items can otherwise take gigabytes.
//!
//! The costs are upper bounds for a 64-bit build, worked out from the type
//! definitions: for YAML the parse tree and the result, which exist together;
//! for JSON, which has no tree, the parser's work buffer and the result.

use super::{Error, Limit};
use serde::de::DeserializeOwned;

/// The most one text may cost, copies made from it included: 640 MiB. The
/// number is at least twice what the largest published API descriptions cost
/// to parse, calculated from their item counts: GitHub's `api.github.com.yaml`
/// (11,396,307 bytes) costs 272 MiB and Stripe's
/// `spec3.private_preview.sdk.yaml` (16,183,725 bytes) 284 MiB.
pub(super) const MAX_COST: u64 = 640 * 1024 * 1024;

/// A JSON object, list, and key or other value; text counts twice.
const OBJECT: u64 = 800;
const LIST: u64 = 288;
const ITEM: u64 = 96;

/// A running total that refuses the charge that passes [`MAX_COST`].
#[derive(Debug, Default)]
pub(crate) struct Meter(u64);

impl Meter {
    /// Add `cost`, or refuse.
    pub(crate) fn charge(&mut self, cost: u64) -> Result<(), Error> {
        self.0 = self.0.saturating_add(cost);
        if self.0 > MAX_COST {
            return Err(Error::refused(Limit::Memory, None));
        }
        Ok(())
    }

    /// Charge `len` bytes of text, held twice.
    pub(crate) fn charge_text(&mut self, len: usize) -> Result<(), Error> {
        self.charge(text_cost(len))
    }

    /// Charge the node `value` itself, its keys included, not what it holds.
    pub(crate) fn charge_node(&mut self, value: &serde_json::Value) -> Result<(), Error> {
        match value {
            serde_json::Value::Object(map) => {
                self.charge(OBJECT)?;
                map.keys()
                    .try_for_each(|key| self.charge(ITEM.saturating_add(text_cost(key.len()))))
            }
            serde_json::Value::Array(_) => self.charge(LIST),
            serde_json::Value::String(text) => {
                self.charge(ITEM.saturating_add(text_cost(text.len())))
            }
            _ => self.charge(ITEM),
        }
    }

    /// Charge `value` and everything in it, before a copy is made.
    pub(crate) fn charge_tree(&mut self, value: &serde_json::Value) -> Result<(), Error> {
        self.charge_node(value)?;
        match value {
            serde_json::Value::Object(map) => map.values().try_for_each(|v| self.charge_tree(v)),
            serde_json::Value::Array(items) => items.iter().try_for_each(|v| self.charge_tree(v)),
            _ => Ok(()),
        }
    }

    /// Charge what parsing `text` as JSON costs. Text that cannot be a JSON
    /// object or list costs nothing: the parser stops at its first byte.
    fn charge_json(&mut self, text: &str) -> Result<(), Error> {
        let text = text.trim_start_matches([' ', '\t', '\n', '\r']);
        if !text.starts_with(['{', '[']) {
            return Ok(());
        }
        let (mut quoted, mut escaped) = (false, false);
        for byte in text.bytes() {
            let cost = if quoted {
                quoted = escaped || byte != b'"';
                escaped = !escaped && byte == b'\\';
                2
            } else {
                match byte {
                    b' ' | b'\t' | b'\n' | b'\r' => 0,
                    b'{' => OBJECT + 2,
                    b'[' => LIST + 2,
                    b',' | b':' => ITEM + 2,
                    b'"' => {
                        quoted = true;
                        2
                    }
                    _ => 2,
                }
            };
            self.charge(cost)?;
        }
        Ok(())
    }
}

fn text_cost(len: usize) -> u64 {
    u64::try_from(len).map_or(u64::MAX, |len| len.saturating_mul(2))
}

/// Why a text is neither JSON nor YAML; `json` is empty when the text was
/// refused before it was parsed.
#[derive(Debug)]
pub(crate) struct NeitherError {
    pub(crate) json: Option<serde_json::Error>,
    pub(crate) yaml: Error,
}

/// `T` from JSON text, counted before it is parsed.
pub(crate) fn from_json<T: DeserializeOwned>(text: &str) -> Result<(T, Meter), NeitherError> {
    let mut meter = Meter::default();
    meter
        .charge_json(text)
        .map_err(|yaml| NeitherError { json: None, yaml })?;
    match serde_json::from_str(text) {
        Ok(value) => Ok((value, meter)),
        Err(json) => Err(NeitherError {
            yaml: Error::message("not JSON"),
            json: Some(json),
        }),
    }
}

/// `T` from JSON or else YAML text, with what parsing it cost. A text over
/// the budget as JSON is refused, not tried as YAML.
pub(crate) fn from_json_or_yaml<T: DeserializeOwned>(
    text: &str,
) -> Result<(T, Meter), NeitherError> {
    from_json(text).or_else(|refused| {
        if refused.json.is_none() {
            return Err(refused);
        }
        super::from_str_metered(text).map_err(|yaml| NeitherError { yaml, ..refused })
    })
}
