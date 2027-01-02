// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! The two digests in each tool's card, kept from the scan of `tools/list`.

use serde_json::Value;

/// The card's digests, which the gateway writes itself.
const FIELDS: [&str; 2] = ["trustCardDigestSha256", "cbomDigestSha256"];

// A digest reads like a private key, so an inspection that acts refused the
// gateway's whole list. Nothing else of a card is kept from the scan.
/// The digests taken out of a list, each with its tool's place.
pub(super) struct OwnDigests {
    tools: usize,
    taken: Vec<(usize, &'static str, String)>,
}

impl OwnDigests {
    /// Empty each digest in `result`, the gateway's own `tools/list` result.
    /// A value of another form stays, and is scanned.
    pub(super) fn take(result: Option<&mut Value>) -> Self {
        let mut taken = Vec::new();
        let tools = tools_of(result);
        for (at, tool) in tools.iter_mut().enumerate() {
            for field in FIELDS {
                if let Some(text) = digest_of(tool, field)
                    && text.len() == 64
                    && text.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
                {
                    taken.push((at, field, std::mem::take(text)));
                }
            }
        }
        Self {
            tools: tools.len(),
            taken,
        }
    }

    /// Put them back, unless the scan left another list than it was given.
    pub(super) fn put_back(self, result: Option<&mut Value>) {
        let tools = tools_of(result);
        if tools.len() != self.tools {
            return;
        }
        for (at, field, digest) in self.taken {
            if let Some(text) = tools.get_mut(at).and_then(|tool| digest_of(tool, field)) {
                *text = digest;
            }
        }
    }
}

fn tools_of(result: Option<&mut Value>) -> &mut [Value] {
    match result.and_then(|result| result.get_mut("tools")) {
        Some(Value::Array(tools)) => tools,
        _ => &mut [],
    }
}

fn digest_of<'a>(tool: &'a mut Value, field: &str) -> Option<&'a mut String> {
    match tool.get_mut("trustCard")?.get_mut(field)? {
        Value::String(text) => Some(text),
        _ => None,
    }
}

#[cfg(tp2)]
#[cfg(test)]
#[path = "own_digests_tests.rs"]
mod tests;
