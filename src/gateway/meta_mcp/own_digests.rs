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
mod tests {
    use serde_json::json;

    use super::*;

    fn list(digests: [&str; 2]) -> Value {
        let [card, cbom] = digests;
        let card =
            json!({ "trustCardDigestSha256": card, "cbomDigestSha256": cbom, "toolName": "t" });
        json!({ "tools": [{ "name": "a" }, { "name": "t", "trustCard": card }] })
    }

    #[test]
    fn digests_are_taken_and_put_back_in_place() {
        let (one, two) = ("5e".repeat(32), "0a".repeat(32));
        let whole = list([&one, &two]);
        let mut result = whole.clone();
        let own = OwnDigests::take(Some(&mut result));
        assert_eq!(result, list(["", ""]), "only the digests are kept back");
        own.put_back(Some(&mut result));
        assert_eq!(result, whole);
    }

    #[test]
    fn a_value_of_another_form_stays_for_the_scan() {
        for other in [
            "5E".repeat(32),
            "5e".repeat(31),
            format!("{} ", "5e".repeat(32)),
        ] {
            let whole = list([&other, "pending"]);
            let mut result = whole.clone();
            assert!(OwnDigests::take(Some(&mut result)).taken.is_empty());
            assert_eq!(result, whole);
        }
        // Nor is the same field taken anywhere but in a listed tool's card.
        let mut result = json!({ "trustCard": { "cbomDigestSha256": "5e".repeat(32) } });
        assert!(OwnDigests::take(Some(&mut result)).taken.is_empty());
    }

    #[test]
    fn another_list_or_none_gets_nothing_back() {
        let digest = "5e".repeat(32);
        let taken = || {
            let mut result = list([&digest, &digest]);
            result["tools"][0] = result["tools"][1].clone();
            let own = OwnDigests::take(Some(&mut result));
            assert_eq!(own.taken.len(), 4, "premise: both cards held digests");
            (own, result)
        };
        // One tool fewer, and still a card at the first remembered place.
        let (own, mut shorter) = taken();
        shorter["tools"].as_array_mut().expect("a list").pop();
        let left = shorter.clone();
        own.put_back(Some(&mut shorter));
        assert_eq!(shorter, left);
        // A refused list has no result, or one without tools.
        taken().0.put_back(None);
        let mut refused = json!({});
        taken().0.put_back(Some(&mut refused));
        assert_eq!(refused, json!({}));
    }
}
