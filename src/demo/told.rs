// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! What the demo tells its user at the start.

use serde_json::Value;

/// The count that `docs/BENCHMARKS.md` uses too.
const BYTES_PER_TOKEN: usize = 4;

/// The number of `connected` tools and the size of `list`, the one the AI
/// gets, beside what all tools would take in that list. Only the bytes of
/// `list` are measured: no client was ever sent the second list.
pub(crate) fn size((count, all_bytes): (usize, usize), list: &Value) -> String {
    let bytes = list.to_string().len();
    format!(
        "{count} tools are connected. The tool list your AI gets has {shown} tools: {bytes} bytes \
         (measured), about {tokens} tokens. With all {count} in it, it would be about {all} tokens \
         (modelled). Tokens are estimated at {BYTES_PER_TOKEN} bytes each.",
        count = grouped(count),
        shown = list.as_array().map_or(0, Vec::len),
        bytes = grouped(bytes),
        tokens = grouped(bytes / BYTES_PER_TOKEN),
        all = grouped(all_bytes / BYTES_PER_TOKEN),
    )
}

/// `number` with a comma before each three digits.
fn grouped(number: usize) -> String {
    let digits = number.to_string();
    let mut text = String::new();
    for (at, digit) in digits.chars().enumerate() {
        if at > 0 && (digits.len() - at).is_multiple_of(3) {
            text.push(',');
        }
        text.push(digit);
    }
    text
}
