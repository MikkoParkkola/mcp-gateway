// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! A field that a tool file writes as JSON text.

/// Whether `template` is an object or a list in JSON before anything is filled
/// in. Every placeholder then sits inside a string, so caller text needs
/// escaping; `{"n": {count}}` is no JSON yet and takes its value as written.
pub(super) fn is_json(template: &str) -> bool {
    template.trim_start().starts_with(['{', '['])
        && serde_json::from_str::<serde::de::IgnoredAny>(template).is_ok()
}

/// `text` as it stands between the quotes of a JSON string.
pub(super) fn escaped(text: &str) -> String {
    let quoted = serde_json::Value::from(text).to_string();
    quoted[1..quoted.len() - 1].to_string()
}
