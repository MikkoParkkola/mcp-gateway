// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! Row W5, the grants refusal's serde shapes at the unit level. No grants
//! field makes `serde_json` raise `invalid value` (no char, ranged number or
//! value-checked type in the schema), so that shape is driven here through
//! the same `json_fault` the reader's refusal uses, on a type that raises it.

/// `invalid value` on JSON: the quoted string is cut, the kind stays.
#[test]
fn w5_an_invalid_json_value_is_not_quoted() {
    let error = serde_json::from_str::<char>(r#""W5-IV-VALUE""#).expect_err("not one char");
    assert!(
        error.to_string().contains("W5-IV-VALUE"),
        "serde quotes it: {error}"
    );
    let shown = super::json_fault(&error);
    assert!(shown.contains("invalid value"), "{shown}");
    assert!(!shown.contains("W5-IV-VALUE"), "{shown}");
}

/// The `invalid type` and `unknown variant` shapes through the same function,
/// so the redactor is proven on `serde_json`'s spellings, not only on
/// `crate::yaml`'s, and the position is kept.
#[test]
fn w5_each_quoting_json_shape_is_cut() {
    let shown = |error: serde_json::Error| super::json_fault(&error);
    let wrong_type = serde_json::from_str::<Vec<u8>>(r#""W5-IT-VALUE""#).expect_err("a string");
    let variant = serde_json::from_str::<super::super::GrantScope>(r#""W5-UV-VALUE""#)
        .expect_err("no such scope");
    for (error, marker) in [
        (shown(wrong_type), "W5-IT-VALUE"),
        (shown(variant), "W5-UV-VALUE"),
    ] {
        assert!(!error.contains(marker), "{error}");
        assert!(error.contains("line"), "the position stays: {error}");
    }
}
