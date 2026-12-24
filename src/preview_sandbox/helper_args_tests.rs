// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! The shared refusal line stays one line with nothing that steers a
//! terminal or a reader, and a plan that fails to decode leaks nothing of
//! itself into it.

use std::ffi::OsString;

use super::{decode, escape_controls};

#[test]
fn a_refusal_escapes_every_control_character() {
    assert_eq!(
        escape_controls("finding /bin/x (gone)"),
        "finding /bin/x (gone)"
    );
    assert_eq!(escape_controls("a\nb"), "a\\u{a}b");
    assert_eq!(escape_controls("\u{1b}[31mred\r"), "\\u{1b}[31mred\\u{d}");
    assert_eq!(escape_controls("tab\there\u{7f}"), "tab\\u{9}here\\u{7f}");
    assert_eq!(escape_controls("caf\u{e9} \u{85}"), "caf\u{e9} \\u{85}");
    assert!(!escape_controls("x\u{0}y").contains('\0'));
}

#[test]
fn a_refusal_escapes_separators_and_bidirectional_controls() {
    for c in [
        '\u{2028}', '\u{2029}', '\u{061c}', '\u{200e}', '\u{200f}', '\u{202a}', '\u{202e}',
        '\u{2066}', '\u{2069}',
    ] {
        let escaped = escape_controls(&format!("a{c}b"));
        assert_eq!(escaped, format!("a{}b", c.escape_unicode()), "{c:?}");
    }
    // Neighbours that steer nothing stay as they are.
    assert_eq!(
        escape_controls("\u{2027}\u{202f}\u{2065}"),
        "\u{2027}\u{202f}\u{2065}"
    );
}

/// A stand-in for a helper plan: one known field, nothing else allowed.
#[derive(Debug, serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct Stand {
    mark: u64,
}

#[test]
fn a_plan_that_fails_to_decode_leaks_nothing_of_itself() {
    // The control: a good plan decodes, so the refusals below are the
    // decoder's, not a stand-in that refuses everything.
    let good = decode::<Stand>(Some(&OsString::from(r#"{"mark": 7}"#))).unwrap();
    assert_eq!(good.mark, 7);
    let secret = "s3cr3t-marker-value";
    for plan in [
        // A value of the wrong type, which serde would quote.
        format!(r#"{{"mark": "{secret}"}}"#),
        // An unknown field, which serde would name.
        format!(r#"{{"mark": 1, "{secret}": 2}}"#),
        // Malformed JSON right after the secret.
        format!(r#"{{"mark": 1, "env": "{secret}" ]"#),
        // JSON that stops inside the secret.
        format!(r#"{{"mark": "{secret}"#),
    ] {
        let said = decode::<Stand>(Some(&OsString::from(&plan))).unwrap_err();
        assert!(!said.contains(secret), "{said}");
        assert!(!said.contains("mark"), "a field name: {said}");
        assert!(said.starts_with("reading the plan ("), "{said}");
        assert!(said.contains(" at line 1 column "), "{said}");
    }
}
