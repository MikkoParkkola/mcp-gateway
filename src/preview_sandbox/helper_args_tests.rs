// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! The shared refusal line stays one line with nothing that steers a
//! terminal.

use super::escape_controls;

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
