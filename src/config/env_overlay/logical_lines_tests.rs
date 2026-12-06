// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! The env scan's line reader against `dotenvy`'s own output.

use super::logical_lines;

/// Every key the reader's lines assign, first to last, repeats included.
fn assigned_by_reader(text: &str) -> Vec<String> {
    let mut keys = Vec::new();
    for line in logical_lines(text) {
        let line = line.trim_start();
        if line.starts_with('#') {
            continue;
        }
        if let Some((key, _)) = line.split_once('=') {
            keys.push(key.trim().to_owned());
        }
    }
    keys
}

/// Every key `dotenvy` assigns, first to last, repeats included.
fn assigned_by_dotenvy(text: &str) -> Vec<String> {
    let mut keys = Vec::new();
    for item in dotenvy::from_read_iter(std::io::Cursor::new(text.as_bytes())) {
        match item {
            Ok((key, _)) => keys.push(key),
            Err(e) => panic!("fixture {text:?} must be valid to dotenvy: {e}"),
        }
    }
    keys
}

/// `dotenvy` never says where it cut a line, only what it assigned, so the cut
/// is judged by that: joining or splitting a line elsewhere changes the keys.
/// An upgrade of `dotenvy` that changes its rule fails here.
#[test]
fn logical_lines_split_where_dotenvy_does() {
    let fixtures = [
        "A= # don't\nB=1\n",
        // With two spaces the `#` is text, the apostrophe opens a quote, and
        // the quote closes on the third line.
        "A=  # don't\nB=1\n'\nC=2\n",
        // Three spaces flip the reader back: a comment.
        "A=   # don't\nB=1\n",
        "A=\t# don't\nB=1\n",
        "A=\u{a0}# don't\nB=1\n",
        // Quoted `#` is text, within one line and across two.
        "A=\"x # y\"\nB=1\n",
        "A='x #y\nB=1'\nC=2\n",
        // The backslash keeps the double quote open past the newline.
        "A=\"x\\\"\nB=1\"\nC=2\n",
        "# c\nA=#x\nB=1\n",
        "A=1\r\nB=2\r\nA=3\r\n",
    ];
    for text in fixtures {
        assert_eq!(
            assigned_by_reader(text),
            assigned_by_dotenvy(text),
            "reader and dotenvy disagree on {text:?}"
        );
    }
}

/// The cut points themselves, which comparing keys cannot show: the comment
/// cut, the end of a joined line, and the dropped line ending.
#[test]
fn logical_lines_are_the_exact_slices() {
    let expect: [(&str, &[&str]); 3] = [
        ("A=v # x\nB=1\r\n", &["A=v ", "B=1"]),
        ("A=  # x'\nB=1'\nC=2", &["A=  # x'\nB=1'", "C=2"]),
        ("# c\nA=1\n", &["", "A=1"]),
    ];
    for (text, lines) in expect {
        assert_eq!(logical_lines(text).collect::<Vec<_>>(), lines, "{text:?}");
    }
}
