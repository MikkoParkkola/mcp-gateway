// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! Comparing two texts, either of which may be a page over the cap: a failure
//! shows the place where they differ. A page printed whole can stall a CI log.

use super::*;

/// The length of `text` and about 100 bytes on each side of `at`.
pub(super) fn brief(text: &str, at: usize) -> String {
    let from = text.floor_char_boundary(at.saturating_sub(100));
    let to = text.ceil_char_boundary(at.saturating_add(100));
    format!("{:?} ({} bytes, from {from})", &text[from..to], text.len())
}

/// `got` is `want`; `what` says which text of `source` this is.
#[track_caller]
pub(super) fn assert_same_text(got: &str, want: &str, what: &str, source: &str) {
    if got == want {
        return;
    }
    let same = got.bytes().zip(want.bytes()).take_while(|(a, b)| a == b);
    let at = same.count();
    let (left, right) = (brief(got, at), brief(want, at));
    let source = brief(source, 0);
    panic!("{what} {source}\n  left: {left}\n right: {right}");
}

/// Both lengths and the place are shown, not the page, also when one text is
/// the beginning of the other. Each cut around the mark falls inside a
/// two-byte character.
#[test]
fn a_long_text_that_differs_is_shown_around_the_place() {
    let page = |mark: &str| {
        let fill = "x".repeat(CAP / 2);
        format!("{fill}ä{}{mark}{}ä{fill}", "x".repeat(99), "y".repeat(98))
    };
    let got = page("A");
    let shown = |want: &str| {
        let failed = std::panic::catch_unwind(|| assert_same_text(&got, want, "text of", "a page"));
        let shown = failed.expect_err("the texts differ").downcast::<String>();
        let shown = *shown.expect("a message");
        assert!(shown.len() < 2048, "{} bytes shown", shown.len());
        for length in [got.len(), want.len()] {
            assert!(shown.contains(&format!("({length} bytes, ")), "{shown}");
        }
        shown
    };
    let other = shown(&page("B"));
    assert!(other.contains("äxx") && other.contains("yyä"), "{other}");
    assert!(other.contains("xAy") && other.contains("xBy"), "{other}");
    let longer = shown(&format!("{got}END"));
    assert!(longer.contains("xEND"), "{longer}");
}
