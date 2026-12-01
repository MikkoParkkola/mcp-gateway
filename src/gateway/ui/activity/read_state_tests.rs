// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! The time a read is judged at, page by page.

use chrono::DateTime;

use super::as_of;
use crate::gateway::ui::activity::reader::Cursor;

/// A continued page's token, carrying `began` as its read's start.
fn token(began: Option<&str>) -> Cursor {
    Cursor {
        inv: None,
        gov: None,
        gov_bound: None,
        open: Vec::new(),
        as_of: began.map(str::to_owned),
        open_withheld: false,
    }
}

/// A page continued from a read whose first clock reading failed still has no
/// start: its unfinished saves read `unknown`, never aged from the later clock
/// of the page now being read. A new read takes its own start, and a continued
/// page the time its token carries.
#[test]
fn a_continued_page_keeps_the_start_its_token_carries_even_none() {
    let now = DateTime::parse_from_rfc3339("2026-11-30T12:00:00+00:00").ok();
    let began = "2026-11-30T11:00:00+00:00";
    assert_eq!(
        as_of(Some(&token(None)), now),
        None,
        "no start stays no start"
    );
    assert_eq!(
        as_of(Some(&token(Some(began))), now),
        DateTime::parse_from_rfc3339(began).ok(),
        "the token's start"
    );
    assert_eq!(as_of(None, now), now, "a new read starts now");
    assert_eq!(
        as_of(None, None),
        None,
        "a new read with no clock has no start"
    );
    assert_eq!(
        as_of(Some(&token(Some(began))), None),
        DateTime::parse_from_rfc3339(began).ok(),
        "the token's start, whatever this page's clock says"
    );
    assert_eq!(
        as_of(Some(&token(Some("not a time"))), now),
        None,
        "a bad time is no time"
    );
}
