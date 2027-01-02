// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! The phone number rule, and the one thing it matches that is none: a date.

use std::sync::LazyLock;

use chrono::{Datelike, NaiveDate};
use regex::Regex;

/// Digits in any grouping, so a calendar date matches as well.
pub(super) const PHONE: &str = r"\b(?:\+?\d[\d .-]{7,}\d)\b";

static MATCHES: LazyLock<Regex> = LazyLock::new(|| {
    // invariant: a fixed pattern; each row of the rule's tests compiles it.
    Regex::new(PHONE).expect("the phone pattern must compile")
});

/// Whether all that [`PHONE`] matches in `text` is dates. Each match is judged
/// whole, so a number beside a date, or glued to one, still counts.
pub(super) fn only_dates(text: &str) -> bool {
    MATCHES.find_iter(text).all(|found| {
        // A plus stands inside the match only behind a letter or digit;
        // elsewhere the match starts after it.
        let number = found.as_str().trim_start_matches('+');
        let (before, after) = (&text[..found.end() - number.len()], &text[found.end()..]);
        !before.ends_with('+') && is_date(number, after)
    })
}

/// A date of 1900 to 2199, alone or with its time: in `2025-11-25 10:30` the
/// match ends before the colon, and the minutes stand in `after`.
fn is_date(found: &str, after: &str) -> bool {
    let (date, hour) = match found.split_once(' ') {
        Some((date, hour)) => (date, Some(hour)),
        None => (found, None),
    };
    date.len() == 10
        && hour.is_none_or(|hour| is_hour(hour) && starts_with_minutes(after))
        && NaiveDate::parse_from_str(date, "%Y-%m-%d")
            .is_ok_and(|date| (1900..2200).contains(&date.year()))
}

fn is_hour(text: &str) -> bool {
    text.len() <= 2 && text.parse::<u8>().is_ok_and(|hour| hour < 24)
}

/// A colon and exactly two digits, 00 to 59.
fn starts_with_minutes(text: &str) -> bool {
    match text.as_bytes() {
        [b':', b'0'..=b'5', b'0'..=b'9', rest @ ..] => {
            !rest.first().is_some_and(u8::is_ascii_digit)
        }
        _ => false,
    }
}
