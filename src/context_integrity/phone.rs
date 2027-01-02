// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! The phone number rule, and the one thing it matches that is none: a date.

use std::sync::LazyLock;

use chrono::{Datelike, NaiveDate};
use regex::Regex;

/// Digits in any grouping, so a calendar date matches as well.
pub(super) const PHONE: &str = r"\b(?:\+?\d[\d .-]{7,}\d)\b";

static MATCHES: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(PHONE).expect("the phone pattern must compile"));

/// Whether all that [`PHONE`] matches in `text` is dates. Each match is judged
/// whole, so a number beside a date, or glued to one, still counts.
pub(super) fn only_dates(text: &str) -> bool {
    MATCHES.find_iter(text).all(|found| is_date(found.as_str()))
}

/// A date of 1900 to 2199, alone or with the hour of the time behind it: in
/// `2025-11-25 10:30` the match ends before the colon.
fn is_date(found: &str) -> bool {
    let (date, hour) = match found.split_once(' ') {
        Some((date, hour)) => (date, Some(hour)),
        None => (found, None),
    };
    date.len() == 10
        && hour.is_none_or(|hour| hour.len() == 2 && hour.parse::<u8>().is_ok_and(|h| h < 24))
        && NaiveDate::parse_from_str(date, "%Y-%m-%d")
            .is_ok_and(|date| (1900..2200).contains(&date.year()))
}
