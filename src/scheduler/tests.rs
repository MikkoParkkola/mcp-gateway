// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
use super::*;
use chrono::TimeZone;

// Helper: build a UTC datetime at a specific minute
fn at(year: i32, month: u32, day: u32, hour: u32, min: u32) -> DateTime<Utc> {
    Utc.with_ymd_and_hms(year, month, day, hour, min, 0)
        .single()
        .expect("valid date")
}

// ── CronField::parse ─────────────────────────────────────────────────────

#[test]
fn cron_field_any_matches_all() {
    let f = CronField::parse("*", 0, 59).unwrap();
    for v in [0, 30, 59] {
        assert!(f.matches(v), "Any should match {v}");
    }
}

#[test]
fn cron_field_exact_matches_only_that_value() {
    let f = CronField::parse("5", 0, 59).unwrap();
    assert!(f.matches(5));
    assert!(!f.matches(4));
    assert!(!f.matches(6));
}

#[test]
fn cron_field_step_matches_multiples() {
    let f = CronField::parse("*/15", 0, 59).unwrap();
    assert!(f.matches(0));
    assert!(f.matches(15));
    assert!(f.matches(30));
    assert!(f.matches(45));
    assert!(!f.matches(1));
    assert!(!f.matches(14));
}

#[test]
fn cron_field_range_matches_inclusive_bounds() {
    let f = CronField::parse("9-17", 0, 23).unwrap();
    assert!(f.matches(9));
    assert!(f.matches(13));
    assert!(f.matches(17));
    assert!(!f.matches(8));
    assert!(!f.matches(18));
}

#[test]
fn cron_field_list_matches_members() {
    let f = CronField::parse("1,2,5", 0, 59).unwrap();
    assert!(f.matches(1));
    assert!(f.matches(2));
    assert!(f.matches(5));
    assert!(!f.matches(3));
    assert!(!f.matches(0));
}

#[test]
fn cron_field_step_zero_is_error() {
    assert!(CronField::parse("*/0", 0, 59).is_err());
}

#[test]
fn cron_field_out_of_range_is_error() {
    assert!(CronField::parse("60", 0, 59).is_err());
    assert!(CronField::parse("13", 1, 12).is_err());
}

#[test]
fn cron_field_range_inverted_is_error() {
    assert!(CronField::parse("17-9", 0, 23).is_err());
}

// ── CronExpression::parse ────────────────────────────────────────────────

#[test]
fn cron_expression_requires_five_fields() {
    assert!(CronExpression::parse("* * * *").is_err());
    assert!(CronExpression::parse("* * * * * *").is_err());
    assert!(CronExpression::parse("0 * * * *").is_ok());
}

#[test]
fn cron_expression_wildcard_matches_any_time() {
    let expr = CronExpression::parse("* * * * *").unwrap();
    assert!(expr.matches(&at(2025, 1, 1, 0, 0)));
    assert!(expr.matches(&at(2025, 12, 31, 23, 59)));
}

#[test]
fn cron_expression_hourly_matches_on_hour() {
    let expr = CronExpression::parse("0 * * * *").unwrap();
    assert!(expr.matches(&at(2025, 6, 15, 10, 0)));
    assert!(!expr.matches(&at(2025, 6, 15, 10, 1)));
    assert!(!expr.matches(&at(2025, 6, 15, 10, 30)));
}

#[test]
fn cron_expression_daily_at_nine_matches_correctly() {
    let expr = CronExpression::parse("0 9 * * *").unwrap();
    assert!(expr.matches(&at(2025, 3, 1, 9, 0)));
    assert!(!expr.matches(&at(2025, 3, 1, 8, 0)));
    assert!(!expr.matches(&at(2025, 3, 1, 9, 1)));
}

#[test]
fn cron_expression_every_15_minutes() {
    let expr = CronExpression::parse("*/15 * * * *").unwrap();
    assert!(expr.matches(&at(2025, 1, 1, 0, 0)));
    assert!(expr.matches(&at(2025, 1, 1, 6, 15)));
    assert!(expr.matches(&at(2025, 1, 1, 12, 30)));
    assert!(expr.matches(&at(2025, 1, 1, 18, 45)));
    assert!(!expr.matches(&at(2025, 1, 1, 0, 7)));
    assert!(!expr.matches(&at(2025, 1, 1, 0, 16)));
}

#[test]
fn cron_expression_first_of_month() {
    let expr = CronExpression::parse("0 0 1 * *").unwrap();
    assert!(expr.matches(&at(2025, 1, 1, 0, 0)));
    assert!(expr.matches(&at(2025, 7, 1, 0, 0)));
    assert!(!expr.matches(&at(2025, 1, 2, 0, 0)));
    assert!(!expr.matches(&at(2025, 1, 1, 0, 1)));
}

#[test]
fn cron_expression_weekday_monday() {
    // 2025-03-10 is a Monday; chrono weekday Mon=num_days_from_sunday=1
    let expr = CronExpression::parse("0 9 * * 1").unwrap();
    let monday = at(2025, 3, 10, 9, 0);
    let tuesday = at(2025, 3, 11, 9, 0);
    assert!(expr.matches(&monday));
    assert!(!expr.matches(&tuesday));
}

#[test]
fn cron_expression_specific_month_range() {
    let expr = CronExpression::parse("0 0 * 6-8 *").unwrap();
    assert!(expr.matches(&at(2025, 6, 15, 0, 0)));
    assert!(expr.matches(&at(2025, 7, 4, 0, 0)));
    assert!(expr.matches(&at(2025, 8, 31, 0, 0)));
    assert!(!expr.matches(&at(2025, 5, 31, 0, 0)));
    assert!(!expr.matches(&at(2025, 9, 1, 0, 0)));
}
