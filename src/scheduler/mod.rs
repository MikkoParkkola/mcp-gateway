// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! Five-field cron expressions, used by the event schedule source.
//!
//! # Cron expression format
//!
//! Five space-separated fields: `minute hour day-of-month month day-of-week`
//!
//! Each field accepts:
//! - `*`           — match any value
//! - `N`           — match exactly N
//! - `*/N`         — match every N-th value (step)
//! - `N-M`         — match the inclusive range N..=M
//! - `N,M,...`     — match a list of values
//!
//! Examples:
//! - `0 * * * *`   — every hour on the hour
//! - `*/15 * * * *` — every 15 minutes
//! - `0 9 * * 1-5` — 09:00 on weekdays
//! - `30 18 1 * *` — 18:30 on the first of every month

use chrono::{DateTime, Datelike, Timelike, Utc};

use crate::{Error, Result};

// ── CronField ─────────────────────────────────────────────────────────────────

/// A single parsed cron field (minute, hour, etc.).
#[derive(Debug, Clone, PartialEq, Eq)]
enum CronField {
    /// `*` — matches any value.
    Any,
    /// `N` — matches exactly one value.
    Exact(u32),
    /// `*/N` — matches values divisible by the step.
    Step(u32),
    /// `N-M` — matches the inclusive range.
    Range(u32, u32),
    /// `N,M,...` — matches any value in the list.
    List(Vec<u32>),
}

impl CronField {
    /// Parse a single cron field string for values within `[min_val, max_val]`.
    fn parse(s: &str, min_val: u32, max_val: u32) -> Result<Self> {
        if s == "*" {
            return Ok(Self::Any);
        }
        if let Some(step_str) = s.strip_prefix("*/") {
            let step: u32 = step_str
                .parse()
                .map_err(|_| Error::Config(format!("invalid cron step: {s}")))?;
            if step == 0 {
                return Err(Error::Config("cron step cannot be zero".to_string()));
            }
            return Ok(Self::Step(step));
        }
        if s.contains(',') {
            let mut values = Vec::new();
            for part in s.split(',') {
                let v: u32 = part
                    .trim()
                    .parse()
                    .map_err(|_| Error::Config(format!("invalid cron list value: {part}")))?;
                if v < min_val || v > max_val {
                    return Err(Error::Config(format!(
                        "cron value {v} out of range [{min_val}, {max_val}]"
                    )));
                }
                values.push(v);
            }
            return Ok(Self::List(values));
        }
        if s.contains('-') {
            let parts: Vec<&str> = s.splitn(2, '-').collect();
            if parts.len() == 2 {
                let lo: u32 = parts[0]
                    .parse()
                    .map_err(|_| Error::Config(format!("invalid cron range start: {s}")))?;
                let hi: u32 = parts[1]
                    .parse()
                    .map_err(|_| Error::Config(format!("invalid cron range end: {s}")))?;
                if lo > hi {
                    return Err(Error::Config(format!("cron range start {lo} > end {hi}")));
                }
                if lo < min_val || hi > max_val {
                    return Err(Error::Config(format!(
                        "cron range {lo}-{hi} out of bounds [{min_val},{max_val}]"
                    )));
                }
                return Ok(Self::Range(lo, hi));
            }
        }
        // Plain number
        let v: u32 = s
            .parse()
            .map_err(|_| Error::Config(format!("invalid cron value: {s}")))?;
        if v < min_val || v > max_val {
            return Err(Error::Config(format!(
                "cron value {v} out of range [{min_val}, {max_val}]"
            )));
        }
        Ok(Self::Exact(v))
    }

    /// Returns `true` if `value` matches this field.
    fn matches(&self, value: u32) -> bool {
        match self {
            Self::Any => true,
            Self::Exact(n) => value == *n,
            Self::Step(n) => value.is_multiple_of(*n),
            Self::Range(lo, hi) => value >= *lo && value <= *hi,
            Self::List(vs) => vs.contains(&value),
        }
    }
}

// ── CronExpression ────────────────────────────────────────────────────────────

/// A fully parsed cron expression with five fields.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CronExpression {
    minute: CronField,  // 0–59
    hour: CronField,    // 0–23
    day: CronField,     // 1–31
    month: CronField,   // 1–12
    weekday: CronField, // 0–7 (0 and 7 are both Sunday)
}

impl CronExpression {
    /// Parse a five-field cron expression string.
    ///
    /// # Errors
    ///
    /// Returns an error if the string does not contain exactly five fields or
    /// any field value is out of range.
    pub fn parse(expr: &str) -> Result<Self> {
        let fields: Vec<&str> = expr.split_whitespace().collect();
        if fields.len() != 5 {
            return Err(Error::Config(format!(
                "cron expression must have exactly 5 fields, got {}: {expr:?}",
                fields.len()
            )));
        }
        Ok(Self {
            minute: CronField::parse(fields[0], 0, 59)?,
            hour: CronField::parse(fields[1], 0, 23)?,
            day: CronField::parse(fields[2], 1, 31)?,
            month: CronField::parse(fields[3], 1, 12)?,
            weekday: CronField::parse(fields[4], 0, 7)?,
        })
    }

    /// Returns `true` if this expression matches the given `DateTime<Utc>`.
    ///
    /// Seconds are ignored; matching is minute-granular.  Weekday 0 and 7 are
    /// both treated as Sunday (same as POSIX cron).
    pub fn matches(&self, now: &DateTime<Utc>) -> bool {
        let minute = now.minute();
        let hour = now.hour();
        let day = now.day();
        let month = now.month();
        // chrono weekday: Mon=0..Sun=6 — we convert to Sun=0..Sat=6 (POSIX)
        let weekday = (now.weekday().num_days_from_sunday()) % 7;

        self.minute.matches(minute)
            && self.hour.matches(hour)
            && self.day.matches(day)
            && self.month.matches(month)
            // 7 is Sunday's alias only: `*/2` must not admit every day by
            // also testing weekday + 7.
            && (self.weekday.matches(weekday) || (weekday == 0 && self.weekday.matches(7)))
    }
}

#[cfg(tp3)]
#[cfg(test)]
#[path = "tests.rs"]
mod tests;
