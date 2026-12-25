// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! Dates without a time zone: enough of `datetime` for due dates and spans.

use crate::error::Fault;

const DAY: i64 = 86_400;
/// Years 1 to 9999, as Python's `datetime` holds.
const MIN: i64 = -62_135_596_800;
const MAX: i64 = 253_402_300_799;

/// A date, or a date and time, as seconds since 1970-01-01.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) struct Date {
    seconds: i64,
    pub(crate) has_time: bool,
}

const MONTHS: [&str; 12] = [
    "January",
    "February",
    "March",
    "April",
    "May",
    "June",
    "July",
    "August",
    "September",
    "October",
    "November",
    "December",
];
const DAYS: [&str; 7] = [
    "Monday",
    "Tuesday",
    "Wednesday",
    "Thursday",
    "Friday",
    "Saturday",
    "Sunday",
];

/// Days since 1970-01-01 of a proleptic Gregorian date.
fn days_from_civil(year: i64, month: i64, day: i64) -> i64 {
    let y = if month <= 2 { year - 1 } else { year };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let doy = (153 * (month + if month > 2 { -3 } else { 9 }) + 2) / 5 + day - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

fn civil_from_days(days: i64) -> (i64, i64, i64) {
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + i64::from(month <= 2);
    (year, month, day)
}

fn days_in(year: i64, month: i64) -> i64 {
    match month {
        4 | 6 | 9 | 11 => 30,
        2 if year % 4 == 0 && (year % 100 != 0 || year % 400 == 0) => 29,
        2 => 28,
        _ => 31,
    }
}

impl Date {
    pub(crate) fn from_seconds(seconds: i64, has_time: bool) -> Result<Self, Fault> {
        if !(MIN..=MAX).contains(&seconds) {
            return Err(Fault::raise("OverflowError", "date value out of range"));
        }
        let seconds = if has_time {
            seconds
        } else {
            seconds.div_euclid(DAY) * DAY
        };
        Ok(Self { seconds, has_time })
    }

    pub(crate) fn seconds(self) -> i64 {
        self.seconds
    }

    pub(crate) fn type_name(self) -> &'static str {
        if self.has_time { "datetime" } else { "date" }
    }

    /// From year, month, day and an optional hour, minute, second.
    pub(crate) fn build(parts: &[i64], has_time: bool) -> Result<Self, Fault> {
        let part = |i: usize| parts.get(i).copied().unwrap_or(0);
        let (y, m, d) = (part(0), part(1), part(2));
        let bad = |what: &str| Err(Fault::raise("ValueError", what));
        if !(1..=9999).contains(&y) {
            return bad("year is out of range");
        }
        if !(1..=12).contains(&m) {
            return bad("month must be in 1..12");
        }
        if !(1..=days_in(y, m)).contains(&d) {
            return bad("day is out of range for month");
        }
        let (h, min, s) = (part(3), part(4), part(5));
        if !(0..24).contains(&h) || !(0..60).contains(&min) || !(0..60).contains(&s) {
            return bad("time is out of range");
        }
        Self::from_seconds(
            days_from_civil(y, m, d) * DAY + h * 3600 + min * 60 + s,
            has_time,
        )
    }

    pub(crate) fn civil(self) -> (i64, i64, i64) {
        civil_from_days(self.seconds.div_euclid(DAY))
    }

    pub(crate) fn clock(self) -> (i64, i64, i64) {
        let s = self.seconds.rem_euclid(DAY);
        (s / 3600, s / 60 % 60, s % 60)
    }

    /// Monday is 0.
    pub(crate) fn weekday(self) -> i64 {
        (self.seconds.div_euclid(DAY) + 3).rem_euclid(7)
    }

    pub(crate) fn iso(self) -> String {
        let (y, m, d) = self.civil();
        if !self.has_time {
            return format!("{y:04}-{m:02}-{d:02}");
        }
        let (h, min, s) = self.clock();
        format!("{y:04}-{m:02}-{d:02}T{h:02}:{min:02}:{s:02}")
    }

    /// ISO year and week number.
    pub(crate) fn iso_week(self) -> (i64, i64) {
        let days = self.seconds.div_euclid(DAY);
        let thursday = days - self.weekday() + 3;
        let (year, _, _) = civil_from_days(thursday);
        (year, (thursday - days_from_civil(year, 1, 1)) / 7 + 1)
    }

    /// `2027-01-31`, or with a time after `T` or a space. An offset other
    /// than `Z` or `+00:00` is folded into the time, which is then UTC.
    pub(crate) fn parse_iso(text: &str, has_time: bool) -> Result<Self, Fault> {
        let bad = || {
            Fault::raise(
                "ValueError",
                format!(
                    "Invalid isoformat string: '{}'",
                    crate::text::clip(text, 60)
                ),
            )
        };
        let digits = |s: &str, len: usize| -> Option<i64> {
            (s.len() == len && s.bytes().all(|b| b.is_ascii_digit()))
                .then(|| s.parse().ok())
                .flatten()
        };
        if !text.is_ascii() {
            return Err(bad());
        }
        let (day, time) = match text.len() {
            10 => (text, None),
            16.. => (&text[..10], Some(&text[11..])),
            _ => return Err(bad()),
        };
        let mut parts = Vec::with_capacity(6);
        for (piece, len) in day.split('-').zip([4, 2, 2]) {
            parts.push(digits(piece, len).ok_or_else(bad)?);
        }
        if parts.len() != 3 {
            return Err(bad());
        }
        let mut offset = 0;
        if let Some(time) = time {
            if !has_time {
                return Err(bad());
            }
            let cut = time.find(['Z', 'z', '+', '-']).unwrap_or(time.len());
            let (clock, zone) = time.split_at(cut);
            let clock = clock.split('.').next().unwrap_or(clock);
            for piece in clock.split(':') {
                parts.push(digits(piece, 2).ok_or_else(bad)?);
            }
            if !(5..=6).contains(&parts.len()) {
                return Err(bad());
            }
            if let Some(rest) = zone.strip_prefix(['+', '-']) {
                let hours = rest.get(..2).and_then(|h| digits(h, 2)).ok_or_else(bad)?;
                let minutes = rest
                    .get(rest.len().saturating_sub(2)..)
                    .filter(|_| rest.len() >= 4)
                    .and_then(|m| digits(m, 2))
                    .unwrap_or(0);
                offset = hours * 3600 + minutes * 60;
                if zone.starts_with('-') {
                    offset = -offset;
                }
            }
        }
        let date = Self::build(&parts, has_time)?;
        Self::from_seconds(date.seconds - offset, has_time)
    }

    pub(crate) fn format(self, pattern: &str) -> Result<String, Fault> {
        let (y, m, d) = self.civil();
        let (h, min, s) = self.clock();
        let month = MONTHS[usize::try_from(m - 1).unwrap_or(0)];
        let day = DAYS[usize::try_from(self.weekday()).unwrap_or(0)];
        let mut out = String::new();
        let mut chars = pattern.chars();
        while let Some(c) = chars.next() {
            if c != '%' {
                out.push(c);
                continue;
            }
            let mut code = chars.next();
            let plain = code == Some('-');
            if plain {
                code = chars.next();
            }
            let number = |v: i64, width: usize| {
                if plain {
                    v.to_string()
                } else {
                    format!("{v:0width$}")
                }
            };
            let hour12 = if h % 12 == 0 { 12 } else { h % 12 };
            out.push_str(&match code {
                Some('Y') => format!("{y:04}"),
                Some('y') => number(y % 100, 2),
                Some('m') => number(m, 2),
                Some('d') => number(d, 2),
                Some('H') => number(h, 2),
                Some('I') => number(hour12, 2),
                Some('M') => number(min, 2),
                Some('S') => number(s, 2),
                Some('j') => number(
                    self.seconds.div_euclid(DAY) - days_from_civil(y, 1, 1) + 1,
                    3,
                ),
                Some('V') => number(self.iso_week().1, 2),
                Some('G') => self.iso_week().0.to_string(),
                Some('B') => month.to_owned(),
                Some('b') => month[..3].to_owned(),
                Some('A') => day.to_owned(),
                Some('a') => day[..3].to_owned(),
                Some('p') => if h < 12 { "AM" } else { "PM" }.to_owned(),
                Some('F') => format!("{y:04}-{m:02}-{d:02}"),
                Some('T') => format!("{h:02}:{min:02}:{s:02}"),
                Some('%') => "%".to_owned(),
                _ => {
                    return Err(Fault::raise("ValueError", "unsupported strftime code"));
                }
            });
        }
        Ok(out)
    }

    /// `strptime` for numeric fields and month names.
    pub(crate) fn parse(text: &str, pattern: &str) -> Result<Self, Fault> {
        let bad = || {
            Fault::raise(
                "ValueError",
                format!(
                    "time data '{}' does not match format '{}'",
                    crate::text::clip(text, 60),
                    crate::text::clip(pattern, 60)
                ),
            )
        };
        let mut parts = [1900, 1, 1, 0, 0, 0];
        let mut afternoon = None;
        let mut rest = text;
        let mut codes = pattern.chars();
        while let Some(c) = codes.next() {
            if c != '%' {
                if c.is_whitespace() {
                    rest = rest.trim_start();
                } else {
                    rest = rest.strip_prefix(c).ok_or_else(bad)?;
                }
                continue;
            }
            let code = codes.next().ok_or_else(bad)?;
            let (at, width) = match code {
                'Y' => (0, 4),
                'm' => (1, 2),
                'd' => (2, 2),
                'H' | 'I' => (3, 2),
                'M' => (4, 2),
                'S' => (5, 2),
                'B' | 'b' => {
                    let found = MONTHS.iter().zip(1..).find_map(|(name, n)| {
                        let name = if code == 'b' { &name[..3] } else { name };
                        rest.get(..name.len())
                            .filter(|head| head.eq_ignore_ascii_case(name))
                            .map(|_| (n, name.len()))
                    });
                    let (n, used) = found.ok_or_else(bad)?;
                    parts[1] = n;
                    rest = &rest[used..];
                    continue;
                }
                'p' => {
                    let head = rest.get(..2).ok_or_else(bad)?;
                    afternoon = Some(head.eq_ignore_ascii_case("pm"));
                    rest = &rest[2..];
                    continue;
                }
                'Z' | 'z' => {
                    rest = "";
                    continue;
                }
                _ => return Err(Fault::raise("ValueError", "unsupported strptime code")),
            };
            let len = rest
                .bytes()
                .take(width)
                .take_while(u8::is_ascii_digit)
                .count();
            parts[at] = rest[..len].parse().map_err(|_| bad())?;
            rest = &rest[len..];
        }
        if !rest.is_empty() {
            return Err(bad());
        }
        if let Some(pm) = afternoon {
            parts[3] = parts[3] % 12 + if pm { 12 } else { 0 };
        }
        Self::build(&parts, true)
    }
}
