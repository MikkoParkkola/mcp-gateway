// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! Methods of strings, and the two older ways to format one.

use crate::builtins::Reader;
use crate::error::Fault;
use crate::interp::Interp;
use crate::methods::int;
use crate::text;
use crate::value::{Alloc, Val};

pub(crate) const STR: &[&str] = &[
    "lower",
    "upper",
    "strip",
    "lstrip",
    "rstrip",
    "split",
    "rsplit",
    "splitlines",
    "join",
    "replace",
    "startswith",
    "endswith",
    "find",
    "rfind",
    "index",
    "count",
    "title",
    "capitalize",
    "isdigit",
    "isalpha",
    "isalnum",
    "isspace",
    "isupper",
    "islower",
    "isnumeric",
    "isdecimal",
    "zfill",
    "ljust",
    "rjust",
    "center",
    "format",
    "casefold",
    "partition",
    "rpartition",
    "removeprefix",
    "removesuffix",
    "swapcase",
];

/// Python's `%` formatting, for the forms people still write.
pub(crate) fn percent_format(format: &str, args: &Val) -> Result<String, Fault> {
    let bad = |what: &str| Fault::raise("TypeError", what);
    let given = match args {
        Val::Tuple(t) => t.items.clone(),
        other => vec![other.clone()],
    };
    let mut given = given.into_iter();
    let mut out = String::new();
    let mut chars = format.chars().peekable();
    while let Some(c) = chars.next() {
        if c != '%' {
            out.push(c);
            continue;
        }
        if chars.peek() == Some(&'%') {
            chars.next();
            out.push('%');
            continue;
        }
        let mut value = None;
        if chars.peek() == Some(&'(') {
            chars.next();
            let name: String = chars.by_ref().take_while(|c| *c != ')').collect();
            let Val::Dict(d) = args else {
                return Err(bad("format requires a mapping"));
            };
            value = Some(
                d.get_text(&name)
                    .ok_or_else(|| Fault::raise("KeyError", text::clip(&name, 80)))?,
            );
        }
        let mut spec = String::new();
        let kind = loop {
            match chars.next() {
                Some('-') => spec.push('<'),
                Some(c) if c.is_ascii_digit() || matches!(c, '.' | '+' | ' ') => spec.push(c),
                Some(c) => break c,
                None => return Err(Fault::raise("ValueError", "incomplete format")),
            }
        };
        let value = match value {
            Some(value) => value,
            None => given
                .next()
                .ok_or_else(|| bad("not enough arguments for format string"))?,
        };
        // Text is right-aligned here, unlike in an f-string.
        let shown = match kind {
            's' | 'r' => {
                let shown = if kind == 's' {
                    text::str_of(&value)?
                } else {
                    text::repr(&value)?
                };
                pad_percent(&shown, &spec)?
            }
            'd' | 'i' => {
                let whole = match &value {
                    Val::Float(f) => crate::value::float_as_int(f.trunc()).map(Val::Int),
                    Val::Int(_) | Val::Bool(_) => Some(value.clone()),
                    _ => None,
                };
                let whole = whole.ok_or_else(|| bad("%d format: a number is required"))?;
                text::format_value(&whole, &format!("{spec}d"))?
            }
            'f' | 'e' | 'g' | 'x' | 'X' | 'o' => {
                text::format_value(&value, &format!("{spec}{kind}"))?
            }
            _ => return Err(Fault::raise("ValueError", "unsupported format character")),
        };
        out.push_str(&shown);
    }
    if given.next().is_some() && !matches!(args, Val::Dict(_)) {
        return Err(bad("not all arguments converted during string formatting"));
    }
    Ok(out)
}

fn pad_percent(shown: &str, spec: &str) -> Result<String, Fault> {
    let left = spec.contains('<');
    let spec = spec.replace(['<', '+', ' '], "");
    let (width, precision) = spec.split_once('.').unwrap_or((&spec, ""));
    let shown: String = match precision.parse() {
        Ok(max) => shown.chars().take(max).collect(),
        Err(_) => shown.to_owned(),
    };
    let width: usize = width.parse().unwrap_or(0);
    pad(&shown, width, if left { 'l' } else { 'r' }, ' ')
}

fn pad(shown: &str, width: usize, side: char, fill: char) -> Result<String, Fault> {
    if width > 100_000 {
        return Err(Fault::raise("ValueError", "the width is too large"));
    }
    let missing = width.saturating_sub(shown.chars().count());
    let before = match side {
        'l' => 0,
        'r' => missing,
        // As Python: the odd space goes left when the width is odd.
        _ => missing / 2 + (missing & width & 1),
    };
    let mut out = String::with_capacity(shown.len() + missing * fill.len_utf8());
    out.extend(std::iter::repeat_n(fill, before));
    out.push_str(shown);
    out.extend(std::iter::repeat_n(fill, missing - before));
    Ok(out)
}

/// The character position of byte `at`.
fn chars_to(text: &str, at: usize) -> usize {
    text.get(..at).map_or(0, |t| t.chars().count())
}

/// Byte bounds of `text[from:to]`, in characters.
fn bounds(text: &str, from: Option<i64>, to: Option<i64>) -> (usize, usize) {
    let len = i64::try_from(text.chars().count()).unwrap_or(i64::MAX);
    let place = |at: Option<i64>, default: i64| {
        let at = at.unwrap_or(default);
        let at = if at < 0 {
            (at + len).max(0)
        } else {
            at.min(len)
        };
        let at = usize::try_from(at).unwrap_or(0);
        text.char_indices().nth(at).map_or(text.len(), |(i, _)| i)
    };
    let from = place(from, 0);
    (from, place(to, len).max(from))
}

impl Interp<'_> {
    fn strings<'a>(&mut self, items: impl Iterator<Item = &'a str>) -> Result<Val, Fault> {
        let out = self.meter.list_obj(Vec::new())?;
        for item in items {
            self.burn(1)?;
            out.push(self.meter.str(item)?)?;
        }
        Ok(Val::List(out))
    }

    #[allow(clippy::too_many_lines)] // one arm per method
    pub(crate) fn str_method(
        &mut self,
        on: &Val,
        s: &str,
        name: &str,
        args: &mut Reader,
    ) -> Result<Val, Fault> {
        let made = |i: &mut Self, text: String| i.meter.str(text);
        Ok(match name {
            "lower" | "casefold" => made(self, s.to_lowercase())?,
            "upper" => made(self, s.to_uppercase())?,
            "swapcase" => {
                let mut out = String::with_capacity(s.len());
                for c in s.chars() {
                    if c.is_uppercase() {
                        out.extend(c.to_lowercase());
                    } else {
                        out.extend(c.to_uppercase());
                    }
                }
                made(self, out)?
            }
            "title" | "capitalize" => {
                let mut out = String::with_capacity(s.len());
                let mut inside = false;
                for c in s.chars() {
                    if inside {
                        out.extend(c.to_lowercase());
                    } else {
                        out.extend(c.to_uppercase());
                    }
                    inside = name == "capitalize" || c.is_alphabetic();
                }
                made(self, out)?
            }
            "strip" | "lstrip" | "rstrip" => {
                let set = args.maybe("chars");
                let set = set.as_ref().and_then(Val::as_str);
                let cut = |c: char| set.map_or_else(|| c.is_whitespace(), |set| set.contains(c));
                let kept = match name {
                    "strip" => s.trim_matches(cut),
                    "lstrip" => s.trim_start_matches(cut),
                    _ => s.trim_end_matches(cut),
                };
                if set.is_some_and(|set| set.len() > 1000) {
                    return Err(Fault::raise("ValueError", "too many characters to strip"));
                }
                if kept.len() == s.len() {
                    on.clone()
                } else {
                    self.meter.str(kept)?
                }
            }
            "split" | "rsplit" => {
                let sep = args.maybe("sep");
                let limit = args.int("maxsplit")?.unwrap_or(-1);
                let limit = usize::try_from(limit).map_or(usize::MAX, |n| n + 1);
                match (sep.as_ref().and_then(Val::as_str), name) {
                    (Some(""), _) => return Err(Fault::raise("ValueError", "empty separator")),
                    (Some(sep), "split") => self.strings(s.splitn(limit, sep))?,
                    (Some(sep), _) => {
                        let mut parts = Vec::new();
                        for part in s.rsplitn(limit, sep) {
                            parts.push(self.meter.str(part)?);
                        }
                        parts.reverse();
                        self.meter.list(parts)?
                    }
                    (None, _) if limit == usize::MAX => self.strings(s.split_whitespace())?,
                    (None, "split") => {
                        let out = self.meter.list_obj(Vec::new())?;
                        let mut rest = s.trim_start();
                        while !rest.is_empty() && out.len() + 1 < limit {
                            let end = rest.find(char::is_whitespace).unwrap_or(rest.len());
                            out.push(self.meter.str(&rest[..end])?)?;
                            rest = rest[end..].trim_start();
                        }
                        if !rest.is_empty() {
                            out.push(self.meter.str(rest)?)?;
                        }
                        Val::List(out)
                    }
                    (None, _) => {
                        let mut parts = Vec::new();
                        let mut rest = s.trim_end();
                        while !rest.is_empty() && parts.len() + 1 < limit {
                            let start = rest
                                .char_indices()
                                .rev()
                                .find(|(_, c)| c.is_whitespace())
                                .map_or(0, |(i, c)| i + c.len_utf8());
                            parts.push(self.meter.str(&rest[start..])?);
                            rest = rest[..start].trim_end();
                        }
                        if !rest.is_empty() {
                            parts.push(self.meter.str(rest)?);
                        }
                        parts.reverse();
                        self.meter.list(parts)?
                    }
                }
            }
            "splitlines" => self.strings(s.lines())?,
            "join" => {
                let items = args.need("iterable")?;
                let items = self.items(&items)?;
                let mut size = 0_usize;
                for (i, item) in items.iter().enumerate() {
                    let Some(part) = item.as_str() else {
                        return Err(Fault::raise(
                            "TypeError",
                            format!(
                                "sequence item {i}: expected str instance, {} found",
                                item.type_name()
                            ),
                        ));
                    };
                    size = size.saturating_add(part.len() + s.len());
                }
                self.meter.fits(size)?;
                self.burn(size / 64)?;
                let parts: Vec<&str> = items.iter().filter_map(Val::as_str).collect();
                made(self, parts.join(s))?
            }
            "replace" => {
                let (old, new) = (args.text("old")?, args.text("new")?);
                let count = args.int("count")?.unwrap_or(-1);
                let (old, new) = (old.as_str().unwrap_or(""), new.as_str().unwrap_or(""));
                let count = usize::try_from(count).unwrap_or(usize::MAX);
                let hits = s.matches(old).count().min(count);
                self.meter
                    .fits(s.len().saturating_add(hits.saturating_mul(new.len())))?;
                self.burn(hits)?;
                made(self, s.replacen(old, new, count))?
            }
            "startswith" | "endswith" => {
                let part = args.need("prefix")?;
                let parts = match &part {
                    Val::Tuple(t) => t.items.clone(),
                    other => vec![other.clone()],
                };
                let mut found = false;
                for part in &parts {
                    let Some(part) = part.as_str() else {
                        return Err(Fault::raise(
                            "TypeError",
                            format!("{name} first arg must be str or a tuple of str"),
                        ));
                    };
                    found |= if name == "startswith" {
                        s.starts_with(part)
                    } else {
                        s.ends_with(part)
                    };
                }
                Val::Bool(found)
            }
            "find" | "rfind" | "index" | "count" => {
                let part = args.text("sub")?;
                let part = part.as_str().unwrap_or("");
                let (from, to) = bounds(s, args.int("start")?, args.int("end")?);
                let window = &s[from..to];
                if name == "count" {
                    return Ok(int(window.matches(part).count()));
                }
                let found = if name == "rfind" {
                    window.rfind(part)
                } else {
                    window.find(part)
                };
                match found {
                    Some(at) => int(chars_to(s, from + at)),
                    None if name == "index" => {
                        return Err(Fault::raise("ValueError", "substring not found"));
                    }
                    None => Val::Int(-1),
                }
            }
            "isdigit" | "isnumeric" | "isdecimal" => {
                Val::Bool(!s.is_empty() && s.chars().all(char::is_numeric))
            }
            "isalpha" => Val::Bool(!s.is_empty() && s.chars().all(char::is_alphabetic)),
            "isalnum" => Val::Bool(!s.is_empty() && s.chars().all(char::is_alphanumeric)),
            "isspace" => Val::Bool(!s.is_empty() && s.chars().all(char::is_whitespace)),
            "isupper" => {
                Val::Bool(s.chars().any(char::is_uppercase) && !s.chars().any(char::is_lowercase))
            }
            "islower" => {
                Val::Bool(s.chars().any(char::is_lowercase) && !s.chars().any(char::is_uppercase))
            }
            "zfill" | "ljust" | "rjust" | "center" => {
                let width = args.int("width")?.unwrap_or(0);
                let width = usize::try_from(width).unwrap_or(0);
                if name == "zfill" {
                    let (sign, digits) = match s.strip_prefix(['-', '+']) {
                        Some(digits) => (&s[..1], digits),
                        None => ("", s),
                    };
                    let digits = pad(digits, width.saturating_sub(sign.len()), 'r', '0')?;
                    return made(self, format!("{sign}{digits}"));
                }
                let fill = args.maybe("fillchar");
                let fill = fill.as_ref().and_then(Val::as_str).unwrap_or(" ");
                let mut fill = fill.chars();
                let (Some(fill), None) = (fill.next(), fill.next()) else {
                    return Err(Fault::raise(
                        "TypeError",
                        "the fill character must be exactly one character long",
                    ));
                };
                let side = match name {
                    "ljust" => 'l',
                    "rjust" => 'r',
                    _ => 'c',
                };
                made(self, pad(s, width, side, fill)?)?
            }
            "partition" | "rpartition" => {
                let sep = args.text("sep")?;
                let sep = sep.as_str().unwrap_or("");
                if sep.is_empty() {
                    return Err(Fault::raise("ValueError", "empty separator"));
                }
                let found = if name == "partition" {
                    s.split_once(sep)
                } else {
                    s.rsplit_once(sep)
                };
                let parts = match found {
                    Some((a, b)) => [a, sep, b],
                    None if name == "partition" => [s, "", ""],
                    None => ["", "", s],
                };
                let parts = parts
                    .into_iter()
                    .map(|p| self.meter.str(p))
                    .collect::<Result<Vec<_>, _>>()?;
                self.meter.tuple(parts)?
            }
            "removeprefix" | "removesuffix" => {
                let part = args.text("prefix")?;
                let part = part.as_str().unwrap_or("");
                let kept = if name == "removeprefix" {
                    s.strip_prefix(part)
                } else {
                    s.strip_suffix(part)
                };
                self.meter.str(kept.unwrap_or(s))?
            }
            _ => return Err(Fault::raise("AttributeError", "no such method")),
        })
    }

    /// `"{} {name} {0:.2f}".format(...)`; fields are plain names only.
    pub(crate) fn str_format(&mut self, template: &str, mut args: Reader) -> Result<Val, Fault> {
        let given = args.rest();
        let mut out = String::new();
        let mut rest = template;
        let mut auto = 0;
        while let Some(at) = rest.find(['{', '}']) {
            out.push_str(&rest[..at]);
            let mark = &rest[at..=at];
            let after = &rest[at + 1..];
            if after.starts_with(mark) {
                out.push_str(mark);
                rest = &after[1..];
                continue;
            }
            let end = after
                .find('}')
                .filter(|_| mark == "{")
                .ok_or_else(|| Fault::raise("ValueError", "single '{' or '}' in format string"))?;
            let (field, spec) = after[..end].split_once(':').unwrap_or((&after[..end], ""));
            let value = if field.is_empty() {
                auto += 1;
                given.get(auto - 1).cloned()
            } else if let Ok(index) = field.parse::<usize>() {
                given.get(index).cloned()
            } else {
                args.peek_named(field)
            };
            let value = value.ok_or_else(|| {
                Fault::raise(
                    "IndexError",
                    "format() has no argument for a field; an f-string is simpler",
                )
            })?;
            out.push_str(&text::format_value(&value, spec)?);
            self.meter.fits(out.len())?;
            self.burn(1)?;
            rest = &after[end + 1..];
        }
        out.push_str(rest);
        self.meter.str(out)
    }
}
