// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! The parts of `json`, `re`, `math`, `datetime`, `collections` and
//! `statistics` a program may import. Nothing here reaches the host.

use std::rc::Rc;

use crate::builtins::Reader;
use crate::dates::Date;
use crate::error::Fault;
use crate::interp::Interp;
use crate::ops::as_float;
use crate::text;
use crate::value::{Alloc, MatchObj, PATTERN_BYTES, PatternObj, Val, float_as_int};

/// The longest text one pattern search reads.
const MAX_SEARCH: usize = 1024 * 1024;

const MODULES: &[(&str, &[(&str, &str)])] = &[
    (
        "json",
        &[
            ("loads", "json.loads"),
            ("dumps", "json.dumps"),
            ("JSONDecodeError", "JSONDecodeError"),
        ],
    ),
    (
        "re",
        &[
            ("search", "re.search"),
            ("match", "re.match"),
            ("fullmatch", "re.fullmatch"),
            ("findall", "re.findall"),
            ("finditer", "re.finditer"),
            ("sub", "re.sub"),
            ("split", "re.split"),
            ("compile", "re.compile"),
            ("escape", "re.escape"),
        ],
    ),
    (
        "math",
        &[
            ("floor", "math.floor"),
            ("ceil", "math.ceil"),
            ("sqrt", "math.sqrt"),
            ("log", "math.log"),
            ("log10", "math.log10"),
            ("exp", "math.exp"),
            ("fabs", "math.fabs"),
            ("isnan", "math.isnan"),
            ("isclose", "math.isclose"),
            ("sin", "math.sin"),
            ("cos", "math.cos"),
            ("asin", "math.asin"),
            ("atan2", "math.atan2"),
            ("radians", "math.radians"),
        ],
    ),
    (
        "datetime",
        &[
            ("date", "date"),
            ("datetime", "datetime"),
            ("timedelta", "timedelta"),
        ],
    ),
    (
        "collections",
        &[
            ("defaultdict", "defaultdict"),
            ("Counter", "Counter"),
            ("OrderedDict", "dict"),
        ],
    ),
    (
        "statistics",
        &[("mean", "statistics.mean"), ("median", "statistics.median")],
    ),
    ("typing", &[]),
];

pub(crate) fn import(module: &str, member_name: Option<&str>) -> Result<Val, Fault> {
    let Some((name, _)) = MODULES.iter().find(|(name, _)| *name == module) else {
        return Err(Fault::raise(
            "ModuleNotFoundError",
            format!(
                "No module named '{}'; programs may import json, re, math, datetime, collections and statistics. Use call() to reach tools.",
                text::clip(module, 60)
            ),
        ));
    };
    match member_name {
        None => Ok(Val::Module(name)),
        // Annotations are dropped, so any typing name will do.
        Some(_) if *name == "typing" => Ok(Val::None),
        Some(member_name) => member(name, member_name),
    }
}

pub(crate) fn member(module: &str, name: &str) -> Result<Val, Fault> {
    match (module, name) {
        ("math", "pi") => return Ok(Val::Float(std::f64::consts::PI)),
        ("math", "e") => return Ok(Val::Float(std::f64::consts::E)),
        ("math", "inf") => return Ok(Val::Float(f64::INFINITY)),
        ("math", "nan") => return Ok(Val::Float(f64::NAN)),
        ("re", "I" | "IGNORECASE") => return Ok(Val::Int(1)),
        ("re", "M" | "MULTILINE") => return Ok(Val::Int(2)),
        ("re", "S" | "DOTALL") => return Ok(Val::Int(4)),
        ("datetime", "timezone") => return Ok(Val::Module("timezone")),
        ("timezone", "utc") | ("datetime", "UTC") => return Ok(Val::None),
        _ => {}
    }
    MODULES
        .iter()
        .find(|(m, _)| *m == module)
        .and_then(|(_, members)| members.iter().find(|(n, _)| *n == name))
        .map(|(_, native)| Val::Native(native))
        .ok_or_else(|| {
            Fault::raise(
                "AttributeError",
                format!(
                    "module '{module}' has no attribute '{}' here",
                    text::clip(name, 60)
                ),
            )
        })
}

fn to_int(f: f64) -> Result<Val, Fault> {
    float_as_int(f)
        .map(Val::Int)
        .ok_or_else(|| Fault::raise("OverflowError", "cannot convert float to integer"))
}

impl Interp<'_> {
    #[allow(clippy::too_many_lines)] // one arm per function
    pub(crate) fn module_call(
        &mut self,
        name: &'static str,
        mut args: Reader,
    ) -> Result<Val, Fault> {
        if let Some(function) = name.strip_prefix("math.") {
            let out = math(function, &mut args)?;
            args.done()?;
            return Ok(out);
        }
        if let Some(function) = name.strip_prefix("re.") {
            return self.re_function(function, args);
        }
        let out = match name {
            "json.loads" => {
                let value = args.text("s")?;
                let source = value.as_str().unwrap_or("");
                self.burn(source.len() / 16)?;
                let parsed = serde_json::from_str(source)
                    .map_err(|e| Fault::raise("JSONDecodeError", e.to_string()))?;
                crate::json::to_val(&self.meter, &parsed)?
            }
            "json.dumps" => {
                let value = args.need("obj")?;
                let indent = args.named("indent").is_some_and(|v| v.truthy());
                for ignored in ["ensure_ascii", "sort_keys", "default", "separators"] {
                    args.named(ignored);
                }
                let value = crate::json::from_val(&value, 4 * 1024 * 1024)?;
                let shown = if indent {
                    serde_json::to_string_pretty(&value)
                } else {
                    serde_json::to_string(&value)
                };
                self.meter.str(shown.unwrap_or_default())?
            }
            "date" | "datetime" => {
                let mut parts = Vec::new();
                for part in ["year", "month", "day", "hour", "minute", "second"] {
                    if let Some(v) = args.int(part)? {
                        parts.push(v);
                    }
                }
                args.named("tzinfo");
                Val::Date(Date::build(&parts, name == "datetime")?)
            }
            "date.fromisoformat" | "datetime.fromisoformat" => {
                let value = args.text("s")?;
                let has_time = name.starts_with("datetime");
                Val::Date(Date::parse_iso(value.as_str().unwrap_or(""), has_time)?)
            }
            "datetime.strptime" => {
                let (value, pattern) = (args.text("s")?, args.text("format")?);
                Val::Date(Date::parse(
                    value.as_str().unwrap_or(""),
                    pattern.as_str().unwrap_or(""),
                )?)
            }
            "datetime.fromtimestamp" => {
                let at = args.need("timestamp")?;
                args.maybe("tz");
                let at = as_float(&at).map(f64::floor).and_then(float_as_int);
                let at = at.ok_or_else(|| Fault::raise("TypeError", "expected a number"))?;
                Val::Date(Date::from_seconds(at, true)?)
            }
            "date.today" | "datetime.now" => {
                args.maybe("tz");
                Val::Date(Date::from_seconds(self.limits.now, name == "datetime.now")?)
            }
            "timedelta" => {
                let mut seconds = 0.0;
                for (unit, size) in [
                    ("days", 86_400.0),
                    ("seconds", 1.0),
                    ("minutes", 60.0),
                    ("hours", 3600.0),
                    ("weeks", 604_800.0),
                ] {
                    let given = if unit == "days" {
                        args.maybe(unit)
                    } else {
                        args.named(unit)
                    };
                    if let Some(v) = given {
                        let v = as_float(&v)
                            .ok_or_else(|| Fault::raise("TypeError", "expected a number"))?;
                        seconds += v * size;
                    }
                }
                match to_int(seconds.round())? {
                    Val::Int(s) => Val::Delta(s),
                    other => other,
                }
            }
            "dict.fromkeys" => {
                let keys = args.need("iterable")?;
                let value = args.maybe("value").unwrap_or(Val::None);
                let out = self.meter.dict_obj()?;
                for key in self.items(&keys)? {
                    out.insert(key.key()?, key, value.clone())?;
                }
                Val::Dict(out)
            }
            "defaultdict" => {
                let factory = args.maybe("default_factory");
                let out = self
                    .meter
                    .dict_with(factory.filter(|f| !matches!(f, Val::None)), false)?;
                if let Some(value) = args.maybe("mapping") {
                    self.fill(&out, &value)?;
                }
                Val::Dict(out)
            }
            "Counter" => {
                let out = self.meter.dict_with(None, true)?;
                if let Some(value) = args.maybe("iterable") {
                    self.count_into(&out, &value)?;
                }
                Val::Dict(out)
            }
            "statistics.mean" | "statistics.median" => {
                let value = args.need("data")?;
                let items = self.items(&value)?;
                self.statistic(name, items)?
            }
            other => {
                return Err(Fault::raise(
                    "TypeError",
                    format!("'{other}' is not callable"),
                ));
            }
        };
        args.done()?;
        Ok(out)
    }

    pub(crate) fn count_into(
        &mut self,
        out: &Rc<crate::value::DictObj>,
        value: &Val,
    ) -> Result<(), Fault> {
        let counts = matches!(value, Val::Dict(_));
        for item in self.items(value)? {
            let more = if counts {
                self.index(value, &item)?
            } else {
                Val::Int(1)
            };
            let key = item.key()?;
            let old = out.get(&key).unwrap_or(Val::Int(0));
            let new = self.binary(crate::ast::BinOp::Add, &old, &more)?;
            out.insert(key, item, new)?;
        }
        Ok(())
    }

    #[allow(clippy::cast_precision_loss)] // a count of items
    fn statistic(&mut self, name: &str, items: Vec<Val>) -> Result<Val, Fault> {
        if items.is_empty() {
            return Err(Fault::raise("ValueError", "no data points"));
        }
        let len = items.len();
        if name == "statistics.mean" {
            let mut total = Val::Int(0);
            for item in &items {
                total = self.binary(crate::ast::BinOp::Add, &total, item)?;
            }
            let mean = as_float(&total).unwrap_or(f64::NAN) / len as f64;
            // Python answers a whole mean of whole numbers as an int.
            return Ok(match (&total, float_as_int(mean)) {
                (Val::Int(_), Some(i)) => Val::Int(i),
                _ => Val::Float(mean),
            });
        }
        let sorted = self.sort(items, None, false)?;
        if len % 2 == 1 {
            return Ok(sorted[len / 2].clone());
        }
        let sum = self.binary(
            crate::ast::BinOp::Add,
            &sorted[len / 2 - 1],
            &sorted[len / 2],
        )?;
        self.binary(crate::ast::BinOp::Div, &sum, &Val::Int(2))
    }

    // ── patterns ─────────────────────────────────────────────────────────

    fn compile(&mut self, pattern: &Val, flags: i64) -> Result<Rc<PatternObj>, Fault> {
        if let Val::Pattern(p) = pattern {
            return Ok(Rc::clone(p));
        }
        let Some(source) = pattern.as_str() else {
            return Err(Fault::raise("TypeError", "the pattern must be a string"));
        };
        self.burn(500 + source.len() * 10)?;
        // Python spells a named group and the end of the text differently.
        let source = source.replace("\\Z", "\\z");
        let regex = regex::RegexBuilder::new(&source)
            .case_insensitive(flags & 1 != 0)
            .multi_line(flags & 2 != 0)
            .dot_matches_new_line(flags & 4 != 0)
            .size_limit(PATTERN_BYTES / 2)
            .dfa_size_limit(PATTERN_BYTES / 2)
            .nest_limit(50)
            .build()
            .map_err(|_| {
                Fault::raise(
                    "error",
                    "this pattern is not supported (no look-around or back-references) or is too large",
                )
            })?;
        self.meter.pattern(regex)
    }

    fn re_function(&mut self, function: &str, mut args: Reader) -> Result<Val, Fault> {
        let pattern = args.need("pattern")?;
        if function == "escape" {
            args.done()?;
            let source = pattern.as_str().unwrap_or("");
            return self.meter.str(regex::escape(source));
        }
        let flags = match args.named("flags") {
            Some(Val::Int(i)) => i,
            _ => 0,
        };
        if function == "compile" {
            let flags = args.int("flags")?.unwrap_or(flags);
            args.done()?;
            return self.compile(&pattern, flags).map(Val::Pattern);
        }
        // `flags` may also come last by position, after the text.
        let mut rest = args.rest();
        let expected = if function == "sub" { 2 } else { 1 };
        let mut flags = flags;
        if rest.len() > expected
            && !matches!(function, "sub" | "split")
            && let Some(Val::Int(i)) = rest.get(expected)
        {
            flags = *i;
            rest.truncate(expected);
        }
        let pattern = self.compile(&pattern, flags)?;
        let named = ["repl", "string", "count", "maxsplit"]
            .into_iter()
            .filter_map(|n| args.named(n).map(|v| (Rc::from(n), v)))
            .collect();
        args.done()?;
        self.pattern_method(
            &pattern,
            function,
            Reader::new(
                format!("re.{function}"),
                crate::interp::Args { pos: rest, named },
            ),
        )
    }

    pub(crate) fn pattern_method(
        &mut self,
        pattern: &Rc<PatternObj>,
        function: &str,
        mut args: Reader,
    ) -> Result<Val, Fault> {
        let replacement = if function == "sub" {
            Some(args.need("repl")?)
        } else {
            None
        };
        let subject = args.text("string")?;
        let source = subject.as_str().unwrap_or("");
        if source.len() > MAX_SEARCH {
            return Err(Fault::raise(
                "ValueError",
                "the text is too long for a pattern search",
            ));
        }
        self.burn(1 + source.len() / 8)?;
        let regex = &pattern.regex;
        let out = match function {
            "search" | "match" | "fullmatch" => {
                let found = regex.captures(source).filter(|c| {
                    let whole = c.get(0).map_or(0..0, |m| m.range());
                    match function {
                        "match" => whole.start == 0,
                        "fullmatch" => whole == (0..source.len()),
                        _ => true,
                    }
                });
                match found {
                    Some(found) => self.captured(regex, source, &found)?,
                    None => Val::None,
                }
            }
            "findall" | "finditer" => {
                let out = self.meter.list_obj(Vec::new())?;
                for found in regex.captures_iter(source) {
                    self.burn(1 + found.len())?;
                    let part = |i: usize| found.get(i).map_or("", |m| m.as_str()).to_owned();
                    out.push(match (function, found.len()) {
                        ("finditer", _) => self.captured(regex, source, &found)?,
                        (_, 1) => self.meter.str(part(0))?,
                        (_, 2) => self.meter.str(part(1))?,
                        (_, n) => {
                            let parts = (1..n)
                                .map(|i| self.meter.str(part(i)))
                                .collect::<Result<Vec<_>, _>>()?;
                            self.meter.tuple(parts)?
                        }
                    })?;
                }
                Val::List(out)
            }
            "split" => {
                let limit = args.int("maxsplit")?.unwrap_or(0);
                let limit = usize::try_from(limit).unwrap_or(0);
                let out = self.meter.list_obj(Vec::new())?;
                let mut from = 0;
                for (n, found) in regex.captures_iter(source).enumerate() {
                    if limit > 0 && n >= limit {
                        break;
                    }
                    let whole = found.get(0).map_or(from..from, |m| m.range());
                    out.push(self.meter.str(&source[from..whole.start])?)?;
                    for group in found.iter().skip(1) {
                        out.push(match group {
                            Some(m) => self.meter.str(m.as_str())?,
                            None => Val::None,
                        })?;
                    }
                    from = whole.end;
                }
                out.push(self.meter.str(&source[from..])?)?;
                Val::List(out)
            }
            "sub" => {
                let count = args.int("count")?.unwrap_or(0);
                let count = usize::try_from(count).unwrap_or(0);
                self.substitute(regex, &replacement.unwrap_or(Val::None), source, count)?
            }
            _ => return Err(Fault::raise("AttributeError", "unknown pattern function")),
        };
        args.done()?;
        Ok(out)
    }

    fn substitute(
        &mut self,
        regex: &regex::Regex,
        with: &Val,
        source: &str,
        count: usize,
    ) -> Result<Val, Fault> {
        let mut out = String::new();
        let mut from = 0;
        for (n, found) in regex.captures_iter(source).enumerate() {
            if count > 0 && n >= count {
                break;
            }
            let whole = found.get(0).map_or(from..from, |m| m.range());
            out.push_str(&source[from..whole.start]);
            if let Some(template) = with.as_str() {
                expand(template, &found, &mut out);
            } else {
                let found = self.captured(regex, source, &found)?;
                let value = self.invoke(with, vec![found])?;
                out.push_str(value.as_str().unwrap_or(""));
            }
            self.meter.fits(out.len())?;
            self.burn(1)?;
            from = whole.end;
        }
        out.push_str(&source[from..]);
        self.meter.str(out)
    }

    fn captured(
        &mut self,
        regex: &regex::Regex,
        source: &str,
        found: &regex::Captures<'_>,
    ) -> Result<Val, Fault> {
        let place = |at: usize| i64::try_from(source[..at].chars().count()).unwrap_or(i64::MAX);
        let groups = found
            .iter()
            .map(|g| g.map(|m| (m.as_str().to_owned(), place(m.start()), place(m.end()))))
            .collect();
        self.burn(source.len() / 32)?;
        let names = regex
            .capture_names()
            .enumerate()
            .filter_map(|(i, n)| n.map(|n| (n.to_owned(), i)))
            .collect();
        self.meter.matched(groups, names)
    }
}

/// Python's `\1` and `\g<name>` in a replacement.
fn expand(template: &str, found: &regex::Captures<'_>, out: &mut String) {
    let mut rest = template;
    while let Some(at) = rest.find('\\') {
        out.push_str(&rest[..at]);
        let after = &rest[at + 1..];
        let next = after.chars().next();
        rest = match next {
            Some(d) if d.is_ascii_digit() => {
                let index = d.to_digit(10).unwrap_or(0) as usize;
                out.push_str(found.get(index).map_or("", |m| m.as_str()));
                &after[1..]
            }
            Some('g') if after[1..].starts_with('<') && after.contains('>') => {
                let end = after.find('>').unwrap_or(2);
                let name = &after[2..end];
                let group = match name.parse() {
                    Ok(index) => found.get(index),
                    Err(_) => found.name(name),
                };
                out.push_str(group.map_or("", |m| m.as_str()));
                &after[end + 1..]
            }
            Some('n') => {
                out.push('\n');
                &after[1..]
            }
            Some(c) => {
                out.push(c);
                &after[c.len_utf8()..]
            }
            None => "",
        };
    }
    out.push_str(rest);
}

/// `match.group(...)`: by number or name; `None` for a group that is unset.
pub(crate) fn group(interp: &mut Interp<'_>, m: &MatchObj, index: &Val) -> Result<Val, Fault> {
    let at = match index {
        Val::Int(i) => usize::try_from(*i).ok(),
        Val::Str(s) => m
            .names
            .iter()
            .find(|(n, _)| **n == *s.text)
            .map(|(_, i)| *i),
        _ => None,
    };
    match at.and_then(|at| m.groups.get(at)) {
        Some(Some((text, _, _))) => interp.meter.str(text.as_str()),
        Some(None) => Ok(Val::None),
        None => Err(Fault::raise("IndexError", "no such group")),
    }
}

fn math(function: &str, args: &mut Reader) -> Result<Val, Fault> {
    let mut number = |name: &str| -> Result<f64, Fault> {
        let value = args.need(name)?;
        as_float(&value).ok_or_else(|| {
            Fault::raise(
                "TypeError",
                format!("must be a real number, not {}", value.type_name()),
            )
        })
    };
    let x = number("x")?;
    let domain = || Fault::raise("ValueError", "math domain error");
    let out = match function {
        "floor" => return to_int(x.floor()),
        "ceil" => return to_int(x.ceil()),
        "isnan" => return Ok(Val::Bool(x.is_nan())),
        "isclose" => {
            let y = number("b")?;
            let near = 1e-9 * x.abs().max(y.abs());
            return Ok(Val::Bool((x - y).abs() <= near));
        }
        "sqrt" if x < 0.0 => return Err(domain()),
        "sqrt" => x.sqrt(),
        "log" | "log10" if x <= 0.0 => return Err(domain()),
        "log" => match args.maybe("base").as_ref().and_then(as_float) {
            Some(base) => x.ln() / base.ln(),
            None => x.ln(),
        },
        "log10" => x.log10(),
        "exp" => x.exp(),
        "fabs" => x.abs(),
        "sin" => x.sin(),
        "cos" => x.cos(),
        "asin" => x.asin(),
        "atan2" => x.atan2(number("x")?),
        "radians" => x.to_radians(),
        _ => return Err(Fault::raise("AttributeError", "unknown math function")),
    };
    Ok(Val::Float(out))
}
