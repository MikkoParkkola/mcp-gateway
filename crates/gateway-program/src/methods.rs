// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! Methods of lists, dicts, sets, dates, patterns and matches.

use std::rc::Rc;

use crate::ast::Name;
use crate::builtins::Reader;
use crate::dates::Date;
use crate::error::Fault;
use crate::interp::{Args, Interp};
use crate::strings;
use crate::text;
use crate::value::{Alloc, DictObj, ListObj, MatchObj, Val};

const LIST: &[&str] = &[
    "append", "extend", "insert", "pop", "remove", "index", "count", "sort", "reverse", "copy",
    "clear",
];
const DICT: &[&str] = &[
    "get",
    "keys",
    "values",
    "items",
    "pop",
    "popitem",
    "setdefault",
    "update",
    "copy",
    "clear",
];
const SET: &[&str] = &[
    "add",
    "discard",
    "remove",
    "pop",
    "update",
    "union",
    "intersection",
    "difference",
    "symmetric_difference",
    "issubset",
    "issuperset",
    "isdisjoint",
    "copy",
    "clear",
];
const DATE: &[&str] = &[
    "isoformat",
    "strftime",
    "weekday",
    "isoweekday",
    "isocalendar",
    "date",
    "timestamp",
    "replace",
    "toordinal",
    "astimezone",
];
const PATTERN: &[&str] = &[
    "search",
    "match",
    "fullmatch",
    "findall",
    "finditer",
    "sub",
    "split",
];
const MATCH: &[&str] = &["group", "groups", "groupdict", "start", "end", "span"];

/// Whether `object` has a method called `name`.
pub(crate) fn exists(object: &Val, name: &str) -> bool {
    let known: &[&str] = match object {
        Val::Str(_) => strings::STR,
        Val::List(_) => LIST,
        Val::Tuple(_) => &["index", "count"],
        Val::Dict(d) if d.counter && matches!(name, "most_common" | "total") => return true,
        Val::Dict(_) => DICT,
        Val::Set(_) => SET,
        Val::Date(_) => DATE,
        Val::Delta(_) => &["total_seconds"],
        Val::Pattern(_) => PATTERN,
        Val::Match(_) => MATCH,
        Val::Float(_) => &["is_integer"],
        _ => &[],
    };
    known.contains(&name)
}

pub(crate) fn int(value: usize) -> Val {
    Val::Int(i64::try_from(value).unwrap_or(i64::MAX))
}

impl Interp<'_> {
    pub(crate) fn call_method(&mut self, on: &Val, name: &Name, args: Args) -> Result<Val, Fault> {
        let mut reader = Reader::new(&**name, args);
        match on {
            Val::Str(s) => {
                self.burn(1 + s.text.len() / 32)?;
                if &**name == "format" {
                    return self.str_format(&s.text, reader);
                }
                let out = self.str_method(on, &s.text, name, &mut reader)?;
                reader.done()?;
                Ok(out)
            }
            Val::List(l) => self.list_method(l, name, reader),
            Val::Tuple(t) => {
                let item = reader.need("value")?;
                reader.done()?;
                self.find_item(&t.items, &item, name)
            }
            Val::Dict(d) => self.dict_method(d, name, reader),
            Val::Set(d) => self.set_method(on, d, name, reader),
            Val::Date(d) => self.date_method(*d, name, reader),
            #[allow(clippy::cast_precision_loss)] // as Python answers it
            Val::Delta(s) => Ok(Val::Float(*s as f64)),
            Val::Float(f) => Ok(Val::Bool(f.is_finite() && f.fract() == 0.0)),
            Val::Pattern(p) => self.pattern_method(p, name, reader),
            Val::Match(m) => self.match_method(m, name, reader),
            _ => Err(Fault::raise("AttributeError", "no such method")),
        }
    }

    fn find_item(&mut self, items: &[Val], item: &Val, name: &str) -> Result<Val, Fault> {
        let mut count = 0;
        for (i, value) in items.iter().enumerate() {
            if self.equal(value, item, 0)? {
                if name == "index" {
                    return Ok(int(i));
                }
                count += 1;
            }
        }
        if name == "index" {
            return Err(Fault::raise("ValueError", "the value is not in the list"));
        }
        Ok(int(count))
    }

    fn list_method(
        &mut self,
        list: &Rc<ListObj>,
        name: &str,
        mut args: Reader,
    ) -> Result<Val, Fault> {
        match name {
            "append" => {
                let item = args.need("item")?;
                args.done()?;
                list.push(item)?;
            }
            "extend" => {
                let more = args.need("items")?;
                args.done()?;
                for item in self.items(&more)? {
                    list.push(item)?;
                }
            }
            "insert" => {
                let at = args.int("index")?.unwrap_or(0);
                let item = args.need("item")?;
                args.done()?;
                let len = i64::try_from(list.len()).unwrap_or(i64::MAX);
                let at = if at < 0 {
                    (at + len).max(0)
                } else {
                    at.min(len)
                };
                let at = usize::try_from(at).unwrap_or(0);
                self.burn((list.len() - at) / 16)?;
                // Pushed first, so the room for it is counted.
                list.push(item)?;
                list.edit(|items| {
                    if let Some(tail) = items.get_mut(at..) {
                        tail.rotate_right(1);
                    }
                });
            }
            "pop" => {
                let at = args.int("index")?.unwrap_or(-1);
                args.done()?;
                if list.len() == 0 {
                    return Err(Fault::raise("IndexError", "pop from empty list"));
                }
                return self.remove_item(&Val::List(Rc::clone(list)), &Val::Int(at));
            }
            "remove" => {
                let item = args.need("value")?;
                args.done()?;
                let mut at = 0;
                loop {
                    let Some(value) = list.get(at) else {
                        return Err(Fault::raise("ValueError", "list.remove(x): x not in list"));
                    };
                    if self.equal(&value, &item, 0)? {
                        break;
                    }
                    at += 1;
                }
                let gone = list.edit(|items| (at < items.len()).then(|| items.remove(at)));
                drop(gone);
            }
            "index" | "count" => {
                let item = args.need("value")?;
                args.done()?;
                let items = list.borrow();
                return self.find_item(&items, &item, name);
            }
            "sort" => {
                let key = args.named("key");
                let reverse = args.named("reverse").is_some_and(|v| v.truthy());
                args.done()?;
                let items = self.items(&Val::List(Rc::clone(list)))?;
                let sorted = self.sort(items, key.as_ref(), reverse)?;
                list.replace(sorted)?;
            }
            "reverse" => {
                args.done()?;
                self.burn(list.len() / 16)?;
                list.edit(|items| items.reverse());
            }
            "copy" => {
                args.done()?;
                let items = self.items(&Val::List(Rc::clone(list)))?;
                return self.meter.list(items);
            }
            _ => {
                args.done()?;
                list.replace(Vec::new())?;
            }
        }
        Ok(Val::None)
    }

    fn dict_method(
        &mut self,
        dict: &Rc<DictObj>,
        name: &str,
        mut args: Reader,
    ) -> Result<Val, Fault> {
        let out = match name {
            "get" => {
                let key = args.need("key")?;
                let default = args.maybe("default").unwrap_or(Val::None);
                dict.get(&key.key()?).unwrap_or(default)
            }
            "setdefault" => {
                let key = args.need("key")?;
                let default = args.maybe("default").unwrap_or(Val::None);
                let place = key.key()?;
                if let Some(value) = dict.get(&place) {
                    value
                } else {
                    dict.insert(place, key, default.clone())?;
                    default
                }
            }
            "pop" => {
                let key = args.need("key")?;
                let default = args.maybe("default");
                args.done()?;
                return match default {
                    Some(default) if dict.get(&key.key()?).is_none() => Ok(default),
                    _ => self.remove_item(&Val::Dict(Rc::clone(dict)), &key),
                };
            }
            "popitem" => match dict.pop_last() {
                Some((key, value)) => self.meter.tuple(vec![key, value])?,
                None => return Err(Fault::raise("KeyError", "popitem(): dictionary is empty")),
            },
            "keys" => {
                let items = self.items(&Val::Dict(Rc::clone(dict)))?;
                self.meter.list(items)?
            }
            "values" => {
                self.burn(dict.len())?;
                self.meter.fits(dict.len() * std::mem::size_of::<Val>())?;
                let items = dict.borrow().values().map(|(_, v)| v.clone()).collect();
                self.meter.list(items)?
            }
            "items" | "most_common" => {
                let limit = args.int("n")?;
                self.burn(dict.len())?;
                let out = self.meter.list_obj(Vec::new())?;
                for (key, value) in dict.borrow().values() {
                    out.push(self.meter.tuple(vec![key.clone(), value.clone()])?)?;
                }
                if name == "most_common" {
                    self.most_common(&out, limit)?;
                }
                Val::List(out)
            }
            "total" => {
                let mut total = Val::Int(0);
                for (_, value) in dict.borrow().values() {
                    total = self.binary(crate::ast::BinOp::Add, &total, value)?;
                }
                total
            }
            "update" => {
                if let Some(more) = args.next_pos() {
                    if dict.counter {
                        self.count_into(dict, &more)?;
                    } else {
                        self.fill(dict, &more)?;
                    }
                }
                for (key, value) in args.take_named() {
                    let key = self.meter.str(&*key)?;
                    dict.insert(key.key()?, key, value)?;
                }
                Val::None
            }
            "copy" => {
                let factory = dict.factory.borrow().clone();
                let out = self.meter.dict_with(factory, dict.counter)?;
                self.fill(&out, &Val::Dict(Rc::clone(dict)))?;
                Val::Dict(out)
            }
            _ => {
                dict.clear();
                Val::None
            }
        };
        args.done()?;
        Ok(out)
    }

    /// Order `(key, count)` pairs by count, first seen first among equals.
    fn most_common(&mut self, pairs: &Rc<ListObj>, limit: Option<i64>) -> Result<(), Fault> {
        let out = self.meter.list_obj(Vec::new())?;
        for (i, pair) in pairs.borrow().iter().enumerate() {
            let count = self.index(pair, &Val::Int(1))?;
            let row = vec![
                self.unary(crate::ast::UnaryOp::Neg, &count)?,
                int(i),
                pair.clone(),
            ];
            out.push(self.meter.tuple(row)?)?;
        }
        let rows = self.items(&Val::List(out))?;
        let mut sorted = Vec::new();
        for row in self.sort(rows, None, false)? {
            sorted.push(self.index(&row, &Val::Int(2))?);
        }
        if let Some(limit) = limit {
            sorted.truncate(usize::try_from(limit).unwrap_or(0));
        }
        pairs.replace(sorted)
    }

    fn set_method(
        &mut self,
        on: &Val,
        set: &Rc<DictObj>,
        name: &str,
        mut args: Reader,
    ) -> Result<Val, Fault> {
        use crate::ast::BinOp;
        match name {
            "add" => {
                let item = args.need("item")?;
                args.done()?;
                set.insert(item.key()?, item, Val::None)?;
            }
            "discard" | "remove" => {
                let item = args.need("item")?;
                args.done()?;
                self.burn(set.len() / 16)?;
                if set.remove(&item.key()?).is_none() && name == "remove" {
                    let shown = text::clip(&text::repr(&item)?, 80);
                    return Err(Fault::raise("KeyError", shown));
                }
            }
            "pop" => {
                args.done()?;
                return match set.pop_last() {
                    Some((item, _)) => Ok(item),
                    None => Err(Fault::raise("KeyError", "pop from an empty set")),
                };
            }
            "clear" => {
                args.done()?;
                set.clear();
            }
            "update" => {
                for more in args.rest() {
                    for item in self.items(&more)? {
                        set.insert(item.key()?, item, Val::None)?;
                    }
                }
                args.done()?;
            }
            "issubset" | "issuperset" | "isdisjoint" => {
                let other = args.need("other")?;
                args.done()?;
                let other = self.as_set(&other)?;
                self.burn(set.len() + other.len())?;
                let (a, b) = (set.borrow(), other.borrow());
                return Ok(Val::Bool(match name {
                    "issubset" => a.keys().all(|k| b.contains_key(k)),
                    "issuperset" => b.keys().all(|k| a.contains_key(k)),
                    _ => !a.keys().any(|k| b.contains_key(k)),
                }));
            }
            _ => {
                let op = match name {
                    "intersection" => BinOp::BitAnd,
                    "difference" => BinOp::Sub,
                    "symmetric_difference" => BinOp::BitXor,
                    // `union`, and `copy` as a union with nothing.
                    _ => BinOp::BitOr,
                };
                let empty = Val::Set(self.meter.dict_obj()?);
                let start = if op == BinOp::BitAnd { on } else { &empty };
                let mut out = match op {
                    BinOp::BitAnd => self.binary(op, on, start)?,
                    _ => self.binary(BinOp::BitOr, on, start)?,
                };
                for more in args.rest() {
                    let more = Val::Set(self.as_set(&more)?);
                    out = self.binary(op, &out, &more)?;
                }
                args.done()?;
                return Ok(out);
            }
        }
        Ok(Val::None)
    }

    fn as_set(&mut self, value: &Val) -> Result<Rc<DictObj>, Fault> {
        if let Val::Set(set) = value {
            return Ok(Rc::clone(set));
        }
        let out = self.meter.dict_obj()?;
        for item in self.items(value)? {
            out.insert(item.key()?, item, Val::None)?;
        }
        Ok(out)
    }

    fn date_method(&mut self, date: Date, name: &str, mut args: Reader) -> Result<Val, Fault> {
        let out = match name {
            "isoformat" => self.meter.str(date.iso())?,
            "strftime" => {
                let pattern = args.text("format")?;
                self.meter
                    .str(date.format(pattern.as_str().unwrap_or(""))?)?
            }
            "weekday" => Val::Int(date.weekday()),
            "isoweekday" => Val::Int(date.weekday() + 1),
            "isocalendar" => {
                let (year, week) = date.iso_week();
                let parts = [year, week, date.weekday() + 1];
                self.meter
                    .tuple(parts.into_iter().map(Val::Int).collect())?
            }
            "date" => Val::Date(Date::from_seconds(date.seconds(), false)?),
            "astimezone" => {
                args.maybe("tz");
                Val::Date(date)
            }
            #[allow(clippy::cast_precision_loss)] // as Python answers it
            "timestamp" => Val::Float(date.seconds() as f64),
            "toordinal" => Val::Int(date.seconds().div_euclid(86_400) + 719_163),
            _ => {
                let (year, month, day) = date.civil();
                let (hour, minute, second) = date.clock();
                let mut parts = vec![("year", year), ("month", month), ("day", day)];
                if date.has_time {
                    parts.extend([("hour", hour), ("minute", minute), ("second", second)]);
                }
                let mut fresh = Vec::with_capacity(parts.len());
                for (part, old) in parts {
                    fresh.push(args.int(part)?.unwrap_or(old));
                }
                args.named("microsecond");
                args.named("tzinfo");
                Val::Date(Date::build(&fresh, date.has_time)?)
            }
        };
        args.done()?;
        Ok(out)
    }

    fn match_method(
        &mut self,
        found: &Rc<MatchObj>,
        name: &str,
        mut args: Reader,
    ) -> Result<Val, Fault> {
        let out = match name {
            "group" => {
                let wanted = args.rest();
                let mut parts = Vec::with_capacity(wanted.len());
                for index in &wanted {
                    parts.push(crate::modules::group(self, found, index)?);
                }
                match parts.len() {
                    0 => crate::modules::group(self, found, &Val::Int(0))?,
                    1 => parts.swap_remove(0),
                    _ => self.meter.tuple(parts)?,
                }
            }
            "groups" => {
                let default = args.maybe("default").unwrap_or(Val::None);
                let mut parts = Vec::new();
                for group in found.groups.iter().skip(1) {
                    parts.push(match group {
                        Some((text, _, _)) => self.meter.str(text.as_str())?,
                        None => default.clone(),
                    });
                }
                self.meter.tuple(parts)?
            }
            "groupdict" => {
                let out = self.meter.dict_obj()?;
                for (name, at) in &found.names {
                    let key = self.meter.str(name.as_str())?;
                    let index = int(*at);
                    let value = crate::modules::group(self, found, &index)?;
                    out.insert(key.key()?, key, value)?;
                }
                Val::Dict(out)
            }
            _ => {
                let at = args.int("group")?.unwrap_or(0);
                let group = usize::try_from(at).ok().and_then(|at| found.groups.get(at));
                let (start, end) = match group {
                    Some(Some((_, start, end))) => (*start, *end),
                    Some(None) => (-1, -1),
                    None => return Err(Fault::raise("IndexError", "no such group")),
                };
                match name {
                    "start" => Val::Int(start),
                    "end" => Val::Int(end),
                    _ => self.meter.tuple(vec![Val::Int(start), Val::Int(end)])?,
                }
            }
        };
        args.done()?;
        Ok(out)
    }
}
