// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! The functions a program starts with, `call` and `call_all` among them.

use std::rc::Rc;

use serde_json::Value;

use crate::ast::Name;
use crate::error::{Fault, Raised};
use crate::interp::{Args, Interp};
use crate::ops::as_float;
use crate::text;
use crate::value::{Alloc, Val, float_as_int};
use crate::{ToolCall, json};

/// The largest arguments one tool call may carry.
const MAX_ARGUMENTS: usize = 1024 * 1024;

const NAMES: &[&str] = &[
    "call",
    "call_all",
    "print",
    "len",
    "range",
    "str",
    "int",
    "float",
    "bool",
    "list",
    "dict",
    "set",
    "tuple",
    "frozenset",
    "sorted",
    "reversed",
    "enumerate",
    "zip",
    "map",
    "filter",
    "sum",
    "min",
    "max",
    "abs",
    "round",
    "any",
    "all",
    "isinstance",
    "type",
    "repr",
    "divmod",
    "pow",
    "ord",
    "chr",
    "format",
    "next",
    "callable",
];

const EXCEPTIONS: &[&str] = &[
    "Exception",
    "BaseException",
    "ValueError",
    "TypeError",
    "KeyError",
    "IndexError",
    "LookupError",
    "RuntimeError",
    "ZeroDivisionError",
    "ArithmeticError",
    "OverflowError",
    "AttributeError",
    "NameError",
    "AssertionError",
    "RecursionError",
    "NotImplementedError",
    "StopIteration",
    "ToolError",
    "JSONDecodeError",
];

pub(crate) fn is_exception(name: &str) -> bool {
    EXCEPTIONS.contains(&name)
}

pub(crate) fn find(name: &str) -> Option<&'static str> {
    NAMES
        .iter()
        .chain(EXCEPTIONS)
        .find(|known| **known == name)
        .copied()
}

/// Reads one call's arguments, by position then by name.
pub(crate) struct Reader {
    what: String,
    pos: std::vec::IntoIter<Val>,
    named: Vec<(Name, Val)>,
}

impl Reader {
    pub(crate) fn new(what: impl Into<String>, args: Args) -> Self {
        Self {
            what: what.into(),
            pos: args.pos.into_iter(),
            named: args.named,
        }
    }

    pub(crate) fn named(&mut self, name: &str) -> Option<Val> {
        let at = self.named.iter().position(|(n, _)| &**n == name)?;
        Some(self.named.swap_remove(at).1)
    }

    pub(crate) fn maybe(&mut self, name: &str) -> Option<Val> {
        self.pos.next().or_else(|| self.named(name))
    }

    pub(crate) fn need(&mut self, name: &str) -> Result<Val, Fault> {
        self.maybe(name).ok_or_else(|| {
            Fault::raise(
                "TypeError",
                format!("{}() missing required argument: '{name}'", self.what),
            )
        })
    }

    pub(crate) fn text(&mut self, name: &str) -> Result<Val, Fault> {
        let value = self.need(name)?;
        if value.as_str().is_none() {
            return Err(Fault::raise(
                "TypeError",
                format!("{}() expected str, not {}", self.what, value.type_name()),
            ));
        }
        Ok(value)
    }

    pub(crate) fn int(&mut self, name: &str) -> Result<Option<i64>, Fault> {
        match self.maybe(name) {
            None | Some(Val::None) => Ok(None),
            Some(Val::Int(i)) => Ok(Some(i)),
            Some(Val::Bool(b)) => Ok(Some(i64::from(b))),
            Some(other) => Err(Fault::raise(
                "TypeError",
                format!("{}() expected int, not {}", self.what, other.type_name()),
            )),
        }
    }

    pub(crate) fn peek_named(&self, name: &str) -> Option<Val> {
        let found = self.named.iter().find(|(n, _)| &**n == name);
        found.map(|(_, value)| value.clone())
    }

    pub(crate) fn next_pos(&mut self) -> Option<Val> {
        self.pos.next()
    }

    pub(crate) fn take_named(&mut self) -> Vec<(Name, Val)> {
        std::mem::take(&mut self.named)
    }

    pub(crate) fn rest(&mut self) -> Vec<Val> {
        self.pos.by_ref().collect()
    }

    pub(crate) fn done(mut self) -> Result<(), Fault> {
        if self.pos.next().is_some() {
            return Err(Fault::raise(
                "TypeError",
                format!("{}() got too many arguments", self.what),
            ));
        }
        match self.named.first() {
            Some((name, _)) => Err(Fault::raise(
                "TypeError",
                format!(
                    "{}() got an unexpected keyword argument '{name}'",
                    self.what
                ),
            )),
            None => Ok(()),
        }
    }
}

impl Interp<'_> {
    #[allow(clippy::too_many_lines)] // one arm per function
    pub(crate) fn native(&mut self, name: &'static str, args: Args) -> Result<Val, Fault> {
        if is_exception(name) {
            let message = match args.pos.first() {
                Some(value) => text::str_of(value)?,
                None => String::new(),
            };
            return self.meter.exception(Raised {
                kind: name.to_owned(),
                message: text::clip(&message, 2000),
                line: None,
            });
        }
        let mut args = Reader::new(name, args);
        let out = match name {
            "call" => return self.call_tool(args),
            "call_all" => return self.call_all(args),
            "print" => return self.print(args),
            "len" => {
                let value = args.need("obj")?;
                let len = match &value {
                    Val::Str(s) => s.chars,
                    Val::List(l) => l.len(),
                    Val::Tuple(t) => t.items.len(),
                    Val::Dict(d) | Val::Set(d) => d.len(),
                    Val::Range(a, b, c) => crate::value::range_len(*a, *b, *c),
                    other => {
                        return Err(Fault::raise(
                            "TypeError",
                            format!("object of type '{}' has no len()", other.type_name()),
                        ));
                    }
                };
                Val::Int(i64::try_from(len).unwrap_or(i64::MAX))
            }
            "range" => {
                let first = args.int("start")?;
                let second = args.int("stop")?;
                let step = args.int("step")?.unwrap_or(1);
                if step == 0 {
                    return Err(Fault::raise("ValueError", "range() arg 3 must not be zero"));
                }
                match (first, second) {
                    (Some(stop), None) => Val::Range(0, stop, step),
                    (Some(start), Some(stop)) => Val::Range(start, stop, step),
                    _ => return Err(Fault::raise("TypeError", "range() needs a number")),
                }
            }
            "str" => match args.maybe("object") {
                Some(value @ Val::Str(_)) => value,
                Some(value) => {
                    let shown = text::str_of(&value)?;
                    self.burn(shown.len() / 64)?;
                    self.meter.str(shown)?
                }
                None => self.meter.str("")?,
            },
            "repr" => {
                let shown = text::repr(&args.need("obj")?)?;
                self.meter.str(shown)?
            }
            "format" => {
                let value = args.need("value")?;
                let spec = args.maybe("spec");
                let spec = spec.as_ref().and_then(Val::as_str).unwrap_or("");
                self.meter.str(text::format_value(&value, spec)?)?
            }
            "int" => {
                let value = args.maybe("x").unwrap_or(Val::Int(0));
                let base = args.int("base")?.unwrap_or(10);
                to_int(&value, base)?
            }
            "float" => to_float(&args.maybe("x").unwrap_or(Val::Int(0)))?,
            "bool" => Val::Bool(args.maybe("x").is_some_and(|v| v.truthy())),
            "list" | "tuple" => {
                let items = match args.maybe("iterable") {
                    Some(value) => self.items(&value)?,
                    None => Vec::new(),
                };
                if name == "list" {
                    self.meter.list(items)?
                } else {
                    self.meter.tuple(items)?
                }
            }
            "set" | "frozenset" => {
                let out = self.meter.dict_obj()?;
                if let Some(value) = args.maybe("iterable") {
                    for item in self.items(&value)? {
                        out.insert(item.key()?, item, Val::None)?;
                    }
                }
                Val::Set(out)
            }
            "dict" => {
                let out = self.meter.dict_obj()?;
                if let Some(value) = args.next_pos() {
                    self.fill(&out, &value)?;
                }
                for (key, value) in args.take_named() {
                    let key = self.meter.str(&*key)?;
                    out.insert(key.key()?, key, value)?;
                }
                Val::Dict(out)
            }
            "sorted" => {
                let value = args.need("iterable")?;
                let items = self.items(&value)?;
                let key = args.named("key");
                let reverse = args.named("reverse").is_some_and(|v| v.truthy());
                let items = self.sort(items, key.as_ref(), reverse)?;
                self.meter.list(items)?
            }
            "reversed" => {
                let value = args.need("sequence")?;
                let mut items = self.items(&value)?;
                items.reverse();
                self.meter.list(items)?
            }
            "enumerate" => {
                let value = args.need("iterable")?;
                let start = args.int("start")?.unwrap_or(0);
                let out = self.meter.list_obj(Vec::new())?;
                for (i, item) in (start..).zip(self.items(&value)?) {
                    out.push(self.meter.tuple(vec![Val::Int(i), item])?)?;
                }
                Val::List(out)
            }
            "zip" => {
                let sources = args.rest();
                args.named("strict");
                self.zip(&sources)?
            }
            "map" | "filter" => {
                let f = args.need("function")?;
                let value = args.need("iterable")?;
                let items = self.items(&value)?;
                let held = items.len() * std::mem::size_of::<Val>();
                self.holding(held, |i| i.map_or_filter(name == "map", &f, items))?
            }
            "sum" => {
                let value = args.need("iterable")?;
                let mut total = args.maybe("start").unwrap_or(Val::Int(0));
                for item in self.items(&value)? {
                    total = self.binary(crate::ast::BinOp::Add, &total, &item)?;
                }
                total
            }
            "min" | "max" => self.extreme(name, &mut args)?,
            "any" | "all" => {
                let value = args.need("iterable")?;
                let want = name == "any";
                let items = self.items(&value)?;
                Val::Bool(items.iter().any(|v| v.truthy() == want) == want)
            }
            "abs" => match args.need("x")? {
                Val::Float(f) => Val::Float(f.abs()),
                Val::Delta(s) => Val::Delta(s.saturating_abs()),
                other => match to_int(&other, 10)? {
                    Val::Int(i) => i.checked_abs().map(Val::Int).ok_or_else(|| {
                        Fault::raise("OverflowError", "integers are limited to 64 bits")
                    })?,
                    other => other,
                },
            },
            "round" => {
                let value = args.need("number")?;
                round(&value, args.int("ndigits")?)?
            }
            "divmod" => {
                let (a, b) = (args.need("a")?, args.need("b")?);
                let q = self.binary(crate::ast::BinOp::FloorDiv, &a, &b)?;
                let r = self.binary(crate::ast::BinOp::Mod, &a, &b)?;
                self.meter.tuple(vec![q, r])?
            }
            "pow" => {
                let (a, b) = (args.need("base")?, args.need("exp")?);
                self.binary(crate::ast::BinOp::Pow, &a, &b)?
            }
            "ord" => {
                let value = args.text("c")?;
                let mut chars = value.as_str().unwrap_or("").chars();
                match (chars.next(), chars.next()) {
                    (Some(c), None) => Val::Int(i64::from(u32::from(c))),
                    _ => return Err(Fault::raise("TypeError", "ord() expected a character")),
                }
            }
            "chr" => {
                let code = args.int("i")?.and_then(|i| u32::try_from(i).ok());
                let c = code
                    .and_then(char::from_u32)
                    .ok_or_else(|| Fault::raise("ValueError", "chr() arg not in range"))?;
                self.meter.str(c.to_string())?
            }
            "next" => {
                let value = args.need("iterator")?;
                let first = match &value {
                    Val::List(l) => l.get(0),
                    _ => None,
                };
                match (first, args.maybe("default")) {
                    (Some(v), _) | (None, Some(v)) => v,
                    (None, None) => return Err(Fault::raise("StopIteration", "")),
                }
            }
            "type" => {
                let value = args.need("object")?;
                let kind = value.type_name();
                Val::Native(match &value {
                    Val::Exc(e) => find(&e.raised.kind).unwrap_or("Exception"),
                    _ => find(kind).unwrap_or(kind),
                })
            }
            "isinstance" => {
                let value = args.need("object")?;
                let kinds = args.need("type")?;
                let kinds = match &kinds {
                    Val::Tuple(t) => t.items.clone(),
                    other => vec![other.clone()],
                };
                Val::Bool(kinds.iter().any(|k| is_a(&value, k)))
            }
            "callable" => Val::Bool(matches!(
                args.need("object")?,
                Val::Func(_) | Val::Native(_) | Val::Method(_)
            )),
            other => return self.module_call(other, args),
        };
        args.done()?;
        Ok(out)
    }

    /// Copy a dict, or `(key, value)` pairs, into `out`.
    pub(crate) fn fill(
        &mut self,
        out: &Rc<crate::value::DictObj>,
        value: &Val,
    ) -> Result<(), Fault> {
        if let Val::Dict(source) = value {
            self.burn(source.len())?;
            if Rc::ptr_eq(source, out) {
                return Ok(());
            }
            for (key, (k, v)) in source.borrow().iter() {
                out.insert(key.clone(), k.clone(), v.clone())?;
            }
            return Ok(());
        }
        for pair in self.items(value)? {
            let pair = self.items(&pair)?;
            let [key, value] = pair.as_slice() else {
                return Err(Fault::raise(
                    "ValueError",
                    "dict() needs (key, value) pairs",
                ));
            };
            out.insert(key.key()?, key.clone(), value.clone())?;
        }
        Ok(())
    }

    fn zip(&mut self, sources: &[Val]) -> Result<Val, Fault> {
        let mut columns = Vec::with_capacity(sources.len());
        for source in sources {
            // A long range beside a short list is cut, not built.
            columns.push(self.items(source)?.into_iter());
        }
        let out = self.meter.list_obj(Vec::new())?;
        while !columns.is_empty() {
            let row: Option<Vec<Val>> = columns.iter_mut().map(Iterator::next).collect();
            let Some(row) = row else { break };
            self.burn(row.len())?;
            out.push(self.meter.tuple(row)?)?;
        }
        Ok(Val::List(out))
    }

    fn map_or_filter(&mut self, map: bool, f: &Val, items: Vec<Val>) -> Result<Val, Fault> {
        let out = self.meter.list_obj(Vec::new())?;
        for item in items {
            if map {
                out.push(self.invoke(f, vec![item])?)?;
            } else {
                let keep = match f {
                    Val::None => item.truthy(),
                    f => self.invoke(f, vec![item.clone()])?.truthy(),
                };
                if keep {
                    out.push(item)?;
                }
            }
        }
        Ok(Val::List(out))
    }

    fn extreme(&mut self, name: &str, args: &mut Reader) -> Result<Val, Fault> {
        let key = args.named("key").filter(|k| !matches!(k, Val::None));
        let default = args.named("default");
        let mut items = args.rest();
        if let [only] = items.as_slice() {
            let only = only.clone();
            items = self.items(&only)?;
        }
        let op = if name == "min" { "<" } else { ">" };
        let want = if name == "min" {
            std::cmp::Ordering::Less
        } else {
            std::cmp::Ordering::Greater
        };
        let held = items.len() * std::mem::size_of::<Val>();
        self.holding(held, |i| {
            let mut best: Option<(Val, Val)> = None;
            for item in items {
                let by = match &key {
                    Some(f) => i.invoke(f, vec![item.clone()])?,
                    None => item.clone(),
                };
                let better = match &best {
                    Some((top, _)) => i.order(&by, top, op)? == Some(want),
                    None => true,
                };
                if better {
                    best = Some((by, item));
                }
            }
            best.map(|(_, item)| item).or(default).ok_or_else(|| {
                Fault::raise("ValueError", format!("{name}() arg is an empty sequence"))
            })
        })
    }

    fn print(&mut self, mut args: Reader) -> Result<Val, Fault> {
        let sep = args.named("sep");
        let end = args.named("end");
        args.named("flush");
        args.named("file");
        let sep = sep.as_ref().and_then(Val::as_str).unwrap_or(" ");
        let mut line = String::new();
        for (i, value) in args.rest().iter().enumerate() {
            if i > 0 {
                line.push_str(sep);
            }
            line.push_str(&text::str_of(value)?);
            self.meter.fits(line.len())?;
        }
        self.burn(1 + line.len() / 64)?;
        line.push_str(end.as_ref().and_then(Val::as_str).unwrap_or("\n"));
        let room = self.limits.output_bytes.saturating_sub(self.printed.len());
        if line.len() > room {
            let mut cut = room;
            while !line.is_char_boundary(cut) {
                cut -= 1;
            }
            line.truncate(cut);
            self.stats.truncated = true;
        }
        self.printed.push_str(&line);
        args.done()?;
        Ok(Val::None)
    }

    // ── tool calls ───────────────────────────────────────────────────────

    fn tool_call(&mut self, tool: &Val, arguments: Option<&Val>) -> Result<ToolCall, Fault> {
        let Some(tool) = tool.as_str() else {
            return Err(Fault::raise(
                "TypeError",
                "call() needs the tool name first, as \"server:tool\"",
            ));
        };
        let arguments = match arguments {
            None | Some(Val::None) => Value::Object(serde_json::Map::new()),
            Some(value @ Val::Dict(_)) => json::from_val(value, MAX_ARGUMENTS)?,
            Some(other) => {
                return Err(Fault::raise(
                    "TypeError",
                    format!("tool arguments must be a dict, not {}", other.type_name()),
                ));
            }
        };
        Ok(ToolCall {
            tool: tool.to_owned(),
            arguments,
        })
    }

    fn call_tool(&mut self, mut args: Reader) -> Result<Val, Fault> {
        let tool = args.next_pos().ok_or_else(|| {
            Fault::raise(
                "TypeError",
                "call() needs the tool name first, as \"server:tool\"",
            )
        })?;
        let given = args.next_pos();
        let arguments = self.meter.dict_obj()?;
        match given {
            Some(value @ Val::Dict(_)) => self.fill(&arguments, &value)?,
            None | Some(Val::None) => {}
            Some(other) => {
                return Err(Fault::raise(
                    "TypeError",
                    format!("tool arguments must be a dict, not {}", other.type_name()),
                ));
            }
        }
        for (name, value) in args.take_named() {
            let key = self.meter.str(&*name)?;
            arguments.insert(key.key()?, key, value)?;
        }
        args.done()?;
        let call = self.tool_call(&tool, Some(&Val::Dict(arguments)))?;
        let mut answers = self.dispatch(vec![call], false)?;
        Ok(answers.pop().unwrap_or(Val::None))
    }

    /// `call_all([("server:tool", {...}), ...])`: all at once, answers in
    /// order.
    fn call_all(&mut self, mut args: Reader) -> Result<Val, Fault> {
        let list = args.need("calls")?;
        let keep_errors = args.named("return_errors").is_some_and(|v| v.truthy());
        args.done()?;
        let mut calls = Vec::new();
        for item in self.items(&list)? {
            let call = if let Val::Dict(d) = &item {
                let tool = d.get_text("tool").unwrap_or(Val::None);
                self.tool_call(&tool, d.get_text("arguments").as_ref())?
            } else {
                let pair = self.items(&item)?;
                let tool = pair.first().cloned().unwrap_or(Val::None);
                self.tool_call(&tool, pair.get(1))?
            };
            calls.push(call);
        }
        let answers = self.dispatch(calls, keep_errors)?;
        self.meter.list(answers)
    }

    fn dispatch(&mut self, calls: Vec<ToolCall>, keep_errors: bool) -> Result<Vec<Val>, Fault> {
        let total = self.stats.calls + calls.len();
        if total > self.limits.calls {
            return Err(Fault::limit(format!(
                "call limit reached: this program may make {} tool calls",
                self.limits.calls
            )));
        }
        self.check()?;
        if calls.is_empty() {
            return Ok(Vec::new());
        }
        self.stats.calls = total;
        let names: Vec<String> = calls.iter().map(|c| c.tool.clone()).collect();
        let left = self.time_left();
        let answers = match self.host.call(calls, left) {
            Ok(answers) => answers,
            Err(stop) => return Err(Fault::End(crate::ErrorKind::Stopped, stop.0)),
        };
        self.check()?;
        let mut out = Vec::with_capacity(answers.len());
        let mut failed = None;
        for (tool, answer) in names.iter().zip(answers) {
            match answer {
                Ok(value) => out.push(json::to_val(&self.meter, &value)?),
                Err(message) => {
                    self.stats.failed_calls += 1;
                    let message = format!("{tool} failed: {}", text::clip(&message, 1500));
                    if keep_errors {
                        let entry = serde_json::json!({ "error": message });
                        out.push(json::to_val(&self.meter, &entry)?);
                    } else {
                        failed.get_or_insert(message);
                    }
                }
            }
        }
        match failed {
            Some(message) => Err(Fault::raise("ToolError", message)),
            None => Ok(out),
        }
    }
}

fn is_a(value: &Val, kind: &Val) -> bool {
    let Val::Native(kind) = kind else {
        return false;
    };
    match value {
        Val::Bool(_) => matches!(*kind, "bool" | "int"),
        Val::Date(d) => *kind == "date" || (d.has_time && *kind == "datetime"),
        Val::Exc(e) => crate::error::caught_by(&e.raised.kind, kind),
        other => other.type_name() == *kind,
    }
}

fn to_int(value: &Val, base: i64) -> Result<Val, Fault> {
    let bad = |shown: String| {
        Fault::raise(
            "ValueError",
            format!("invalid literal for int() with base {base}: {shown}"),
        )
    };
    match value {
        Val::Int(i) => Ok(Val::Int(*i)),
        Val::Bool(b) => Ok(Val::Int(i64::from(*b))),
        Val::Float(f) => float_as_int(f.trunc()).map(Val::Int).ok_or_else(|| {
            Fault::raise(
                "ValueError",
                format!("cannot convert float {} to int", text::float(*f)),
            )
        }),
        Val::Str(s) => {
            let radix = u32::try_from(base)
                .ok()
                .filter(|b| (2..=36).contains(b))
                .ok_or_else(|| Fault::raise("ValueError", "int() base must be 2 to 36"))?;
            let digits = s.text.trim().replace('_', "");
            i64::from_str_radix(&digits, radix)
                .map(Val::Int)
                .map_err(|_| {
                    let mut shown = String::new();
                    text::quote(&text::clip(&s.text, 60), &mut shown);
                    bad(shown)
                })
        }
        other => Err(Fault::raise(
            "TypeError",
            format!(
                "int() argument must be a string or a number, not '{}'",
                other.type_name()
            ),
        )),
    }
}

fn to_float(value: &Val) -> Result<Val, Fault> {
    if let Some(f) = as_float(value) {
        return Ok(Val::Float(f));
    }
    let Some(s) = value.as_str() else {
        return Err(Fault::raise(
            "TypeError",
            format!(
                "float() argument must be a string or a number, not '{}'",
                value.type_name()
            ),
        ));
    };
    s.trim()
        .replace('_', "")
        .parse()
        .map(Val::Float)
        .map_err(|_| {
            let mut shown = String::new();
            text::quote(&text::clip(s, 60), &mut shown);
            Fault::raise(
                "ValueError",
                format!("could not convert string to float: {shown}"),
            )
        })
}

/// Rounds halves to even, as Python does.
fn round(value: &Val, digits: Option<i64>) -> Result<Val, Fault> {
    match (value, digits) {
        (Val::Int(_) | Val::Bool(_), None | Some(0..)) => to_int(value, 10),
        (Val::Int(i), Some(d)) => {
            let unit = u32::try_from(-d).ok().and_then(|d| 10_i64.checked_pow(d));
            let Some(unit) = unit else {
                return Ok(Val::Int(0));
            };
            let (low, rest) = (i.div_euclid(unit), i.rem_euclid(unit));
            let up = rest * 2 > unit || (rest * 2 == unit && low % 2 != 0);
            Ok(Val::Int((low + i64::from(up)) * unit))
        }
        (Val::Float(f), None) => float_as_int(f.round_ties_even())
            .map(Val::Int)
            .ok_or_else(|| Fault::raise("OverflowError", "cannot convert float to integer")),
        (Val::Float(f), Some(d)) => {
            if !f.is_finite() || d > 300 {
                return Ok(Val::Float(*f));
            }
            if let Ok(places) = usize::try_from(d) {
                let shown = format!("{f:.places$}");
                return Ok(Val::Float(shown.parse().unwrap_or(*f)));
            }
            let unit = 10_f64.powi(i32::try_from(-d).unwrap_or(400));
            Ok(Val::Float((f / unit).round_ties_even() * unit))
        }
        (other, _) => Err(Fault::raise(
            "TypeError",
            format!("type {} doesn't define __round__", other.type_name()),
        )),
    }
}
