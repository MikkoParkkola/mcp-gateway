// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! Expressions, indexing and comprehensions.

use std::rc::Rc;

use crate::ast::{Arg, Clause, CompKind, Expr, ExprKind, Piece};
use crate::error::Fault;
use crate::interp::{Args, Interp};
use crate::text;
use crate::value::{Alloc, DictObj, ListObj, Val, range_len};

/// Where a comprehension puts its values.
enum Sink<'e> {
    List(Rc<ListObj>, &'e Expr),
    Set(Rc<DictObj>, &'e Expr),
    Dict(Rc<DictObj>, &'e Expr, &'e Expr),
}

impl Interp<'_> {
    pub(crate) fn eval(&mut self, expr: &Expr) -> Result<Val, Fault> {
        match &expr.kind {
            // Leaves need no level of their own.
            ExprKind::Name(name) => self.lookup(name).map_err(|f| f.at(expr.line)),
            ExprKind::Int(i) => Ok(Val::Int(*i)),
            ExprKind::Bool(b) => Ok(Val::Bool(*b)),
            ExprKind::None => Ok(Val::None),
            _ => self
                .deeper(|i| i.eval_inner(expr))
                .map_err(|f| f.at(expr.line)),
        }
    }

    #[allow(clippy::too_many_lines)] // one arm per expression kind
    fn eval_inner(&mut self, expr: &Expr) -> Result<Val, Fault> {
        self.burn(1)?;
        match &expr.kind {
            ExprKind::None => Ok(Val::None),
            ExprKind::Bool(b) => Ok(Val::Bool(*b)),
            ExprKind::Int(i) => Ok(Val::Int(*i)),
            ExprKind::Float(f) => Ok(Val::Float(*f)),
            ExprKind::Str(s) => self.meter.str(&**s),
            ExprKind::Name(name) => self.lookup(name),
            ExprKind::FString(pieces) => {
                let text = self.fstring(pieces)?;
                self.meter.str(text)
            }
            ExprKind::List(items) => {
                let items = self.eval_items(items)?;
                self.meter.list(items)
            }
            ExprKind::Tuple(items) => {
                let items = self.eval_items(items)?;
                self.meter.tuple(items)
            }
            ExprKind::Set(items) => {
                let out = self.meter.dict_obj()?;
                for item in self.eval_items(items)? {
                    out.insert(item.key()?, item, Val::None)?;
                }
                Ok(Val::Set(out))
            }
            ExprKind::Dict(entries) => {
                let out = self.meter.dict_obj()?;
                for (key, value) in entries {
                    let Some(key) = key else {
                        let Val::Dict(more) = self.eval(value)? else {
                            return Err(Fault::raise("TypeError", "** needs a dict"));
                        };
                        self.burn(more.len())?;
                        for (key, (k, v)) in more.borrow().iter() {
                            out.insert(key.clone(), k.clone(), v.clone())?;
                        }
                        continue;
                    };
                    let key = self.eval(key)?;
                    let value = self.eval(value)?;
                    out.insert(key.key()?, key, value)?;
                }
                Ok(Val::Dict(out))
            }
            ExprKind::Unary(op, value) => {
                let value = self.eval(value)?;
                self.unary(*op, &value)
            }
            ExprKind::Binary(op, left, right) => {
                let left = self.eval(left)?;
                let right = self.eval(right)?;
                self.binary(*op, &left, &right)
            }
            ExprKind::Compare(first, rest) => {
                let mut left = self.eval(first)?;
                for (op, right) in rest {
                    let right = self.eval(right)?;
                    if !self.compare(*op, &left, &right)? {
                        return Ok(Val::Bool(false));
                    }
                    left = right;
                }
                Ok(Val::Bool(true))
            }
            ExprKind::And(items) => {
                let mut value = Val::None;
                for item in items {
                    value = self.eval(item)?;
                    if !value.truthy() {
                        break;
                    }
                }
                Ok(value)
            }
            ExprKind::Or(items) => {
                let mut value = Val::None;
                for item in items {
                    value = self.eval(item)?;
                    if value.truthy() {
                        break;
                    }
                }
                Ok(value)
            }
            ExprKind::IfElse(cond, yes, no) => {
                if self.eval(cond)?.truthy() {
                    self.eval(yes)
                } else {
                    self.eval(no)
                }
            }
            ExprKind::Lambda(def) => self.function(def),
            ExprKind::Call(callee, args) => self.eval_call(callee, args),
            ExprKind::Attr(object, name) => {
                let object = self.eval(object)?;
                self.attribute(object, name)
            }
            ExprKind::Index(object, index) => {
                let object = self.eval(object)?;
                let index = self.eval(index)?;
                self.index(&object, &index)
            }
            ExprKind::Slice(object, parts) => {
                let object = self.eval(object)?;
                let mut bounds = [None; 3];
                for (bound, part) in bounds.iter_mut().zip(parts) {
                    if let Some(part) = part {
                        *bound = match self.eval(part)? {
                            Val::Int(i) => Some(i),
                            Val::None => None,
                            _ => {
                                return Err(Fault::raise(
                                    "TypeError",
                                    "slice indices must be integers or None",
                                ));
                            }
                        };
                    }
                }
                self.slice(&object, bounds)
            }
            ExprKind::Comp(kind, value, clauses) => {
                let (sink, out) = if *kind == CompKind::List {
                    let list = self.meter.list_obj(Vec::new())?;
                    (Sink::List(Rc::clone(&list), value), Val::List(list))
                } else {
                    let set = self.meter.dict_obj()?;
                    (Sink::Set(Rc::clone(&set), value), Val::Set(set))
                };
                self.comprehend(clauses, &sink)?;
                Ok(out)
            }
            ExprKind::DictComp(key, value, clauses) => {
                let dict = self.meter.dict_obj()?;
                self.comprehend(clauses, &Sink::Dict(Rc::clone(&dict), key, value))?;
                Ok(Val::Dict(dict))
            }
            ExprKind::Walrus(name, value) => {
                let value = self.eval(value)?;
                self.set_name(name, value.clone())?;
                Ok(value)
            }
        }
    }

    fn eval_items(&mut self, args: &[Arg]) -> Result<Vec<Val>, Fault> {
        let mut out = Vec::with_capacity(args.len());
        for arg in args {
            match arg {
                Arg::Pos(e) => out.push(self.eval(e)?),
                Arg::Star(e) => {
                    let value = self.eval(e)?;
                    let more = self.items(&value)?;
                    self.meter
                        .fits((out.len() + more.len()) * std::mem::size_of::<Val>())?;
                    out.extend(more);
                }
                Arg::Named(..) | Arg::DoubleStar(_) => {}
            }
        }
        Ok(out)
    }

    fn eval_call(&mut self, callee: &Expr, args: &[Arg]) -> Result<Val, Fault> {
        // A comprehension is built whole, so `next` over one is its first
        // item; over anything else it would silently repeat.
        if let ExprKind::Name(name) = &callee.kind
            && &**name == "next"
            && let Ok(Val::Native("next")) = self.lookup(name)
            && !matches!(args.first(), Some(Arg::Pos(e)) if matches!(e.kind, ExprKind::Comp(..)))
        {
            return Err(Fault::raise(
                "TypeError",
                "next() works only as next((x for x in items if ...), default)",
            ));
        }
        let callee = self.eval(callee)?;
        let mut out = Args {
            pos: self.eval_items(args)?,
            named: Vec::new(),
        };
        for arg in args {
            match arg {
                Arg::Named(name, e) => out.named.push((Rc::clone(name), self.eval(e)?)),
                Arg::DoubleStar(e) => {
                    let Val::Dict(more) = self.eval(e)? else {
                        return Err(Fault::raise("TypeError", "** needs a dict"));
                    };
                    self.burn(more.len())?;
                    if more.len() > 10_000 {
                        return Err(Fault::raise("TypeError", "too many keyword arguments"));
                    }
                    for (key, value) in more.borrow().values() {
                        let Some(name) = key.as_str() else {
                            return Err(Fault::raise("TypeError", "keywords must be strings"));
                        };
                        out.named.push((Rc::from(name), value.clone()));
                    }
                }
                Arg::Pos(_) | Arg::Star(_) => {}
            }
        }
        self.apply(&callee, out)
    }

    fn fstring(&mut self, pieces: &[Piece]) -> Result<String, Fault> {
        let mut out = String::new();
        for piece in pieces {
            match piece {
                Piece::Text(text) => out.push_str(text),
                Piece::Value {
                    expr,
                    conversion,
                    spec,
                    label,
                } => {
                    let value = self.eval(expr)?;
                    let spec = self.fstring(spec)?;
                    if let Some(label) = label {
                        out.push_str(label);
                    }
                    let as_repr = *conversion == Some('r') || (label.is_some() && spec.is_empty());
                    let shown = if as_repr {
                        text::repr(&value)?
                    } else {
                        text::format_value(&value, &spec)?
                    };
                    self.burn(shown.len() / 64)?;
                    self.meter.fits(out.len() + shown.len())?;
                    out.push_str(&shown);
                }
            }
        }
        Ok(out)
    }

    /// Run a comprehension in a scope of its own.
    fn comprehend(&mut self, clauses: &[Clause], sink: &Sink<'_>) -> Result<(), Fault> {
        let inner = self.meter.scope(Some(Rc::clone(&self.scope)), None)?;
        let outer = std::mem::replace(&mut self.scope, inner);
        let out = self.clause(clauses, sink);
        self.scope = outer;
        out
    }

    fn clause(&mut self, clauses: &[Clause], sink: &Sink<'_>) -> Result<(), Fault> {
        let Some((first, rest)) = clauses.split_first() else {
            return match sink {
                Sink::List(list, value) => {
                    let value = self.eval(value)?;
                    list.push(value)
                }
                Sink::Set(set, value) => {
                    let value = self.eval(value)?;
                    set.insert(value.key()?, value, Val::None)
                }
                Sink::Dict(dict, key, value) => {
                    let key = self.eval(key)?;
                    let value = self.eval(value)?;
                    dict.insert(key.key()?, key, value)
                }
            };
        };
        let source = self.eval(&first.iter)?;
        let len = match &source {
            Val::Range(a, b, c) => range_len(*a, *b, *c),
            _ => 0,
        };
        // A range is walked, never built.
        if let Val::Range(start, _, step) = source {
            let mut at = start;
            for _ in 0..len {
                self.clause_item(first, rest, sink, Val::Int(at))?;
                at = at.saturating_add(step);
            }
            return Ok(());
        }
        let items = self.items(&source)?;
        let held = items.len() * std::mem::size_of::<Val>();
        self.holding(held, |i| {
            for item in items {
                i.clause_item(first, rest, sink, item)?;
            }
            Ok(())
        })
    }

    fn clause_item(
        &mut self,
        clause: &Clause,
        rest: &[Clause],
        sink: &Sink<'_>,
        item: Val,
    ) -> Result<(), Fault> {
        self.burn(1)?;
        self.assign(&clause.target, item)?;
        for cond in &clause.conds {
            if !self.eval(cond)?.truthy() {
                return Ok(());
            }
        }
        self.clause(rest, sink)
    }

    // ── attributes and items ─────────────────────────────────────────────

    fn attribute(&mut self, object: Val, name: &Rc<str>) -> Result<Val, Fault> {
        if let Some(value) = self.plain_attribute(&object, name)? {
            return Ok(value);
        }
        if crate::methods::exists(&object, name) {
            return self.meter.method(object, Rc::clone(name));
        }
        let hint = match &object {
            Val::Dict(d) if d.get_text(name).is_some() => {
                format!("; it is a dict, use [\"{name}\"]")
            }
            Val::Dict(_) => "; it is a dict, use [\"key\"] or .get(\"key\")".to_owned(),
            Val::Str(_) => "; it is text, not a dict".to_owned(),
            Val::List(_) => "; it is a list, take one item first".to_owned(),
            _ => String::new(),
        };
        Err(Fault::raise(
            "AttributeError",
            format!(
                "'{}' object has no attribute '{}'{hint}",
                object.type_name(),
                text::clip(name, 60)
            ),
        ))
    }

    fn plain_attribute(&mut self, object: &Val, name: &str) -> Result<Option<Val>, Fault> {
        Ok(Some(match (object, name) {
            (Val::Module(module), _) => return crate::modules::member(module, name).map(Some),
            (Val::Native(kind), "__name__") => self.meter.str(*kind)?,
            (Val::Native("date"), "fromisoformat") => Val::Native("date.fromisoformat"),
            (Val::Native("date"), "today") => Val::Native("date.today"),
            (Val::Native("datetime"), "fromisoformat") => Val::Native("datetime.fromisoformat"),
            (Val::Native("datetime"), "strptime") => Val::Native("datetime.strptime"),
            (Val::Native("datetime"), "now" | "today" | "utcnow") => Val::Native("datetime.now"),
            (Val::Native("datetime"), "fromtimestamp" | "utcfromtimestamp") => {
                Val::Native("datetime.fromtimestamp")
            }
            (Val::Native("dict"), "fromkeys") => Val::Native("dict.fromkeys"),
            (Val::Func(f), "__name__") => self.meter.str(&*f.def.name)?,
            (Val::Date(d), "year") => Val::Int(d.civil().0),
            (Val::Date(d), "month") => Val::Int(d.civil().1),
            (Val::Date(d), "day") => Val::Int(d.civil().2),
            (Val::Date(d), "hour") if d.has_time => Val::Int(d.clock().0),
            (Val::Date(d), "minute") if d.has_time => Val::Int(d.clock().1),
            (Val::Date(d), "second") if d.has_time => Val::Int(d.clock().2),
            (Val::Date(_), "tzinfo") => Val::None,
            (Val::Delta(s), "days") => Val::Int(s.div_euclid(86_400)),
            (Val::Delta(s), "seconds") => Val::Int(s.rem_euclid(86_400)),
            (Val::Exc(e), "args") => {
                let message = self.meter.str(e.raised.message.as_str())?;
                self.meter.tuple(vec![message])?
            }
            (Val::Exc(e), "message") => self.meter.str(e.raised.message.as_str())?,
            _ => return Ok(None),
        }))
    }

    /// A position counted from either end, if it is inside `len`.
    fn position(index: i64, len: usize) -> Option<usize> {
        let len = i64::try_from(len).ok()?;
        let at = if index < 0 { index + len } else { index };
        (0..len).contains(&at).then(|| usize::try_from(at).ok())?
    }

    pub(crate) fn index(&mut self, object: &Val, index: &Val) -> Result<Val, Fault> {
        if let Val::Dict(dict) = object {
            return self.dict_item(dict, index);
        }
        let at = match index {
            Val::Int(i) => *i,
            Val::Bool(b) => i64::from(*b),
            other => {
                let hint = if matches!((object, other), (Val::List(_), Val::Str(_))) {
                    "; this is a list, take one item first"
                } else {
                    ""
                };
                return Err(Fault::raise(
                    "TypeError",
                    format!(
                        "{} indices must be integers, not {}{hint}",
                        object.type_name(),
                        other.type_name()
                    ),
                ));
            }
        };
        let missing = || {
            Fault::raise(
                "IndexError",
                format!("{} index out of range", object.type_name()),
            )
        };
        match object {
            Val::List(l) => {
                let at = Self::position(at, l.len()).ok_or_else(missing)?;
                l.get(at).ok_or_else(missing)
            }
            Val::Tuple(t) => {
                let at = Self::position(at, t.items.len()).ok_or_else(missing)?;
                Ok(t.items[at].clone())
            }
            Val::Str(s) => {
                let at = Self::position(at, s.chars).ok_or_else(missing)?;
                let c = if s.chars == s.text.len() {
                    s.text.get(at..=at).map(str::to_owned)
                } else {
                    self.burn(at / 64)?;
                    s.text.chars().nth(at).map(String::from)
                };
                self.meter.str(c.ok_or_else(missing)?)
            }
            Val::Range(start, stop, step) => {
                let at = Self::position(at, range_len(*start, *stop, *step)).ok_or_else(missing)?;
                let at = i64::try_from(at).unwrap_or(0);
                Ok(Val::Int(start + step * at))
            }
            Val::Match(m) => crate::modules::group(self, m, index),
            other => Err(Fault::raise(
                "TypeError",
                format!("'{}' object is not subscriptable", other.type_name()),
            )),
        }
    }

    fn dict_item(&mut self, dict: &Rc<DictObj>, index: &Val) -> Result<Val, Fault> {
        let key = index.key()?;
        if let Some(value) = dict.get(&key) {
            return Ok(value);
        }
        if dict.counter {
            return Ok(Val::Int(0));
        }
        let factory = dict.factory.borrow().clone();
        if let Some(factory) = factory {
            let value = self.invoke(&factory, Vec::new())?;
            dict.insert(key, index.clone(), value.clone())?;
            return Ok(value);
        }
        let mut message = text::clip(&text::repr(index)?, 80);
        let table = dict.borrow();
        if index.as_str().is_some() && !table.is_empty() {
            let known: Vec<&str> = table
                .values()
                .filter_map(|(k, _)| k.as_str())
                .take(12)
                .collect();
            message.push_str(" (the keys are: ");
            message.push_str(&text::clip(&known.join(", "), 200));
            message.push(')');
        }
        Err(Fault::raise("KeyError", message))
    }

    pub(crate) fn store(&mut self, object: &Val, index: &Val, value: Val) -> Result<(), Fault> {
        match object {
            Val::Dict(dict) => dict.insert(index.key()?, index.clone(), value),
            Val::List(list) => {
                let at = match index {
                    Val::Int(i) => Self::position(*i, list.len()),
                    _ => None,
                };
                let Some(at) = at else {
                    return Err(Fault::raise(
                        "IndexError",
                        "list assignment index out of range",
                    ));
                };
                let old = list.edit(|items| std::mem::replace(&mut items[at], value));
                drop(old);
                Ok(())
            }
            other => Err(Fault::raise(
                "TypeError",
                format!(
                    "'{}' object does not support item assignment",
                    other.type_name()
                ),
            )),
        }
    }

    pub(crate) fn remove_item(&mut self, object: &Val, index: &Val) -> Result<Val, Fault> {
        match object {
            Val::Dict(dict) => match dict.remove(&index.key()?) {
                Some((_, value)) => {
                    self.burn(dict.len() / 16)?;
                    Ok(value)
                }
                None => Err(Fault::raise(
                    "KeyError",
                    text::clip(&text::repr(index)?, 80),
                )),
            },
            Val::List(list) => {
                let at = match index {
                    Val::Int(i) => Self::position(*i, list.len()),
                    _ => None,
                };
                let at = at.ok_or_else(|| Fault::raise("IndexError", "list index out of range"))?;
                self.burn((list.len() - at) / 16)?;
                Ok(list.edit(|items| items.remove(at)))
            }
            other => Err(Fault::raise(
                "TypeError",
                format!(
                    "'{}' object doesn't support item deletion",
                    other.type_name()
                ),
            )),
        }
    }

    fn slice(&mut self, object: &Val, [from, to, step]: [Option<i64>; 3]) -> Result<Val, Fault> {
        let len = match object {
            Val::List(l) => l.len(),
            Val::Tuple(t) => t.items.len(),
            Val::Str(s) => s.chars,
            other => {
                return Err(Fault::raise(
                    "TypeError",
                    format!("'{}' object cannot be sliced", other.type_name()),
                ));
            }
        };
        let step = step.unwrap_or(1);
        if step == 0 {
            return Err(Fault::raise("ValueError", "slice step cannot be zero"));
        }
        let size = i64::try_from(len).unwrap_or(i64::MAX);
        let clamp = |v: i64, low: i64, high: i64| {
            let v = if v < 0 { v.saturating_add(size) } else { v };
            v.clamp(low, high)
        };
        let (start, stop) = if step > 0 {
            (
                clamp(from.unwrap_or(0), 0, size),
                to.map_or(size, |v| clamp(v, 0, size)),
            )
        } else {
            (
                from.map_or(size - 1, |v| clamp(v, -1, size - 1)),
                to.map_or(-1, |v| clamp(v, -1, size - 1)),
            )
        };
        let count = range_len(start, stop, step);
        self.burn(count / 16)?;
        self.meter
            .fits(count.saturating_mul(std::mem::size_of::<Val>()))?;
        let at = |i: usize| {
            let i = i64::try_from(i).unwrap_or(0);
            usize::try_from(start.saturating_add(step.saturating_mul(i))).unwrap_or(0)
        };
        match object {
            Val::Str(s) => {
                let first = at(0);
                if s.chars == s.text.len() && step == 1 {
                    let end = (first + count).min(s.text.len());
                    return self.meter.str(s.text.get(first..end).unwrap_or(""));
                }
                self.burn(len / 16)?;
                if step == 1 {
                    let part: String = s.text.chars().skip(first).take(count).collect();
                    return self.meter.str(part);
                }
                self.meter.fits(len * 4)?;
                let chars: Vec<char> = s.text.chars().collect();
                let part: String = (0..count).filter_map(|i| chars.get(at(i))).collect();
                self.meter.str(part)
            }
            Val::Tuple(t) => {
                let items = (0..count).filter_map(|i| t.items.get(at(i)).cloned());
                let items = items.collect();
                self.meter.tuple(items)
            }
            Val::List(l) => {
                let items: Vec<Val> = {
                    let all = l.borrow();
                    (0..count).filter_map(|i| all.get(at(i)).cloned()).collect()
                };
                self.meter.list(items)
            }
            _ => Ok(Val::None),
        }
    }
}
