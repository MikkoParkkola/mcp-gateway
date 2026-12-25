// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! Statements, names and calls. Expressions are in `eval.rs`.

use std::rc::Rc;
use std::time::Instant;

use crate::ast::{BinOp, Expr, FuncDef, Handler, Name, Stmt, StmtKind, Target};
use crate::error::{Fault, Raised, caught_by};
use crate::value::{Alloc, FuncObj, Meter, Scope, Val, range_len};
use crate::{Host, Limits, Stats};

/// Nested evaluations, calls included. The run's own thread has the stack.
const MAX_DEPTH: usize = 900;

/// How often the clock and the host's stop are checked, in steps.
const CHECK_EVERY: u64 = 2048;

pub(crate) enum Flow {
    Next,
    Break,
    Continue,
    Return(Val),
}

/// The arguments of one call.
#[derive(Default)]
pub(crate) struct Args {
    pub(crate) pos: Vec<Val>,
    pub(crate) named: Vec<(Name, Val)>,
}

pub(crate) struct Interp<'h> {
    pub(crate) meter: Rc<Meter>,
    pub(crate) host: &'h mut dyn Host,
    pub(crate) limits: Limits,
    pub(crate) stats: Stats,
    pub(crate) printed: String,
    started: Instant,
    next_check: u64,
    depth: usize,
    pub(crate) scope: Rc<Scope>,
    /// Exceptions being handled, innermost last, for a bare `raise`.
    handling: Vec<Raised>,
    /// The last top-level expression's value.
    pub(crate) last: Val,
}

impl<'h> Interp<'h> {
    pub(crate) fn new(limits: Limits, host: &'h mut dyn Host) -> Result<Self, Fault> {
        let meter = Rc::new(Meter::new(limits.memory_bytes));
        let scope = meter.scope(None, None)?;
        Ok(Self {
            meter,
            host,
            limits,
            stats: Stats::default(),
            printed: String::new(),
            started: Instant::now(),
            next_check: CHECK_EVERY,
            depth: 0,
            scope,
            handling: Vec::new(),
            last: Val::None,
        })
    }

    /// Spend `steps`, ending the run past the step or time limit.
    pub(crate) fn burn(&mut self, steps: usize) -> Result<(), Fault> {
        self.stats.steps = self.stats.steps.saturating_add(steps as u64);
        if self.stats.steps >= self.next_check {
            self.next_check = self.stats.steps + CHECK_EVERY;
            self.check()?;
        }
        Ok(())
    }

    pub(crate) fn check(&mut self) -> Result<(), Fault> {
        if self.stats.steps > self.limits.steps {
            return Err(Fault::limit(format!(
                "step limit reached ({}); is a loop not ending?",
                self.limits.steps
            )));
        }
        if self.started.elapsed() > self.limits.wall {
            return Err(Fault::limit(format!(
                "time limit reached ({} s)",
                self.limits.wall.as_secs()
            )));
        }
        if self.host.stopped() {
            return Err(Fault::End(
                crate::ErrorKind::Stopped,
                "the run was stopped".to_owned(),
            ));
        }
        Ok(())
    }

    pub(crate) fn time_left(&self) -> std::time::Duration {
        self.limits.wall.saturating_sub(self.started.elapsed())
    }

    /// Run `inner` one level deeper.
    pub(crate) fn deeper<T>(
        &mut self,
        inner: impl FnOnce(&mut Self) -> Result<T, Fault>,
    ) -> Result<T, Fault> {
        if self.depth >= MAX_DEPTH {
            return Err(Fault::raise(
                "RecursionError",
                "maximum recursion depth exceeded",
            ));
        }
        self.depth += 1;
        let out = inner(self);
        self.depth -= 1;
        out
    }

    /// Run `inner` with `bytes` counted: storage it holds while the
    /// program's own functions run.
    pub(crate) fn holding<T>(
        &mut self,
        bytes: usize,
        inner: impl FnOnce(&mut Self) -> Result<T, Fault>,
    ) -> Result<T, Fault> {
        self.meter.take(bytes)?;
        let out = inner(self);
        self.meter.give_back(bytes);
        out
    }

    pub(crate) fn block(&mut self, body: &[Stmt]) -> Result<Flow, Fault> {
        for stmt in body {
            match self
                .deeper(|i| i.statement(stmt))
                .map_err(|f| f.at(stmt.line))?
            {
                Flow::Next => {}
                other => return Ok(other),
            }
        }
        Ok(Flow::Next)
    }

    fn statement(&mut self, stmt: &Stmt) -> Result<Flow, Fault> {
        self.burn(1)?;
        match &stmt.kind {
            StmtKind::Expr(expr) => {
                let value = self.eval(expr)?;
                if self.scope.parent.is_none() {
                    self.last = value;
                }
            }
            StmtKind::Assign(targets, expr) => {
                let value = self.eval(expr)?;
                for target in targets {
                    self.assign(target, value.clone())?;
                }
            }
            StmtKind::AugAssign(target, op, expr) => self.augment(target, *op, expr)?,
            StmtKind::If(arms, orelse) => {
                for (cond, body) in arms {
                    if self.eval(cond)?.truthy() {
                        return self.block(body);
                    }
                }
                return self.block(orelse);
            }
            StmtKind::For(target, iter, body, orelse) => {
                return self.for_loop(target, iter, body, orelse);
            }
            StmtKind::While(cond, body, orelse) => {
                while self.eval(cond)?.truthy() {
                    self.burn(1)?;
                    match self.block(body)? {
                        Flow::Break => return Ok(Flow::Next),
                        Flow::Return(v) => return Ok(Flow::Return(v)),
                        Flow::Next | Flow::Continue => {}
                    }
                }
                return self.block(orelse);
            }
            StmtKind::Def(def) => {
                let func = self.function(def)?;
                self.set_name(&def.name, func)?;
            }
            StmtKind::Return(expr) => {
                let value = match expr {
                    Some(expr) => self.eval(expr)?,
                    None => Val::None,
                };
                return Ok(Flow::Return(value));
            }
            StmtKind::Raise(expr) => return Err(self.raise(expr.as_ref())?),
            StmtKind::Try {
                body,
                handlers,
                orelse,
                finally,
            } => {
                let first = self.try_body(body, handlers, orelse);
                // A limit or a stop runs no `finally`: the run is over.
                if matches!(first, Err(Fault::End(..))) {
                    return first;
                }
                return match self.block(finally)? {
                    Flow::Next => first,
                    other => Ok(other),
                };
            }
            StmtKind::Assert(cond, message) => {
                if !self.eval(cond)?.truthy() {
                    let text = match message {
                        Some(m) => {
                            let value = self.eval(m)?;
                            crate::text::str_of(&value)?
                        }
                        None => String::new(),
                    };
                    return Err(Fault::raise(
                        "AssertionError",
                        crate::text::clip(&text, 500),
                    ));
                }
            }
            StmtKind::Del(targets) => {
                for target in targets {
                    self.delete(target)?;
                }
            }
            StmtKind::Import(items) => {
                for (module, member, bound) in items {
                    let value = crate::modules::import(module, member.as_deref())?;
                    self.set_name(bound, value)?;
                }
            }
            StmtKind::Pass => {}
            StmtKind::Break => return Ok(Flow::Break),
            StmtKind::Continue => return Ok(Flow::Continue),
        }
        Ok(Flow::Next)
    }

    fn for_loop(
        &mut self,
        target: &Target,
        iter: &Expr,
        body: &[Stmt],
        orelse: &[Stmt],
    ) -> Result<Flow, Fault> {
        let source = self.eval(iter)?;
        let mut at = 0;
        let mut cursor = Cursor::of(self, &source)?;
        while let Some(value) = cursor.next(&mut at) {
            self.burn(1)?;
            self.assign(target, value)?;
            match self.block(body)? {
                Flow::Break => return Ok(Flow::Next),
                Flow::Return(v) => return Ok(Flow::Return(v)),
                Flow::Next | Flow::Continue => {}
            }
        }
        self.block(orelse)
    }

    fn try_body(
        &mut self,
        body: &[Stmt],
        handlers: &[Handler],
        orelse: &[Stmt],
    ) -> Result<Flow, Fault> {
        let raised = match self.block(body) {
            Ok(Flow::Next) => return self.block(orelse),
            Err(Fault::Raise(raised)) => raised,
            other => return other,
        };
        let Some(handler) = handlers.iter().find(|h| {
            h.kinds.is_empty() || h.kinds.iter().any(|kind| caught_by(&raised.kind, kind))
        }) else {
            return Err(Fault::Raise(raised));
        };
        if let Some(name) = &handler.bind {
            let value = self.meter.exception((*raised).clone())?;
            self.set_name(name, value)?;
        }
        self.handling.push(*raised);
        let out = self.block(&handler.body);
        self.handling.pop();
        out
    }

    /// The fault a `raise` statement makes.
    fn raise(&mut self, expr: Option<&Expr>) -> Result<Fault, Fault> {
        let Some(expr) = expr else {
            return Ok(match self.handling.last() {
                Some(raised) => Fault::Raise(Box::new(raised.clone())),
                None => Fault::raise("RuntimeError", "No active exception to reraise"),
            });
        };
        Ok(match self.eval(expr)? {
            Val::Exc(e) => Fault::Raise(Box::new(Raised {
                line: None,
                ..e.raised.clone()
            })),
            Val::Native(kind) if crate::builtins::is_exception(kind) => Fault::raise(kind, ""),
            _ => Fault::raise("TypeError", "exceptions must derive from BaseException"),
        })
    }

    pub(crate) fn function(&mut self, def: &Rc<FuncDef>) -> Result<Val, Fault> {
        let mut defaults = Vec::with_capacity(def.params.len());
        for param in &def.params {
            defaults.push(match &param.default {
                Some(expr) => Some(self.eval(expr)?),
                None => None,
            });
        }
        self.meter
            .func(Rc::clone(def), defaults, Rc::clone(&self.scope))
    }

    // ── names ────────────────────────────────────────────────────────────

    pub(crate) fn lookup(&self, name: &Name) -> Result<Val, Fault> {
        let mut scope = Some(&self.scope);
        while let Some(here) = scope {
            if let Some(value) = here.vars.borrow().get(name) {
                return Ok(value.clone());
            }
            if here
                .def
                .as_ref()
                .is_some_and(|def| def.locals.contains(name))
            {
                return Err(Fault::raise(
                    "UnboundLocalError",
                    format!("local variable '{name}' referenced before assignment"),
                ));
            }
            scope = here.parent.as_ref();
        }
        crate::builtins::find(name).map(Val::Native).ok_or_else(|| {
            let hint = match &**name {
                "open" | "input" | "eval" | "exec" | "compile" | "__import__" | "globals"
                | "locals" | "getattr" | "setattr" => {
                    " (not available: programs can only compute and use call())"
                }
                _ => "",
            };
            Fault::raise(
                "NameError",
                format!(
                    "name '{}' is not defined{hint}",
                    crate::text::clip(name, 80)
                ),
            )
        })
    }

    pub(crate) fn set_name(&mut self, name: &Name, value: Val) -> Result<(), Fault> {
        let mut scope = Rc::clone(&self.scope);
        // `global` and `nonlocal` names are not among a function's own.
        while let Some(def) = &scope.def {
            if def.locals.contains(name) {
                break;
            }
            let Some(parent) = scope.parent.clone() else {
                break;
            };
            scope = parent;
        }
        scope.set(name, value)
    }

    pub(crate) fn assign(&mut self, target: &Target, value: Val) -> Result<(), Fault> {
        match target {
            Target::Name(name) => self.set_name(name, value),
            Target::Index(object, index) => {
                let object = self.eval(object)?;
                let index = self.eval(index)?;
                self.store(&object, &index, value)
            }
            Target::Star(_) => Err(Fault::raise("TypeError", "a starred name needs a list")),
            Target::Tuple(parts) => {
                let items = self.items(&value)?;
                self.unpack(parts, items)
            }
        }
    }

    fn unpack(&mut self, parts: &[Target], items: Vec<Val>) -> Result<(), Fault> {
        let star = parts.iter().position(|p| matches!(p, Target::Star(_)));
        let wanted = parts.len() - usize::from(star.is_some());
        if items.len() < wanted {
            return Err(Fault::raise(
                "ValueError",
                format!(
                    "not enough values to unpack (expected {wanted}, got {})",
                    items.len()
                ),
            ));
        }
        if star.is_none() && items.len() > wanted {
            return Err(Fault::raise(
                "ValueError",
                format!("too many values to unpack (expected {wanted})"),
            ));
        }
        let extra = items.len() - wanted;
        let mut rest = items.into_iter();
        for part in parts {
            if let Target::Star(inner) = part {
                let taken: Vec<Val> = rest.by_ref().take(extra).collect();
                let list = self.meter.list(taken)?;
                self.assign(inner, list)?;
            } else if let Some(value) = rest.next() {
                self.assign(part, value)?;
            }
        }
        Ok(())
    }

    fn augment(&mut self, target: &Target, op: BinOp, expr: &Expr) -> Result<(), Fault> {
        match target {
            Target::Name(name) => {
                let old = self.lookup(name)?;
                let right = self.eval(expr)?;
                if let Some(value) = self.in_place(op, &old, &right)? {
                    return self.set_name(name, value);
                }
                let value = self.binary(op, &old, &right)?;
                self.set_name(name, value)
            }
            Target::Index(object, index) => {
                let object = self.eval(object)?;
                let index = self.eval(index)?;
                let old = self.index(&object, &index)?;
                let right = self.eval(expr)?;
                let value = match self.in_place(op, &old, &right)? {
                    Some(value) => value,
                    None => self.binary(op, &old, &right)?,
                };
                self.store(&object, &index, value)
            }
            _ => Err(Fault::raise("TypeError", "this cannot be updated in place")),
        }
    }

    /// `list += items` and `set |= other` change the object itself.
    fn in_place(&mut self, op: BinOp, old: &Val, right: &Val) -> Result<Option<Val>, Fault> {
        match (op, old) {
            (BinOp::Add, Val::List(list)) => {
                for item in self.items(right)? {
                    list.push(item)?;
                }
                Ok(Some(old.clone()))
            }
            (BinOp::BitOr, Val::Set(set)) if matches!(right, Val::Set(_)) => {
                for item in self.items(right)? {
                    set.insert(item.key()?, item, Val::None)?;
                }
                Ok(Some(old.clone()))
            }
            _ => Ok(None),
        }
    }

    fn delete(&mut self, target: &Target) -> Result<(), Fault> {
        match target {
            Target::Name(name) => match self.scope.remove(name) {
                Some(_) => Ok(()),
                None => Err(Fault::raise(
                    "NameError",
                    format!("name '{name}' is not defined"),
                )),
            },
            Target::Index(object, index) => {
                let object = self.eval(object)?;
                let index = self.eval(index)?;
                self.remove_item(&object, &index).map(drop)
            }
            Target::Tuple(parts) => parts.iter().try_for_each(|p| self.delete(p)),
            Target::Star(_) => Err(Fault::raise("TypeError", "cannot delete this")),
        }
    }

    // ── calls ────────────────────────────────────────────────────────────

    /// Call `callee` with positional arguments.
    pub(crate) fn invoke(&mut self, callee: &Val, pos: Vec<Val>) -> Result<Val, Fault> {
        self.apply(
            callee,
            Args {
                pos,
                named: Vec::new(),
            },
        )
    }

    pub(crate) fn apply(&mut self, callee: &Val, args: Args) -> Result<Val, Fault> {
        self.burn(1)?;
        match callee {
            Val::Func(func) => self.deeper(|i| i.call_function(func, args)),
            Val::Native(name) => self.deeper(|i| i.native(name, args)),
            Val::Method(m) => self.deeper(|i| i.call_method(&m.on, &m.name, args)),
            other => Err(Fault::raise(
                "TypeError",
                format!("'{}' object is not callable", other.type_name()),
            )),
        }
    }

    fn call_function(&mut self, func: &Rc<FuncObj>, args: Args) -> Result<Val, Fault> {
        let def = &func.def;
        let scope = self
            .meter
            .scope(Some(Rc::clone(&func.scope)), Some(Rc::clone(def)))?;
        let bad = |what: String| Fault::raise("TypeError", format!("{}() {what}", def.name));
        let open = def.keyword_only_from.min(def.params.len());
        let mut extra = Vec::new();
        for (i, value) in args.pos.into_iter().enumerate() {
            match def.params.get(i).filter(|_| i < open) {
                Some(param) => scope.set(&param.name, value)?,
                None if def.star.is_some() => extra.push(value),
                None => {
                    return Err(bad(format!(
                        "takes {open} positional arguments but more were given"
                    )));
                }
            }
        }
        if let Some(star) = &def.star {
            scope.set(star, self.meter.tuple(extra)?)?;
        }
        let more = self.meter.dict_obj()?;
        for (name, value) in args.named {
            if def.params.iter().any(|p| p.name == name) {
                if scope.vars.borrow().contains_key(&name) {
                    return Err(bad(format!("got multiple values for argument '{name}'")));
                }
                scope.set(&name, value)?;
            } else if def.double_star.is_some() {
                let key = self.meter.str(&*name)?;
                more.insert(key.key()?, key, value)?;
            } else {
                return Err(bad(format!("got an unexpected keyword argument '{name}'")));
            }
        }
        if let Some(double) = &def.double_star {
            scope.set(double, Val::Dict(more))?;
        }
        for (param, default) in def.params.iter().zip(&func.defaults) {
            if scope.vars.borrow().contains_key(&param.name) {
                continue;
            }
            let Some(value) = default else {
                return Err(bad(format!("missing required argument: '{}'", param.name)));
            };
            scope.set(&param.name, value.clone())?;
        }
        let caller = std::mem::replace(&mut self.scope, scope);
        let out = self.block(&def.body);
        self.scope = caller;
        match out? {
            Flow::Return(value) => Ok(value),
            _ => Ok(Val::None),
        }
    }

    /// Every item of an iterable, as a new vector.
    pub(crate) fn items(&mut self, value: &Val) -> Result<Vec<Val>, Fault> {
        let count = match value {
            Val::Range(a, b, c) => range_len(*a, *b, *c),
            Val::Str(s) => s.chars * 8,
            Val::List(l) => l.len(),
            Val::Tuple(t) => t.items.len(),
            Val::Dict(d) | Val::Set(d) => d.len(),
            other => {
                return Err(Fault::raise(
                    "TypeError",
                    format!("'{}' object is not iterable", other.type_name()),
                ));
            }
        };
        self.meter
            .fits(count.saturating_mul(std::mem::size_of::<Val>()))?;
        self.burn(count)?;
        Ok(match value {
            Val::Range(start, _, step) => {
                let mut at = *start;
                let mut out = Vec::with_capacity(count);
                for _ in 0..count {
                    out.push(Val::Int(at));
                    at = at.saturating_add(*step);
                }
                out
            }
            Val::Str(s) => {
                let mut out = Vec::with_capacity(s.chars);
                for c in s.text.chars() {
                    out.push(self.meter.str(c.to_string())?);
                }
                out
            }
            Val::List(l) => l.borrow().clone(),
            Val::Tuple(t) => t.items.clone(),
            Val::Dict(d) | Val::Set(d) => d.borrow().values().map(|(k, _)| k.clone()).collect(),
            _ => Vec::new(),
        })
    }
}

/// Walks an iterable for a loop. Ranges and lists are read in place; the
/// rest is copied first, so changing it inside the loop is harmless.
enum Cursor {
    Range(i64, i64, usize),
    List(Rc<crate::value::ListObj>),
    /// Held as a metered tuple, so the copy counts against the limit.
    Copy(Val),
}

impl Cursor {
    fn of(interp: &mut Interp<'_>, source: &Val) -> Result<Self, Fault> {
        Ok(match source {
            Val::Range(a, b, c) => Self::Range(*a, *c, range_len(*a, *b, *c)),
            Val::List(l) => Self::List(Rc::clone(l)),
            Val::Tuple(_) => Self::Copy(source.clone()),
            other => {
                let items = interp.items(other)?;
                Self::Copy(interp.meter.tuple(items)?)
            }
        })
    }

    fn next(&mut self, at: &mut usize) -> Option<Val> {
        let here = *at;
        *at += 1;
        match self {
            Self::Range(start, step, len) => (here < *len).then(|| {
                let here = i64::try_from(here).unwrap_or(i64::MAX);
                Val::Int(start.saturating_add(step.saturating_mul(here)))
            }),
            Self::List(list) => list.get(here),
            Self::Copy(Val::Tuple(items)) => items.items.get(here).cloned(),
            Self::Copy(_) => None,
        }
    }
}
