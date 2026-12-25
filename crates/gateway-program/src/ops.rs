// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! Operators: arithmetic, comparison and membership.

use std::cmp::Ordering;
use std::rc::Rc;

use crate::ast::{BinOp, CmpOp, UnaryOp};
use crate::dates::Date;
use crate::error::Fault;
use crate::interp::Interp;
use crate::value::{Alloc, Val};

const MAX_DEPTH: usize = 60;

fn overflow() -> Fault {
    Fault::raise("OverflowError", "integers are limited to 64 bits")
}

fn div_zero() -> Fault {
    Fault::raise("ZeroDivisionError", "division by zero")
}

fn symbol(op: BinOp) -> &'static str {
    match op {
        BinOp::Add => "+",
        BinOp::Sub => "-",
        BinOp::Mul => "*",
        BinOp::Div => "/",
        BinOp::FloorDiv => "//",
        BinOp::Mod => "%",
        BinOp::Pow => "**",
        BinOp::BitOr => "|",
        BinOp::BitAnd => "&",
        BinOp::BitXor => "^",
        BinOp::Shl => "<<",
        BinOp::Shr => ">>",
    }
}

fn unsupported(op: BinOp, left: &Val, right: &Val) -> Fault {
    let (l, r) = (left.type_name(), right.type_name());
    if op == BinOp::Add && (l == "str" || r == "str") {
        return Fault::raise(
            "TypeError",
            format!("can only add str to str, not {l} + {r}; use str(...) or an f-string"),
        );
    }
    Fault::raise(
        "TypeError",
        format!(
            "unsupported operand type(s) for {}: '{l}' and '{r}'",
            symbol(op)
        ),
    )
}

/// The integer a bool or int stands for.
fn as_int(value: &Val) -> Option<i64> {
    match value {
        Val::Int(i) => Some(*i),
        Val::Bool(b) => Some(i64::from(*b)),
        _ => None,
    }
}

#[allow(clippy::cast_precision_loss)] // as Python's int to float
pub(crate) fn as_float(value: &Val) -> Option<f64> {
    match value {
        Val::Float(f) => Some(*f),
        other => as_int(other).map(|i| i as f64),
    }
}

fn int_op(op: BinOp, a: i64, b: i64) -> Result<Val, Fault> {
    #[allow(clippy::cast_precision_loss)] // as Python's true division
    let out = match op {
        BinOp::Add => a.checked_add(b),
        BinOp::Sub => a.checked_sub(b),
        BinOp::Mul => a.checked_mul(b),
        BinOp::Div => {
            if b == 0 {
                return Err(div_zero());
            }
            return Ok(Val::Float(a as f64 / b as f64));
        }
        BinOp::FloorDiv | BinOp::Mod if b == 0 => return Err(div_zero()),
        BinOp::FloorDiv => a
            .checked_div(b)
            .map(|q| q - i64::from(a % b != 0 && (a < 0) != (b < 0))),
        BinOp::Mod => a.checked_rem(b).map(|r| {
            if r != 0 && (r < 0) != (b < 0) {
                r + b
            } else {
                r
            }
        }),
        BinOp::Pow => {
            let Ok(power) = u32::try_from(b) else {
                if b < 0 {
                    return float_op(op, a as f64, b as f64);
                }
                return match a {
                    0 | 1 => Ok(Val::Int(a)),
                    -1 => Ok(Val::Int(if b % 2 == 0 { 1 } else { -1 })),
                    _ => Err(overflow()),
                };
            };
            a.checked_pow(power)
        }
        BinOp::BitOr => Some(a | b),
        BinOp::BitAnd => Some(a & b),
        BinOp::BitXor => Some(a ^ b),
        BinOp::Shl => u32::try_from(b)
            .ok()
            .filter(|b| *b < 63)
            .and_then(|b| a.checked_mul(1 << b)),
        BinOp::Shr => u32::try_from(b).ok().map(|b| a >> b.min(63)),
    };
    out.map(Val::Int).ok_or_else(overflow)
}

fn float_op(op: BinOp, a: f64, b: f64) -> Result<Val, Fault> {
    if b == 0.0 && matches!(op, BinOp::Div | BinOp::FloorDiv | BinOp::Mod) {
        return Err(div_zero());
    }
    Ok(Val::Float(match op {
        BinOp::Add => a + b,
        BinOp::Sub => a - b,
        BinOp::Mul => a * b,
        BinOp::Div => a / b,
        BinOp::FloorDiv => (a / b).floor(),
        BinOp::Mod => {
            let r = a % b;
            if r != 0.0 && (r < 0.0) != (b < 0.0) {
                r + b
            } else {
                r
            }
        }
        BinOp::Pow => {
            if a == 0.0 && b < 0.0 {
                return Err(div_zero());
            }
            a.powf(b)
        }
        _ => {
            return Err(Fault::raise(
                "TypeError",
                "this operator needs whole numbers",
            ));
        }
    }))
}

impl Interp<'_> {
    pub(crate) fn unary(&mut self, op: UnaryOp, value: &Val) -> Result<Val, Fault> {
        match (op, value) {
            (UnaryOp::Not, v) => Ok(Val::Bool(!v.truthy())),
            (UnaryOp::Neg, Val::Float(f)) => Ok(Val::Float(-f)),
            (UnaryOp::Neg, Val::Delta(s)) => Ok(Val::Delta(-s)),
            (UnaryOp::Pos, Val::Float(_)) => Ok(value.clone()),
            (op, v) => {
                let Some(i) = as_int(v) else {
                    return Err(Fault::raise(
                        "TypeError",
                        format!("bad operand type for unary operator: '{}'", v.type_name()),
                    ));
                };
                match op {
                    UnaryOp::Neg => i.checked_neg().map(Val::Int).ok_or_else(overflow),
                    UnaryOp::Invert => Ok(Val::Int(!i)),
                    _ => Ok(Val::Int(i)),
                }
            }
        }
    }

    pub(crate) fn binary(&mut self, op: BinOp, left: &Val, right: &Val) -> Result<Val, Fault> {
        if let (Some(a), Some(b)) = (as_int(left), as_int(right)) {
            return int_op(op, a, b);
        }
        if let (Some(a), Some(b)) = (as_float(left), as_float(right)) {
            return float_op(op, a, b);
        }
        match (op, left, right) {
            (BinOp::Add, Val::Str(a), Val::Str(b)) => {
                self.burn(1 + (a.text.len() + b.text.len()) / 64)?;
                self.meter.fits(a.text.len() + b.text.len())?;
                self.meter.str(format!("{}{}", a.text, b.text))
            }
            (BinOp::Add, Val::List(a), Val::List(b)) => {
                let items = self.joined(&a.borrow(), &b.borrow())?;
                self.meter.list(items)
            }
            (BinOp::Add, Val::Tuple(a), Val::Tuple(b)) => {
                let items = self.joined(&a.items, &b.items)?;
                self.meter.tuple(items)
            }
            (BinOp::Mul, Val::Str(_) | Val::List(_) | Val::Tuple(_), n) if as_int(n).is_some() => {
                self.repeat(left, as_int(n).unwrap_or(0))
            }
            (BinOp::Mul, n, Val::Str(_) | Val::List(_) | Val::Tuple(_)) if as_int(n).is_some() => {
                self.repeat(right, as_int(n).unwrap_or(0))
            }
            (BinOp::Mod, Val::Str(format), args) => {
                let text = crate::strings::percent_format(&format.text, args)?;
                self.meter.str(text)
            }
            (BinOp::BitOr, Val::Dict(a), Val::Dict(b)) => {
                let out = self.meter.dict_obj()?;
                for source in [a, b] {
                    self.burn(source.len())?;
                    for (key, (k, v)) in source.borrow().iter() {
                        out.insert(key.clone(), k.clone(), v.clone())?;
                    }
                }
                Ok(Val::Dict(out))
            }
            (
                BinOp::BitOr | BinOp::BitAnd | BinOp::Sub | BinOp::BitXor,
                Val::Set(a),
                Val::Set(b),
            ) => {
                self.burn(a.len() + b.len())?;
                let out = self.meter.dict_obj()?;
                let (a, b) = (a.borrow(), b.borrow());
                for (key, (k, _)) in a.iter() {
                    let keep = match op {
                        BinOp::BitAnd => b.contains_key(key),
                        BinOp::Sub | BinOp::BitXor => !b.contains_key(key),
                        _ => true,
                    };
                    if keep {
                        out.insert(key.clone(), k.clone(), Val::None)?;
                    }
                }
                if matches!(op, BinOp::BitOr | BinOp::BitXor) {
                    for (key, (k, _)) in b.iter() {
                        if op == BinOp::BitOr || !a.contains_key(key) {
                            out.insert(key.clone(), k.clone(), Val::None)?;
                        }
                    }
                }
                Ok(Val::Set(out))
            }
            (BinOp::Add | BinOp::Sub, Val::Date(d), Val::Delta(s)) => {
                let s = if op == BinOp::Add { *s } else { -s };
                let at = d.seconds().checked_add(s).ok_or_else(overflow)?;
                Date::from_seconds(at, d.has_time).map(Val::Date)
            }
            (BinOp::Add, Val::Delta(_), Val::Date(_)) => self.binary(op, right, left),
            (BinOp::Sub, Val::Date(a), Val::Date(b)) if a.has_time == b.has_time => {
                Ok(Val::Delta(a.seconds() - b.seconds()))
            }
            (BinOp::Add, Val::Delta(a), Val::Delta(b)) => {
                a.checked_add(*b).map(Val::Delta).ok_or_else(overflow)
            }
            (BinOp::Sub, Val::Delta(a), Val::Delta(b)) => {
                a.checked_sub(*b).map(Val::Delta).ok_or_else(overflow)
            }
            (BinOp::Mul, Val::Delta(s), n) | (BinOp::Mul, n, Val::Delta(s))
                if as_int(n).is_some() =>
            {
                s.checked_mul(as_int(n).unwrap_or(0))
                    .map(Val::Delta)
                    .ok_or_else(overflow)
            }
            (BinOp::Div, Val::Delta(a), Val::Delta(b)) => int_op(op, *a, *b),
            _ => Err(unsupported(op, left, right)),
        }
    }

    fn joined(&mut self, a: &[Val], b: &[Val]) -> Result<Vec<Val>, Fault> {
        let len = a.len() + b.len();
        self.burn(len)?;
        self.meter.fits(len * std::mem::size_of::<Val>())?;
        let mut items = Vec::with_capacity(len);
        items.extend_from_slice(a);
        items.extend_from_slice(b);
        Ok(items)
    }

    fn repeat(&mut self, value: &Val, times: i64) -> Result<Val, Fault> {
        let times = usize::try_from(times).unwrap_or(0);
        if let Val::Str(s) = value {
            self.meter.fits(s.text.len().saturating_mul(times))?;
            self.burn(1 + s.text.len() * times / 64)?;
            return self.meter.str(s.text.repeat(times));
        }
        let items = match value {
            Val::List(l) => l.borrow().clone(),
            Val::Tuple(t) => t.items.clone(),
            _ => Vec::new(),
        };
        let len = items.len().saturating_mul(times);
        self.meter
            .fits(len.saturating_mul(std::mem::size_of::<Val>()))?;
        self.burn(len)?;
        let mut out = Vec::with_capacity(len);
        for _ in 0..times {
            out.extend_from_slice(&items);
        }
        if matches!(value, Val::Tuple(_)) {
            self.meter.tuple(out)
        } else {
            self.meter.list(out)
        }
    }

    pub(crate) fn compare(&mut self, op: CmpOp, left: &Val, right: &Val) -> Result<bool, Fault> {
        Ok(match op {
            CmpOp::Eq => self.equal(left, right, 0)?,
            CmpOp::Ne => !self.equal(left, right, 0)?,
            CmpOp::In => self.contains(right, left)?,
            CmpOp::NotIn => !self.contains(right, left)?,
            CmpOp::Is => self.same(left, right)?,
            CmpOp::IsNot => !self.same(left, right)?,
            CmpOp::Lt => self.order(left, right, "<")? == Some(Ordering::Less),
            CmpOp::Gt => self.order(left, right, ">")? == Some(Ordering::Greater),
            CmpOp::Le => matches!(
                self.order(left, right, "<=")?,
                Some(Ordering::Less | Ordering::Equal)
            ),
            CmpOp::Ge => matches!(
                self.order(left, right, ">=")?,
                Some(Ordering::Greater | Ordering::Equal)
            ),
        })
    }

    /// Identity for containers; equality for plain values.
    fn same(&mut self, left: &Val, right: &Val) -> Result<bool, Fault> {
        Ok(match (left, right) {
            (Val::List(a), Val::List(b)) => Rc::ptr_eq(a, b),
            (Val::Dict(a), Val::Dict(b)) | (Val::Set(a), Val::Set(b)) => Rc::ptr_eq(a, b),
            (Val::Bool(a), Val::Bool(b)) => a == b,
            (Val::Bool(_), _) | (_, Val::Bool(_)) => false,
            _ => self.equal(left, right, 0)?,
        })
    }

    pub(crate) fn equal(&mut self, left: &Val, right: &Val, depth: usize) -> Result<bool, Fault> {
        self.burn(1)?;
        if depth > MAX_DEPTH {
            return Err(Fault::raise(
                "RecursionError",
                "the values are nested too deeply to compare",
            ));
        }
        if let (Some(a), Some(b)) = (as_int(left), as_int(right)) {
            return Ok(a == b);
        }
        if let (Some(a), Some(b)) = (as_float(left), as_float(right)) {
            #[allow(clippy::float_cmp)] // Python's ==
            return Ok(a == b);
        }
        Ok(match (left, right) {
            (Val::None, Val::None) => true,
            (Val::Str(a), Val::Str(b)) => {
                self.burn(a.text.len() / 64)?;
                a.text == b.text
            }
            (Val::List(a), Val::List(b)) => {
                Rc::ptr_eq(a, b) || self.equal_all(&a.borrow(), &b.borrow(), depth)?
            }
            (Val::Tuple(a), Val::Tuple(b)) => self.equal_all(&a.items, &b.items, depth)?,
            (Val::Set(a), Val::Set(b)) => {
                self.burn(a.len())?;
                let (a, b) = (a.borrow(), b.borrow());
                a.len() == b.len() && a.keys().all(|k| b.contains_key(k))
            }
            (Val::Dict(a), Val::Dict(b)) => {
                if Rc::ptr_eq(a, b) {
                    return Ok(true);
                }
                let (a, b) = (a.borrow(), b.borrow());
                if a.len() != b.len() {
                    return Ok(false);
                }
                for (key, (_, value)) in a.iter() {
                    match b.get(key) {
                        Some((_, other)) if self.equal(value, other, depth + 1)? => {}
                        _ => return Ok(false),
                    }
                }
                true
            }
            (Val::Range(a, b, c), Val::Range(d, e, f)) => (a, b, c) == (d, e, f),
            (Val::Native(a), Val::Native(b)) | (Val::Module(a), Val::Module(b)) => a == b,
            (Val::Date(a), Val::Date(b)) => a == b,
            (Val::Delta(a), Val::Delta(b)) => a == b,
            (Val::Func(a), Val::Func(b)) => Rc::ptr_eq(a, b),
            (Val::Exc(a), Val::Exc(b)) => Rc::ptr_eq(a, b),
            _ => false,
        })
    }

    fn equal_all(&mut self, a: &[Val], b: &[Val], depth: usize) -> Result<bool, Fault> {
        if a.len() != b.len() {
            return Ok(false);
        }
        for (x, y) in a.iter().zip(b) {
            if !self.equal(x, y, depth + 1)? {
                return Ok(false);
            }
        }
        Ok(true)
    }

    /// The order of two values; `None` when a NaN makes them unordered.
    pub(crate) fn order(
        &mut self,
        left: &Val,
        right: &Val,
        op: &str,
    ) -> Result<Option<Ordering>, Fault> {
        self.order_at(left, right, op, 0)
    }

    fn order_at(
        &mut self,
        left: &Val,
        right: &Val,
        op: &str,
        depth: usize,
    ) -> Result<Option<Ordering>, Fault> {
        self.burn(1)?;
        if depth > MAX_DEPTH {
            return Err(Fault::raise(
                "RecursionError",
                "the values are nested too deeply to compare",
            ));
        }
        if let (Some(a), Some(b)) = (as_int(left), as_int(right)) {
            return Ok(Some(a.cmp(&b)));
        }
        if let (Some(a), Some(b)) = (as_float(left), as_float(right)) {
            return Ok(a.partial_cmp(&b));
        }
        let items = match (left, right) {
            (Val::Str(a), Val::Str(b)) => {
                self.burn(a.text.len().min(b.text.len()) / 64)?;
                return Ok(Some(a.text.cmp(&b.text)));
            }
            (Val::Date(a), Val::Date(b)) if a.has_time == b.has_time => {
                return Ok(Some(a.cmp(b)));
            }
            (Val::Delta(a), Val::Delta(b)) => return Ok(Some(a.cmp(b))),
            (Val::Set(a), Val::Set(b)) => {
                self.burn(a.len() + b.len())?;
                let (a, b) = (a.borrow(), b.borrow());
                let common = a.keys().filter(|k| b.contains_key(*k)).count();
                return Ok(match (common == a.len(), common == b.len()) {
                    (true, true) => Some(Ordering::Equal),
                    (true, false) => Some(Ordering::Less),
                    (false, true) => Some(Ordering::Greater),
                    (false, false) => None,
                });
            }
            (Val::List(a), Val::List(b)) => Some((Rc::clone(a), Rc::clone(b))),
            (Val::Tuple(a), Val::Tuple(b)) => {
                for (x, y) in a.items.iter().zip(&b.items) {
                    if !self.equal(x, y, depth + 1)? {
                        return self.order_at(x, y, op, depth + 1);
                    }
                }
                return Ok(Some(a.items.len().cmp(&b.items.len())));
            }
            _ => None,
        };
        let Some((a, b)) = items else {
            return Err(Fault::raise(
                "TypeError",
                format!(
                    "'{op}' not supported between instances of '{}' and '{}'",
                    left.type_name(),
                    right.type_name()
                ),
            ));
        };
        let (a, b) = (a.borrow(), b.borrow());
        for (x, y) in a.iter().zip(b.iter()) {
            if !self.equal(x, y, depth + 1)? {
                return self.order_at(x, y, op, depth + 1);
            }
        }
        Ok(Some(a.len().cmp(&b.len())))
    }

    pub(crate) fn contains(&mut self, holder: &Val, item: &Val) -> Result<bool, Fault> {
        match holder {
            Val::Str(s) => {
                let Some(part) = item.as_str() else {
                    return Err(Fault::raise(
                        "TypeError",
                        format!(
                            "'in <string>' requires string as left operand, not {}",
                            item.type_name()
                        ),
                    ));
                };
                self.burn(1 + s.text.len() / 64)?;
                Ok(s.text.contains(part))
            }
            Val::Dict(d) | Val::Set(d) => {
                let key = item.key()?;
                Ok(d.borrow().contains_key(&key))
            }
            Val::Range(..) => {
                let found = self.items(holder)?;
                for v in &found {
                    if self.equal(v, item, 0)? {
                        return Ok(true);
                    }
                }
                Ok(false)
            }
            Val::List(l) => {
                let mut at = 0;
                while let Some(v) = l.get(at) {
                    if self.equal(&v, item, 0)? {
                        return Ok(true);
                    }
                    at += 1;
                }
                Ok(false)
            }
            Val::Tuple(t) => {
                for v in &t.items {
                    if self.equal(v, item, 0)? {
                        return Ok(true);
                    }
                }
                Ok(false)
            }
            other => Err(Fault::raise(
                "TypeError",
                format!("argument of type '{}' is not iterable", other.type_name()),
            )),
        }
    }

    /// A stable merge sort whose comparisons may fail.
    pub(crate) fn sort(
        &mut self,
        items: Vec<Val>,
        key: Option<&Val>,
        reverse: bool,
    ) -> Result<Vec<Val>, Fault> {
        // The keyed pairs, twice while merging, and the items.
        let bytes = items.len() * std::mem::size_of::<Val>() * 5;
        self.holding(bytes, |i| i.sort_held(items, key, reverse))
    }

    fn sort_held(
        &mut self,
        items: Vec<Val>,
        key: Option<&Val>,
        reverse: bool,
    ) -> Result<Vec<Val>, Fault> {
        let mut pairs = Vec::with_capacity(items.len());
        for item in items {
            let by = match key {
                Some(f) if !matches!(f, Val::None) => self.invoke(f, vec![item.clone()])?,
                _ => item.clone(),
            };
            pairs.push((by, item));
        }
        // Reversed twice, so equal items keep their order.
        if reverse {
            pairs.reverse();
        }
        let mut width = 1;
        while width < pairs.len() {
            let mut merged = Vec::with_capacity(pairs.len());
            let mut rest = pairs.into_iter().peekable();
            while rest.peek().is_some() {
                let mut a = rest
                    .by_ref()
                    .take(width)
                    .collect::<Vec<_>>()
                    .into_iter()
                    .peekable();
                let mut b = rest
                    .by_ref()
                    .take(width)
                    .collect::<Vec<_>>()
                    .into_iter()
                    .peekable();
                loop {
                    let take_b = match (a.peek(), b.peek()) {
                        (Some(x), Some(y)) => self.order(&y.0, &x.0, "<")? == Some(Ordering::Less),
                        (None, Some(_)) => true,
                        (Some(_), None) => false,
                        (None, None) => break,
                    };
                    merged.extend(if take_b { b.next() } else { a.next() });
                }
            }
            pairs = merged;
            width *= 2;
        }
        let mut out: Vec<Val> = pairs.into_iter().map(|(_, item)| item).collect();
        if reverse {
            out.reverse();
        }
        Ok(out)
    }
}
