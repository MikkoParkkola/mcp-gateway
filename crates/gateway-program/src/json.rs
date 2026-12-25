// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! Between JSON and program values. Both ways are bounded.

use std::rc::Rc;

use serde_json::{Map, Number, Value};

use crate::error::Fault;
use crate::value::{Alloc, Meter, Val};

const MAX_DEPTH: usize = 60;

pub(crate) fn to_val(meter: &Rc<Meter>, value: &Value) -> Result<Val, Fault> {
    to_val_at(meter, value, 0)
}

#[allow(clippy::cast_precision_loss)] // as Python reads a large JSON number
fn to_val_at(meter: &Rc<Meter>, value: &Value, depth: usize) -> Result<Val, Fault> {
    if depth > MAX_DEPTH * 2 {
        return Err(Fault::raise(
            "RecursionError",
            "the JSON is nested too deeply",
        ));
    }
    Ok(match value {
        Value::Null => Val::None,
        Value::Bool(b) => Val::Bool(*b),
        Value::Number(n) => match n.as_i64() {
            Some(i) => Val::Int(i),
            None => Val::Float(n.as_f64().unwrap_or(f64::NAN)),
        },
        Value::String(s) => meter.str(s.as_str())?,
        Value::Array(items) => {
            let out = meter.list_obj(Vec::new())?;
            for item in items {
                out.push(to_val_at(meter, item, depth + 1)?)?;
            }
            Val::List(out)
        }
        Value::Object(map) => {
            let out = meter.dict_obj()?;
            for (key, item) in map {
                let key = meter.str(key.as_str())?;
                out.insert(key.key()?, key, to_val_at(meter, item, depth + 1)?)?;
            }
            Val::Dict(out)
        }
    })
}

/// A value as JSON, refused past `budget` bytes. Shared parts count each
/// time they are written, so a small value cannot unfold into a huge one.
pub(crate) fn from_val(value: &Val, budget: usize) -> Result<Value, Fault> {
    let mut left = budget;
    from_val_at(value, &mut left, 0)
}

fn from_val_at(value: &Val, left: &mut usize, depth: usize) -> Result<Value, Fault> {
    if depth > MAX_DEPTH {
        return Err(Fault::raise(
            "RecursionError",
            "the value is nested too deeply for JSON",
        ));
    }
    let cost = 2 + value.as_str().map_or(6, str::len);
    *left = left.checked_sub(cost).ok_or_else(|| {
        Fault::raise(
            "ValueError",
            "the value is too large; keep only the fields you need",
        )
    })?;
    let mut array = |items: &[Val]| {
        items
            .iter()
            .map(|v| from_val_at(v, left, depth + 1))
            .collect::<Result<Vec<_>, _>>()
            .map(Value::Array)
    };
    Ok(match value {
        Val::None => Value::Null,
        Val::Bool(b) => Value::Bool(*b),
        Val::Int(i) => Value::from(*i),
        // JSON has no NaN or infinity.
        Val::Float(f) => Number::from_f64(*f).map_or(Value::Null, Value::Number),
        Val::Str(s) => Value::String(s.text.to_string()),
        Val::List(l) => array(&l.borrow())?,
        Val::Tuple(t) => array(&t.items)?,
        Val::Set(s) => {
            let items: Vec<Val> = s.borrow().values().map(|(k, _)| k.clone()).collect();
            array(&items)?
        }
        Val::Dict(d) => {
            let mut out = Map::new();
            for (key, item) in d.borrow().values() {
                let name = match key {
                    Val::Str(s) => s.text.to_string(),
                    Val::None => "null".to_owned(),
                    Val::Bool(b) => b.to_string(),
                    other => crate::text::str_of(other)?,
                };
                *left = left.saturating_sub(name.len());
                out.insert(name, from_val_at(item, left, depth + 1)?);
            }
            Value::Object(out)
        }
        Val::Range(a, b, c) => {
            let len = crate::value::range_len(*a, *b, *c);
            *left = left
                .checked_sub(len.saturating_mul(4))
                .ok_or_else(|| Fault::raise("ValueError", "the range is too large"))?;
            let mut at = *a;
            Value::Array(
                (0..len)
                    .map(|_| {
                        let here = at;
                        at = at.saturating_add(*c);
                        Value::from(here)
                    })
                    .collect(),
            )
        }
        other => Value::String(crate::text::str_of(other)?),
    })
}
