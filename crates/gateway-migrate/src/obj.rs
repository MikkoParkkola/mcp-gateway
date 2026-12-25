// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! Reading a mapping without letting a key pass unseen.
//!
//! A newer version of a product may add a restriction this crate has never
//! heard of. Reading only the keys one knows would drop it in silence, so a
//! reader asks [`Obj::unread`] at the end, and an entry with an unread key is
//! not trusted: its server stays off, or its person gets nothing.

use std::cell::RefCell;
use std::collections::BTreeSet;

use serde_json::{Map, Value};

/// One mapping, and which of its keys were asked for.
pub struct Obj<'a> {
    map: &'a Map<String, Value>,
    seen: RefCell<BTreeSet<String>>,
}

impl<'a> Obj<'a> {
    /// `value` as a mapping.
    pub fn new(value: &'a Value) -> Option<Self> {
        value.as_object().map(|map| Self {
            map,
            seen: RefCell::default(),
        })
    }

    /// `value` as a mapping, or an error that says where it stands.
    pub fn need(value: &'a Value, at: &str) -> Result<Self, String> {
        Self::new(value).ok_or_else(|| format!("{at} should be a mapping of names to values"))
    }

    /// The value of `key`; null counts as absent.
    pub fn get(&self, key: &str) -> Option<&'a Value> {
        self.seen.borrow_mut().insert(key.to_owned());
        self.map.get(key).filter(|v| !v.is_null())
    }

    /// The first of `keys` that is set.
    pub fn first(&self, keys: &[&str]) -> Option<&'a Value> {
        let found: Vec<_> = keys.iter().filter_map(|k| self.get(k)).collect();
        found.first().copied()
    }

    /// The text of `key`.
    pub fn str(&self, key: &str) -> Option<&'a str> {
        self.get(key).and_then(Value::as_str)
    }

    /// The truth of `key`, spelled as a database dump may.
    pub fn bool(&self, key: &str) -> Option<bool> {
        self.get(key).and_then(truth)
    }

    /// The number of `key`, also when it is written as text.
    pub fn num(&self, key: &str) -> Option<f64> {
        self.get(key).and_then(number)
    }

    /// The texts in the list `key`: `None` when it is absent, an error when
    /// it holds anything else.
    pub fn list(&self, key: &str) -> Result<Option<Vec<String>>, String> {
        let Some(value) = self.get(key) else {
            return Ok(None);
        };
        texts(value)
            .map(Some)
            .ok_or_else(|| format!("{key} should be a list of names"))
    }

    /// Mark `keys` as known and of no consequence to who may call what.
    pub fn skip(&self, keys: &[&str]) {
        let mut seen = self.seen.borrow_mut();
        seen.extend(keys.iter().map(|k| (*k).to_owned()));
    }

    /// Keys that are set and nobody asked for.
    pub fn unread(&self) -> Vec<String> {
        let seen = self.seen.borrow();
        self.map
            .iter()
            .filter(|(k, v)| !seen.contains(*k) && !empty(v))
            .map(|(k, _)| k.clone())
            .collect()
    }
}

/// Null, false, and empty lists, mappings and texts say nothing.
pub fn empty(value: &Value) -> bool {
    match value {
        Value::Null | Value::Bool(false) => true,
        Value::String(s) => s.is_empty(),
        Value::Array(a) => a.is_empty(),
        Value::Object(o) => o.is_empty(),
        _ => false,
    }
}

/// A yes or no, also as a database's `t` and `f` or a word.
pub fn truth(value: &Value) -> Option<bool> {
    match value {
        Value::Bool(b) => Some(*b),
        Value::String(s) => match s.to_ascii_lowercase().as_str() {
            "t" | "true" | "yes" | "on" | "1" => Some(true),
            "f" | "false" | "no" | "off" | "0" => Some(false),
            _ => None,
        },
        Value::Number(n) => n.as_i64().map(|n| n != 0),
        _ => None,
    }
}

/// A number, also as text.
pub fn number(value: &Value) -> Option<f64> {
    match value {
        Value::Number(n) => n.as_f64(),
        Value::String(s) => s.trim().parse().ok().filter(|n: &f64| n.is_finite()),
        _ => None,
    }
}

/// The texts of a list, `None` when it is not a list of texts.
pub fn texts(value: &Value) -> Option<Vec<String>> {
    value
        .as_array()?
        .iter()
        .map(|v| v.as_str().map(str::to_owned))
        .collect()
}
