// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! Run-time values and the memory meter.
//!
//! Growth reserves its bytes on the [`Meter`] first; a drop gives them back,
//! never recursing: members go to a bin emptied in a loop, a cycle's at the end.

use std::cell::{Cell, RefCell};
use std::rc::{Rc, Weak};

use indexmap::IndexMap;

use crate::ast::{FuncDef, Name};
use crate::error::{Fault, Raised};

/// What one stored value costs beside its own bytes.
const SLOT: usize = std::mem::size_of::<Val>();
/// A dict entry: the hashed key, the stored pair and the table's own words.
const ENTRY: usize = SLOT * 2 + std::mem::size_of::<Key>() + 24;
/// The fixed part of any shared object, with its registry entry.
const OBJECT: usize = 96;

pub(crate) type Table = IndexMap<Key, (Val, Val)>;

#[derive(Clone)]
pub(crate) enum Val {
    None,
    Bool(bool),
    Int(i64),
    Float(f64),
    Str(Rc<StrObj>),
    List(Rc<ListObj>),
    Tuple(Rc<TupleObj>),
    Dict(Rc<DictObj>),
    Set(Rc<DictObj>),
    Range(i64, i64, i64),
    Func(Rc<FuncObj>),
    Native(&'static str),
    Method(Rc<MethodObj>),
    Module(&'static str),
    Exc(Rc<ExcObj>),
    Date(crate::dates::Date),
    Delta(i64),
    Pattern(Rc<PatternObj>),
    Match(Rc<MatchObj>),
}

/// A value usable as a dict key or set member.
#[derive(Clone, PartialEq, Eq)]
pub(crate) enum Key {
    None,
    Int(i64),
    Float(u64),
    Str(StrKey),
    Tuple(Vec<Key>),
    Date(crate::dates::Date),
    Delta(i64),
}

/// A shared string compared by its text.
#[derive(Clone)]
pub(crate) struct StrKey(pub(crate) Rc<StrObj>);

impl PartialEq for StrKey {
    fn eq(&self, other: &Self) -> bool {
        self.0.text == other.0.text
    }
}
impl Eq for StrKey {}
impl std::hash::Hash for Key {
    fn hash<H: std::hash::Hasher>(&self, state: &mut H) {
        match self {
            Self::None => state.write_u8(0),
            Self::Int(i) => {
                state.write_u8(1);
                state.write_i64(*i);
            }
            Self::Float(bits) => {
                state.write_u8(2);
                state.write_u64(*bits);
            }
            Self::Str(s) => TextKey(&s.0.text).hash(state),
            Self::Tuple(keys) => {
                state.write_u8(4);
                for key in &**keys {
                    key.hash(state);
                }
            }
            Self::Date(d) => {
                state.write_u8(5);
                state.write_i64(d.seconds());
            }
            Self::Delta(s) => {
                state.write_u8(6);
                state.write_i64(*s);
            }
        }
    }
}

impl Key {
    /// Bytes a key holds beside its table slot.
    fn weight(&self) -> usize {
        match self {
            Self::Tuple(keys) => {
                keys.len() * std::mem::size_of::<Self>()
                    + keys.iter().map(Self::weight).sum::<usize>()
            }
            _ => 0,
        }
    }
}

/// Lets a table be read by plain text, without building a value.
pub(crate) struct TextKey<'a>(pub(crate) &'a str);

impl std::hash::Hash for TextKey<'_> {
    fn hash<H: std::hash::Hasher>(&self, state: &mut H) {
        state.write_u8(3);
        self.0.hash(state);
    }
}

impl indexmap::Equivalent<Key> for TextKey<'_> {
    fn equivalent(&self, key: &Key) -> bool {
        matches!(key, Key::Str(s) if &*s.0.text == self.0)
    }
}

pub(crate) struct StrObj {
    pub(crate) text: Box<str>,
    /// Length in characters; equal to the byte length for ASCII text.
    pub(crate) chars: usize,
    meter: Rc<Meter>,
}

impl Drop for StrObj {
    fn drop(&mut self) {
        self.meter.give_back(OBJECT + self.text.len());
    }
}

pub(crate) struct ListObj {
    items: RefCell<Vec<Val>>,
    meter: Rc<Meter>,
}

impl ListObj {
    pub(crate) fn borrow(&self) -> std::cell::Ref<'_, Vec<Val>> {
        self.items.borrow()
    }

    pub(crate) fn len(&self) -> usize {
        self.items.borrow().len()
    }

    pub(crate) fn get(&self, at: usize) -> Option<Val> {
        self.items.borrow().get(at).cloned()
    }

    /// Add one item, reserving first when the storage must grow.
    pub(crate) fn push(&self, value: Val) -> Result<(), Fault> {
        let mut items = self.items.borrow_mut();
        if items.len() == items.capacity() {
            let more = items.capacity().max(4);
            self.meter.take(more * SLOT)?;
            items.reserve_exact(more);
        }
        items.push(value);
        Ok(())
    }

    /// Change the items in place. The edit must not grow the storage.
    pub(crate) fn edit<T>(&self, change: impl FnOnce(&mut Vec<Val>) -> T) -> T {
        let mut items = self.items.borrow_mut();
        let before = items.capacity();
        let out = change(&mut items);
        debug_assert!(items.capacity() <= before);
        let kept = items.capacity();
        drop(items);
        self.meter.give_back(before.saturating_sub(kept) * SLOT);
        out
    }

    /// Swap in `fresh`, a vector metered by [`Meter::list`]'s rules.
    pub(crate) fn replace(&self, fresh: Vec<Val>) -> Result<(), Fault> {
        self.meter.take(fresh.capacity() * SLOT)?;
        let old = std::mem::replace(&mut *self.items.borrow_mut(), fresh);
        self.meter.give_back(old.capacity() * SLOT);
        self.meter.bin(old);
        Ok(())
    }
}

impl Drop for ListObj {
    fn drop(&mut self) {
        let items = self.items.take();
        self.meter.give_back(OBJECT + items.capacity() * SLOT);
        self.meter.bin(items);
    }
}

pub(crate) struct TupleObj {
    pub(crate) items: Vec<Val>,
    meter: Rc<Meter>,
}

impl Drop for TupleObj {
    fn drop(&mut self) {
        let items = std::mem::take(&mut self.items);
        self.meter.give_back(OBJECT + items.capacity() * SLOT);
        self.meter.bin(items);
    }
}

pub(crate) struct DictObj {
    table: RefCell<Table>,
    /// `defaultdict`'s factory; `Counter` answers 0 without one.
    pub(crate) factory: RefCell<Option<Val>>,
    pub(crate) counter: bool,
    /// Entries the meter was charged for.
    charged: Cell<usize>,
    /// Bytes charged for tuple keys.
    keys: Cell<usize>,
    meter: Rc<Meter>,
}

impl DictObj {
    pub(crate) fn borrow(&self) -> std::cell::Ref<'_, Table> {
        self.table.borrow()
    }

    pub(crate) fn len(&self) -> usize {
        self.table.borrow().len()
    }

    pub(crate) fn get(&self, key: &Key) -> Option<Val> {
        self.table.borrow().get(key).map(|(_, v)| v.clone())
    }

    pub(crate) fn get_text(&self, key: &str) -> Option<Val> {
        self.table
            .borrow()
            .get(&TextKey(key))
            .map(|(_, v)| v.clone())
    }

    pub(crate) fn insert(&self, key: Key, stored: Val, value: Val) -> Result<(), Fault> {
        let mut table = self.table.borrow_mut();
        if let Some(slot) = table.get_mut(&key) {
            let old = std::mem::replace(&mut slot.1, value);
            drop(table);
            drop(old);
            return Ok(());
        }
        if table.len() == self.charged.get() {
            let more = self.charged.get().max(4);
            self.meter.take(more * ENTRY)?;
            self.charged.set(self.charged.get() + more);
        }
        let weight = key.weight();
        self.meter.take(weight)?;
        self.keys.set(self.keys.get() + weight);
        table.insert(key, (stored, value));
        Ok(())
    }

    pub(crate) fn remove(&self, key: &Key) -> Option<(Val, Val)> {
        let gone = self.table.borrow_mut().shift_remove(key);
        if gone.is_some() {
            self.unweigh(key.weight());
        }
        gone
    }

    pub(crate) fn pop_last(&self) -> Option<(Val, Val)> {
        let (key, pair) = self.table.borrow_mut().pop()?;
        self.unweigh(key.weight());
        Some(pair)
    }

    fn unweigh(&self, bytes: usize) {
        self.keys.set(self.keys.get().saturating_sub(bytes));
        self.meter.give_back(bytes);
    }

    pub(crate) fn clear(&self) {
        let old = self.table.take();
        self.meter
            .give_back(self.charged.replace(0) * ENTRY + self.keys.replace(0));
        self.meter
            .bin(old.into_values().flat_map(|(k, v)| [k, v]).collect());
    }
}

impl Drop for DictObj {
    fn drop(&mut self) {
        self.clear();
        self.meter.give_back(OBJECT);
        if let Some(factory) = self.factory.take() {
            self.meter.bin(vec![factory]);
        }
    }
}

/// One function's variables.
pub(crate) struct Scope {
    pub(crate) vars: RefCell<std::collections::HashMap<Name, Val>>,
    pub(crate) parent: Option<Rc<Scope>>,
    /// Names assigned here; reading one before it is set is an error.
    pub(crate) def: Option<Rc<FuncDef>>,
    meter: Rc<Meter>,
}

impl Scope {
    pub(crate) fn set(&self, name: &Name, value: Val) -> Result<(), Fault> {
        let mut vars = self.vars.borrow_mut();
        if let Some(slot) = vars.get_mut(name) {
            let old = std::mem::replace(slot, value);
            drop(vars);
            drop(old);
            return Ok(());
        }
        self.meter.take(ENTRY)?;
        vars.insert(Rc::clone(name), value);
        Ok(())
    }

    fn clear(&self) {
        let vars = self.vars.take();
        self.meter.give_back(vars.len() * ENTRY);
        self.meter.bin(vars.into_values().collect());
    }

    pub(crate) fn remove(&self, name: &str) -> Option<Val> {
        let gone = self.vars.borrow_mut().remove(name);
        if gone.is_some() {
            self.meter.give_back(ENTRY);
        }
        gone
    }
}

impl Drop for Scope {
    fn drop(&mut self) {
        self.clear();
        self.meter.give_back(OBJECT);
    }
}

pub(crate) struct FuncObj {
    pub(crate) def: Rc<FuncDef>,
    pub(crate) defaults: Vec<Option<Val>>,
    pub(crate) scope: Rc<Scope>,
    meter: Rc<Meter>,
}

impl Drop for FuncObj {
    fn drop(&mut self) {
        let defaults = std::mem::take(&mut self.defaults);
        self.meter.give_back(OBJECT + defaults.capacity() * SLOT);
        self.meter.bin(defaults.into_iter().flatten().collect());
    }
}

pub(crate) struct MatchObj {
    pub(crate) groups: Vec<Option<(String, i64, i64)>>,
    pub(crate) names: Vec<(String, usize)>,
    charged: usize,
    meter: Rc<Meter>,
}

impl Drop for MatchObj {
    fn drop(&mut self) {
        self.meter.give_back(self.charged);
    }
}

/// A value's method, not yet called.
pub(crate) struct MethodObj {
    pub(crate) on: Val,
    pub(crate) name: Name,
    meter: Rc<Meter>,
}

impl Drop for MethodObj {
    fn drop(&mut self) {
        self.meter.give_back(OBJECT);
    }
}

/// A caught or constructed exception.
pub(crate) struct ExcObj {
    pub(crate) raised: Raised,
    meter: Rc<Meter>,
}

impl Drop for ExcObj {
    fn drop(&mut self) {
        self.meter
            .give_back(OBJECT + self.raised.message.len() + self.raised.kind.len());
    }
}

/// What a compiled pattern may occupy; the `regex` crate is held to it.
pub(crate) const PATTERN_BYTES: usize = 512 * 1024;

pub(crate) struct PatternObj {
    pub(crate) regex: regex::Regex,
    meter: Rc<Meter>,
}

impl Drop for PatternObj {
    fn drop(&mut self) {
        self.meter.give_back(PATTERN_BYTES);
    }
}

enum Tracked {
    List(Weak<ListObj>),
    Dict(Weak<DictObj>),
    Scope(Weak<Scope>),
}

impl Tracked {
    fn live(&self) -> bool {
        match self {
            Self::List(w) => w.strong_count() > 0,
            Self::Dict(w) => w.strong_count() > 0,
            Self::Scope(w) => w.strong_count() > 0,
        }
    }
}

/// Counts live bytes and owns everything that could form a cycle.
pub(crate) struct Meter {
    limit: usize,
    used: Cell<usize>,
    peak: Cell<usize>,
    bin: RefCell<Vec<Val>>,
    emptying: Cell<bool>,
    tracked: RefCell<Vec<Tracked>>,
    prune_at: Cell<usize>,
}

impl Meter {
    pub(crate) fn new(limit: usize) -> Self {
        Self {
            limit,
            used: Cell::new(0),
            peak: Cell::new(0),
            bin: RefCell::default(),
            emptying: Cell::new(false),
            tracked: RefCell::default(),
            prune_at: Cell::new(1024),
        }
    }

    pub(crate) fn peak(&self) -> usize {
        self.peak.get()
    }

    /// Reserve `bytes`, or end the run.
    pub(crate) fn take(&self, bytes: usize) -> Result<(), Fault> {
        let used = self.used.get().saturating_add(bytes);
        if used > self.limit {
            return Err(Fault::memory(self.limit));
        }
        self.used.set(used);
        self.peak.set(self.peak.get().max(used));
        Ok(())
    }

    /// Whether `bytes` more would fit, reserving nothing.
    pub(crate) fn fits(&self, bytes: usize) -> Result<(), Fault> {
        if self.used.get().saturating_add(bytes) > self.limit {
            return Err(Fault::memory(self.limit));
        }
        Ok(())
    }

    pub(crate) fn give_back(&self, bytes: usize) {
        self.used.set(self.used.get().saturating_sub(bytes));
    }

    /// Drop `values` without recursion: nested members join the same loop.
    fn bin(&self, mut values: Vec<Val>) {
        self.bin.borrow_mut().append(&mut values);
        if self.emptying.replace(true) {
            return;
        }
        loop {
            let next = self.bin.borrow_mut().pop();
            match next {
                Some(value) => drop(value),
                None => break,
            }
        }
        self.bin.borrow_mut().shrink_to(1024);
        self.emptying.set(false);
    }

    fn track(&self, entry: Tracked) {
        let mut tracked = self.tracked.borrow_mut();
        tracked.push(entry);
        if tracked.len() >= self.prune_at.get() {
            tracked.retain(Tracked::live);
            self.prune_at.set((tracked.len() * 2).max(1024));
        }
    }

    /// Empty every container still alive, so no cycle outlives the run.
    pub(crate) fn release_all(&self) {
        let tracked = self.tracked.take();
        for entry in tracked {
            match entry {
                Tracked::List(w) => {
                    if let Some(list) = w.upgrade() {
                        let items = list.items.take();
                        self.give_back(items.capacity() * SLOT);
                        self.bin(items);
                    }
                }
                Tracked::Dict(w) => {
                    if let Some(dict) = w.upgrade() {
                        dict.clear();
                        let factory = dict.factory.take();
                        self.bin(factory.into_iter().collect());
                    }
                }
                Tracked::Scope(w) => {
                    if let Some(scope) = w.upgrade() {
                        scope.clear();
                    }
                }
            }
        }
    }
}

/// Constructors. They live on `Rc<Meter>` because every object keeps one.
pub(crate) trait Alloc {
    fn str(&self, text: impl Into<Box<str>>) -> Result<Val, Fault>;
    fn list(&self, items: Vec<Val>) -> Result<Val, Fault>;
    fn list_obj(&self, items: Vec<Val>) -> Result<Rc<ListObj>, Fault>;
    fn tuple(&self, items: Vec<Val>) -> Result<Val, Fault>;
    fn dict_obj(&self) -> Result<Rc<DictObj>, Fault>;
    fn dict_with(&self, factory: Option<Val>, counter: bool) -> Result<Rc<DictObj>, Fault>;
    fn scope(
        &self,
        parent: Option<Rc<Scope>>,
        def: Option<Rc<FuncDef>>,
    ) -> Result<Rc<Scope>, Fault>;
    fn func(
        &self,
        def: Rc<FuncDef>,
        defaults: Vec<Option<Val>>,
        scope: Rc<Scope>,
    ) -> Result<Val, Fault>;
    fn matched(
        &self,
        groups: Vec<Option<(String, i64, i64)>>,
        names: Vec<(String, usize)>,
    ) -> Result<Val, Fault>;
    fn method(&self, on: Val, name: Name) -> Result<Val, Fault>;
    fn exception(&self, raised: Raised) -> Result<Val, Fault>;
    fn pattern(&self, regex: regex::Regex) -> Result<Rc<PatternObj>, Fault>;
}

impl Alloc for Rc<Meter> {
    fn str(&self, text: impl Into<Box<str>>) -> Result<Val, Fault> {
        let text = text.into();
        self.take(OBJECT + text.len())?;
        let chars = text.chars().count();
        Ok(Val::Str(Rc::new(StrObj {
            text,
            chars,
            meter: Rc::clone(self),
        })))
    }

    fn list(&self, items: Vec<Val>) -> Result<Val, Fault> {
        self.list_obj(items).map(Val::List)
    }

    fn list_obj(&self, items: Vec<Val>) -> Result<Rc<ListObj>, Fault> {
        self.take(OBJECT + items.capacity() * SLOT)?;
        let list = Rc::new(ListObj {
            items: RefCell::new(items),
            meter: Rc::clone(self),
        });
        self.track(Tracked::List(Rc::downgrade(&list)));
        Ok(list)
    }

    fn tuple(&self, items: Vec<Val>) -> Result<Val, Fault> {
        self.take(OBJECT + items.capacity() * SLOT)?;
        Ok(Val::Tuple(Rc::new(TupleObj {
            items,
            meter: Rc::clone(self),
        })))
    }

    fn dict_obj(&self) -> Result<Rc<DictObj>, Fault> {
        self.dict_with(None, false)
    }

    fn dict_with(&self, factory: Option<Val>, counter: bool) -> Result<Rc<DictObj>, Fault> {
        self.take(OBJECT)?;
        let dict = Rc::new(DictObj {
            table: RefCell::default(),
            factory: RefCell::new(factory),
            counter,
            charged: Cell::new(0),
            keys: Cell::new(0),
            meter: Rc::clone(self),
        });
        self.track(Tracked::Dict(Rc::downgrade(&dict)));
        Ok(dict)
    }

    fn scope(
        &self,
        parent: Option<Rc<Scope>>,
        def: Option<Rc<FuncDef>>,
    ) -> Result<Rc<Scope>, Fault> {
        self.take(OBJECT)?;
        let scope = Rc::new(Scope {
            vars: RefCell::default(),
            parent,
            def,
            meter: Rc::clone(self),
        });
        self.track(Tracked::Scope(Rc::downgrade(&scope)));
        Ok(scope)
    }

    fn func(
        &self,
        def: Rc<FuncDef>,
        defaults: Vec<Option<Val>>,
        scope: Rc<Scope>,
    ) -> Result<Val, Fault> {
        self.take(OBJECT + defaults.capacity() * SLOT)?;
        Ok(Val::Func(Rc::new(FuncObj {
            def,
            defaults,
            scope,
            meter: Rc::clone(self),
        })))
    }

    fn matched(
        &self,
        groups: Vec<Option<(String, i64, i64)>>,
        names: Vec<(String, usize)>,
    ) -> Result<Val, Fault> {
        let charged = OBJECT
            + groups
                .iter()
                .flatten()
                .map(|(s, _, _)| s.len() + 48)
                .sum::<usize>();
        self.take(charged)?;
        Ok(Val::Match(Rc::new(MatchObj {
            groups,
            names,
            charged,
            meter: Rc::clone(self),
        })))
    }

    fn method(&self, on: Val, name: Name) -> Result<Val, Fault> {
        self.take(OBJECT)?;
        Ok(Val::Method(Rc::new(MethodObj {
            on,
            name,
            meter: Rc::clone(self),
        })))
    }

    fn exception(&self, raised: Raised) -> Result<Val, Fault> {
        self.take(OBJECT + raised.message.len() + raised.kind.len())?;
        Ok(Val::Exc(Rc::new(ExcObj {
            raised,
            meter: Rc::clone(self),
        })))
    }

    fn pattern(&self, regex: regex::Regex) -> Result<Rc<PatternObj>, Fault> {
        self.take(PATTERN_BYTES)?;
        Ok(Rc::new(PatternObj {
            regex,
            meter: Rc::clone(self),
        }))
    }
}

impl Val {
    pub(crate) fn type_name(&self) -> &'static str {
        match self {
            Self::None => "NoneType",
            Self::Bool(_) => "bool",
            Self::Int(_) => "int",
            Self::Float(_) => "float",
            Self::Str(_) => "str",
            Self::List(_) => "list",
            Self::Tuple(_) => "tuple",
            Self::Dict(_) => "dict",
            Self::Set(_) => "set",
            Self::Range(..) => "range",
            Self::Func(_) | Self::Native(_) | Self::Method(_) => "function",
            Self::Module(_) => "module",
            Self::Exc(_) => "Exception",
            Self::Date(d) => d.type_name(),
            Self::Delta(_) => "timedelta",
            Self::Pattern(_) => "Pattern",
            Self::Match(_) => "Match",
        }
    }

    pub(crate) fn truthy(&self) -> bool {
        match self {
            Self::None => false,
            Self::Bool(b) => *b,
            Self::Int(i) | Self::Delta(i) => *i != 0,
            Self::Float(f) => *f != 0.0,
            Self::Str(s) => !s.text.is_empty(),
            Self::List(l) => l.len() > 0,
            Self::Tuple(t) => !t.items.is_empty(),
            Self::Dict(d) | Self::Set(d) => d.len() > 0,
            Self::Range(start, stop, step) => range_len(*start, *stop, *step) > 0,
            _ => true,
        }
    }

    pub(crate) fn as_str(&self) -> Option<&str> {
        match self {
            Self::Str(s) => Some(&s.text),
            _ => None,
        }
    }

    /// The value as a dict key; unhashable values are refused as Python does.
    pub(crate) fn key(&self) -> Result<Key, Fault> {
        self.key_at(0)
    }

    fn key_at(&self, depth: usize) -> Result<Key, Fault> {
        if depth > 32 {
            return Err(Fault::raise("RecursionError", "a key is nested too deeply"));
        }
        Ok(match self {
            Self::None => Key::None,
            Self::Bool(b) => Key::Int(i64::from(*b)),
            Self::Int(i) => Key::Int(*i),
            Self::Float(f) => match float_as_int(*f) {
                Some(i) => Key::Int(i),
                None => Key::Float(f.to_bits()),
            },
            Self::Str(s) => Key::Str(StrKey(Rc::clone(s))),
            Self::Tuple(t) => {
                if t.items.len() > 64 {
                    return Err(Fault::raise("TypeError", "a tuple key is too long"));
                }
                Key::Tuple(
                    t.items
                        .iter()
                        .map(|v| v.key_at(depth + 1))
                        .collect::<Result<_, _>>()?,
                )
            }
            Self::Date(d) => Key::Date(*d),
            Self::Delta(s) => Key::Delta(*s),
            other => {
                return Err(Fault::raise(
                    "TypeError",
                    format!("unhashable type: '{}'", other.type_name()),
                ));
            }
        })
    }
}

/// `f` as an integer when it is one exactly.
#[allow(clippy::cast_possible_truncation)] // in range by the check
pub(crate) fn float_as_int(f: f64) -> Option<i64> {
    const EDGE: f64 = 9_007_199_254_740_992.0;
    (f.fract() == 0.0 && f.abs() <= EDGE).then_some(f as i64)
}

pub(crate) fn range_len(start: i64, stop: i64, step: i64) -> usize {
    let (start, stop, step) = (i128::from(start), i128::from(stop), i128::from(step));
    let span = if step > 0 { stop - start } else { start - stop };
    if span <= 0 || step == 0 {
        return 0;
    }
    let count = (span + step.abs() - 1) / step.abs();
    usize::try_from(count).unwrap_or(usize::MAX)
}
