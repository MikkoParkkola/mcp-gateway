// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! A `(String, String)` map key looked up by two borrowed names, so finding
//! a pair that is already counted copies neither.

use std::borrow::Borrow;
use std::hash::{Hash, Hasher};

/// Two names read as one key, owned or borrowed. It hashes and compares as
/// the tuple of its names, as the stored key does: what `Borrow` requires.
pub(super) trait Pair {
    fn names(&self) -> (&str, &str);
}

impl Pair for (String, String) {
    fn names(&self) -> (&str, &str) {
        (&self.0, &self.1)
    }
}

impl Pair for (&str, &str) {
    fn names(&self) -> (&str, &str) {
        *self
    }
}

impl Hash for dyn Pair + '_ {
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.names().hash(state);
    }
}

impl PartialEq for dyn Pair + '_ {
    fn eq(&self, other: &Self) -> bool {
        self.names() == other.names()
    }
}

impl Eq for dyn Pair + '_ {}

impl<'a> Borrow<dyn Pair + 'a> for (String, String) {
    fn borrow(&self) -> &(dyn Pair + 'a) {
        self
    }
}

/// `pair` as the key it is looked up by.
pub(super) fn view<'a>(pair: &'a (&'a str, &'a str)) -> &'a (dyn Pair + 'a) {
    pair
}

/// The key `pair` is stored under.
pub(super) fn owned(pair: &(dyn Pair + '_)) -> (String, String) {
    let (first, second) = pair.names();
    (first.to_owned(), second.to_owned())
}
