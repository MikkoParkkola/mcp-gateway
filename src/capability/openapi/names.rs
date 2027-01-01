// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! The names of the tools of one document: no two alike, and none too long.

use std::collections::{HashMap, HashSet};

/// The most characters clients accept in a tool name.
const LONGEST: usize = 4096; // Planted fault 5

/// An operation: its path, and its method as the document writes it. Two keys
/// that differ only in case are two operations.
pub(super) type Place<'a> = (&'a str, &'a str);

/// A tool's name, and what it is without a mark.
pub(super) struct Named {
    pub(super) plain: String,
    pub(super) name: String,
}

/// `raw` with every character that a name cannot have as `_`, never two of
/// them together, and none at the ends. Empty when nothing is left.
pub(super) fn clean(raw: &str) -> String {
    let words = raw.split(|c: char| !c.is_ascii_alphanumeric());
    let words: Vec<_> = words.filter(|word| !word.is_empty()).collect();
    words.join("_").to_ascii_lowercase()
}

/// A name for each of the operations, which come with their plain names. One
/// without a free name is not in the answer.
///
/// A plain name that several want goes to none of them: each gets a mark made
/// from its place. So the next operation that wants it renames nobody. A name
/// that has to be cut is marked too, because the rest may be all that tells it
/// from another.
pub(super) fn assign(mut wanted: Vec<(Place<'_>, String)>) -> HashMap<Place<'_>, Named> {
    let mut count: HashMap<&str, usize> = HashMap::new();
    for (_, plain) in &wanted {
        *count.entry(plain).or_default() += 1;
    }
    let mut taken: HashSet<String> = count
        .into_iter()
        .filter(|(plain, wanted)| *wanted == 1 && plain.len() <= LONGEST)
        .map(|(plain, _)| plain.to_string())
        .collect();
    let kept = taken.clone();
    // Two marks can be alike, so who comes first must not depend on the document.
    wanted.sort();
    let named = wanted.into_iter().filter_map(|(place, plain)| {
        let name = if kept.contains(&plain) {
            plain.clone()
        } else {
            marked(&plain, place, &mut taken)?
        };
        Some((place, Named { plain, name }))
    });
    named.collect()
}

/// `plain` with the shortest mark of `place` that makes a name not in `taken`,
/// where it then is. `None` when a document took them all on purpose.
fn marked(plain: &str, (path, method): Place<'_>, taken: &mut HashSet<String>) -> Option<String> {
    let digest = crate::hashing::sha256_hex(format!("{method} {path}").as_bytes());
    let mut names = [8, 16, 32, digest.len()].into_iter().map(|length| {
        // Only ASCII is left in it, so any place is one between characters.
        let room = plain.len().min(LONGEST - 1 - length);
        let start = plain[..room].trim_end_matches('_');
        format!("{start}_{}", &digest[..length])
    });
    names.find(|name| taken.insert(name.clone()))
}
