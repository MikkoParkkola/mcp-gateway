// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! The early "no" of [`respelled`] changes no answer: it is compared with the
//! same function without it.

use super::{fit, has_other_spellings, is_separator, respelled, word_starts};
use crate::config::QualifiedTool;
use crate::security::policy::ToolPolicyConfig;

/// The reference: [`respelled`] without its look at the first letters.
fn respelled_in_full(pattern: &str, name: &str) -> bool {
    if !has_other_spellings(pattern) {
        return false;
    }
    let name = name.as_bytes();
    let mut at = 0;
    let mut broken = false;
    let mut parts = pattern.split('*').map(str::as_bytes).enumerate().peekable();
    while let Some((i, part)) = parts.next() {
        let (first, last) = (i == 0, parts.peek().is_none());
        let word_before = !first && part.first().copied().is_some_and(is_separator);
        let word_after = !last && part.last().copied().is_some_and(is_separator);
        let needs_text = broken && word_before;
        let latest = if first { 0 } else { name.len() };
        let end = (at..=latest)
            .filter(|&start| !needs_text || name[at..start].iter().any(|b| !is_separator(*b)))
            .filter(|&start| !word_before || word_starts(name, start))
            .filter_map(|start| fit(part, name, start))
            .find(|&end| {
                (!word_after || word_starts(name, end))
                    && (!last || name[end..].iter().copied().all(is_separator))
            });
        let Some(end) = end else {
            return false;
        };
        at = end;
        broken = word_after;
    }
    true
}

/// Small and capital letters, a digit, every separator, the star and a letter
/// outside ASCII.
const ALPHABET: [char; 11] = ['a', 'A', 'b', 'B', '1', '.', '_', '-', '/', '*', 'é'];

/// Every text over [`ALPHABET`] of up to `longest` characters, the empty one
/// included.
fn texts(longest: usize) -> Vec<String> {
    let mut all = vec![String::new()];
    let mut stems = all.clone();
    for _ in 0..longest {
        stems = stems
            .iter()
            .flat_map(|stem| ALPHABET.map(|letter| format!("{stem}{letter}")))
            .collect();
        all.extend_from_slice(&stems);
    }
    all
}

/// A fixed sequence of numbers, so a failure repeats.
struct Numbers(u64);

impl Numbers {
    fn below(&mut self, limit: usize) -> usize {
        // xorshift64
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        usize::try_from(self.0 >> 33).expect("31 bits") % limit
    }

    fn text(&mut self, longest: usize) -> String {
        let length = self.below(longest + 1);
        (0..length)
            .map(|_| ALPHABET[self.below(ALPHABET.len())])
            .collect()
    }

    /// A name close to what `pattern` asks for: stars filled with text, cases
    /// swapped, separators changed, dropped and added, the start included.
    fn name_for(&mut self, pattern: &str) -> String {
        let mut name = String::new();
        for letter in pattern.chars() {
            if self.below(6) == 0 {
                name.push(['.', '_', '-', '/'][self.below(4)]);
            }
            match letter {
                '*' => name.push_str(&self.text(3)),
                '.' | '_' | '-' | '/' if self.below(3) == 0 => {}
                _ if self.below(3) == 0 => name.push(letter.to_ascii_uppercase()),
                _ if self.below(3) == 0 => name.push(letter.to_ascii_lowercase()),
                _ => name.push(letter),
            }
        }
        name
    }
}

#[test]
fn the_early_no_agrees_on_every_short_text() {
    let texts = texts(3);
    let mut held = 0_usize;
    for pattern in &texts {
        for name in &texts {
            let expected = respelled_in_full(pattern, name);
            assert_eq!(respelled(pattern, name), expected, "{pattern:?} {name:?}");
            held += usize::from(expected);
        }
    }
    assert!(held > 1_000, "the texts must match often: {held}");
}

#[test]
fn the_early_no_agrees_on_longer_names_made_from_the_pattern() {
    let mut numbers = Numbers(0x9E37_79B9_7F4A_7C15);
    let (mut held, mut refused) = (0_usize, 0_usize);
    for _ in 0..60_000 {
        let pattern = numbers.text(10);
        let name = numbers.name_for(&pattern);
        let expected = respelled_in_full(&pattern, &name);
        assert_eq!(respelled(&pattern, &name), expected, "{pattern:?} {name:?}");
        if expected {
            held += 1;
        } else {
            refused += 1;
        }
    }
    assert!(
        held > 5_000 && refused > 5_000,
        "both answers must occur often: {held} and {refused}"
    );
}

#[test]
fn the_early_no_agrees_on_the_built_in_denies() {
    const SERVER: &str = "files";
    let mut names: Vec<String> = [
        "search",
        "read_file",
        "readFile",
        "list_directory",
        "get_weather",
        "evaluate",
        "evaluate_script",
        "shutdown_status",
        "runCommands",
        "create_pull_request",
        "search_query",
        "",
        "_",
    ]
    .map(str::to_owned)
    .to_vec();
    let denies = ToolPolicyConfig::default_denies();
    for deny in denies {
        let joined: String = deny.split('_').collect();
        names.extend([
            (*deny).to_owned(),
            deny.to_uppercase(),
            deny.replace('_', "-"),
            deny.replace('_', "."),
            format!("_{deny}"),
            format!("{deny}/"),
            format!("{deny}s"),
            joined,
        ]);
    }
    let mut held = 0_usize;
    for deny in denies {
        for pattern in [(*deny).to_owned(), format!("{SERVER}:{deny}")] {
            for name in &names {
                for name in [name.clone(), format!("{SERVER}:{name}")] {
                    assert_eq!(
                        respelled(&pattern, &name),
                        respelled_in_full(&pattern, &name),
                        "{pattern:?} {name:?}"
                    );
                }
                let expected = respelled_in_full(&pattern, name)
                    || pattern.split_once(':').is_some_and(|(server, rest)| {
                        server == SERVER && respelled_in_full(rest, name)
                    });
                let tool = QualifiedTool::new(SERVER, name);
                assert_eq!(
                    tool.respelled_as(&pattern),
                    expected,
                    "{pattern:?} {name:?}"
                );
                held += usize::from(expected);
            }
        }
    }
    assert!(
        held >= denies.len() * 2 * 7,
        "every deny must hold for its own spellings: {held}"
    );
}
