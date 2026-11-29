// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! Row W13: everything a caller can see of the wiping owners is pinned as
//! text, so a new way for the bytes to leave cannot land quietly. Bodies are
//! not pinned; the behaviour rows judge them.

use std::path::{Path, PathBuf};

use syn::spanned::Spanned as _;

use crate::test_source_text::{sanitize, test_only};

const OWNER_FILE: &str = "src/wiped_bytes.rs";
const OWNER_TYPES: [&str; 3] = ["WipedBytes", "WipedText", "RawBytes"];

fn crate_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}

fn read(path: &Path) -> String {
    std::fs::read_to_string(path).unwrap_or_else(|e| panic!("read {}: {e}", path.display()))
}

/// The text of `src` between two span positions, whitespace runs collapsed.
fn between(src: &str, from: proc_macro2::LineColumn, to: proc_macro2::LineColumn) -> String {
    let offset = |at: proc_macro2::LineColumn| {
        let line_start: usize = src
            .split_inclusive('\n')
            .take(at.line - 1)
            .map(str::len)
            .sum();
        let in_line = src[line_start..]
            .char_indices()
            .nth(at.column)
            .map_or(src.len() - line_start, |(i, _)| i);
        line_start + in_line
    };
    src[offset(from)..offset(to)]
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
}

/// Whether `text` names an owner type as a whole word.
fn names_an_owner(text: &str) -> bool {
    OWNER_TYPES.iter().any(|name| {
        text.match_indices(name).any(|(at, _)| {
            let before = text[..at].chars().next_back();
            let after = text[at + name.len()..].chars().next();
            let word = |c: Option<char>| c.is_some_and(|c| c.is_alphanumeric() || c == '_');
            !word(before) && !word(after)
        })
    })
}

/// `text` without its comment lines, whitespace runs collapsed: a doc edit
/// is not a surface change.
fn pinned(text: &str) -> String {
    text.lines()
        .filter(|line| !line.trim_start().starts_with("//"))
        .flat_map(str::split_whitespace)
        .collect::<Vec<_>>()
        .join(" ")
}

/// The owner file's surface, one entry per item header (each impl method as
/// "impl header / method signature"), and the child modules or includes it
/// declares. Its test module is the one item skipped.
fn owner_surface(src: &str) -> (Vec<String>, Vec<String>) {
    let file = syn::parse_file(src).expect("the owner file parses");
    let text = |from: proc_macro2::Span, to: proc_macro2::LineColumn| {
        pinned(&between(src, from.start(), to))
    };
    let mut surface = Vec::new();
    let mut children = Vec::new();
    for item in &file.items {
        match item {
            syn::Item::Mod(m) if m.ident == "tests" && test_only(&m.attrs) => {}
            syn::Item::Mod(m) => children.push(format!("mod {}", m.ident)),
            syn::Item::Macro(m) if m.mac.path.is_ident("include") => {
                children.push("include!".to_owned());
            }
            syn::Item::Fn(f) => surface.push(text(item.span(), f.block.span().start())),
            syn::Item::Impl(i) => {
                let header = text(item.span(), i.brace_token.span.open().start());
                for inner in &i.items {
                    let end = match inner {
                        syn::ImplItem::Fn(f) => f.block.span().start(),
                        other => other.span().end(),
                    };
                    surface.push(format!("{header} / {}", text(inner.span(), end)));
                }
                surface.push(header);
            }
            other => surface.push(text(other.span(), other.span().end())),
        }
    }
    (surface, children)
}

/// Where `word` starts in `text` as a whole word.
fn word_starts<'a>(text: &'a str, word: &'a str) -> impl Iterator<Item = usize> + 'a {
    let part = |c: Option<char>| c.is_some_and(|c| c.is_alphanumeric() || c == '_');
    text.match_indices(word)
        .map(|(at, _)| at)
        .filter(move |&at| {
            !part(text[..at].chars().next_back()) && !part(text[at + word.len()..].chars().next())
        })
}

/// The block that opens at the first `{` from `at`, through its matching `}`.
fn block_from(text: &str, at: usize) -> &str {
    let Some(open) = text[at..].find('{').map(|i| at + i) else {
        return &text[at..];
    };
    let mut depth = 0usize;
    for (i, c) in text[open..].char_indices() {
        match c {
            '{' => depth += 1,
            '}' => {
                depth -= 1;
                if depth == 0 {
                    return &text[at..=open + i];
                }
            }
            _ => {}
        }
    }
    &text[at..]
}

/// Every production and test file in src but the owner file, comments and
/// literals blanked, keyed by its path from the crate root.
fn other_files() -> Vec<(String, String)> {
    let root = crate_root();
    let mut files = Vec::new();
    crate::test_source_files::rust_files(&root.join("src"), &mut files);
    files.sort();
    files
        .into_iter()
        .map(|path| {
            let key = path
                .strip_prefix(&root)
                .unwrap_or(&path)
                .to_string_lossy()
                .replace('\\', "/");
            (key, sanitize(&read(&path)))
        })
        .filter(|(key, _)| key != OWNER_FILE)
        .collect()
}

/// W13 (b): the owner file declares no child module but its tests, and
/// includes no file: a child module could read the private field.
#[test]
fn w13_b_the_owner_file_has_no_child_module() {
    let (_, children) = owner_surface(&read(&crate_root().join(OWNER_FILE)));
    assert!(
        children.is_empty(),
        "child modules or includes: {children:?}"
    );
}

/// W13 (c): outside the owner file, no impl header names an owner type, for
/// the type itself, behind a reference, or inside the trait's parameters.
#[test]
fn w13_c_no_impl_elsewhere_names_an_owner() {
    let mut hits = Vec::new();
    for (key, text) in other_files() {
        for at in word_starts(&text, "impl") {
            // An impl item starts its line; `impl Trait` in a signature does not.
            let line = &text[text[..at].rfind('\n').map_or(0, |i| i + 1)..at];
            if !matches!(line.trim(), "" | "unsafe") {
                continue;
            }
            let end = text[at..].find(['{', ';']).map_or(text.len(), |i| at + i);
            if names_an_owner(&text[at..end]) {
                hits.push(format!("{key}: {}", pinned(&text[at..end])));
            }
        }
    }
    assert!(hits.is_empty(), "impls naming an owner: {hits:#?}");
}

/// W13 (d): the owner file allows no unsafe code.
#[test]
fn w13_d_the_owner_file_allows_no_unsafe() {
    let text = sanitize(&read(&crate_root().join(OWNER_FILE)));
    assert!(
        !pinned(&text).replace(' ', "").contains("allow(unsafe_code"),
        "the owner file allows unsafe code"
    );
}

/// W13 (e): `Debug`, both forms, prints a length and never the bytes.
#[test]
fn w13_e_debug_prints_no_bytes() {
    let marker = b"W13-e-marker".to_vec();
    let owner = crate::wiped_bytes::WipedBytes::new(marker);
    for shown in [format!("{owner:?}"), format!("{owner:#?}")] {
        assert!(!shown.contains("W13-e-marker"), "{shown}");
        assert!(shown.contains("12"), "the length is shown: {shown}");
    }
}

/// W13 (f): outside the owner file, no unsafe block, function or impl names
/// an owner type. Unsafe code that reaches an owner without naming it is the
/// stated limit.
#[test]
fn w13_f_no_unsafe_elsewhere_names_an_owner() {
    let mut hits = Vec::new();
    for (key, text) in other_files() {
        for at in word_starts(&text, "unsafe") {
            if names_an_owner(block_from(&text, at)) {
                hits.push(format!("{key}: unsafe at byte {at}"));
            }
        }
    }
    assert!(hits.is_empty(), "unsafe code naming an owner: {hits:#?}");
}
