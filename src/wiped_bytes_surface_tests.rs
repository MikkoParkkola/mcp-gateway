// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! Row W13: everything a caller can see of the wiping owners is pinned as
//! text, so a new way for the bytes to leave cannot land quietly. Bodies are
//! not pinned; the behaviour rows judge them.

use std::path::{Path, PathBuf};

use syn::spanned::Spanned as _;

use crate::test_source_text::{exactly_test, sanitize, test_only};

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

fn drop_docs(attrs: &mut Vec<syn::Attribute>) {
    attrs.retain(|attr| !attr.path().is_ident("doc"));
}

fn drop_field_docs(fields: &mut syn::Fields) {
    for field in fields.iter_mut() {
        drop_docs(&mut field.attrs);
    }
}

/// The attributes of `item`, for the item kinds that carry them.
fn item_attrs_mut(item: &mut syn::Item) -> Option<&mut Vec<syn::Attribute>> {
    use syn::Item as I;
    Some(match item {
        I::Const(i) => &mut i.attrs,
        I::Enum(i) => &mut i.attrs,
        I::ExternCrate(i) => &mut i.attrs,
        I::Fn(i) => &mut i.attrs,
        I::ForeignMod(i) => &mut i.attrs,
        I::Impl(i) => &mut i.attrs,
        I::Macro(i) => &mut i.attrs,
        I::Mod(i) => &mut i.attrs,
        I::Static(i) => &mut i.attrs,
        I::Struct(i) => &mut i.attrs,
        I::Trait(i) => &mut i.attrs,
        I::TraitAlias(i) => &mut i.attrs,
        I::Type(i) => &mut i.attrs,
        I::Union(i) => &mut i.attrs,
        I::Use(i) => &mut i.attrs,
        _ => return None,
    })
}

/// Steps 2 to 4 of the normaliser over `items`, at any depth: an item under
/// exactly `cfg(test)` goes, doc attributes go, every function body is
/// emptied. Macros are opaque to the parser and are kept whole.
fn strip_items(items: &mut Vec<syn::Item>) {
    items.retain_mut(|item| item_attrs_mut(item).is_none_or(|attrs| !exactly_test(attrs)));
    for item in items.iter_mut() {
        if let Some(attrs) = item_attrs_mut(item) {
            drop_docs(attrs);
        }
        match item {
            syn::Item::Fn(f) => f.block.stmts.clear(),
            syn::Item::Impl(i) => {
                i.items
                    .retain(|inner| !exactly_test(impl_item_attrs(inner)));
                for inner in &mut i.items {
                    strip_impl_item(inner);
                }
            }
            syn::Item::Trait(t) => {
                t.items
                    .retain(|inner| !exactly_test(trait_item_attrs(inner)));
                for inner in &mut t.items {
                    if let syn::TraitItem::Fn(f) = inner {
                        drop_docs(&mut f.attrs);
                        if let Some(body) = &mut f.default {
                            body.stmts.clear();
                        }
                    } else if let syn::TraitItem::Const(c) = inner {
                        drop_docs(&mut c.attrs);
                    } else if let syn::TraitItem::Type(t) = inner {
                        drop_docs(&mut t.attrs);
                    }
                }
            }
            syn::Item::Mod(m) => {
                if let Some((_, inner)) = &mut m.content {
                    strip_items(inner);
                }
            }
            syn::Item::Struct(s) => drop_field_docs(&mut s.fields),
            syn::Item::Union(u) => {
                for field in &mut u.fields.named {
                    drop_docs(&mut field.attrs);
                }
            }
            syn::Item::Enum(e) => {
                for variant in &mut e.variants {
                    drop_docs(&mut variant.attrs);
                    drop_field_docs(&mut variant.fields);
                }
            }
            _ => {}
        }
    }
}

fn impl_item_attrs(item: &syn::ImplItem) -> &[syn::Attribute] {
    match item {
        syn::ImplItem::Const(i) => &i.attrs,
        syn::ImplItem::Fn(i) => &i.attrs,
        syn::ImplItem::Type(i) => &i.attrs,
        syn::ImplItem::Macro(i) => &i.attrs,
        _ => &[],
    }
}

fn trait_item_attrs(item: &syn::TraitItem) -> &[syn::Attribute] {
    match item {
        syn::TraitItem::Const(i) => &i.attrs,
        syn::TraitItem::Fn(i) => &i.attrs,
        syn::TraitItem::Type(i) => &i.attrs,
        syn::TraitItem::Macro(i) => &i.attrs,
        _ => &[],
    }
}

fn strip_impl_item(item: &mut syn::ImplItem) {
    match item {
        syn::ImplItem::Fn(f) => {
            drop_docs(&mut f.attrs);
            f.block.stmts.clear();
        }
        syn::ImplItem::Const(c) => drop_docs(&mut c.attrs),
        syn::ImplItem::Type(t) => drop_docs(&mut t.attrs),
        syn::ImplItem::Macro(m) => drop_docs(&mut m.attrs),
        _ => {}
    }
}

/// The normalised surface of a Rust source text (erratum 2, section 3): parse,
/// drop exact-`cfg(test)` items, drop doc attributes (the file's own too),
/// empty every function body, print the rest as tokens.
fn normalised_surface(src: &str) -> String {
    use quote::ToTokens as _;
    let mut file = syn::parse_file(src).expect("the source parses");
    drop_docs(&mut file.attrs);
    strip_items(&mut file.items);
    file.to_token_stream().to_string()
}

/// SHA-256 of `surface`'s UTF-8 bytes, as lowercase hex.
fn surface_hash(surface: &str) -> String {
    use sha2::Digest as _;
    hex::encode(sha2::Sha256::digest(surface.as_bytes()))
}

/// The surface with a line break after each `;`, `{` and `}`, for reading
/// only: the breaks are never in the hashed bytes.
fn readable(surface: &str) -> String {
    surface
        .replace("; ", ";\n")
        .replace("{ ", "{\n")
        .replace("} ", "}\n")
}

/// The SHA-256 of the owner file's normalised surface. Set from the printed
/// surface of a run on the finished tree, read against the owner file's diff.
const SURFACE_SHA256: &str = "af3a3e9b8cd003666aa198e996e7a76c5a953d91bcbba9fef417b13e3675166e";

/// W13 (a): the owner surface hashes to the pinned constant. On failure the
/// surface, its hash and the pinned hash are printed, so the CI log shows
/// what changed.
#[test]
fn w13_a_the_owner_surface_hashes_to_the_pin() {
    let surface = normalised_surface(&read(&crate_root().join(OWNER_FILE)));
    let hash = surface_hash(&surface);
    assert!(
        hash == SURFACE_SHA256,
        "the owner surface changed.\nsurface:\n{}\nits hash: {hash}\npinned:   {SURFACE_SHA256}",
        readable(&surface)
    );
}

/// Hashes two snippets and checks they hash `alike` or not; on a miss both
/// normalised forms are printed.
fn check_pair(label: &str, first: &str, second: &str, alike: bool) {
    let (one, two) = (normalised_surface(first), normalised_surface(second));
    let same = surface_hash(&one) == surface_hash(&two);
    assert!(
        same == alike,
        "{label}: expected {} hashes\n one: {one}\n two: {two}",
        if alike { "equal" } else { "different" }
    );
}

/// Paired fixtures, the D cases: each pair differs by one surface form, and
/// the hashes must differ.
#[test]
fn w13_a_pairs_that_must_hash_apart() {
    let apart = |label: &str, first: &str, second: &str| check_pair(label, first, second, false);
    apart(
        "D7 an added trailing comma is a token",
        "fn add(x: u8, y: u8) {}",
        "fn add(x: u8, y: u8,) {}",
    );
    apart(
        "D1 a one-element tuple is not a paren",
        "fn pick() -> (i32,) { todo!() }",
        "fn pick() -> (i32) { todo!() }",
    );
    apart(
        "D2 mut keeps its own token",
        "fn take(mut buf: String) {}",
        "fn take(mutbuf: String) {}",
    );
    apart(
        "D5 a const block",
        "struct Grid([u8; { WIDTH }]);",
        "struct Grid([u8; { WIDTH * 2 }]);",
    );
    apart(
        "D4 a token inside macro_rules",
        "macro_rules! twice { ($e:expr) => { $e * 2 }; }",
        "macro_rules! twice { ($e:expr) => { $e * 3 }; }",
    );
    apart(
        "D4 a token inside thread_local",
        "thread_local! { static COUNT: u32 = 0; }",
        "thread_local! { static COUNT: u32 = 9; }",
    );
    apart(
        "D6 an attribute on a fn",
        "#[must_use] fn a() -> u8 { 0 }",
        "#[must_use = \"keep\"] fn a() -> u8 { 0 }",
    );
    apart(
        "D6 an attribute on an impl",
        "#[allow(unused)] impl Pump {}",
        "#[allow(clippy::all)] impl Pump {}",
    );
    apart(
        "D6 an attribute on a field",
        "struct Tank { #[allow(unused)] level: u16 }",
        "struct Tank { #[allow(dead_code)] level: u16 }",
    );
    apart(
        "D6 the second of two attributes",
        "#[inline] #[cold] fn b() {}",
        "#[inline] #[track_caller] fn b() {}",
    );
    let base = "struct Kept;";
    for gate in [
        "cfg(feature = \"test\")",
        "cfg(all(test, unix))",
        "cfg_attr(test, inline)",
        "cfg(any(test, unix))",
        "cfg(not(test))",
    ] {
        for shown in ["pub(crate) ", ""] {
            let grown = format!("{base}\n#[{gate}] {shown}mod extra {{ fn helper() {{}} }}");
            apart(
                &format!("D3 a {shown}module under {gate} stays"),
                base,
                &grown,
            );
        }
    }
}

/// Paired fixtures, the E cases: each pair differs only by what the
/// normaliser ignores, and the hashes must be equal.
#[test]
fn w13_a_pairs_that_must_hash_alike() {
    let alike = |label: &str, first: &str, second: &str| check_pair(label, first, second, true);
    alike(
        "E4 relaid out, no token changed",
        "fn mix(left: u8) -> u8 { left }",
        "fn mix (\n left : u8 ) -> u8 {left}",
    );
    alike(
        "E1 line and block comments",
        "struct Plain;",
        "// above\nstruct Plain; /* after */",
    );
    alike(
        "E2 an item's doc reworded",
        "/// old words\nstruct Noted;",
        "/// new words\nstruct Noted;",
    );
    alike(
        "E2 a field's doc reworded",
        "struct Box2 { /// width\n w: u8 }",
        "struct Box2 { /// how wide\n w: u8 }",
    );
    alike(
        "E2 the file's own doc reworded",
        "//! first\nstruct Top;",
        "//! second\nstruct Top;",
    );
    alike(
        "E3 a free fn body",
        "fn count() -> u8 { 1 }",
        "fn count() -> u8 { 2 + 2 }",
    );
    alike(
        "E3 a method body",
        "impl Gauge { fn read(&self) -> u8 { 1 } }",
        "impl Gauge { fn read(&self) -> u8 { 7 } }",
    );
    alike(
        "E3 a trait default body",
        "trait Bell { fn ring(&self) { let _ = 1; } }",
        "trait Bell { fn ring(&self) {} }",
    );
    let base = "struct Kept;";
    for shown in ["", "pub(crate) "] {
        let grown = format!("{base}\n#[cfg(test)] {shown}mod checks {{ fn probe() {{}} }}");
        alike(
            &format!("E5 a {shown}module under exactly cfg(test) leaves"),
            base,
            &grown,
        );
    }
}

/// Every impl in a source whose header (generics, trait and self type) names
/// an owner, at any depth, with whether it sits inside a function body. The
/// parser sees past layout, so an attribute or a module opener on the same
/// line hides nothing. Macro bodies stay opaque to it: W13 (c)'s text scan
/// covers impls written inside a macro.
fn owner_impls(src: &str) -> Vec<(bool, String)> {
    #[derive(Default)]
    struct Finder {
        bodies: usize,
        found: Vec<(bool, String)>,
    }
    impl<'ast> syn::visit::Visit<'ast> for Finder {
        fn visit_block(&mut self, block: &'ast syn::Block) {
            self.bodies += 1;
            syn::visit::visit_block(self, block);
            self.bodies -= 1;
        }
        fn visit_item_impl(&mut self, item: &'ast syn::ItemImpl) {
            use quote::ToTokens as _;
            let of = item
                .trait_
                .as_ref()
                .map(|(_, path, _)| path.to_token_stream());
            let header = format!(
                "impl{} {} for {}",
                item.generics.to_token_stream(),
                of.unwrap_or_default(),
                item.self_ty.to_token_stream()
            );
            if names_an_owner(&header) {
                self.found.push((self.bodies > 0, header));
            }
            syn::visit::visit_item_impl(self, item);
        }
    }
    let file = syn::parse_file(src).unwrap_or_else(|e| panic!("the source parses: {e}"));
    let mut finder = Finder::default();
    syn::visit::Visit::visit_file(&mut finder, &file);
    finder.found
}

/// The finder can say yes: an impl behind an attribute inside a one-line
/// module, and one declared in a function body, are both found, and an impl
/// of another type is not.
#[test]
fn owner_impls_sees_past_layout_and_into_bodies() {
    let found = owner_impls(
        "mod m { #[allow(unused)] impl Clone for WipedBytes { } }\n\
         fn f() { impl WipedText { pub fn leak(&self) {} } }\n\
         impl Other {}\n",
    );
    let places: Vec<bool> = found.iter().map(|(in_body, _)| *in_body).collect();
    assert_eq!(places, [false, true], "{found:#?}");
}

/// W13 (a), the body limit: the hash empties function bodies, so an impl
/// declared inside one would change no hashed byte. None may name an owner.
#[test]
fn w13_a_no_owner_impl_hides_in_an_owner_file_body() {
    let hidden: Vec<String> = owner_impls(&read(&crate_root().join(OWNER_FILE)))
        .into_iter()
        .filter_map(|(in_body, header)| in_body.then_some(header))
        .collect();
    assert!(
        hidden.is_empty(),
        "owner impls inside a function body: {hidden:#?}"
    );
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
/// Two readers, both must find nothing: the text scan (it sees impls written
/// inside macros) and the parser (`owner_impls`; it sees past layout).
#[test]
fn w13_c_no_impl_elsewhere_names_an_owner() {
    let mut hits = Vec::new();
    for (key, text) in other_files() {
        for header in impl_text_hits(&text) {
            hits.push(format!("{key}: {header}"));
        }
        for (_, header) in owner_impls(&read(&crate_root().join(&key))) {
            hits.push(format!("{key}: {header}"));
        }
    }
    assert!(hits.is_empty(), "impls naming an owner: {hits:#?}");
}

/// W13 (c)'s text scan over one sanitized source: each impl header that
/// starts its line and names an owner.
fn impl_text_hits(text: &str) -> Vec<String> {
    let mut hits = Vec::new();
    for at in word_starts(text, "impl") {
        // An impl item starts its line; `impl Trait` in a signature does not.
        let line = &text[text[..at].rfind('\n').map_or(0, |i| i + 1)..at];
        if !matches!(line.trim(), "" | "unsafe") {
            continue;
        }
        let end = text[at..].find(['{', ';']).map_or(text.len(), |i| at + i);
        if names_an_owner(&text[at..end]) {
            hits.push(pinned(&text[at..end]));
        }
    }
    hits
}

/// W13 (d): the owner file allows no unsafe code.
#[test]
fn w13_d_the_owner_file_allows_no_unsafe() {
    let text = sanitize(&read(&crate_root().join(OWNER_FILE)));
    assert!(!allows_unsafe(&text), "the owner file allows unsafe code");
}

/// W13 (d)'s check over one sanitized source.
fn allows_unsafe(text: &str) -> bool {
    pinned(text).replace(' ', "").contains("allow(unsafe_code")
}

/// W13 (e): `Debug`, both forms, prints a length and never the bytes.
#[test]
fn w13_e_debug_prints_no_bytes() {
    let marker = b"W13-e-marker".to_vec();
    let owner = crate::wiped_bytes::WipedBytes::new(marker);
    for shown in [format!("{owner:?}"), format!("{owner:#?}")] {
        assert!(debug_hides(&shown, "W13-e-marker", 12), "{shown}");
    }
}

/// W13 (e)'s judgement of one `Debug` text: it shows the length and not the
/// marker.
fn debug_hides(shown: &str, marker: &str, len: usize) -> bool {
    !shown.contains(marker) && shown.contains(&len.to_string())
}

/// W13 (f): outside the owner file, no unsafe block, function or impl names
/// an owner type. Unsafe code that reaches an owner without naming it is the
/// stated limit.
#[test]
fn w13_f_no_unsafe_elsewhere_names_an_owner() {
    let mut hits = Vec::new();
    for (key, text) in other_files() {
        for at in unsafe_text_hits(&text) {
            hits.push(format!("{key}: unsafe at byte {at}"));
        }
    }
    assert!(hits.is_empty(), "unsafe code naming an owner: {hits:#?}");
}

/// W13 (f)'s text scan over one sanitized source: where each `unsafe` whose
/// block or item names an owner starts.
fn unsafe_text_hits(text: &str) -> Vec<usize> {
    word_starts(text, "unsafe")
        .filter(|&at| names_an_owner(block_from(text, at)))
        .collect()
}

/// The cross-product sweep of every W13 text check against every hiding
/// form a seat named, in its own file (this one is near the size ceiling).
#[path = "wiped_bytes_surface_sweep_tests.rs"]
mod sweep;

/// Asks, for a concrete type, whether it implements a trait: the inherent
/// method exists only under the bound, and the trait's default answers
/// otherwise. Resolved at compile time on the named type, so a check is
/// exact and needs no extra crate.
struct Has<T>(std::marker::PhantomData<T>);

trait Lacks {
    fn has_display(&self) -> bool {
        false
    }
    fn has_deref(&self) -> bool {
        false
    }
    fn has_default(&self) -> bool {
        false
    }
    fn has_serialize(&self) -> bool {
        false
    }
    fn has_into(&self) -> bool {
        false
    }
    fn as_str_ref(&self) -> bool {
        false
    }
    fn borrow_str(&self) -> bool {
        false
    }
    fn has_index_all(&self) -> bool {
        false
    }
    fn has_iteration(&self) -> bool {
        false
    }
    fn as_bytes_ref(&self) -> bool {
        false
    }
}

impl<T> Lacks for Has<T> {}

// The probes below answer from the bound alone; `&self` is what lets the
// inherent method win over the `Lacks` default.
#[allow(clippy::unused_self)]
impl<T: std::fmt::Display> Has<T> {
    fn has_display(&self) -> bool {
        true
    }
}
#[allow(clippy::unused_self)]
impl<T: std::ops::Deref> Has<T> {
    fn has_deref(&self) -> bool {
        true
    }
}
#[allow(clippy::unused_self)]
impl<T: Default> Has<T> {
    fn has_default(&self) -> bool {
        true
    }
}
#[allow(clippy::unused_self)]
impl<T: serde::Serialize> Has<T> {
    fn has_serialize(&self) -> bool {
        true
    }
}
#[allow(clippy::unused_self)]
impl<T: Into<String>> Has<T> {
    fn has_into(&self) -> bool {
        true
    }
}
#[allow(clippy::unused_self)]
impl<T: AsRef<str>> Has<T> {
    fn as_str_ref(&self) -> bool {
        true
    }
}
#[allow(clippy::unused_self)]
impl<T: std::borrow::Borrow<str>> Has<T> {
    fn borrow_str(&self) -> bool {
        true
    }
}
#[allow(clippy::unused_self)]
impl<T: std::ops::Index<std::ops::RangeFull>> Has<T> {
    fn has_index_all(&self) -> bool {
        true
    }
}
#[allow(clippy::unused_self)]
impl<T: IntoIterator> Has<T> {
    fn has_iteration(&self) -> bool {
        true
    }
}
#[allow(clippy::unused_self)]
impl<T: AsRef<[u8]>> Has<T> {
    fn as_bytes_ref(&self) -> bool {
        true
    }
}

/// W7, the text owner's cases: no silent way out of a `WipedText`. It has no
/// `Display`, `Deref`, `Default`, `Serialize`, conversion into a `String`,
/// `AsRef<str>` or `Borrow<str>`, nor `Index`, `AsRef<[u8]>` or
/// `IntoIterator`. Each check has a twin that has the trait (`String`, or a
/// byte vector for iteration), which shows the check can say yes. And
/// `Debug`, both forms, prints a length.
#[test]
fn w7_the_text_owner_gives_no_silent_way_out() {
    use crate::wiped_bytes::WipedText;
    let text = Has::<WipedText>(std::marker::PhantomData);
    let twin = Has::<String>(std::marker::PhantomData);
    let checks = [
        ("Display", text.has_display(), twin.has_display()),
        ("Deref", text.has_deref(), twin.has_deref()),
        ("Default", text.has_default(), twin.has_default()),
        ("Serialize", text.has_serialize(), twin.has_serialize()),
        ("Into<String>", text.has_into(), twin.has_into()),
        ("AsRef<str>", text.as_str_ref(), twin.as_str_ref()),
        ("Borrow<str>", text.borrow_str(), twin.borrow_str()),
        ("Index<..>", text.has_index_all(), twin.has_index_all()),
        ("AsRef<[u8]>", text.as_bytes_ref(), twin.as_bytes_ref()),
        // `String` iterates neither owned nor borrowed; a byte vector does both.
        (
            "IntoIterator",
            text.has_iteration(),
            Has::<Vec<u8>>(std::marker::PhantomData).has_iteration(),
        ),
        (
            "IntoIterator for a borrow",
            Has::<&'static WipedText>(std::marker::PhantomData).has_iteration(),
            Has::<&'static Vec<u8>>(std::marker::PhantomData).has_iteration(),
        ),
    ];
    for (name, owner_has, twin_has) in checks {
        assert!(!owner_has, "WipedText implements {name}");
        assert!(twin_has, "the check for {name} cannot say yes");
    }
    let marked = WipedText::from("W7-marker".to_owned());
    for shown in [format!("{marked:?}"), format!("{marked:#?}")] {
        assert!(!shown.contains("W7-marker"), "{shown}");
        assert!(shown.contains('9'), "the length is shown: {shown}");
    }
}
