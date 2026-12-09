// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! W13's checks against every way a review found to hide an owner, in one
//! table, so the space is swept once instead of one hole per review. Each
//! form names the check it is for and whether that check must catch it (a
//! permitted twin must pass). A form a check misses today is listed in
//! `OWED`: the row fails when a new hole opens and when an owed one closes.

use std::collections::BTreeSet;

use super::walk::{Found, owner_names, refused_calls, walk, walk_tree};

/// The W13 check a form is judged by.
#[derive(Clone, Copy, Debug)]
enum Check {
    /// (c): an impl outside the owner file names an owner.
    Impl,
    /// (a), the body limit: an owner impl inside a function body.
    BodyImpl,
    /// (b): the owner file declares a child module or includes a file.
    Child,
    /// (d): the owner file allows unsafe code.
    Allow,
    /// (e): a `Debug` text of an owner holding `W13-e-marker` (12 bytes).
    Debug,
    /// (f): unsafe code outside the owner file names an owner.
    Unsafe,
    /// Which files W13 walks: a small tree, each file as `--- path` and its
    /// text, whose walk must or must not find an owner impl.
    Layout,
    /// M3: a macro definition able to emit a form, or a refused call.
    Macro,
    /// M3 in the owner file: only the call rule, with the owner file's
    /// exemption for listed macros.
    OwnerFile,
}

/// The `Debug` text of a real owner holding the 12-byte marker: the text
/// row (e) pins to its literal, so a form is judged by the owner itself.
fn debug_text() -> String {
    format!(
        "{:?}",
        crate::wiped_bytes::WipedBytes::new(b"W13-e-marker".to_vec())
    )
}

/// One fixture walked as a file of its own, and whether its macros fail M3:
/// no fixture definition is on the reviewed list, so one able to emit a form
/// fails, and the calls follow M3's rule.
fn walked(src: &str) -> (Found, bool) {
    let file = syn::parse_file(src).unwrap_or_else(|e| panic!("the fixture parses: {e}\n{src}"));
    let found = walk(&file, &owner_names(std::slice::from_ref(&file)));
    let local: BTreeSet<String> = found.macro_names.iter().cloned().collect();
    let listed: BTreeSet<String> = found
        .dangerous_defs
        .iter()
        .map(|d| d.name.clone())
        .collect();
    let refused = refused_calls("fixture", &found, &local, &listed);
    let macros = !found.dangerous_defs.is_empty() || !refused.is_empty();
    (found, macros)
}

/// Whether `check` catches `src`: a whole source file, or for `Debug` the
/// printed text.
fn caught(check: Check, src: &str) -> bool {
    if matches!(check, Check::Debug) {
        return src != debug_text();
    }
    if matches!(check, Check::Layout) {
        return tree_walk_finds_an_impl(src);
    }
    if matches!(check, Check::OwnerFile) {
        let file = syn::parse_file(src).expect("the fixture parses");
        let found = walk(&file, &owner_names(std::slice::from_ref(&file)));
        let local: BTreeSet<String> = found.macro_names.iter().cloned().collect();
        let listed: BTreeSet<String> = found
            .dangerous_defs
            .iter()
            .map(|d| d.name.clone())
            .collect();
        return !refused_calls(super::OWNER_FILE, &found, &local, &listed).is_empty();
    }
    let (found, macros) = walked(src);
    // Each check answers for itself: the macro gate counts only for Macro.
    match check {
        Check::Macro => macros,
        Check::Impl => !found.impls.is_empty(),
        Check::BodyImpl => !found.body_impls.is_empty(),
        Check::Child => !found.children.is_empty() || !found.include_renames.is_empty(),
        Check::Allow => !found.unsafe_allows.is_empty(),
        Check::Unsafe => !found.unsafes.is_empty(),
        Check::Debug | Check::Layout | Check::OwnerFile => unreachable!("judged above"),
    }
}

/// Writes the `--- path` blocks of `tree` into a fresh directory and walks it
/// as W13 walks the crate: whether any walked file holds an owner impl.
fn tree_walk_finds_an_impl(tree: &str) -> bool {
    let dir = tempfile::tempdir().expect("tempdir");
    for block in tree.split("--- ").filter(|b| !b.is_empty()) {
        let (path, text) = block.split_once('\n').expect("a path line");
        let file = dir.path().join(path);
        std::fs::create_dir_all(file.parent().expect("a parent")).expect("mkdir");
        std::fs::write(&file, text).expect("write");
    }
    walk_tree(dir.path())
        .iter()
        .any(|source| !source.found.impls.is_empty())
}

/// (name, check, must the check catch it, source or printed text).
const FORMS: &[(&str, Check, bool, &str)] = &[
    (
        "impl, plain",
        Check::Impl,
        true,
        "impl Clone for WipedBytes {}",
    ),
    (
        "impl, behind a reference",
        Check::Impl,
        true,
        "impl AsRef<[u8]> for &WipedBytes {}",
    ),
    (
        "impl, in the trait's parameters",
        Check::Impl,
        true,
        "impl From<WipedText> for String {}",
    ),
    (
        "impl, after an attribute on its line",
        Check::Impl,
        true,
        "#[allow(unused)] impl Clone for WipedBytes {}",
    ),
    (
        "impl, in a one-line module",
        Check::Impl,
        true,
        "mod m { impl Clone for WipedBytes {} }",
    ),
    (
        "impl, in a function body",
        Check::Impl,
        true,
        "fn f() { impl WipedText { fn leak(&self) {} } }",
    ),
    (
        "impl, by its full path",
        Check::Impl,
        true,
        "impl Clone for crate::wiped_bytes::WipedBytes {}",
    ),
    (
        "impl, from a macro, its own line",
        Check::Macro,
        true,
        "macro_rules! m {\n    () => {\n        impl Clone for WipedBytes {}\n    };\n}",
    ),
    (
        "impl, from a macro, one line",
        Check::Macro,
        true,
        "macro_rules! m { () => { impl Clone for WipedBytes {} }; }",
    ),
    (
        "impl, of a use-renamed owner",
        Check::Impl,
        true,
        "use crate::wiped_bytes::WipedBytes as Wb;\nimpl Clone for Wb {}",
    ),
    (
        "impl, twin: another type",
        Check::Impl,
        false,
        "impl Clone for Other {}",
    ),
    (
        "body impl, in a function",
        Check::BodyImpl,
        true,
        "fn f() { impl WipedText { fn leak(&self) {} } }",
    ),
    (
        "body impl, in a method",
        Check::BodyImpl,
        true,
        "impl Other { fn g(&self) { impl WipedBytes { fn leak(&self) {} } } }",
    ),
    (
        "body impl, from a macro",
        Check::Macro,
        true,
        "fn f() { m!(impl WipedBytes {}); }",
    ),
    (
        "body impl, of a use-renamed owner",
        Check::BodyImpl,
        true,
        "fn f() { use crate::wiped_bytes::WipedText as T; impl T { fn leak(&self) {} } }",
    ),
    (
        "body impl, twin: another type",
        Check::BodyImpl,
        false,
        "fn f() { impl Other {} }",
    ),
    (
        "body impl, twin: at the top level",
        Check::BodyImpl,
        false,
        "impl WipedBytes { fn new() {} }",
    ),
    ("child, a module file", Check::Child, true, "mod child;"),
    (
        "child, an inline module",
        Check::Child,
        true,
        "mod child {}",
    ),
    (
        "child, a module at a path",
        Check::Child,
        true,
        "#[path = \"x.rs\"]\nmod child;",
    ),
    ("child, include!", Check::Child, true, "include!(\"x.rs\");"),
    (
        "child, std::include!",
        Check::Child,
        true,
        "std::include!(\"x.rs\");",
    ),
    (
        "child, twin: the test module",
        Check::Child,
        false,
        "#[cfg(test)]\nmod tests {}",
    ),
    (
        "allow, alone",
        Check::Allow,
        true,
        "#![allow(unsafe_code)]\nfn f() {}",
    ),
    (
        "allow, through cfg_attr",
        Check::Allow,
        true,
        "#![cfg_attr(all(), allow(unsafe_code))]\nfn f() {}",
    ),
    (
        "allow, second in a group",
        Check::Allow,
        true,
        "#![allow(dead_code, unsafe_code)]\nfn f() {}",
    ),
    (
        "allow, as expect",
        Check::Allow,
        true,
        "#![expect(unsafe_code)]\nfn f() {}",
    ),
    (
        "allow, twin: another lint",
        Check::Allow,
        false,
        "#![allow(dead_code)]\nfn f() {}",
    ),
    (
        "debug, the marker",
        Check::Debug,
        true,
        "WipedBytes(\"W13-e-marker\") len 12",
    ),
    (
        "debug, decimal bytes",
        Check::Debug,
        true,
        "WipedBytes([87, 49, 51, 45, 101, 45, 109, 97, 114, 107, 101, 114]) len 12",
    ),
    (
        "debug, hex bytes",
        Check::Debug,
        true,
        "WipedBytes(5731332d652d6d61726b6572) len 12",
    ),
    (
        "debug, twin: the length",
        Check::Debug,
        false,
        "WipedBytes { len: 12, .. }",
    ),
    (
        "unsafe, a block",
        Check::Unsafe,
        true,
        "fn f(x: &u8) { unsafe { let _ = x as *const u8 as *const WipedBytes; } }",
    ),
    (
        "unsafe, a function's signature",
        Check::Unsafe,
        true,
        "unsafe fn f(x: &WipedBytes) {}",
    ),
    (
        "unsafe, an impl",
        Check::Unsafe,
        true,
        "unsafe impl Send for WipedBytes {}",
    ),
    (
        "unsafe, from a macro",
        Check::Macro,
        true,
        "macro_rules! m { () => { unsafe { let _: *const WipedBytes; } }; }",
    ),
    (
        "unsafe, after a const block",
        Check::Unsafe,
        true,
        "unsafe fn f(a: [u8; { 1 }], x: &WipedText) {}",
    ),
    (
        "unsafe, of a use-renamed owner",
        Check::Unsafe,
        true,
        "use crate::wiped_bytes::WipedBytes as Wb;\nfn f(x: &u8) { unsafe { let _ = x as *const u8 as *const Wb; } }",
    ),
    (
        "unsafe, twin: another type",
        Check::Unsafe,
        false,
        "fn f(x: &u8) { unsafe { let _ = x as *const u8; } }",
    ),
    // The mechanism erratum's added forms (M5).
    (
        "impl, of a type alias",
        Check::Impl,
        true,
        "type Wb = WipedBytes;\nimpl Clone for Wb {}",
    ),
    (
        "impl, of an alias of an alias",
        Check::Impl,
        true,
        "use crate::wiped_bytes::WipedBytes as A;\ntype B = A;\nimpl Clone for B {}",
    ),
    (
        "impl, from a type template called with an owner",
        Check::Macro,
        true,
        "macro_rules! m { ($t:ty) => { impl Clone for $t {} }; }\nm!(WipedBytes);",
    ),
    (
        "impl, after a macro-built alias",
        Check::Macro,
        true,
        "macro_rules! alias { ($a:ident, $b:ty) => { type $a = $b; }; }\nalias!(Wb, WipedBytes);\nimpl Clone for Wb {}",
    ),
    (
        "child, ::core::include!",
        Check::Child,
        true,
        "::core::include!(\"x.rs\");",
    ),
    (
        "child, a path under cfg_attr",
        Check::Child,
        true,
        "#[cfg_attr(unix, path = \"x.rs\")]\nfn f() {}",
    ),
    (
        "child, include bound under another name",
        Check::Child,
        true,
        "use std::include as splice;",
    ),
    (
        "child, include in a macro template",
        Check::Macro,
        true,
        "macro_rules! m { () => { include!(\"x.rs\"); }; }",
    ),
    (
        "allow, injected by a macro around a body",
        Check::Macro,
        true,
        "macro_rules! m { ($b:block) => { #[allow(unsafe_code)] fn f() $b }; }",
    ),
    (
        "unsafe, an extern block with a safe fn",
        Check::Unsafe,
        true,
        "unsafe extern \"C\" { safe fn f(x: &WipedBytes); }",
    ),
    (
        "unsafe, a trait whose method takes an owner",
        Check::Unsafe,
        true,
        "unsafe trait Tr { fn f(x: &WipedText); }",
    ),
    (
        "child, a path attribute in a macro template",
        Check::Macro,
        true,
        "macro_rules! m { () => { #[path = \"x.rs\"] mod child; }; }",
    ),
    (
        "child, twin: a macro whose variable is named path",
        Check::Macro,
        false,
        "macro_rules! m { ($path:expr) => { let _ = $path; }; }",
    ),
    // The confirm round's folds.
    (
        "impl, a blanket impl bounded by an owner",
        Check::Impl,
        true,
        "impl<T: std::borrow::Borrow<WipedBytes>> Leak for T {}",
    ),
    (
        "impl, an owner in a where clause",
        Check::Impl,
        true,
        "impl<T> Leak for T where T: AsRef<WipedText> {}",
    ),
    (
        "impl, a raw-identifier owner",
        Check::Impl,
        true,
        "impl Clone for r#WipedBytes {}",
    ),
    (
        "impl, of a raw-identifier alias",
        Check::Impl,
        true,
        "use crate::wiped_bytes::WipedBytes as r#Wb;\nimpl Clone for Wb {}",
    ),
    (
        "impl, of an associated type alias",
        Check::Impl,
        true,
        "impl Pick for S { type Bytes = WipedBytes; }\nimpl Clone for Bytes {}",
    ),
    (
        "impl, of a trait's default type alias",
        Check::Impl,
        true,
        "trait Pick { type Bytes = WipedText; }\nimpl Clone for Bytes {}",
    ),
    (
        "macro, a qualified call sharing a local name",
        Check::Macro,
        true,
        "macro_rules! helper { ($t:ty) => { let _: Option<$t> = None; }; }\nfn f() { other::helper!(WipedBytes); }",
    ),
    (
        "macro, twin: the local call of that name",
        Check::Macro,
        false,
        "macro_rules! helper { ($t:ty) => { let _: Option<$t> = None; }; }\nfn f() { helper!(WipedBytes); }",
    ),
    (
        "owner file, another crate's macro handed an owner",
        Check::OwnerFile,
        true,
        "fn f() -> &'static str { stringify!(WipedBytes) }",
    ),
    (
        "owner file, twin: a listed local macro handed an owner",
        Check::OwnerFile,
        false,
        "macro_rules! m { ($t:ty) => { impl Clone for $t {} }; }\nm!(WipedBytes);",
    ),
    (
        "impl, twin: another type beside a dangerous macro",
        Check::Impl,
        false,
        "macro_rules! m { () => { impl Clone for Other {} }; }\nimpl Clone for Other {}",
    ),
    // Which files are walked: test code only by a test-only declaration chain.
    (
        "layout, a production module under a tests directory",
        Check::Layout,
        true,
        "--- src/lib.rs\nmod x;\n--- src/x.rs\nmod tests;\n--- src/x/tests.rs\nmod y;\n--- src/x/tests/y.rs\nimpl Clone for WipedBytes {}\n",
    ),
    (
        "layout, twin: the same module declared under cfg(test)",
        Check::Layout,
        false,
        "--- src/lib.rs\nmod x;\n--- src/x.rs\n#[cfg(test)]\nmod tests;\n--- src/x/tests.rs\nmod y;\n--- src/x/tests/y.rs\nimpl Clone for WipedBytes {}\n",
    ),
    // The stated limits: each must be caught, and none can be by W13.
    (
        "limit, unsafe that never names the type",
        Check::Unsafe,
        true,
        "unsafe fn f<T>(x: &T) -> u8 { *(x as *const T as *const u8) }",
    ),
    (
        "limit, another crate's macro, no owner in its call",
        Check::Impl,
        true,
        "other::make_impl!();",
    ),
    (
        "limit, an impl pasted from fragments",
        Check::Impl,
        true,
        "other::paste!(impl Clone for [<Wiped Bytes>] {});",
    ),
    (
        "limit, another crate's attribute",
        Check::Impl,
        true,
        "#[other::expose]\nstruct Shown;",
    ),
    (
        "limit, a derive",
        Check::Impl,
        true,
        "#[derive(other::Expose)]\nstruct Shown;",
    ),
];

/// The forms W13 judges wrongly, in table order: after the mechanism
/// erratum, only its stated limits. W13 reads unexpanded source, so a surface
/// any macro makes (`macro_rules`, attribute or derive) is carried by review,
/// and unsafe code that never names the type is out of its sight.
const OWED: &[&str] = &[
    "limit, unsafe that never names the type",
    "limit, another crate's macro, no owner in its call",
    "limit, an impl pasted from fragments",
    "limit, another crate's attribute",
    "limit, a derive",
];

/// Every form against its check: exactly the owed forms are judged wrongly.
/// A new miss, or an owed form now judged right, fails the row.
#[test]
fn w13_every_hiding_form_is_caught_or_owed() {
    let wrong: Vec<&str> = FORMS
        .iter()
        .filter(|(_, check, must, src)| caught(*check, src) != *must)
        .map(|(name, ..)| *name)
        .collect();
    assert_eq!(
        wrong, OWED,
        "forms judged wrongly (left) against the owed list (right)"
    );
    // A macro that wraps a body in an allow is refused by the compiler, not
    // by W13: the owner file's pinned surface holds the inner forbid.
    let owner = super::read(&super::crate_root().join(super::OWNER_FILE));
    let surface = super::normalised_surface(&owner);
    assert!(
        surface.contains("# ! [forbid (unsafe_code)]"),
        "the pinned surface holds #![forbid(unsafe_code)]: {surface}"
    );
}
