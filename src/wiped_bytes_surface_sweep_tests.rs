// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! W13's checks against every way a review found to hide an owner, in one
//! table, so the space is swept once instead of one hole per review. Each
//! form names the check it is for and whether that check must catch it (a
//! permitted twin must pass). A form a check misses today is listed in
//! `OWED`: the row fails when a new hole opens and when an owed one closes.

use super::{
    allows_unsafe, debug_hides, impl_text_hits, owner_impls, owner_surface, unsafe_text_hits,
};
use crate::test_source_text::sanitize;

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
}

/// Whether `check` catches `src`: a whole source file, or for `Debug` the
/// printed text.
fn caught(check: Check, src: &str) -> bool {
    let text = sanitize(src);
    match check {
        Check::Impl => !impl_text_hits(&text).is_empty() || !owner_impls(src).is_empty(),
        Check::BodyImpl => owner_impls(src).iter().any(|(in_body, _)| *in_body),
        Check::Child => !owner_surface(src).1.is_empty(),
        Check::Allow => allows_unsafe(&text),
        Check::Debug => !debug_hides(src, "W13-e-marker", 12),
        Check::Unsafe => !unsafe_text_hits(&text).is_empty(),
    }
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
        Check::Impl,
        true,
        "macro_rules! m {\n    () => {\n        impl Clone for WipedBytes {}\n    };\n}",
    ),
    (
        "impl, from a macro, one line",
        Check::Impl,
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
        Check::BodyImpl,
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
        "WipedBytes { len: 12 }",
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
        Check::Unsafe,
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
];

/// The forms today's checks judge wrongly, in table order. Owed to the spec
/// request on W13's mechanism (the clauses name a text scan, so a parser or
/// alias-aware reader is a design change). Each fix removes its line here.
const OWED: &[&str] = &[
    "impl, from a macro, one line",
    "impl, of a use-renamed owner",
    "body impl, from a macro",
    "body impl, of a use-renamed owner",
    "child, std::include!",
    "allow, second in a group",
    "allow, as expect",
    "debug, decimal bytes",
    "debug, hex bytes",
    "unsafe, after a const block",
    "unsafe, of a use-renamed owner",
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
}
