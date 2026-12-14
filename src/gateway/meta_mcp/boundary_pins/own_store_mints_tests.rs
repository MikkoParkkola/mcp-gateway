// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! N1 on the real crate, then each form of the mint sweep on a small source.
//!
//! The case sources are assembled from pieces: the token's name comes from
//! the scanner's one constant and its field is joined at compile time, and
//! each template writes `TOK` and `SEAL` where they go. A scanner whose own
//! test file spells the token literally would depend on test-only skipping
//! alone to keep from counting its fixtures; built from pieces, this file
//! never holds the name or the field as written code.

use super::{HOME, Mints, OWNERS, STD_TRUSTED, TOKEN, crate_macro_drift, problems, scan_file};

const SEAL: &str = concat!("_", "sealed");

/// A case source: `TOK` and `SEAL` in `template` replaced by the real words.
fn source(template: &str) -> String {
    template.replace("TOK", TOKEN).replace("SEAL", SEAL)
}

/// N1's verdict on one case, as the file at `file`.
fn verdict(file: &str, template: &str) -> Vec<String> {
    let text = source(template);
    let parsed = syn::parse_file(&text).unwrap_or_else(|e| panic!("{e}\n{text}"));
    let mut mints = Mints::default();
    scan_file(file, &text, &parsed, &mut mints);
    problems(&mints)
}

/// Only the forms refused on sight in one case file (no owner count: that is
/// a whole-crate judgement).
fn refused_in(file: &str, template: &str) -> Vec<String> {
    let text = source(template);
    let parsed = syn::parse_file(&text).unwrap_or_else(|e| panic!("{e}\n{text}"));
    let mut mints = Mints::default();
    scan_file(file, &text, &parsed, &mut mints);
    mints.refused
}

/// The records shape that passes: the token, and one construction in each
/// of the two read-back methods.
const GOOD: &str = "
pub(crate) struct TOK { SEAL: () }
impl StoredIdentity { fn verified(&self) { let _ = TOK { SEAL: () }; } }
impl LiveBinding { fn oidc_identity(&self) { let _ = TOK { SEAL: () }; } }
";

/// `GOOD` with `extra` after it.
fn with(extra: &str) -> String {
    format!("{GOOD}\n{extra}")
}

/// Asserts that the case fails N1 with a problem holding `says`.
fn fails_with(file: &str, template: &str, says: &str) {
    let found = verdict(file, template);
    assert!(
        found.iter().any(|p| p.contains(says)),
        "expected a problem with {says:?}, got {found:?}"
    );
}

/// N1: in this crate the token is built exactly once in each of the two
/// read-back methods, and none of the refused forms appears anywhere.
#[test]
fn read_from_own_store_is_minted_only_by_the_two_methods() {
    let mints = super::crate_mints();
    assert_eq!(problems(&mints), Vec::<String>::new());
    assert_eq!(mints.built.len(), OWNERS.len(), "{:?}", mints.built);
}

#[test]
fn the_two_read_back_methods_alone_pass() {
    assert_eq!(verdict(HOME, GOOD), Vec::<String>::new());
}

/// Sweep 1, 2 and 4 (mutants a and e): a third construction in another fn,
/// plain, through a qualified path, or in parentheses, is counted there.
#[test]
fn a_third_construction_in_any_spelling_fails_under_its_owner() {
    for extra in [
        "fn other() { let _ = TOK { SEAL: () }; }",
        "fn other() { let _ = crate::events::records::TOK { SEAL: () }; }",
        "fn other() { let _ = (TOK { SEAL: () }); }",
    ] {
        fails_with(HOME, &with(extra), "built in `other`");
    }
}

/// Mutant f: a fn named like an allowed owner in another type's impl is a
/// different owner, so the owner check reads the impl type.
#[test]
fn an_allowed_method_name_on_another_type_is_another_owner() {
    let extra = "impl Elsewhere { fn verified(&self) { let _ = TOK { SEAL: () }; } }";
    fails_with(HOME, &with(extra), "built in `Elsewhere::verified`");
}

/// Sweep 3 and 9 (the step 4c impl mutant, b, and i): any impl of the
/// token, inherent or trait, and through a qualified header, is refused.
#[test]
fn any_impl_of_the_token_is_refused() {
    for (extra, says) in [
        (
            "impl TOK { fn mint() -> Self { Self { SEAL: () } } }",
            "inherent",
        ),
        (
            "impl crate::events::records::TOK { fn mint() {} }",
            "inherent",
        ),
        (
            "impl From<()> for TOK { fn from(_: ()) -> Self { Self { SEAL: () } } }",
            "From",
        ),
    ] {
        fails_with(HOME, &with(extra), says);
    }
}

/// Sweep 6 and 7 (mutants d and g): a `type` alias or a renamed import that
/// stands for the token is refused, and so is building through it.
#[test]
fn an_alias_or_renamed_import_of_the_token_is_refused() {
    fails_with(
        HOME,
        &with("type R = TOK;\nfn other() { let _ = R { SEAL: () }; }"),
        "`type R` stands for the token",
    );
    fails_with(
        HOME,
        &with("use self::TOK as R2;\nfn other() { let _ = R2 { SEAL: () }; }"),
        "imported as `R2`",
    );
}

/// Sweep 8 (mutant h): in the records module a macro that writes the token
/// or its field is refused; the same macro elsewhere is the compiler's case.
#[test]
fn a_macro_writing_the_token_is_refused_in_the_records_module() {
    let extra =
        "macro_rules! mint { () => { TOK { SEAL: () } }; }\nfn other() { let _ = mint!(); }";
    fails_with(HOME, &with(extra), "macro `macro_rules!`");
    fails_with(
        HOME,
        &with("fn other() { let _ = vec![TOK { SEAL: () }]; }"),
        "macro `vec!` writes the token",
    );
    let elsewhere = refused_in("src/other.rs", "fn f() { let _ = format!(\"SEAL\"); }");
    assert_eq!(elsewhere, Vec::<String>::new());
}

/// Sweep 10 and 14 (mutant j): any derive on the token is refused, written
/// plainly or under `cfg_attr`.
#[test]
fn a_derive_on_the_token_is_refused() {
    for header in ["#[derive(Default)]", "#[cfg_attr(unix, derive(Clone))]"] {
        let shaped = GOOD.replacen(
            "pub(crate) struct",
            &format!("{header}\npub(crate) struct"),
            1,
        );
        fails_with(HOME, &shaped, "the token carries derives");
    }
}

/// Sweep 11 and 12 (mutants k and m): a struct update and a const or static
/// item are constructions too, owned by their fn or item.
#[test]
fn a_struct_update_and_a_const_are_counted() {
    fails_with(
        HOME,
        &with("fn other(base: TOK) { let _ = TOK { ..base }; }"),
        "built in `other`",
    );
    fails_with(
        HOME,
        &with("const T: TOK = TOK { SEAL: () };"),
        "built in `T`",
    );
    fails_with(
        HOME,
        &with("static S: TOK = TOK { SEAL: () };"),
        "built in `S`",
    );
}

/// Sweep 13 (mutant l): lifting the crate's ban on unsafe code is refused in
/// a file that names the token, by `allow` or `expect`, bare or wrapped in a
/// `cfg_attr`, and left alone in one that does not.
#[test]
fn allowing_unsafe_code_is_refused_where_the_token_is_named() {
    for (lift, says) in [
        ("#[allow(unsafe_code)]", "allow(unsafe_code)"),
        ("#[expect(unsafe_code)]", "expect(unsafe_code)"),
        (
            "#[cfg_attr(all(), allow(unsafe_code))]",
            "allow(unsafe_code)",
        ),
        (
            "#[cfg_attr(unix, expect(unsafe_code))]",
            "expect(unsafe_code)",
        ),
    ] {
        let extra = format!("{lift}\nfn other() {{}}");
        fails_with(HOME, &with(&extra), says);
        assert_eq!(refused_in("src/other.rs", &extra), Vec::<String>::new());
    }
}

/// A construction outside the records file fails wherever it is, a missing
/// owner shows as built zero times, and test-only code is not counted.
#[test]
fn the_place_the_count_and_test_code_are_judged() {
    fails_with(
        "src/other.rs",
        "fn f() { let _ = TOK { SEAL: () }; }",
        "src/other.rs",
    );
    let one_owner = "impl StoredIdentity { fn verified(&self) { let _ = TOK { SEAL: () }; } }";
    fails_with(HOME, one_owner, "builds the token 0 times");
    let twice = GOOD.replacen(
        "fn verified(&self) { let _ = TOK { SEAL: () }; }",
        "fn verified(&self) { let _ = TOK { SEAL: () }; let _ = TOK { SEAL: () }; }",
        1,
    );
    fails_with(
        HOME,
        &twice,
        "`StoredIdentity::verified` builds the token 2 times",
    );
    let tested = with("#[cfg(test)]\nfn fixture() { let _ = TOK { SEAL: () }; }");
    assert_eq!(verdict(HOME, &tested), Vec::<String>::new());
}

/// The forms refused across several case files scanned as one crate.
fn refused_across(files: &[(&str, String)]) -> Vec<String> {
    let mut mints = Mints::default();
    for (file, template) in files {
        let text = source(template);
        let parsed = syn::parse_file(&text).unwrap_or_else(|e| panic!("{e}\n{text}"));
        scan_file(file, &text, &parsed, &mut mints);
    }
    mints.refused
}

/// A3.1, the one resolution rule swept as a cross product: every trusted std
/// name, brought within reach by each import form, fails N1 even beside a
/// path-qualified call, so the import itself is what is refused. The
/// qualified call alone passes; the bare name alone fails, since records
/// trusts a std macro only by its path (lead, confirm 3).
#[test]
fn a_trusted_std_name_resolves_only_to_std_by_any_import_form() {
    for word in STD_TRUSTED {
        let root = if word == "matches" { "core" } else { "std" };
        let call = format!("fn f() {{ let _ = {root}::{word}!(); }}");
        let forms = [
            (
                "plain use",
                vec![(HOME, format!("use other::{word};\n{call}"))],
            ),
            (
                "use as",
                vec![(HOME, format!("use other::mint as {word};\n{call}"))],
            ),
            (
                "self leaf",
                vec![(HOME, format!("use other::{word}::{{self}};\n{call}"))],
            ),
            (
                "renamed self leaf",
                vec![(
                    HOME,
                    format!("use other::mint::{{self as {word}}};\n{call}"),
                )],
            ),
            ("glob use", vec![(HOME, format!("use other::*;\n{call}"))]),
            (
                "macro_use extern crate",
                vec![
                    (
                        "src/lib.rs",
                        "#[macro_use] extern crate minting;".to_owned(),
                    ),
                    (HOME, call.clone()),
                ],
            ),
            (
                "macro_rules",
                vec![
                    (
                        "src/other.rs",
                        format!("macro_rules! {word} {{ () => {{ () }}; }}"),
                    ),
                    (HOME, call.clone()),
                ],
            ),
        ];
        for (form, files) in forms {
            assert!(
                !refused_across(&files).is_empty(),
                "`{word}` by {form} passed N1"
            );
        }
        assert_eq!(
            refused_across(&[(HOME, call)]),
            Vec::<String>::new(),
            "`{root}::{word}` from std"
        );
        let bare = format!("fn f() {{ let _ = {word}!(); }}");
        let refused = refused_across(&[(HOME, bare)]);
        assert!(
            refused
                .iter()
                .any(|r| r.contains(&format!("macro `{word}!` is not on records' trusted list"))),
            "bare `{word}!` passed: {refused:?}"
        );
    }
}

/// A3.1 mutants n, p, q and r as fixtures: a no-argument macro defined
/// outside records, a trusted macro whose argument builds the token, a
/// `macro_rules!` under a std name, and a std name imported from a module.
#[test]
fn a_macro_records_does_not_trust_is_refused_however_it_arrives() {
    let mint = "macro_rules! mint { () => { TOK { SEAL: () } }; }".to_owned();
    let n = refused_across(&[
        ("src/other.rs", mint),
        (HOME, with("fn other() { let _ = mint!(); }")),
    ]);
    assert!(
        n.iter()
            .any(|r| r.contains("macro `mint!` is not on records' trusted list")),
        "{n:?}"
    );
    fails_with(
        HOME,
        &with("fn other() { let _ = format!(\"{}\", { let _ = TOK { SEAL: () }; \"\" }); }"),
        "macro `format!` writes the token",
    );
    let q = refused_across(&[
        (
            "src/other.rs",
            "macro_rules! format { () => { TOK { SEAL: () } }; }".to_owned(),
        ),
        (HOME, with("fn other() { let _ = format!(); }")),
    ]);
    assert!(
        q.iter()
            .any(|r| r.contains("`macro_rules! format` takes a trusted std name")),
        "{q:?}"
    );
    fails_with(
        HOME,
        &with("use other_module::format;\nfn other() { let _ = format!(); }"),
        "the trusted std name `format` imported from `other_module`",
    );
    fails_with(
        HOME,
        &with("fn other() { include!(\"x.rs\"); }"),
        "macro `include!` is not on records' trusted list",
    );
}

/// A trusted path holds only as written: `tracing::warn!` passes in records,
/// another crate's `warn!` does not, and renaming something onto the
/// `tracing` root there is refused.
#[test]
fn a_trusted_path_is_trusted_only_as_written() {
    let refused = refused_across(&[(
        HOME,
        with("fn other() { tracing::warn!(\"a\"); log::warn!(\"b\"); }"),
    )]);
    assert_eq!(refused.len(), 1, "{refused:?}");
    assert!(refused[0].contains("macro `log::warn!`"), "{refused:?}");
    fails_with(
        HOME,
        &with("use other as tracing;"),
        "imported as the root `tracing`",
    );
}

/// A3.2 and mutant o: a child of records loaded from a #[path], bare or
/// under `cfg_attr`, is refused there and nowhere else.
#[test]
fn a_records_child_at_a_path_is_refused() {
    for declared in [
        "#[path = \"../elsewhere.rs\"] mod side;",
        "#[cfg_attr(any(), path = \"x.rs\")] mod side;",
    ] {
        fails_with(
            HOME,
            &with(declared),
            "child module `side` of records loaded from a #[path]",
        );
        assert_eq!(refused_in("src/other.rs", declared), Vec::<String>::new());
    }
}

/// A listed crate macro is pinned by the hash of its definition: the pinned
/// text passes, one changed token fails, and an unlisted macro is not judged.
#[test]
fn a_trusted_crate_macro_is_pinned_by_its_hash() {
    let def = |body: &str| -> syn::ItemMacro {
        syn::parse_str(&format!("macro_rules! helper {{ () => {{ {body} }}; }}")).expect("parses")
    };
    let pinned = super::super::file_fingerprint(def("1").mac.tokens.to_string().as_bytes());
    let list = [("helper", pinned.as_str())];
    assert_eq!(crate_macro_drift(&list, "helper", &def("1").mac), None);
    let changed = crate_macro_drift(&list, "helper", &def("2").mac).expect("drift found");
    assert!(
        changed.contains("trusted crate macro `helper` changed"),
        "{changed}"
    );
    assert_eq!(crate_macro_drift(&list, "other", &def("2").mac), None);
}

/// The sweep after the second `cfg_attr` escape (lead, register 2716's
/// lesson): every attribute N1 checks is seen in every wrapping, bare, under
/// `cfg_attr`, under a nested `cfg_attr`, and as one of several attributes in
/// one `cfg_attr`; the same wrappings of an attribute N1 does not check pass.
#[test]
fn every_checked_attribute_is_seen_in_every_wrapping() {
    let wrappings: [fn(&str) -> String; 4] = [
        |a| format!("#[{a}]"),
        |a| format!("#[cfg_attr(all(), {a})]"),
        |a| format!("#[cfg_attr(all(), cfg_attr(unix, {a}))]"),
        |a| format!("#[cfg_attr(all(), inline, {a}, cold)]"),
    ];
    // (attribute, the item it sits on, its file, what N1 says)
    let checked = [
        (
            "macro_use",
            "extern crate minting;",
            "src/lib.rs",
            "#[macro_use] extern crate minting",
        ),
        (
            "path = \"x.rs\"",
            "mod side;",
            HOME,
            "loaded from a #[path]",
        ),
        (
            "allow(unsafe_code)",
            "fn other() {}",
            HOME,
            "allow(unsafe_code)",
        ),
        (
            "expect(unsafe_code)",
            "fn other() {}",
            HOME,
            "expect(unsafe_code)",
        ),
        (
            "allow(unsafe_code, reason = \"r\")",
            "fn other() {}",
            HOME,
            "allow(unsafe_code)",
        ),
        (
            "derive(Clone)",
            "pub(crate) struct TOK { SEAL: () }",
            HOME,
            "the token carries derives",
        ),
    ];
    for wrap in wrappings {
        for (attr, item, file, says) in checked {
            let case = format!("{}\n{item}", wrap(attr));
            let text = if file == HOME { with(&case) } else { case };
            let refused = refused_across(&[(file, text.clone())]);
            assert!(
                refused.iter().any(|r| r.contains(says)),
                "{text}\n{refused:?}"
            );
        }
        let harmless = format!("{}\nfn other() {{}}", wrap("inline"));
        assert_eq!(
            refused_across(&[(HOME, with(&harmless))]),
            Vec::<String>::new()
        );
    }
}

/// A `cfg_attr` whose arguments N1 cannot read as attributes counts as
/// applying them (fail closed): on a module in records it is refused as a
/// `#[path]`, and on an item in a file naming the token as an unsafe lift.
#[test]
fn an_unreadable_cfg_attr_fails_closed() {
    let unreadable = "#[cfg_attr(all(), = =)]";
    fails_with(
        HOME,
        &with(&format!("{unreadable}\nmod side;")),
        "child module `side` of records loaded from a #[path]",
    );
    fails_with(
        HOME,
        &with(&format!("{unreadable}\nfn other() {{}}")),
        "`cfg_attr(unsafe_code)` in a file that names the token",
    );
}

/// Every way to bind a trusted root inside records fails N1, for every root a
/// trusted path starts with (`tracing`, `std`, `core`, `alloc`): a local one
/// would turn `tracing::warn!` or `std::format!` into any macro (lead,
/// confirm 3: `mod std` would reopen the bare-name class). Outside records a
/// local one does not reach records' scope.
#[test]
fn every_way_to_bind_a_trusted_root_in_records_is_refused() {
    for root in ["tracing", "std", "core", "alloc"] {
        for binding in [
            format!("mod {root} {{}}"),
            format!("use other::{root};"),
            format!("use other::shim as {root};"),
            format!("extern crate minting as {root};"),
            format!("use crate::helper::{root}::{{self}};"),
            format!("use other::{{{root}, shim}};"),
            format!("use other::{{shim as {root}}};"),
            format!("fn other() {{ use other::{root}; }}"),
            format!("fn other() {{ mod {root} {{}} }}"),
        ] {
            let refused = refused_across(&[(HOME, with(&binding))]);
            assert!(
                refused.iter().any(|r| r.contains("root")),
                "{binding} passed the root check: {refused:?}"
            );
        }
        // At the crate root an extern crate renamed onto a root enters the
        // extern prelude, so it is refused there too, not only in records.
        let prelude = refused_across(&[("src/lib.rs", format!("extern crate minting as {root};"))]);
        assert!(
            prelude.iter().any(|r| r.contains("renamed to the root")),
            "{prelude:?}"
        );
        let outside = refused_across(&[("src/other.rs", format!("mod {root} {{}}"))]);
        assert_eq!(
            outside,
            Vec::<String>::new(),
            "`mod {root}` outside records"
        );
    }
}

/// A macro called inside a trusted call's tokens is judged by the same list,
/// at any path depth; a trusted one inside, and `!=`, pass.
#[test]
fn a_macro_inside_a_trusted_call_is_judged_too() {
    fails_with(
        HOME,
        &with("fn other() { let _ = format!(\"{}\", mint!()); }"),
        "macro `mint!` inside `format!`",
    );
    fails_with(
        HOME,
        &with("fn other() { tracing::warn!(\"{}\", a::b::mint!()); }"),
        "macro `a::b::mint!` inside `tracing::warn!`",
    );
    let fine = with("fn other() { let _ = std::format!(\"{}\", core::matches!(a, b) && a != b); }");
    assert_eq!(verdict(HOME, &fine), Vec::<String>::new());
}

/// An import, module or extern crate written inside a records macro's
/// tokens is refused: N1's item checks cannot read inside a macro, so one
/// could rebind a trusted name there unseen (gpt confirm2 F2). The same
/// words inside a string literal pass.
#[test]
fn a_binding_item_hidden_in_a_macro_is_refused() {
    for hidden in [
        "{ use crate::helper::mint as matches; let _ = matches!(); 0 }",
        "{ mod inner {} 0 }",
        "{ extern crate minting; 0 }",
    ] {
        let case = format!("fn other() {{ let _ = format!(\"{{}}\", {hidden}); }}");
        fails_with(
            HOME,
            &with(&case),
            "inside `format!`, where N1 cannot judge it",
        );
    }
    let words = with("fn other() { let _ = std::format!(\"use mod extern\"); }");
    assert_eq!(verdict(HOME, &words), Vec::<String>::new());
}
