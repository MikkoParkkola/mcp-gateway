// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! The wire error inventory's rows for its second code review: the fallback boundary, same-named
//! functions (the inventory may over-report, never under-report), and number reading.

use super::*;

const W: &str = "struct W { code: i32 }\n";

/// The site row a REPLAY of `func`'s `literal W` site takes.
fn replay(func: &str) -> String {
    format!(
        "definition\tsrc/lib.rs\tW\tcode\tfield\tSENDS\tr\nsite\tsrc/lib.rs\t{func}\tliteral W\tREPLAY\tthe cache\tr\n"
    )
}

/// The judged forms of `what` in `source`.
fn forms(source: &str, what: &str) -> Vec<String> {
    judged(source, "")
        .into_iter()
        .filter(|(w, _)| w == what)
        .map(|(_, f)| f)
        .collect()
}

/// M1: a fallback closure keeps the SOURCE call's provenance only when its body IS a tuple
/// literal; a block-bodied one makes the code OTHER.
#[test]
fn a_fallback_keeps_provenance_only_as_a_tuple_literal() {
    let source = "fn refusal() -> Option<(i32, String)> { None }
        fn build(code: i32) -> i32 { code }
        fn direct(x: String) { let (code, m) = refusal().unwrap_or_else(|| (-32600, x)); build(code); }
        fn blocked(x: String) { let (code, m) = refusal().unwrap_or_else(|| { (-32600, x) }); build(code); }";
    let row = "definition\tsrc/lib.rs\t-\trefusal\ttuple 0\tSOURCE\tr\n";
    let inv = inventory_of(source);
    let (classes, _, _) = reviewed(row);
    let form_in = |func: &str| -> String {
        all_sites(&inv)
            .into_iter()
            .find(|(_, s)| s.func == func && s.what == "call -::build")
            .map(|(_, s)| judged_text(&judge(&inv, &classes, &s)))
            .unwrap_or_default()
    };
    assert!(
        form_in("direct").starts_with("copied"),
        "{}",
        form_in("direct")
    );
    assert!(
        form_in("blocked").starts_with("OTHER"),
        "{}",
        form_in("blocked")
    );
}

/// M2: a module-path call is never hidden by a same-named local function without a `code`
/// parameter; its code argument is a site.
#[test]
fn a_qualified_call_is_not_hidden_by_a_local_namesake() {
    let mut inv = inventory_of("fn emit(n: u8) {} fn send() { remote::emit(-32099); }");
    inv.definitions.push(Definition {
        file: "src/remote.rs".to_owned(),
        line: 1,
        owner: "-".to_owned(),
        name: "emit".to_owned(),
        member: "code".to_owned(),
        kind: DefKind::Param {
            index: 0,
            receiver: false,
        },
    });
    let found = all_sites(&inv)
        .into_iter()
        .filter(|(_, s)| s.what == "call -::emit")
        .count();
    assert_eq!(found, 1, "the qualified call's code is a site");
}

/// M2: two same-named tuple functions in one file (two impls' `make`) have every tuple member
/// read as a site, and one's NOT WIRE class does not hide the other's numbers.
#[test]
fn same_named_tuple_functions_fail_closed() {
    let source = "struct A; struct B;
        impl A { fn make() -> (i32, String) { (-32001, String::new()) } }
        impl B { fn make() -> (String, i32) { (String::new(), -32002) } }";
    let seen = judged(source, "");
    assert!(has(&seen, "tuple member 0", "literal -32001"), "{seen:#?}");
    assert!(has(&seen, "tuple member 1", "literal -32002"), "{seen:#?}");
    let a_not_wire = "definition\tsrc/lib.rs\tA\tmake\ttuple 0\tNOT WIRE\tr\n";
    let table = BTreeSet::from([-32603]);
    assert_eq!(
        wrong_count(source, a_not_wire, Some(&table)),
        2,
        "A's class hides neither function's number"
    );
}

/// M3 (a): a tuple member that holds an integer tuple through an Option is a definition.
#[test]
fn a_tuple_inside_an_option_member_is_a_definition() {
    let found = report(
        &inventory_of("fn f() -> (Option<(i32,)>,) { (None,) }"),
        "",
        None,
    );
    assert_eq!(found.unclassed, 1, "{}", found.text);
}

/// M3 (b) and (f): `<T>::code` is no local `code`, and a `Self { code }` literal always needs a
/// row, even when the code is the function's own parameter.
#[test]
fn a_qualified_self_path_and_a_self_literal_need_rows() {
    let qself = format!(
        "{W}trait K {{ const code: i32; }} fn f<T: K>(code: i32) -> W {{ W {{ code: <T>::code }} }}"
    );
    assert!(
        !forms(&qself, "literal W").is_empty(),
        "the literal is a site"
    );
    assert!(
        forms(&qself, "literal W")
            .iter()
            .all(|f| f.starts_with("OTHER")),
        "{:?}",
        forms(&qself, "literal W")
    );
    let selfish = "struct R { code: i32 } impl R { fn new(code: i32) -> Self { Self { code } } }";
    assert_eq!(
        forms(selfish, "literal Self"),
        ["OTHER a Self literal's code"]
    );
}

/// M3 (c): assignments to a parenthesised `.code` or `*code` are sites.
#[test]
fn a_parenthesised_assignment_target_is_a_site() {
    let source = format!(
        "{W}fn set(w: &mut W, n: i32) {{ (w.code) = n.abs(); }}
        fn bump(code: &mut i32) {{ (*code) += 1; }}"
    );
    assert_eq!(
        forms(&source, "assign").len(),
        2,
        "{:?}",
        forms(&source, "assign")
    );
}

/// M3 (d): `-(32600)` is read as -32600.
#[test]
fn a_negated_number_keeps_its_sign() {
    let table = BTreeSet::from([-32600]);
    let negated =
        format!("{W}fn neg(v: Option<i32>) -> W {{ W {{ code: v.unwrap_or(-(32600)) }} }}");
    assert_eq!(
        wrong_count(&negated, &replay("neg"), Some(&table)),
        0,
        "-(32600) is in the table"
    );
}

/// M3 (e): an integer too large for i64 is a number whose value is not read, so a table fails it.
#[test]
fn an_integer_past_i64_fails_the_table() {
    let table = BTreeSet::from([-32600]);
    let big = format!(
        "{W}fn big(v: Option<i128>) -> W {{ W {{ code: v.unwrap_or(9223372036854775808) as i32 }} }}"
    );
    assert_eq!(
        wrong_count(&big, &replay("big"), Some(&table)),
        1,
        "too large to read"
    );
}

/// M3 (g): an unread constant in `let code = X` is a number whose value is not read, so a table
/// fails it.
#[test]
fn an_unread_constant_fails_the_table() {
    let table = BTreeSet::from([-32600]);
    let unread =
        format!("{W}const X: i32 = compute(); fn f() -> W {{ let code = X; W {{ code }} }}");
    assert_eq!(
        wrong_count(&unread, &replay("f"), Some(&table)),
        1,
        "an unread constant"
    );
}

/// Control (passes before the review's fixes too): numbers rows under a table: a readable constant in the table passes; an unknown name
/// and a number outside the table fail.
#[test]
fn numbers_rows_are_checked_against_the_table() {
    let source =
        format!("const OK: i32 = -32600;\n{W}fn f(n: i32) -> W {{ W {{ code: n.abs() }} }}");
    let row = |numbers: &str| {
        format!(
            "definition\tsrc/lib.rs\tW\tcode\tfield\tSENDS\tr\nsite\tsrc/lib.rs\tf\tliteral W\tnumbers\t{numbers}\tr\n"
        )
    };
    let table = BTreeSet::from([-32600]);
    assert_eq!(wrong_count(&source, &row("OK"), Some(&table)), 0);
    assert_eq!(wrong_count(&source, &row("MISSING"), Some(&table)), 1);
    assert_eq!(wrong_count(&source, &row("-32099"), Some(&table)), 1);
}

/// Third review (I): the first of two same-named tuple functions has every member read, not only
/// the member its own return type names: the name is ambiguous before its body is walked.
#[test]
fn the_first_same_named_tuple_function_reads_every_member() {
    let source = "struct A; struct B;
        impl A { fn make() -> (i32, i32) { (-32001, -32005) } }
        impl B { fn make() -> (String, i32) { (String::new(), -32002) } }";
    let seen = judged(source, "");
    assert!(has(&seen, "tuple member 1", "literal -32005"), "{seen:#?}");
}

/// Third review (B): `-X` sends the negation of X, so it is a number whose value is not read
/// here and a table fails it, never X's own value.
#[test]
fn a_negated_constant_is_not_read_as_the_constant() {
    let table = BTreeSet::from([-32600]);
    let source = format!(
        "{W}const X: i32 = -32600; fn neg(v: Option<i32>) -> W {{ W {{ code: v.unwrap_or(-X) }} }}"
    );
    assert_eq!(wrong_count(&source, &replay("neg"), Some(&table)), 1);
}

/// Third review (B): a negated expression is not read as the numbers inside it.
#[test]
fn a_negated_expression_is_not_read_as_its_numbers() {
    let table = BTreeSet::from([32600]);
    let source = format!(
        "{W}fn neg(v: Option<i32>) -> W {{ W {{ code: v.unwrap_or(-(if v.is_none() {{ 32600 }} else {{ 32600 }})) }} }}"
    );
    assert_eq!(wrong_count(&source, &replay("neg"), Some(&table)), 1);
}

/// Third review (D): a `mut code` parameter may be reassigned, so a write of it is no forward.
#[test]
fn a_mut_code_parameter_is_no_forward() {
    let source = format!("{W}fn f(mut code: i32) -> W {{ code = code.abs(); W {{ code }} }}");
    let found = forms(&source, "literal W");
    assert!(
        !found.is_empty() && found.iter().all(|f| f.starts_with("OTHER")),
        "{found:?}"
    );
}

/// Third review (E): after `..` a pattern's position is not the tuple member, so a `code`
/// bound in a tuple pattern with `..` carries no tuple provenance. Here `code` sits at position 1
/// of the pattern, the member r's row classes, but reads member 2.
#[test]
fn a_tuple_pattern_with_rest_gives_no_member_provenance() {
    let source = "fn r() -> (String, i32, i32) { (String::new(), -32600, -32601) }
        fn build(code: i32) -> i32 { code }
        fn f() { let (.., code) = r(); build(code); }";
    let row = "definition\tsrc/lib.rs\t-\tr\ttuple 1\tSOURCE\tr\n";
    let inv = inventory_of(source);
    let (classes, _, _) = reviewed(row);
    let form = all_sites(&inv)
        .into_iter()
        .find(|(_, s)| s.func == "f" && s.what == "call -::build")
        .map(|(_, s)| judged_text(&judge(&inv, &classes, &s)))
        .unwrap_or_default();
    assert!(form.starts_with("OTHER"), "{form}");
}

/// Third review (F): `*(code) = v` assigns through the parentheses.
#[test]
fn a_parenthesised_dereference_is_an_assignment() {
    let source = "fn set(code: &mut i32, n: i32) { *(code) = n.abs(); }";
    assert_eq!(
        forms(source, "assign").len(),
        1,
        "{:?}",
        forms(source, "assign")
    );
}

/// Third review (A): a literal whose type name several integer `code` fields share has no single
/// owner, so one of them classed NOT WIRE does not hide it.
#[test]
fn a_same_named_type_classed_not_wire_hides_no_other_literal() {
    let table = BTreeSet::from([-32600]);
    let source = "enum X { E { code: i32 } } struct E { code: i32 }
        fn f() -> E { E { code: -32001 } }";
    let not_wire = "definition\tsrc/lib.rs\tX::E\tcode\tfield\tNOT WIRE\tr\n";
    assert_eq!(wrong_count(source, not_wire, Some(&table)), 1);
}

/// Third review (C): a same-named method in the caller's file does not hide a free function
/// elsewhere whose parameter is `code`: the bare call is a site (fail closed).
#[test]
fn a_same_named_method_hides_no_bare_call() {
    let mut inv =
        inventory_of("struct S; impl S { fn emit(&self) {} } fn send() { emit(-32099); }");
    inv.definitions.push(Definition {
        file: "src/remote.rs".to_owned(),
        line: 1,
        owner: "-".to_owned(),
        name: "emit".to_owned(),
        member: "code".to_owned(),
        kind: DefKind::Param {
            index: 0,
            receiver: false,
        },
    });
    let found = all_sites(&inv)
        .into_iter()
        .filter(|(_, s)| s.what == "call -::emit")
        .count();
    assert_eq!(found, 1, "the bare call's code is a site");
}

/// Third review (J): a module-path call names a free function, so a SOURCE method of that name
/// does not vouch for it.
#[test]
fn a_source_method_does_not_vouch_for_a_module_path_call() {
    let source = "struct A; impl A { fn r() -> (i32, String) { (-32001, String::new()) } }
        fn build(code: i32) -> i32 { code }
        fn f() { let (code, _) = remote::r(); build(code); }";
    let row = "definition\tsrc/lib.rs\tA\tr\ttuple 0\tSOURCE\tr\n";
    let inv = inventory_of(source);
    let (classes, _, _) = reviewed(row);
    let form = all_sites(&inv)
        .into_iter()
        .find(|(_, s)| s.func == "f" && s.what == "call -::build")
        .map(|(_, s)| judged_text(&judge(&inv, &classes, &s)))
        .unwrap_or_default();
    assert!(form.starts_with("OTHER"), "{form}");
}

/// Third review (L): a `Result` whose two sides hold integers at different tuple members has
/// every member read.
#[test]
fn a_result_with_tuples_on_both_sides_reads_every_member() {
    let source = "fn r(x: bool) -> Result<(i32, String), (String, i32)> {
        if x { Ok((-32001, String::new())) } else { Err((String::new(), -32002)) } }";
    let seen = judged(source, "");
    assert!(has(&seen, "tuple member 1", "literal -32002"), "{seen:#?}");
}

/// Third review (row checks): a REPLAY detail of only a dash is no store, whatever spaces pad it.
#[test]
fn a_padded_dash_names_no_store() {
    assert_eq!(wrong_count(&other_w(), &row_w("REPLAY", " - "), None), 1);
}

/// Third review (row checks): a forward row's detail is `-`.
#[test]
fn a_forward_detail_is_a_dash() {
    assert_eq!(
        wrong_count(&other_w(), &row_w("forward", "the cache"), None),
        1
    );
}

/// Third review (row key, lead ruling): one row covers one OTHER site; two sites sharing file,
/// function and what fail a row that states no count.
#[test]
fn a_row_covers_one_site_unless_it_counts_them() {
    assert_eq!(wrong_count(&two_w(), &two_w_row("r"), None), 1);
}

/// Third review (row key): a row stating `sites: 2` covers two such sites (passes before the
/// count check too; the other way of the rule).
#[test]
fn a_row_stating_the_count_covers_each_site() {
    assert_eq!(
        wrong_count(&two_w(), &two_w_row("sites: 2; both reviewed"), None),
        0
    );
}

/// A function with two OTHER `literal W` sites.
fn two_w() -> String {
    format!("{W}fn f(a: i32, b: i32) -> (W, W) {{ (W {{ code: a.abs() }}, W {{ code: -b }}) }}")
}

/// W classed SENDS and one REPLAY row for f's `literal W` sites with `reason`.
fn two_w_row(reason: &str) -> String {
    format!(
        "definition\tsrc/lib.rs\tW\tcode\tfield\tSENDS\tr\nsite\tsrc/lib.rs\tf\tliteral W\tREPLAY\tthe cache\t{reason}\n"
    )
}

/// A function whose `literal W` site is OTHER.
fn other_w() -> String {
    format!("{W}fn f(n: i32) -> W {{ W {{ code: n.abs() }} }}")
}

/// W classed SENDS and one row of `kind` with `detail` for f's `literal W` site.
fn row_w(kind: &str, detail: &str) -> String {
    format!(
        "definition\tsrc/lib.rs\tW\tcode\tfield\tSENDS\tr\nsite\tsrc/lib.rs\tf\tliteral W\t{kind}\t{detail}\tr\n"
    )
}
