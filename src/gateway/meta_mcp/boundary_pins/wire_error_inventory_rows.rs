// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! The wire error inventory's rows: the production row and the fixtures for each finder and rule.

use super::*;

/// Every definition is classed, every OTHER site has a reviewed row, and no row is wrong. Red
/// by design until the rows are written: the failure message is the whole inventory.
#[test]
#[ignore = "red until every definition is classed and every wire site has a reviewed row; the last row-writing change removes this ignore"]
fn every_wire_error_code_site_is_inventoried() {
    let inv = scan(crate_root(), &ROOTS);
    let found = report(&inv, REVIEWED, None);
    assert!(
        found.unclassed == 0 && found.needs_row == 0 && found.wrong.is_empty(),
        "wire error inventory: {} definitions with no class row, {} OTHER sites with no reviewed row, {} wrong\n{}",
        found.unclassed,
        found.needs_row,
        found.wrong.len(),
        found.text
    );
}

/// The inventory of `source` as a one-file crate.
fn inventory_of(source: &str) -> Inventory {
    let root =
        crate::gateway::meta_mcp::boundary_pins::backend_json_rpc_builders::one_file_crate(source);
    scan(root.path(), &["src/lib.rs"])
}

/// Each site of `source` as (what, judged form) under `rows`.
fn judged(source: &str, rows: &str) -> Vec<(String, String)> {
    let inv = inventory_of(source);
    let (classes, _, _) = reviewed(rows);
    all_sites(&inv)
        .into_iter()
        .map(|(_, s)| {
            let text = judged_text(&judge(&inv, &classes, &s));
            (s.what, text)
        })
        .collect()
}

fn has(seen: &[(String, String)], what: &str, form: &str) -> bool {
    seen.iter().any(|(w, f)| w == what && f == form)
}

/// Each finder sees its shape and each allowed form reads as itself; anything else is OTHER,
/// and a test module is not production source.
#[test]
fn the_finders_read_each_form() {
    let source = r#"
        const BASE: i32 = -32000;
        const ALIAS: i32 = BASE;
        struct Refusal { code: i32, note: String }
        enum Wire { Rpc { code: Option<i64> } }
        fn build(code: i32, message: &str) -> Refusal { Refusal { code, note: message.into() } }
        struct Reply;
        impl Reply { fn error(id: u8, code: i32) -> Self { let _ = (id, code); Reply } }
        fn callers(e: &Refusal, err: &Error) {
            build(-32001, "a");
            build(ALIAS, "b");
            build(err.to_rpc_code(), "c");
            build(e.code, "d");
            Reply::error(1, 7);
            let _ = json!({ "error": { "code": -32002, "message": "x" } });
            let _ = "{\"code\": -32003}";
            let mut r = Refusal { code: 5, note: String::new() };
            r.code = -32004;
        }
        fn stray(x: i32) { build(code, "e"); let _ = x; }
        #[cfg(test)]
        mod tests { fn t() { super::build(1, "t"); } }
    "#;
    let inv = inventory_of(source);
    let definitions: Vec<String> = inv.definitions.iter().map(def_key).collect();
    assert_eq!(
        definitions,
        [
            "src/lib.rs\tRefusal\tcode\tfield",
            "src/lib.rs\tWire::Rpc\tcode\tfield",
            "src/lib.rs\t-\tbuild\tparam 0 code",
            "src/lib.rs\tReply\terror\tparam 1 code",
        ]
    );
    let seen = judged(source, "");
    let expected = [
        ("literal Refusal", "forwarded code"),
        ("call -::build", "literal -32001"),
        ("call -::build", "constant ALIAS = -32000"),
        ("call -::build", "to_rpc_code"),
        ("call -::build", "OTHER e.code"),
        ("call Reply::error", "literal 7"),
        ("key", "literal -32002"),
        ("key in text", "literal -32003"),
        ("literal Refusal", "literal 5"),
        ("assign", "literal -32004"),
        ("call -::build", "OTHER code, not bound in this function"),
    ];
    for (what, form) in expected {
        assert!(
            has(&seen, what, form),
            "no {what} read as {form}: {seen:#?}"
        );
    }
    assert_eq!(
        seen.len(),
        expected.len(),
        "one site each, none from the test module: {seen:#?}"
    );
}

/// A class row and a site row clear what they name; a function classed NOT WIRE takes its
/// callers out of the sites.
#[test]
fn reviewed_rows_clear_what_they_name() {
    let inv = inventory_of("fn note(code: i32) { let _ = code; } fn f(e: &E) { note(e.code); }");
    let counts = |rows: &str| {
        let found = report(&inv, rows, None);
        (found.unclassed, found.needs_row, found.wrong.len())
    };
    assert_eq!(counts(""), (1, 1, 0));
    assert_eq!(
        counts("definition\tsrc/lib.rs\t-\tnote\tparam 0 code\tNOT WIRE\ta metric\n"),
        (0, 0, 0)
    );
    assert_eq!(
        counts(
            "definition\tsrc/lib.rs\t-\tnote\tparam 0 code\tSENDS\tsent\n\
             site\tsrc/lib.rs\tf\tcall -::note\tforward\t-\ta peer's code\n"
        ),
        (0, 0, 0)
    );
    // A parameter cannot be SOURCE, and a site row needs a kind the check knows.
    assert_eq!(
        counts(
            "definition\tsrc/lib.rs\t-\tnote\tparam 0 code\tSOURCE\tx\n\
             site\tsrc/lib.rs\tf\tcall -::note\tmaybe\t-\tx\n"
        ),
        (0, 0, 2)
    );
}

/// W-a: an integer field or parameter whose name holds `code`, or is `errno`, is a definition,
/// an `Option` of an integer included; another name or another type is not.
#[test]
fn names_holding_code_are_definitions() {
    let inv = inventory_of(
        "struct Held { retry_code: i32, kept_code: Option<i32>, code_len: usize, errno: i32, label: String, code_text: String }
         fn quit(exit_code: i32, count: u8) {}",
    );
    let keys: Vec<String> = inv.definitions.iter().map(def_key).collect();
    assert_eq!(
        keys,
        [
            "src/lib.rs\tHeld\tretry_code\tfield",
            "src/lib.rs\tHeld\tkept_code\tfield",
            "src/lib.rs\tHeld\tcode_len\tfield",
            "src/lib.rs\tHeld\terrno\tfield",
            "src/lib.rs\t-\tquit\tparam 0 exit_code",
        ]
    );
}

/// T-a: a function whose return type holds a tuple with an integer member is a definition,
/// signed or not, through `Option`, `Result` and a reference; a tuple with no integer, or one
/// inside a `Vec`, is not.
#[test]
fn integer_tuple_returns_are_definitions() {
    let inv = inventory_of(
        "fn a() -> Option<(i32, String)> { None }
         fn b() -> (u16, String) { (0, String::new()) }
         fn c() -> Result<(String, i64), E> { Err(E) }
         fn d() -> (String, bool) { (String::new(), true) }
         fn e() -> Vec<(String, usize)> { Vec::new() }
         fn f() -> &'static (u8, u8) { &(1, 2) }",
    );
    let keys: Vec<String> = inv.definitions.iter().map(def_key).collect();
    assert_eq!(
        keys,
        [
            "src/lib.rs\t-\ta\ttuple 0",
            "src/lib.rs\t-\tb\ttuple 0",
            "src/lib.rs\t-\tc\ttuple 1",
            "src/lib.rs\t-\tf\ttuple 0",
        ]
    );
    let unclassed = report(&inv, "", None).unclassed;
    assert_eq!(unclassed, 4, "a tuple function with no row fails");
}

/// T-b: a SOURCE function's body tuples give their member's numbers as sites; a computed
/// member is OTHER and needs a row.
#[test]
fn a_source_body_gives_its_numbers() {
    let source = "const DENY: i32 = -32600;
        fn refusal(hard: bool) -> Option<(i32, String)> {
            if hard { Some((-32002, String::new())) } else { Some((DENY, String::new())) }
        }
        fn shifted(base: i32) -> (i32, String) { (base + 1, String::new()) }";
    let rows = "definition\tsrc/lib.rs\t-\trefusal\ttuple 0\tSOURCE\tr\n\
                definition\tsrc/lib.rs\t-\tshifted\ttuple 0\tSOURCE\tr\n";
    let seen = judged(source, rows);
    assert!(has(&seen, "tuple member 0", "literal -32002"), "{seen:#?}");
    assert!(
        has(&seen, "tuple member 0", "constant DENY = -32600"),
        "{seen:#?}"
    );
    assert!(
        has(&seen, "tuple member 0", "OTHER an expression"),
        "{seen:#?}"
    );
    let found = report(&inventory_of(source), rows, None);
    assert_eq!(found.needs_row, 1, "{}", found.text);
}

/// T-c and the callers' shapes: a code bound from a SOURCE function's tuple is a copy, by a
/// `let` with `?`, an `if let`, and a chain whose closure tuple is read as a site; bound `mut`,
/// or from a function classed NOT WIRE, it is OTHER.
#[test]
fn a_code_from_a_source_tuple_is_a_copy() {
    let source = "fn refusal() -> Option<(i32, String)> { Some((-32002, String::new())) }
        struct Denied { code: i32 }
        fn plain() -> Option<Denied> { let (code, _m) = refusal()?; Some(Denied { code }) }
        fn guarded() { if let Some((code, _m)) = refusal() { let _ = Denied { code }; } }
        fn fallback() { let (code, _m) = refusal().unwrap_or_else(|| (-32600, String::new())); let _ = Denied { code }; }
        fn reassigned() { let (mut code, _m) = refusal().unwrap(); code = -32016; let _ = Denied { code }; }";
    let field = "definition\tsrc/lib.rs\tDenied\tcode\tfield\tSENDS\tr\n";
    let source_row = format!("{field}definition\tsrc/lib.rs\t-\trefusal\ttuple 0\tSOURCE\tr\n");
    let seen = judged(source, &source_row);
    let copies = seen
        .iter()
        .filter(|(w, f)| w == "literal Denied" && f == "copied, tuple from refusal")
        .count();
    assert_eq!(copies, 3, "plain, guarded and fallback: {seen:#?}");
    assert!(
        has(
            &seen,
            "literal Denied",
            "OTHER code, bound mut from a tuple"
        ),
        "{seen:#?}"
    );
    assert!(
        has(
            &seen,
            "tuple from -::refusal member 0 (closure)",
            "literal -32600"
        ),
        "{seen:#?}"
    );
    let not_wire = format!("{field}definition\tsrc/lib.rs\t-\trefusal\ttuple 0\tNOT WIRE\tr\n");
    let seen = judged(source, &not_wire);
    assert!(
        has(
            &seen,
            "literal Denied",
            "OTHER code, from a tuple of refusal, not classed SOURCE"
        ),
        "{seen:#?}"
    );
}

/// The rows that class `Wire::Rpc`'s `code` as SENDS, for the copy fixtures.
const WIRE_SENDS: &str = "definition\tsrc/lib.rs\tWire::Rpc\tcode\tfield\tSENDS\tr\n";

/// C-a, the deciding pair: the same variant built twice, once from a helper's result (OTHER,
/// needs a row) and once from a code its own pattern bound (a copy, no row).
#[test]
fn a_rebuild_from_a_pattern_needs_no_row_a_helper_does() {
    let source = "enum Wire { Rpc { code: i32, text: String } }
        fn pick() -> i32 { 3 }
        fn picked() -> Wire { Wire::Rpc { code: pick(), text: String::new() } }
        fn rebuilt(w: Wire) -> Wire { match w { Wire::Rpc { code, .. } => Wire::Rpc { code, text: String::new() } } }";
    let seen = judged(source, WIRE_SENDS);
    assert!(has(&seen, "literal Rpc", "OTHER pick(..)"), "{seen:#?}");
    assert!(
        has(&seen, "literal Rpc", "copied, pattern Wire::Rpc"),
        "{seen:#?}"
    );
    assert_eq!(report(&inventory_of(source), WIRE_SENDS, None).needs_row, 1);
}

/// C-b: a code bound by a `let` of a call, by a pattern of a type classed NOT WIRE, by a `mut`
/// pattern, or shadowed by an inner `let` under a copying pattern, is OTHER.
#[test]
fn a_copy_needs_an_immutable_binding_of_an_eligible_type() {
    let source = "enum Wire { Rpc { code: i32 } }
        struct Status { code: i32 }
        fn pick() -> i32 { 3 }
        fn from_let() -> Wire { let code = pick(); Wire::Rpc { code } }
        fn from_status(s: Status) -> Wire { let Status { code } = s; Wire::Rpc { code } }
        fn from_mut(w: Wire) -> Wire { match w { Wire::Rpc { mut code } => { code = -32016; Wire::Rpc { code } } } }
        fn shadowed(w: Wire) -> Wire { match w { Wire::Rpc { code } => { let code = pick(); Wire::Rpc { code } } } }";
    let rows = format!("{WIRE_SENDS}definition\tsrc/lib.rs\tStatus\tcode\tfield\tNOT WIRE\tr\n");
    let seen = judged(source, &rows);
    let lets = seen
        .iter()
        .filter(|(_, f)| f == "OTHER let code = pick(..)")
        .count();
    assert_eq!(lets, 2, "from_let and shadowed: {seen:#?}");
    assert!(
        has(
            &seen,
            "literal Rpc",
            "OTHER code, from a pattern of Status, not an eligible type"
        ),
        "{seen:#?}"
    );
    assert!(
        has(&seen, "literal Rpc", "OTHER code, bound mut by a pattern"),
        "{seen:#?}"
    );
}

/// The wrong-row count for `source` under `rows`, with the numbers checked against `table`.
fn wrong_count(source: &str, rows: &str, table: Option<&BTreeSet<i64>>) -> usize {
    report(&inventory_of(source), rows, table).wrong.len()
}

/// C-c: a field read is OTHER; a COPY-OF row naming a type classed SENDS covers it and its
/// immutable alias; one naming a NOT WIRE type or a type with no `code` field fails; a `mut`
/// alias takes no COPY-OF row at all.
#[test]
fn a_field_read_takes_a_checked_copy_of_row() {
    let source = "enum Wire { Rpc { code: i32 } }
        struct Peer { code: i32 }
        struct Quit { code: i32 }
        fn read(p: &Peer) -> Wire { Wire::Rpc { code: p.code } }
        fn alias(p: &Peer) -> Wire { let code = p.code; Wire::Rpc { code } }
        fn alias_mut(p: &Peer) -> Wire { let mut code = p.code; code = -32016; Wire::Rpc { code } }";
    let base = format!(
        "{WIRE_SENDS}definition\tsrc/lib.rs\tPeer\tcode\tfield\tSENDS\tr\n\
         definition\tsrc/lib.rs\tQuit\tcode\tfield\tNOT WIRE\tr\n"
    );
    let row = |func: &str, ty: &str| {
        format!("{base}site\tsrc/lib.rs\t{func}\tliteral Rpc\tCOPY-OF\t{ty}\tr\n")
    };
    assert_eq!(report(&inventory_of(source), &base, None).needs_row, 3);
    assert_eq!(wrong_count(source, &row("read", "Peer"), None), 0);
    assert_eq!(wrong_count(source, &row("alias", "Peer"), None), 0);
    assert_eq!(
        wrong_count(source, &row("read", "Quit"), None),
        1,
        "a NOT WIRE type"
    );
    assert_eq!(
        wrong_count(source, &row("read", "Nowhere"), None),
        1,
        "no code field"
    );
    assert_eq!(
        wrong_count(source, &row("alias_mut", "Peer"), None),
        1,
        "a mut alias"
    );
}

/// C-d: a REPLAY row must say where the stored code was written.
#[test]
fn a_replay_row_names_its_store() {
    let source = "enum Wire { Rpc { code: i32 } }
        fn replay(v: &Value) -> Wire { Wire::Rpc { code: v.read() } }";
    let row = |detail: &str| {
        format!("{WIRE_SENDS}site\tsrc/lib.rs\treplay\tliteral Rpc\tREPLAY\t{detail}\tr\n")
    };
    assert_eq!(wrong_count(source, &row("the request cache"), None), 0);
    assert_eq!(wrong_count(source, &row("-"), None), 1);
}

/// C-e (SUB.1): every number written inside an OTHER expression is checked against the table,
/// whatever its row; an index is read as a number too, on purpose.
#[test]
fn numbers_inside_a_reviewed_expression_are_checked() {
    let source = "const INTERNAL: i32 = -32603;
        enum Wire { Rpc { code: i32 } }
        fn stored(v: Option<i32>) -> Wire { Wire::Rpc { code: v.unwrap_or(INTERNAL) } }
        fn stored_bad(v: Option<i32>) -> Wire { Wire::Rpc { code: v.unwrap_or(-32016) } }
        fn indexed(v: &[i32]) -> Wire { Wire::Rpc { code: v.get(0).copied().unwrap_or(INTERNAL) } }";
    let table = BTreeSet::from([-32603]);
    let row = |func: &str| {
        format!("{WIRE_SENDS}site\tsrc/lib.rs\t{func}\tliteral Rpc\tREPLAY\tthe cache\tr\n")
    };
    // `stored` judged alone: the source up to `stored_bad`, so no other function's numbers count.
    let alone = &source[..source.find("fn stored_bad").expect("stored_bad")];
    assert_eq!(wrong_count(alone, &row("stored"), Some(&table)), 0);
    // The index taken out of the code's expression first is no number of it: the rewrite passes.
    let rewritten = format!(
        "{alone}\n        fn first_of(v: &[i32]) -> Wire {{ let first = v.get(0); \
         Wire::Rpc {{ code: first.copied().unwrap_or(INTERNAL) }} }}"
    );
    let both = format!(
        "{}site\tsrc/lib.rs\tfirst_of\tliteral Rpc\tREPLAY\tthe cache\tr\n",
        row("stored")
    );
    assert_eq!(
        wrong_count(&rewritten, &both, Some(&table)),
        0,
        "the let-first rewrite passes"
    );
    // `stored_bad` fails on -32016 under its row; `indexed` fails on the index 0.
    let all = format!(
        "{}site\tsrc/lib.rs\tstored_bad\tliteral Rpc\tREPLAY\tthe cache\tr\n\
         site\tsrc/lib.rs\tindexed\tliteral Rpc\tREPLAY\tthe cache\tr\n",
        row("stored")
    );
    assert_eq!(wrong_count(source, &all, Some(&table)), 2);
}

/// INV.1 covers integer codes only: a literal whose type's `code` field is no integer (a
/// `String`, an enum) writes no wire code and is no site; its integer twin is one.
#[test]
fn a_literal_whose_code_is_no_integer_is_no_site() {
    let source = r"
        enum Kind { Busy }
        struct Finding { code: String }
        struct Refused { code: Kind }
        struct Wire { code: i32 }
        fn send(text: &str, n: i32) -> Vec<String> {
            let _ = Finding { code: text.to_owned() };
            let _ = Refused { code: Kind::Busy };
            let _ = Wire { code: n.abs() };
            Vec::new()
        }
    ";
    let seen = judged(source, "");
    let whats: Vec<&str> = seen.iter().map(|(what, _)| what.as_str()).collect();
    assert!(
        !whats.contains(&"literal Finding") && !whats.contains(&"literal Refused"),
        "no site for a code that is no integer: {seen:?}"
    );
    assert!(
        whats.contains(&"literal Wire"),
        "the integer twin is a site: {seen:?}"
    );
}

/// M-a (MATCH.1): a `match` whose arms are all allowed forms gives one site per arm; one arm
/// of another shape makes the whole of it OTHER.
#[test]
fn a_match_of_forms_is_read_arm_by_arm() {
    let source = "const DENY: i32 = -32600;
        enum Wire { Rpc { code: i32 } }
        fn pick() -> i32 { 3 }
        fn by_arm(hard: bool) -> Wire { Wire::Rpc { code: match hard { true => -32002, false => DENY } } }
        fn by_call(hard: bool) -> Wire { Wire::Rpc { code: match hard { true => -32002, false => pick() } } }";
    let seen = judged(source, WIRE_SENDS);
    assert!(has(&seen, "literal Rpc", "literal -32002"), "{seen:#?}");
    assert!(
        has(&seen, "literal Rpc", "constant DENY = -32600"),
        "{seen:#?}"
    );
    assert!(has(&seen, "literal Rpc", "OTHER a match"), "{seen:#?}");
    assert_eq!(seen.len(), 3, "{seen:#?}");
}

/// A JSON body written as a string inside `format!` or `concat!` has its `"code"` keys read.
#[test]
fn code_keys_in_a_macro_string_are_read() {
    let source = r##"fn answer(id: u8) -> String { format!(r#"{{"id":{id},"error":{{"code":-32601}}}}"#) }
        const FRAME: &str = concat!("data: ", r#"{"error":{"code":-32603}}"#);"##;
    let seen = judged(source, "");
    assert!(has(&seen, "key", "literal -32601"), "{seen:#?}");
    assert!(has(&seen, "key", "literal -32603"), "{seen:#?}");
}

/// T2.3, one fixture per shape that passes its own `code` on: a free function, a method with
/// a receiver, and a constructor called through `Self`. Inside a function with that parameter
/// each is a forward; the same call in a function without one is OTHER. (The fixtures per
/// FORWARDS definition follow the rows, once the classes exist.)
#[test]
fn a_forwarded_code_is_read_in_each_shape() {
    let source = "fn send(code: i32) {}
        fn relay_free(code: i32) { send(code); }
        struct Gate;
        impl Gate {
            fn emit(&self, code: i32) {}
            fn relay_method(&self, code: i32) { self.emit(code); }
            fn build(code: i32) -> Self { Gate }
            fn relay_self(code: i32) -> Self { Self::build(code) }
            fn stray(&self) -> Self { Self::build(code) }
        }";
    let seen = judged(source, "");
    assert!(has(&seen, "call -::send", "forwarded code"), "{seen:#?}");
    assert!(
        has(&seen, "method (by name) Gate::emit", "forwarded code"),
        "{seen:#?}"
    );
    assert!(
        has(&seen, "call Gate::build", "forwarded code"),
        "{seen:#?}"
    );
    assert!(
        has(
            &seen,
            "call Gate::build",
            "OTHER code, not bound in this function"
        ),
        "{seen:#?}"
    );
}

/// The forms `what`'s sites were judged as.
fn forms_at<'a>(seen: &'a [(String, String)], what: &str) -> Vec<&'a str> {
    seen.iter()
        .filter(|(w, _)| w == what)
        .map(|(_, f)| f.as_str())
        .collect()
}

/// A `Self { code }` literal is a site (it needs a row): the walk cannot tell which impl it is
/// in, so the integer check keeps it.
#[test]
fn a_self_literal_is_kept_as_a_site() {
    let source = "struct Reply { code: i32 }
        impl Reply { fn new(n: i32) -> Self { Self { code: n.abs() } } }";
    let seen = judged(source, "");
    assert_eq!(
        forms_at(&seen, "literal Self"),
        ["OTHER n.abs(..)"],
        "{seen:#?}"
    );
}

/// An or-pattern whose alternatives bind `code` from different types proves no copy: OTHER.
#[test]
fn an_or_pattern_of_different_origins_proves_nothing() {
    let source = "enum Wire { Rpc { code: i32 } }
        enum Local { Note { code: i32 } }
        fn build(code: i32) -> i32 { code }
        fn pick(e: Result<Wire, Local>) {
            match e { Ok(Wire::Rpc { code }) | Err(Local::Note { code }) => { build(code); } }
        }";
    let seen = judged(source, "");
    let forms = forms_at(&seen, "call -::build");
    assert!(
        !forms.is_empty() && forms.iter().all(|f| f.starts_with("OTHER")),
        "{seen:#?}"
    );
}

/// A number under a cast is OTHER (the cast can change it); a forwarded code under a cast keeps
/// its form.
#[test]
fn a_cast_number_is_other_a_cast_forward_is_not() {
    let source = "struct W { code: i32 }
        fn fixed() -> W { W { code: 70000 as i16 as i32 } }
        fn passed(code: i64) -> W { W { code: code as i32 } }";
    let seen = judged(source, "");
    let forms = forms_at(&seen, "literal W");
    assert!(
        forms.iter().any(|f| f.starts_with("OTHER")),
        "a cast number is OTHER: {seen:#?}"
    );
    assert!(
        forms.contains(&"forwarded code"),
        "a cast forward keeps its form: {seen:#?}"
    );
    assert!(!forms.iter().any(|f| f.starts_with("literal")), "{seen:#?}");
}

/// In a JSON body written as text, a number is whole only where the value ends: `-32{s}` is
/// OTHER, `-32601,` is the literal.
#[test]
fn a_text_number_must_end_where_the_value_ends() {
    let source = r#"
        fn joined(s: u8) -> String { format!("{{\"code\":-32{s}}}") }
        fn whole() -> String { format!("{{\"code\": -32601, \"m\": 1}}") }
    "#;
    let seen = judged(source, "");
    assert!(
        seen.iter()
            .any(|(w, f)| w == "key" && f.starts_with("OTHER")),
        "{seen:#?}"
    );
    assert!(has(&seen, "key", "literal -32601"), "{seen:#?}");
    assert!(!has(&seen, "key", "literal -32"), "{seen:#?}");
}

/// A macro value is read whole even with a comma inside `<..>`, so its inner numbers are
/// checked; a raw-string `code` key is a key.
#[test]
fn a_macro_value_is_read_whole_and_raw_keys_count() {
    let source = r##"
        fn turbo() -> Value { json!({"code": make::<u8, u16>(-32016), "m": 1}) }
        fn raw() -> Value { json!({r#"code"#: -32602}) }
    "##;
    let seen = judged(source, "");
    assert!(has(&seen, "key", "OTHER make(..)"), "{seen:#?}");
    assert!(has(&seen, "key", "literal -32602"), "{seen:#?}");
    let table = BTreeSet::from([-32602]);
    let forward = "site\tsrc/lib.rs\tturbo\tkey\tforward\t-\tr\n";
    assert_eq!(
        wrong_count(source, forward, Some(&table)),
        1,
        "the -32016 inside the turbofish call is checked"
    );
}

/// A compound assignment to `.code` is an OTHER site.
#[test]
fn a_compound_assignment_to_code_is_a_site() {
    let source = "struct W { code: i32 }
        fn bump(w: &mut W) { w.code += 1; }";
    let seen = judged(source, "");
    let forms = forms_at(&seen, "assign");
    assert!(
        !forms.is_empty() && forms.iter().all(|f| f.starts_with("OTHER")),
        "{seen:#?}"
    );
}

/// A duplicate row and a row that matches nothing are both wrong.
#[test]
fn duplicate_and_stale_rows_are_wrong() {
    let source = "enum Wire { Rpc { code: i32 } }
        fn build(n: i32) -> Wire { Wire::Rpc { code: n.abs() } }";
    let site = "site\tsrc/lib.rs\tbuild\tliteral Rpc\tforward\t-\tr\n";
    assert_eq!(
        wrong_count(source, &format!("{WIRE_SENDS}{site}"), None),
        0,
        "one row each"
    );
    assert_eq!(
        wrong_count(source, &format!("{WIRE_SENDS}{site}{site}"), None),
        1,
        "a duplicate site row"
    );
    assert_eq!(
        wrong_count(source, &format!("{WIRE_SENDS}{WIRE_SENDS}{site}"), None),
        1,
        "a duplicate definition row"
    );
    let stale = "site\tsrc/lib.rs\tgone\tliteral Rpc\tforward\t-\tr\n";
    assert_eq!(
        wrong_count(source, &format!("{WIRE_SENDS}{site}{stale}"), None),
        1,
        "a site row that matches nothing"
    );
}

/// A numbers row whose entry reads as no number is wrong with or without a table.
#[test]
fn a_numbers_row_must_read_as_numbers() {
    let source = "enum Wire { Rpc { code: i32 } }
        fn build(n: i32) -> Wire { Wire::Rpc { code: n.abs() } }";
    let row = |numbers: &str| {
        format!("{WIRE_SENDS}site\tsrc/lib.rs\tbuild\tliteral Rpc\tnumbers\t{numbers}\tr\n")
    };
    assert_eq!(wrong_count(source, &row("-32603"), None), 0);
    assert_eq!(wrong_count(source, &row("not-a-number"), None), 1);
}

/// While the production row is ignored, the walk still reads the whole crate: it finds
/// definitions and sites, and nothing in it panics.
#[test]
fn the_walk_reads_the_real_crate() {
    let inv = scan(crate_root(), &ROOTS);
    assert!(!inv.definitions.is_empty(), "the walk found no definition");
    assert!(!all_sites(&inv).is_empty(), "the walk found no site");
}

/// TUPLE.1 covers a tuple on either side of a `Result`: one on the error side is a definition
/// that needs a class row.
#[test]
fn a_tuple_on_a_results_error_side_is_a_definition() {
    let source = "fn refused() -> Result<(), (i32, String)> { Ok(()) }";
    let unrowed = report(&inventory_of(source), "", None);
    assert_eq!(unrowed.unclassed, 1, "{}", unrowed.text);
    let row = "definition\tsrc/lib.rs\t-\trefused\ttuple 0\tNOT WIRE\tr\n";
    let rowed = report(&inventory_of(source), row, None);
    assert_eq!(
        (rowed.unclassed, rowed.wrong.len()),
        (0, 0),
        "{}",
        rowed.text
    );
}

/// COPY.1 through a chain (delta-1's chain shape): a pass-through step or a fallback closure
/// ending in a tuple literal keeps the SOURCE call's provenance, and that tuple's numbers are
/// read; any other step makes the code OTHER.
#[test]
fn a_chain_keeps_provenance_only_through_steps_that_cannot_change_it() {
    let source = "fn request_refusal(v: u8) -> Option<(i32, String)> { None }
        fn build(code: i32) -> i32 { code }
        fn one(v: u8, x: String) { let (code, m) = request_refusal(v).unwrap_or_else(|| (-32600, x)); build(code); }
        fn two(v: u8) { let (code, m) = request_refusal(v).unwrap_or_default(); build(code); }
        fn three(v: u8) { let (code, m) = request_refusal(v).map(|(c, m)| (c + 1, m)).unwrap(); build(code); }
        fn four(v: u8) -> Option<()> { let (code, m) = request_refusal(v)?; build(code); None }";
    let source_row = "definition\tsrc/lib.rs\t-\trequest_refusal\ttuple 0\tSOURCE\tr\n";
    let inv = inventory_of(source);
    let (classes, _, _) = reviewed(source_row);
    let form_in = |func: &str| -> String {
        all_sites(&inv)
            .into_iter()
            .find(|(_, s)| s.func == func && s.what == "call -::build")
            .map(|(_, s)| judged_text(&judge(&inv, &classes, &s)))
            .unwrap_or_default()
    };
    assert!(
        form_in("one").starts_with("copied"),
        "one: {}",
        form_in("one")
    );
    assert!(
        form_in("four").starts_with("copied"),
        "four: {}",
        form_in("four")
    );
    assert!(
        form_in("two").starts_with("OTHER"),
        "two: {}",
        form_in("two")
    );
    assert!(
        form_in("three").starts_with("OTHER"),
        "three: {}",
        form_in("three")
    );
    let seen = judged(source, source_row);
    assert!(
        has(
            &seen,
            "tuple from -::request_refusal member 0 (closure)",
            "literal -32600"
        ),
        "the fallback's tuple is read: {seen:#?}"
    );
}

#[path = "wire_error_inventory_review_rows.rs"]
mod review_rows;
