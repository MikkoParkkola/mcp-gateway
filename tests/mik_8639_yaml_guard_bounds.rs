// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! MIK-8639 bounds: seam, alias-name, reuse, directive and expansion edges.
//!
//! Red on the skeleton unless marked ACCEPTED: its `limit()` is `None`, and
//! shapes the backend accepts fail at the refusal itself. Rows marked
//! ACCEPTED pass on the skeleton by design and pin the boundary kept green.

#[path = "common/yaml.rs"]
mod yaml;

use std::fmt::Write as _;

/// The probe string hostile inputs carry; it must never reach error text.
const SENTINEL: &str = "MIK8425-SENTINEL-7f3a";

/// The size gate the guard enforces on every text-taking seam.
const MAX_YAML_BYTES: usize = 16 * 1024 * 1024;

/// Parse `input` as a tree, assert it is refused value-free, return the error.
fn refused(input: &str, what: &str) -> yaml::Error {
    let Err(err) = yaml::from_str::<yaml::Value>(input) else {
        panic!("{what}: accepted, must be refused")
    };
    assert!(
        !err.to_string().contains(SENTINEL),
        "{what}: Display leaks the sentinel"
    );
    assert!(
        !format!("{err:?}").contains(SENTINEL),
        "{what}: Debug leaks the sentinel"
    );
    err
}

/// Parse `input` through the loose seam, assert refused value-free.
fn refused_loose(input: &str, what: &str) -> yaml::Error {
    let Err(err) = yaml::from_str_loose(input) else {
        panic!("{what}: accepted, must be refused")
    };
    assert!(
        !err.to_string().contains(SENTINEL),
        "{what}: Display leaks the sentinel"
    );
    assert!(
        !format!("{err:?}").contains(SENTINEL),
        "{what}: Debug leaks the sentinel"
    );
    err
}

/// Valid input of exactly `len` bytes: a small mapping plus one long comment.
fn sized_input(len: usize) -> String {
    let head = format!("a: {SENTINEL}\n");
    let mut input = String::with_capacity(len);
    input.push_str(&head);
    input.push('#');
    input.push_str(&"x".repeat(len - head.len() - 2));
    input.push('\n');
    input
}

/// One anchor plus `aliases` references to it.
fn aliased_input(aliases: usize) -> String {
    let mut input = format!("note: {SENTINEL}\nbase: &a 1\n");
    for index in 0..aliases {
        writeln!(input, "u{index}: *a").expect("writing to a String cannot fail");
    }
    input
}

/// Flow depth input with the sentinel scalar innermost.
fn deep_flow(depth: usize) -> String {
    format!("{}{SENTINEL}{}", "[".repeat(depth), "]".repeat(depth))
}

#[test]
fn alias_name_outside_grammar_refused() {
    let input = String::from("big: &x 1\nlater: {*x: 2}\n");
    let offset = input.find('*').unwrap();
    let err = refused(&input, "alias-name");
    assert_eq!(err.limit(), Some(&yaml::Limit::AnchorName { offset }));
    let expected = format!(
        "YAML refused: anchor or alias name outside [A-Za-z0-9_-] at byte {offset}; refused: parsers disagree"
    );
    assert_eq!(err.to_string(), expected);
}

#[test]
fn anchor_reuse_then_new_anchor_refused() {
    let input = String::from("x: &a 1\ny: &a 2\nz: &b 3\nw: *a\n");
    let offset = input.match_indices("&a").nth(1).unwrap().0;
    let err = refused(&input, "reuse-new");
    assert_eq!(err.limit(), Some(&yaml::Limit::AnchorReuse { offset }));
    assert_eq!(
        err.to_string(),
        format!("YAML refused: anchor name reused at byte {offset}")
    );
}

#[test]
fn loose_size_over_limit_refused() {
    let input = sized_input(MAX_YAML_BYTES + 1);
    assert_eq!(input.len(), MAX_YAML_BYTES + 1);
    let err = refused_loose(&input, "loose-size");
    assert_eq!(
        err.limit(),
        Some(&yaml::Limit::Size {
            len: input.len(),
            max: MAX_YAML_BYTES
        })
    );
    assert_eq!(
        err.to_string(),
        format!(
            "YAML refused: {} bytes, over the 16777216-byte limit",
            input.len()
        )
    );
}

#[test]
fn loose_depth_129_refused() {
    let input = deep_flow(129);
    let err = refused_loose(&input, "loose-depth");
    assert_eq!(err.limit(), Some(&yaml::Limit::Depth { line: 1 }));
    assert_eq!(
        err.to_string(),
        "YAML refused: nesting deeper than 128 levels at line 1"
    );
}

#[test]
fn loose_aliases_over_limit_refused() {
    let err = refused_loose(&aliased_input(65), "loose-aliases");
    assert_eq!(err.limit(), Some(&yaml::Limit::Aliases { max: 64 }));
    assert_eq!(err.to_string(), "YAML refused: more than 64 aliases");
}

#[test]
fn figment_size_over_limit_refused() {
    let input = sized_input(MAX_YAML_BYTES + 1);
    let expected = format!(
        "YAML refused: {} bytes, over the 16777216-byte limit",
        input.len()
    );
    let Err(err) = yaml::figment_data(&input) else {
        panic!("figment-size: accepted, must be refused")
    };
    assert_eq!(err.to_string(), expected);
    assert!(
        !err.to_string().contains(SENTINEL),
        "figment-size: Display leaks the sentinel"
    );
    assert!(
        !format!("{err:?}").contains(SENTINEL),
        "figment-size: Debug leaks the sentinel"
    );
}

#[test]
fn figment_depth_129_refused() {
    let input = deep_flow(129);
    let expected = "YAML refused: nesting deeper than 128 levels at line 1";
    let Err(err) = yaml::figment_data(&input) else {
        panic!("figment-depth: accepted, must be refused")
    };
    assert_eq!(err.to_string(), expected);
    assert!(
        !err.to_string().contains(SENTINEL),
        "figment-depth: Display leaks the sentinel"
    );
    assert!(
        !format!("{err:?}").contains(SENTINEL),
        "figment-depth: Debug leaks the sentinel"
    );
}

#[test]
fn figment_aliases_over_limit_refused() {
    let input = aliased_input(65);
    let expected = "YAML refused: more than 64 aliases";
    let Err(err) = yaml::figment_data(&input) else {
        panic!("figment-aliases: accepted, must be refused")
    };
    assert_eq!(err.to_string(), expected);
    assert!(
        !err.to_string().contains(SENTINEL),
        "figment-aliases: Display leaks the sentinel"
    );
    assert!(
        !format!("{err:?}").contains(SENTINEL),
        "figment-aliases: Debug leaks the sentinel"
    );
}

#[test]
fn documents_size_over_limit_refused() {
    let input = sized_input(MAX_YAML_BYTES + 1);
    let mut stream = yaml::documents(&input);
    let first = stream.next().unwrap();
    let err = first.unwrap_err();
    assert_eq!(
        err.limit(),
        Some(&yaml::Limit::Size {
            len: input.len(),
            max: MAX_YAML_BYTES
        })
    );
    assert_eq!(
        err.to_string(),
        format!(
            "YAML refused: {} bytes, over the 16777216-byte limit",
            input.len()
        )
    );
    assert!(stream.next().is_none(), "one refusal, nothing yielded");
}

#[test]
fn documents_depth_129_refused() {
    let input = deep_flow(129);
    let mut stream = yaml::documents(&input);
    let err = stream.next().unwrap().unwrap_err();
    assert_eq!(err.limit(), Some(&yaml::Limit::Depth { line: 1 }));
    assert_eq!(
        err.to_string(),
        "YAML refused: nesting deeper than 128 levels at line 1"
    );
    assert!(stream.next().is_none(), "one refusal, nothing yielded");
}

#[test]
fn documents_aliases_over_limit_refused() {
    let input = aliased_input(65);
    let mut stream = yaml::documents(&input);
    let err = stream.next().unwrap().unwrap_err();
    assert_eq!(err.limit(), Some(&yaml::Limit::Aliases { max: 64 }));
    assert_eq!(err.to_string(), "YAML refused: more than 64 aliases");
    assert!(stream.next().is_none(), "one refusal, nothing yielded");
}

/// Scalar of `len` bytes anchored once and aliased 64 times.
fn anchored_scalar_fanout(len: usize) -> String {
    let mut input = format!("a: &a {}\n", "x".repeat(len));
    for index in 0..64 {
        writeln!(input, "b{index}: *a").expect("writing to a String cannot fail");
    }
    input
}

#[test]
fn expansion_exactly_64mib_refused() {
    let input = anchored_scalar_fanout(1_048_512);
    let (result, _work) = yaml::guard_work(&input);
    let err = result.unwrap_err();
    assert_eq!(err.limit(), Some(&yaml::Limit::Expansion));
    assert_eq!(
        err.to_string(),
        "YAML refused: alias expansion over the limit"
    );
}

#[test]
fn expansion_just_under_64mib_accepted() {
    // ACCEPTED on the skeleton by design: 64 bytes under the expansion cap.
    let input = anchored_scalar_fanout(1_048_511);
    let (result, _work) = yaml::guard_work(&input);
    assert!(result.is_ok(), "64 MiB minus 64 bytes must be accepted");
}

// Saturation is not reachable through &str under the 16 MiB size and 64-alias
// caps (max about 2^56); no row pins it. It stays unreachable by construction,
// not only by those caps: the guard checks the 64 MiB cap BEFORE every add
// (refusing at the first add that would reach it) and uses checked or
// saturating adds.

#[test]
fn expansion_resets_each_document_accepted() {
    // ACCEPTED on the skeleton by design: each document stays under the cap
    // while the stream total is over; the alias count is exactly 64.
    let big = "x".repeat(2_097_087);
    let mut first = format!("a: &a {big}\n");
    for index in 0..32 {
        writeln!(first, "b{index}: *a").expect("writing to a String cannot fail");
    }
    let mut second = format!("a: &a {big}\n");
    for index in 0..32 {
        writeln!(second, "c{index}: *a").expect("writing to a String cannot fail");
    }
    let input = format!("{first}---\n{second}");
    let (result, _work) = yaml::guard_work(&input);
    assert!(result.is_ok(), "per-document reset must be accepted");
}

#[test]
fn reserved_directive_params_over_limit_refused() {
    let input = String::from("%FOO a b c d e f g h i j k l m n o p q\n---\na: 1\n");
    let err = refused(&input, "reserved-params");
    assert_eq!(
        err.limit(),
        Some(&yaml::Limit::Syntax { line: 1, column: 1 })
    );
    assert_eq!(
        err.to_string(),
        "YAML refused: directive too large at line 1 column 1"
    );
}

#[test]
fn tag_directive_prefix_over_limit_refused() {
    let input = format!("%TAG !e! {}\n---\na: 1\n", "x".repeat(1100));
    let err = refused(&input, "tag-prefix");
    assert_eq!(
        err.limit(),
        Some(&yaml::Limit::Syntax { line: 1, column: 1 })
    );
    assert_eq!(
        err.to_string(),
        "YAML refused: directive too large at line 1 column 1"
    );
}

#[test]
fn many_documents_accepted() {
    // ACCEPTED on the skeleton by design: no document count cap.
    let mut input = String::new();
    for index in 0..1100 {
        if index % 2 == 0 {
            input.push_str("---\n");
        } else {
            input.push_str("---\na: 1\n");
        }
    }
    // 1100 is the count the parser replaced in MIK-8425 MIG.2 yielded for
    // this input, pinned so the bound outlives that parser.
    let results: Vec<_> = yaml::documents(&input).collect();
    assert_eq!(results.len(), 1100, "all documents must be yielded");
    assert!(
        results.iter().all(std::result::Result::is_ok),
        "1100 documents must be accepted"
    );
}

/// Small texts of many tiny items, each over the memory budget.
#[test]
fn texts_made_of_tiny_items_are_refused() {
    let scalars = format!("[{}]", vec!["a"; 2_000_000].join(","));
    let mappings = format!("[{}]", vec!["{a: 1}"; 400_000].join(","));
    let blank = format!("{}a: 1\n", "\n".repeat(15 * 1024 * 1024));
    for (input, what) in [
        (scalars, "scalars"),
        (mappings, "one-entry mappings"),
        (blank, "blank lines"),
    ] {
        let err = refused(&input, what);
        assert!(err.to_string().contains("640 MiB"), "{what}: {err}");
    }
}

const TINY_DOCUMENT: &str = "---\na: 1\n";

/// The budget is one total for the stream: no document resets it. The one
/// reading is the refusal, and not one document was built for it.
#[test]
fn a_stream_of_tiny_documents_is_refused() {
    let before = yaml::documents_built();
    let read = yaml::documents(&TINY_DOCUMENT.repeat(3)).count();
    let built = yaml::documents_built() - before;
    assert_eq!((read, built), (3, 3), "premise: built documents count");

    let before = yaml::documents_built();
    let mut readings = yaml::documents(&TINY_DOCUMENT.repeat(400_000)).collect::<Vec<_>>();
    assert_eq!(yaml::documents_built() - before, 0, "documents built");
    assert_eq!(readings.len(), 1, "only the refusal");
    let err = readings.remove(0).expect_err("over the budget");
    assert!(err.to_string().contains("640 MiB"), "{err}");
}

/// The guard stops reading documents where the budget ends, about a third of
/// the way here. A stream read to its end costs the same work per document as
/// one inside the budget.
#[test]
fn the_guard_stops_within_a_stream_of_tiny_documents() {
    let (passed, inside) = yaml::guard_work(&TINY_DOCUMENT.repeat(100_000));
    assert!(passed.is_ok(), "premise: inside the budget, {passed:?}");
    let (refused, over) = yaml::guard_work(&TINY_DOCUMENT.repeat(800_000));
    assert_eq!(
        refused.expect_err("over the budget").limit(),
        Some(&yaml::Limit::Memory)
    );
    let to_the_end = 8 * inside;
    assert!(over < to_the_end / 4 * 3, "{over} of {to_the_end}");
}

/// ACCEPTED: 1.7 million scalars are just inside the budget.
#[test]
fn a_document_just_inside_the_budget_loads() {
    let input = format!("[{}]", vec!["a"; 1_700_000].join(","));
    let list = yaml::from_str::<Vec<String>>(&input).expect("inside the budget");
    assert_eq!(list.len(), 1_700_000);
}

/// Past the budget the second pass stops: it visits under half the events here.
#[test]
fn the_guard_stops_where_the_budget_ends() {
    let items = 4_000_000;
    let (passed, work) = yaml::guard_work(&format!("[{}]", vec!["a"; items].join(",")));
    assert_eq!(
        passed.expect_err("over the budget").limit(),
        Some(&yaml::Limit::Memory)
    );
    let tokens = 2 * items as u64;
    assert!(work < tokens + 2_000_000, "work: {work}");
}

/// This process's peak resident memory, in bytes.
#[cfg(target_os = "linux")]
fn peak() -> u64 {
    let status = std::fs::read_to_string("/proc/self/status").expect("own status");
    let line = status
        .lines()
        .find_map(|line| line.strip_prefix("VmHWM:"))
        .expect("a peak");
    let kib = line.trim().trim_end_matches("kB").trim();
    1024 * kib.parse::<u64>().expect("a number")
}

/// The costs are upper bounds: one-entry mappings, the costliest shape, just
/// inside the budget. Each format is measured in a child run of this test,
/// where nothing else moves the peak.
#[cfg(target_os = "linux")]
#[test]
fn parsing_just_inside_the_budget_stays_under_640_mib() {
    const FORMAT: &str = "MCP_GATEWAY_TEST_PEAK_OF";
    if let Ok(format) = std::env::var(FORMAT) {
        let (item, count) = match format.as_str() {
            "yaml" => ("{a: 1}", 370_000),
            _ => (r#"{"a":1}"#, 660_000),
        };
        let text = format!("[{}]", vec![item; count].join(","));
        let before = peak();
        let value: serde_json::Value = match format.as_str() {
            "yaml" => yaml::from_str(&text).expect("inside the budget"),
            _ => yaml::from_json(&text).expect("inside the budget").0,
        };
        let grown = peak() - before;
        assert_eq!(value.as_array().map(Vec::len), Some(count));
        println!("{format} grew by {grown} bytes");
        assert!(grown <= 640 * 1024 * 1024, "{format}: {grown} bytes");
        return;
    }
    for format in ["yaml", "json"] {
        let child = std::process::Command::new(std::env::current_exe().expect("this test binary"))
            .args([
                "--exact",
                "parsing_just_inside_the_budget_stays_under_640_mib",
                "--nocapture",
            ])
            .env(FORMAT, format)
            .output()
            .expect("the child run started");
        let said = String::from_utf8_lossy(&child.stdout);
        assert!(
            child.status.success() && said.contains(" grew by "),
            "{format}: {said}{}",
            String::from_utf8_lossy(&child.stderr)
        );
    }
}

/// ACCEPTED: just under 16 MiB, with names and texts of ordinary length.
#[test]
fn a_large_ordinary_document_passes_the_guard() {
    let mut input = String::from("paths:\n");
    let mut row = 0;
    while input.len() < MAX_YAML_BYTES - 1024 {
        let _ = writeln!(input, "  - operationId: list-resources-number-{row}");
        input.push_str(
            "    summary: Lists the resources of one account
    parameters:
      - {name: page, in: query}
    description: Returns every resource the signed-in account may read, newest first.
",
        );
        row += 1;
    }
    let (passed, work) = yaml::guard_work(&input);
    assert!(passed.is_ok(), "{passed:?}");
    assert!(work <= 2 * input.len() as u64, "work: {work}");
    let read: std::collections::HashMap<String, Vec<serde_json::Value>> =
        yaml::from_str(&input).expect("an ordinary document loads");
    assert_eq!(read["paths"].len(), row, "every row");
}

#[test]
fn anchor_reuse_after_multibyte_reports_byte_offset() {
    let input = String::from("note: \"ä€😀\"\nx: &a 1\ny: &a 2\n");
    let offset = input.rfind("&a").unwrap();
    let err = refused(&input, "reuse-utf8");
    assert_eq!(err.limit(), Some(&yaml::Limit::AnchorReuse { offset }));
    assert_eq!(
        err.to_string(),
        format!("YAML refused: anchor name reused at byte {offset}")
    );
}

#[test]
fn tag_directives_after_multibyte_reports_byte_offset() {
    let mut input = String::from("# ä€😀\n");
    for index in 0..65 {
        writeln!(input, "%TAG !t{index}! tag:x:").expect("writing to a String cannot fail");
    }
    input.push_str("---\na: 1\n");
    let offset = input.match_indices("%TAG").nth(64).unwrap().0;
    let err = refused(&input, "tag-utf8");
    assert_eq!(
        err.limit(),
        Some(&yaml::Limit::TagDirectives { max: 64, offset })
    );
    assert_eq!(
        err.to_string(),
        format!("YAML refused: more than 64 %TAG directives at byte {offset}")
    );
}

#[test]
fn quoted_continuation_at_parent_indent_refused_with_fix_hint() {
    let input = format!("fs:\n  description: \"first line {SENTINEL}\n  more: text\"\n");
    let err = refused(&input, "quoted-continuation");
    assert_eq!(
        err.limit(),
        Some(&yaml::Limit::Syntax { line: 3, column: 3 })
    );
    assert_eq!(
        err.to_string(),
        "YAML refused: quoted text is not closed, or continues with too little \
         indentation, at line 3 column 3; close the quote, or indent the \
         continuation lines, or use a block scalar (| or >)"
    );
    let accepted = format!("fs:\n  description: \"first line {SENTINEL}\n    more: text\"\n");
    assert!(
        yaml::from_str::<yaml::Value>(&accepted).is_ok(),
        "a continuation indented past its key must be accepted"
    );
}

#[test]
fn unterminated_quote_refused_with_fix_hint() {
    let input = format!("name: \"unterminated {SENTINEL}\n");
    let err = refused(&input, "unterminated-quote");
    assert_eq!(
        err.limit(),
        Some(&yaml::Limit::Syntax { line: 2, column: 1 })
    );
    assert_eq!(
        err.to_string(),
        "YAML refused: quoted text is not closed, or continues with too little \
         indentation, at line 2 column 1; close the quote, or indent the \
         continuation lines, or use a block scalar (| or >)"
    );
}
