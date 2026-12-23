// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! The rule that decides which Linear reads a write makes stale is the
//! gateway's, not a table: any call to a tool not declared read-only drops
//! every cached read of its backend (`docs/QUICKSTART.md`, Caching). Under it the
//! one undeclared pair is a write declared read-only, which would be cached and
//! drop nothing. So every Linear capability is classified by its GraphQL
//! operation, and a mutation must not be declared read-only, nor a query a write.

#[path = "common/yaml.rs"]
mod yaml;

use std::path::Path;

use yaml::Value;

/// The one operation a GraphQL document defines, `fragment`s aside. Comments
/// and string literals (block strings included) are skipped, so a brace or a
/// keyword inside one is not read as structure, and so is parenthesised text
/// at the top level (a variable list, whose input-object default has braces).
/// Every definition needs a body. Anything that is not exactly one operation
/// is an error, so a file the check cannot read fails it.
fn operation(source: &str) -> Result<&'static str, String> {
    let bytes = source.as_bytes();
    let (mut ops, mut depth, mut parens, mut named) = (Vec::new(), 0usize, 0usize, false);
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'#' => {
                while i < bytes.len() && bytes[i] != b'\n' {
                    i += 1;
                }
            }
            b'"' if source[i..].starts_with("\"\"\"") => {
                // A block string ends at the first `"""` not escaped as `\"""`.
                i += 3;
                loop {
                    let end = source[i..]
                        .find("\"\"\"")
                        .ok_or("an unterminated block string")?;
                    let escaped = source[..i + end].ends_with('\\');
                    i += end + 3;
                    if !escaped {
                        break;
                    }
                }
                continue;
            }
            b'"' => {
                i += 1;
                while i < bytes.len() && bytes[i] != b'"' {
                    i += if bytes[i] == b'\\' { 2 } else { 1 };
                }
                if i >= bytes.len() {
                    return Err("an unterminated string".into());
                }
            }
            b'(' if depth == 0 => parens += 1,
            b')' if depth == 0 => parens = parens.checked_sub(1).ok_or("an unbalanced `)`")?,
            _ if parens > 0 => {}
            b'{' => {
                // A selection set opened at the top level with no keyword
                // before it is the shorthand query.
                if depth == 0 && !named {
                    ops.push("query");
                }
                named = false;
                depth += 1;
            }
            b'}' => depth = depth.checked_sub(1).ok_or("an unbalanced `}`")?,
            c if depth == 0 && !named && (c.is_ascii_alphabetic() || c == b'_') => {
                let start = i;
                while i < bytes.len() && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_') {
                    i += 1;
                }
                match &source[start..i] {
                    "query" => ops.push("query"),
                    "mutation" => ops.push("mutation"),
                    "subscription" => ops.push("subscription"),
                    "fragment" => {}
                    other => return Err(format!("`{other}` where a definition starts")),
                }
                named = true;
                continue;
            }
            _ => {}
        }
        i += 1;
    }
    if depth != 0 || parens != 0 {
        return Err("an unclosed `{` or `(`".into());
    }
    if named {
        return Err("a definition with no body".into());
    }
    match ops.as_slice() {
        [one] => Ok(*one),
        other => Err(format!("{} operations, not one", other.len())),
    }
}

/// l1, the fixtures: what classifies and what fails. Mutant: a parser that
/// reads only the first word (it takes the leading comment for a definition
/// and the block string's `mutation` for the operation).
#[test]
fn the_operation_classifier_reads_structure_not_prefixes() {
    let cases = [
        (
            "# a leading comment\nquery Issue($id: String!) { issue(id: $id) { id } }",
            "query",
        ),
        ("{ viewer { id } }", "query"),
        (
            "query Q { issue { ...F } }\nfragment F on Issue { id }",
            "query",
        ),
        (
            "mutation M { commentCreate(input: {body: \"\"\"mutation { } # not code\"\"\"}) { success } }",
            "mutation",
        ),
        ("query { issue { title(format: \"query } {\") } }", "query"),
        (
            "query Q($f: Filter = {a: 1}) { issues(filter: $f) { id } }",
            "query",
        ),
        (
            "mutation { c(body: \"\"\"a \\\"\"\" query { b\"\"\") { id } }",
            "mutation",
        ),
    ];
    for (source, want) in cases {
        assert_eq!(operation(source), Ok(want), "{source}");
    }
    for source in [
        "query A { a } mutation B { b }",
        "not graphql at all",
        "{ unclosed",
        "mutation { body(text: \"\"\"never closed) }",
        "mutation",
        "query Q($f: Filter = {a: 1}",
    ] {
        assert!(operation(source).is_err(), "should not classify: {source}");
    }
}

/// l1: every Linear capability with a provider is one GraphQL operation; every
/// mutation is declared a write and every query read-only; both lists are
/// non-empty. Mutant: `linear_update_issue.yaml` declared `read_only: true`.
#[test]
fn every_linear_mutation_is_a_write_and_every_query_a_read() {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("capabilities/linear");
    let (mut reads, mut writes, mut wrong) = (Vec::new(), Vec::new(), Vec::new());
    for entry in std::fs::read_dir(&dir).expect("capabilities/linear exists") {
        let path = entry.unwrap().path();
        if path.extension().and_then(|e| e.to_str()) != Some("yaml") {
            continue;
        }
        let name = path.file_name().unwrap().to_string_lossy().into_owned();
        let cap: Value = yaml::from_str(&std::fs::read_to_string(&path).unwrap())
            .unwrap_or_else(|e| panic!("{name}: {e}"));
        // A webhook-only definition has no provider: nothing is sent or cached.
        // Any other `providers` value than a mapping is a file this cannot read.
        let providers = match &cap["providers"] {
            Value::Null => continue,
            other => other
                .as_mapping()
                .unwrap_or_else(|| panic!("{name}: `providers` is not a mapping")),
        };
        if providers.iter().next().is_none() {
            continue;
        }
        let read_only = cap["metadata"]["read_only"].as_bool() == Some(true);
        for provider in providers.values() {
            let query = provider["config"]["body"]["query"]
                .as_str()
                .unwrap_or_else(|| panic!("{name}: no GraphQL query to classify"));
            let op = operation(query).unwrap_or_else(|e| panic!("{name}: {e}"));
            match (op, read_only) {
                ("query", true) => reads.push(name.clone()),
                ("mutation", false) => writes.push(name.clone()),
                _ => wrong.push(format!("{name}: a {op} declared read_only: {read_only}")),
            }
        }
    }
    assert!(wrong.is_empty(), "undeclared under the rule: {wrong:?}");
    assert!(!reads.is_empty(), "no Linear read was checked");
    assert!(!writes.is_empty(), "no Linear write was checked");
    assert!(
        writes.iter().any(|w| w == "linear_update_issue.yaml"),
        "linear_update_issue was not checked: {writes:?}"
    );
}
