// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! The names of the tools, and the files that are not written.

use std::collections::BTreeSet;
use std::path::Path;

use serde_json::{Value, json};

use super::OpenApiConverter;
use crate::capability::{IssueLog, parse_capability, refuse_unloadable};

/// The most characters a client accepts in a tool name.
const LONGEST: usize = 128;

fn document(paths: &Value) -> String {
    json!({
        "openapi": "3.0.0",
        "info": { "title": "t", "version": "1" },
        "servers": [{ "url": "https://api.example.com" }],
        "paths": paths,
    })
    .to_string()
}

/// The path and name of each tool, by path, from GETs with these paths and
/// operation ids.
fn named(converter: &OpenApiConverter, operations: &[(&str, &str)]) -> Vec<(String, String)> {
    let mut paths = json!({});
    for (path, id) in operations {
        paths[*path] = json!({ "get": { "operationId": id, "responses": {} } });
    }
    names_of(converter, &document(&paths))
}

fn names_of(converter: &OpenApiConverter, document: &str) -> Vec<(String, String)> {
    let tools = converter.convert_string(document).expect("converts");
    let mut names: Vec<_> = tools
        .into_iter()
        .map(|tool| {
            let file: Value = crate::yaml::from_str(&tool.yaml).expect("YAML");
            assert_eq!(file["name"], json!(tool.name));
            let path = &file["providers"]["primary"]["config"]["path"];
            (path.as_str().expect("a path").to_string(), tool.name)
        })
        .collect();
    names.sort();
    names
}

fn by_default(operations: &[(&str, &str)]) -> Vec<(String, String)> {
    named(&OpenApiConverter::new(), operations)
}

/// Whether `name` ends in a mark: `_` and at least eight hex digits.
fn is_marked(name: &str) -> bool {
    name.rsplit_once('_').is_some_and(|(_, mark)| {
        mark.len() >= 8 && mark.chars().all(|c| matches!(c, '0'..='9' | 'a'..='f'))
    })
}

/// A name that was cut is always marked: the part that is gone may be all that
/// tells it from another one, now or in the next version of the document.
#[test]
fn long_names_stay_apart_and_within_128() {
    let long = "a".repeat(LONGEST);
    let [one, two] = ["_one", "_two"].map(|end| format!("{long}{end}"));
    let alone = "b".repeat(LONGEST + 1);
    let names = by_default(&[("/a", &one), ("/b", &two), ("/c", &alone)]);
    assert_eq!(names.len(), 3);
    assert_ne!(names[0].1, names[1].1);
    for (path, name) in &names {
        assert!(name.len() <= LONGEST, "{path}: {} long", name.len());
        assert!(is_marked(name), "{path}: {name}");
    }

    // A prefix counts: with it, a name that just fits is too long.
    let fits = [("/a", long.as_str())];
    assert_eq!(by_default(&fits)[0].1, long);
    let prefixed = named(&OpenApiConverter::new().with_prefix("shop"), &fits);
    let name = &prefixed[0].1;
    assert!(name.starts_with("shop_a"), "{name}");
    assert!(name.len() <= LONGEST, "{} long", name.len());
    assert!(is_marked(name), "{name}");
}

/// The same names in every run, and whatever the order of the paths.
#[test]
fn the_same_document_gives_the_same_names() {
    let operations = [
        r#""/a":{"get":{"operationId":"list"}}"#,
        r#""/b":{"get":{"operationId":"List"}}"#,
        r#""/c":{"get":{"operationId":"other"}}"#,
    ];
    let written = |paths: String| {
        format!(
            r#"{{"openapi":"3.0.0","servers":[{{"url":"https://api.example.com"}}],"paths":{{{paths}}}}}"#
        )
    };
    let [a, b, c] = operations;
    let first = names_of(&OpenApiConverter::new(), &written(operations.join(",")));
    let distinct: BTreeSet<_> = first.iter().map(|(_, name)| name).collect();
    assert_eq!(distinct.len(), 3, "{first:?}");
    for _ in 0..32 {
        for order in [[a, b, c], [c, b, a]] {
            let again = names_of(&OpenApiConverter::new(), &written(order.join(",")));
            assert_eq!(again, first);
        }
    }
}

/// `/a` had the plain name while it was alone. All that clash are marked, so
/// the next one that clashes renames nobody.
#[test]
fn a_new_operation_renames_only_the_one_it_clashes_with() {
    let mut operations = vec![("/a", "list"), ("/o", "other")];
    let alone = by_default(&operations);
    assert_eq!(alone[0].1, "list");
    operations.push(("/b", "List"));
    let two = by_default(&operations);
    assert!(is_marked(&two[0].1) && is_marked(&two[1].1), "{two:?}");
    assert_ne!(two[0].1, two[1].1);
    assert_eq!(two[2], alone[1]);
    operations.extend([("/p", "LIST"), ("/q", "show")]);
    let more = by_default(&operations);
    assert_eq!(more.len(), 5);
    assert_eq!(more[..3], two[..]);
}

/// Guard: a name that is neither long nor taken twice stays as it was.
#[test]
fn an_ordinary_name_stays_as_it_is() {
    let longest = "c".repeat(LONGEST);
    let names = by_default(&[("/a", "listUsers"), ("/b", "get-user"), ("/c", &longest)]);
    let names: Vec<_> = names.iter().map(|(_, name)| name.as_str()).collect();
    assert_eq!(names, ["listusers", "get_user", longest.as_str()]);
    let paths = json!({ "/users/{id}": { "get": {
        "parameters": [{ "name": "id", "in": "path", "required": true, "schema": {} }],
    } } });
    let names = names_of(&OpenApiConverter::new(), &document(&paths));
    assert_eq!(names[0].1, "get_users_id");
}

fn assert_loads(yaml: &str) {
    let tool = parse_capability(yaml).expect("it parses");
    refuse_unloadable(&tool, Path::new("a.yaml"), IssueLog::EachIssue).expect("it loads");
}

/// The loader takes a to z, digits and `_`. A name with nothing of that is
/// made from the method and the path.
#[test]
fn a_name_has_only_letters_clients_accept() {
    let operations = [("/a", "überweisen"), ("/b", "取得"), ("/c", "---")];
    let names = by_default(&operations);
    let names: Vec<_> = names.iter().map(|(_, name)| name.as_str()).collect();
    assert_eq!(names, ["berweisen", "get_b", "get_c"]);
}

#[test]
fn a_prefix_is_cleaned_like_a_name() {
    for (prefix, name) in [
        ("petstore", "petstore_list"),
        ("my-api", "my_api_list"),
        ("My Api", "my_api_list"),
        ("überall", "berall_list"),
        ("取", "list"),
    ] {
        let converter = OpenApiConverter::new().with_prefix(prefix);
        let paths = json!({ "/a": { "get": { "operationId": "list" } } });
        let tools = converter.convert_string(&document(&paths)).unwrap();
        let names: Vec<_> = tools.iter().map(|tool| tool.name.as_str()).collect();
        assert_eq!(names, [name], "{prefix}");
        assert_loads(&tools[0].yaml);
    }
}

/// Or the tool would be renamed once the gateway can import its twin.
#[test]
fn an_operation_without_a_tool_still_counts_for_a_clash() {
    let paths = json!({
        "/a": { "get": { "operationId": "list" } },
        // Cannot be read at all.
        "/b": { "get": { "operationId": "List", "parameters": { "name": "q" } } },
        "/c": { "get": { "operationId": "show" } },
        // Can be read, but nobody says which region to call.
        "/d": { "get": { "operationId": "Show", "servers": [{ "url": "https://{region}.x.test" }] } },
    });
    let names = names_of(&OpenApiConverter::new(), &document(&paths));
    assert_eq!(names.len(), 2, "{names:?}");
    assert!(names.iter().all(|(_, name)| is_marked(name)), "{names:?}");
}

/// The answer of `/bad` has a list where its fields belong. The importer
/// copies that, and the loader takes no such file.
#[test]
fn a_file_the_loader_refuses_gives_no_tool_and_a_reason() {
    let answer = json!({ "type": "object", "properties": ["id", "secret-text"] });
    let content = json!({ "application/json": { "schema": answer } });
    let paths = json!({
        "/bad": { "get": { "responses": { "200": { "content": content } } } },
        "/good": { "get": { "operationId": "good" } },
    });
    let converted = OpenApiConverter::new()
        .report_string(&document(&paths))
        .expect("converts");
    let names: Vec<_> = converted.tools.iter().map(|tool| &tool.name).collect();
    assert_eq!(names, ["good"]);
    let said = converted.not_imported.to_string();
    assert!(said.contains("Skipped 1 operation:"), "{said}");
    assert!(said.contains("CAP-004"), "{said}");
    assert!(said.contains("GET /bad"), "{said}");
    assert!(!said.contains("secret-text"), "{said}");
}

/// What is said of the sign-ins is said of tools that exist.
#[test]
fn the_sign_in_lines_name_no_tool_that_is_not_there() {
    let answer = json!({ "application/json": { "schema": { "properties": [] } } });
    let operation = |id: &str, responses: Value| {
        json!({ "get": {
            "operationId": id, "responses": responses, "security": [{ "key": [] }, {}],
        } })
    };
    let paths = json!({
        "/bad": operation("bad", json!({ "200": { "content": answer } })),
        "/good": operation("good", json!({})),
    });
    let mut document: Value = serde_json::from_str(&document(&paths)).unwrap();
    let key = json!({ "type": "apiKey", "in": "header", "name": "X-Key" });
    document["components"] = json!({ "securitySchemes": { "key": key } });
    let converted = OpenApiConverter::new()
        .report_string(&document.to_string())
        .expect("converts");
    let lines = converted.sign_in.lines("out");
    assert_eq!(lines.len(), 1, "{lines:?}");
    let start = "1 tool can be used with or without a sign-in and has no key: good. ";
    assert!(lines[0].starts_with(start), "{lines:?}");
}

/// The marks can be worked out from the document, so it can take them all. Two
/// tools of one name would be one file.
#[test]
fn an_operation_without_a_free_name_gives_no_tool() {
    let digest = crate::hashing::sha256_hex(b"get /a");
    let mut paths = json!({
        "/a": { "get": { "operationId": "x" } },
        "/b": { "get": { "operationId": "x" } },
    });
    for length in [8, 16, 32, 64] {
        let id = format!("x_{}", &digest[..length]);
        paths[format!("/taken{length}")] = json!({ "get": { "operationId": id } });
    }
    let converted = OpenApiConverter::new().report_string(&document(&paths));
    let converted = converted.expect("converts");
    let names: std::collections::HashSet<_> = converted.tools.iter().map(|t| &t.name).collect();
    assert_eq!((converted.tools.len(), names.len()), (5, 5), "{names:?}");
    let said = converted.not_imported.to_string();
    assert!(said.contains("took all its names (GET /a)"), "{said}");
}

/// Guard: a reference is text. Anything else there cannot be followed, and a
/// call that ignores it could be wrong.
#[test]
fn a_reference_that_is_no_text_skips_the_operation() {
    let input = json!({ "$ref": 5, "name": "q", "in": "query" });
    let body = json!({ "$ref": 5, "content": { "application/json": {} } });
    let paths = json!({
        "/input": { "get": { "parameters": [input] } },
        "/body": { "post": { "requestBody": body } },
        "/good": { "get": { "operationId": "good" } },
    });
    let converted = OpenApiConverter::new()
        .report_string(&document(&paths))
        .expect("converts");
    assert_eq!(converted.tools.len(), 1);
    let said = converted.not_imported.to_string();
    for part in ["cannot be read (GET /input)", "cannot be read (POST /body)"] {
        assert!(said.contains(part), "{part}: {said}");
    }
}
