// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! The report behind every route: the tools, and what gave none.

use serde_json::json;

use super::OpenApiConverter;
use super::report::{SignInNotes, some_names};

/// A line names five at most, and counts the rest.
#[test]
fn a_line_names_five_and_counts_the_rest() {
    let six = ["a", "b", "c", "d", "e", "f"].map(String::from);
    for (names, text) in [
        (0, ""),
        (5, "a, b, c, d, e"),
        (6, "a, b, c, d, e and 1 more"),
    ] {
        assert_eq!(some_names(&six[..names], names), text);
    }
    // A caller that kept only the first ones still gives the full number.
    assert_eq!(some_names(&six[..5], 7), "a, b, c, d, e and 2 more");
}

/// The counted lines read well for one tool and for several.
#[test]
fn one_tool_and_several_are_told_apart() {
    let said = |tools: &[&str]| {
        let mut notes = SignInNotes::default();
        for tool in tools {
            notes.optional(tool);
            notes.keyless(tool);
        }
        notes.lines("out")
    };
    let starts = |lines: &[String], expected: [&str; 2]| {
        assert_eq!(lines.len(), 2, "{lines:?}");
        for (line, start) in lines.iter().zip(expected) {
            assert!(line.starts_with(start), "{line}");
        }
    };
    let one = said(&["a"]);
    starts(
        &one,
        [
            "1 tool can be used with or without a sign-in and has no key: a. To give it one, delete its file in out",
            "1 tool stays without a key, ",
        ],
    );
    let two = said(&["a", "b"]);
    starts(
        &two,
        [
            "2 tools can be used with or without a sign-in and have no key: a, b. To give them one, delete their files in out",
            "2 tools stay without a key, ",
        ],
    );
}

/// `/b` and `/c` have one fault each, so their reasons go by text.
#[test]
fn the_report_names_what_the_public_function_leaves_out() {
    let document = json!({
        "openapi": "3.0.0",
        "servers": [{ "url": "https://main.test" }],
        "paths": {
            "/a": { "get": { "operationId": "good" } },
            "/b": { "post": { "servers": [{ "url": "/v2" }] } },
            "/c": { "get": { "parameters": { "name": "q" } } },
            "/d/{id}": { "get": {}, "put": {} },
            "/gone": { "$ref": "#/nowhere" }
        }
    })
    .to_string();
    let converter = OpenApiConverter::new();
    let converted = converter.report_string(&document).expect("converts");
    let names = |tools: &[super::GeneratedCapability]| -> Vec<String> {
        tools.iter().map(|tool| tool.name.clone()).collect()
    };
    assert_eq!(names(&converted.tools), ["good"]);
    assert_eq!(
        converted.not_imported.to_string(),
        "Skipped 4 operations:\n  \
         2: its path has a name that no parameter declares (GET /d/{id}, PUT /d/{id})\n  \
         1: its `parameters` are not a list (GET /c)\n  \
         1: its server is only a path, and the document's host is not known (POST /b)\n\
         Could not read 1 path: /gone\n"
    );
    let public = converter.convert_string(&document).expect("converts");
    assert_eq!(names(&public), ["good"]);

    let file = tempfile::NamedTempFile::new().expect("a file");
    std::fs::write(file.path(), &document).expect("written");
    let path = file.path().to_str().expect("utf-8 path");
    let from_file = converter.report_file(path).expect("converts");
    assert_eq!(
        from_file.not_imported.to_string(),
        converted.not_imported.to_string()
    );
}
