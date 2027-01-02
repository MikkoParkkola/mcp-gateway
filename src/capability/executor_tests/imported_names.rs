// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! Operations whose names are equal: each has a tool that calls its own path.

use std::collections::HashSet;

use super::*;

/// The path, name and file of each tool, by path, from GETs with these paths
/// and operation ids.
fn tools(host: &str, operations: &[(&str, &str)]) -> Vec<(String, String, String)> {
    let mut paths = json!({});
    for (path, id) in operations {
        paths[*path] = json!({ "get": { "operationId": id, "responses": {} } });
    }
    let document = json!({
        "openapi": "3.0.0",
        "info": { "title": "T", "version": "1" },
        "servers": [{ "url": format!("http://{host}") }],
        "paths": paths,
    });
    let tools = OpenApiConverter::new().convert_string(&document.to_string());
    let mut tools: Vec<_> = tools
        .expect("converts")
        .into_iter()
        .map(|tool| {
            let config = &parse_capability(&tool.yaml).unwrap().providers.named["primary"].config;
            (config.path.clone(), tool.name, tool.yaml)
        })
        .collect();
    tools.sort();
    tools
}

/// Every operation has a tool of its own name, and it calls that operation.
async fn assert_each_is_called(operations: &[(&str, &str)]) {
    let names = tools("127.0.0.1:9", operations);
    assert_eq!(names.len(), operations.len());
    let distinct: HashSet<_> = names.iter().map(|(_, name, _)| name).collect();
    assert_eq!(distinct.len(), operations.len(), "{distinct:?}");
    for (at, (path, _, _)) in names.iter().enumerate() {
        let got = request_of(|host| Ok(tools(host, operations).remove(at).2), json!({})).await;
        assert_eq!(&got.expect("a request").path, path);
    }
}

#[tokio::test]
async fn two_operations_with_one_name_are_two_tools() {
    assert_each_is_called(&[("/a", "list"), ("/b", "List")]).await;
}

/// The name that `/a` gets by its mark is the real name of `/c`.
#[tokio::test]
async fn a_marked_name_that_exists_is_marked_again() {
    let clash = [("/a", "list"), ("/b", "List")];
    let taken = tools("127.0.0.1:9", &clash).remove(0).1;
    assert_ne!(taken, "list", "premise: it is marked");
    let operations = [clash[0], clash[1], ("/c", taken.as_str())];
    assert_each_is_called(&operations).await;
    let names = tools("127.0.0.1:9", &operations);
    assert_eq!(names[2].1, taken, "a real name stays");
}
