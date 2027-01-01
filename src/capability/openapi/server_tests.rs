// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! `servers` on a path or an operation says where that call goes. It is used,
//! or the operation gives no tool; the call never goes to another server.

use serde_json::{Value, json};

use super::{AuthTemplate, GeneratedCapability, OpenApiConverter};

/// A document at `https://main.test` with these paths and sign-ins.
fn document(paths: &Value, schemes: &Value) -> String {
    json!({
        "openapi": "3.0.0",
        "info": { "title": "t", "version": "1" },
        "servers": [{ "url": "https://main.test/v1" }],
        "paths": paths,
        "components": { "securitySchemes": schemes },
    })
    .to_string()
}

/// `GET /plain` without servers of its own beside `GET /own` with `servers`.
fn beside(servers: &Value, schemes: &Value) -> String {
    let own = json!({ "operationId": "own", "servers": servers });
    let paths = json!({ "/plain": { "get": { "operationId": "plain" } }, "/own": { "get": own } });
    document(&paths, schemes)
}

fn import(document: &str) -> Vec<GeneratedCapability> {
    OpenApiConverter::new()
        .convert_string(document)
        .expect("converts")
}

fn names(made: &[GeneratedCapability]) -> Vec<&str> {
    made.iter().map(|tool| tool.name.as_str()).collect()
}

fn yaml_of<'a>(made: &'a [GeneratedCapability], name: &str) -> &'a str {
    let tool = made.iter().find(|tool| tool.name == name);
    &tool.unwrap_or_else(|| panic!("no tool {name}")).yaml
}

fn address(made: &[GeneratedCapability], name: &str) -> String {
    let tool: Value = crate::yaml::from_str(yaml_of(made, name)).expect("generated YAML");
    let address = &tool["providers"]["primary"]["config"]["base_url"];
    address.as_str().expect("an address").to_string()
}

fn key(made: &[GeneratedCapability], name: &str) -> String {
    let yaml = yaml_of(made, name);
    let line = yaml.lines().find_map(|line| line.strip_prefix("  key: "));
    line.unwrap_or_else(|| panic!("no key in\n{yaml}"))
        .to_string()
}

#[test]
fn an_operation_calls_its_own_server() {
    let paths = json!({
        "/plain": { "get": { "operationId": "plain" } },
        "/a": {
            "servers": [{ "url": "https://path.test" }],
            "get": { "operationId": "of_path" },
            "post": { "operationId": "of_operation", "servers": [{ "url": "https://own.test/v2" }] }
        }
    });
    let made = import(&document(&paths, &json!({})));
    assert_eq!(address(&made, "plain"), "https://main.test/v1");
    assert_eq!(address(&made, "of_path"), "https://path.test");
    assert_eq!(
        address(&made, "of_operation"),
        "https://own.test/v2",
        "the nearest list counts"
    );
}

/// The specification says what an empty list means for the document only. Here
/// it names no server, so it is read as no list.
#[test]
fn an_empty_list_of_servers_leaves_the_documents_server() {
    let made = import(&beside(&json!([]), &json!({})));
    assert_eq!(address(&made, "own"), "https://main.test/v1");
}

#[test]
fn a_server_that_names_no_fixed_address_costs_the_operation() {
    for url in ["https://{region}.own.test", "/v2", "own.test/v2", ""] {
        let made = import(&beside(&json!([{ "url": url }]), &json!({})));
        assert_eq!(names(&made), ["plain"], "{url:?}");
    }
    // A later entry is often a sandbox or another region: never picked silently.
    let servers = json!([{ "url": "https://{region}.own.test" }, { "url": "https://eu.own.test" }]);
    let made = import(&beside(&servers, &json!({})));
    assert_eq!(names(&made), ["plain"], "only the first entry counts");
}

/// An import from the web knows where the document came from.
#[test]
fn a_relative_server_is_joined_to_the_address_of_the_document() {
    let made = OpenApiConverter::new()
        .with_host_override("https://docs.test")
        .convert_string(&beside(&json!([{ "url": "/v2" }]), &json!({})))
        .expect("converts");
    assert_eq!(address(&made, "own"), "https://docs.test/v2");
}

#[test]
fn a_key_is_named_after_the_server_that_gets_it() {
    let bearer = json!({ "auth": { "type": "http", "scheme": "bearer" } });
    let made = import(&beside(&json!([{ "url": "https://own.test" }]), &bearer));
    assert_ne!(key(&made, "own"), key(&made, "plain"));

    let mut moved: Value = serde_json::from_str(&beside(&json!([]), &bearer)).unwrap();
    moved["servers"] = json!([{ "url": "https://own.test" }]);
    let moved = import(&moved.to_string());
    assert_eq!(
        key(&made, "own"),
        key(&moved, "plain"),
        "one name for one host, whoever names it"
    );
}

/// The owner gave the key for this document's server. A document must not be
/// able to send it to another one.
#[test]
fn a_given_key_never_goes_to_another_server_than_the_documents() {
    let given = OpenApiConverter::new().with_default_auth(AuthTemplate {
        auth_type: "bearer".to_string(),
        key: "env:MY_KEY".to_string(),
        description: "mine".to_string(),
    });
    for (url, expected) in [
        ("https://main.test/v2", vec!["own", "plain"]),
        ("https://MAIN.test:443/v2", vec!["own", "plain"]),
        ("https://own.test/v1", vec!["plain"]),
        ("https://main.test:8443/v1", vec!["plain"]),
        ("http://main.test/v1", vec!["plain"]),
    ] {
        let made = given
            .convert_string(&beside(&json!([{ "url": url }]), &json!({})))
            .expect("converts");
        assert_eq!(names(&made), expected, "{url}");
    }
}

/// The path is appended as text, so after an address without a slash it can
/// change the host. That refuses the whole document, as for its own server.
#[test]
fn a_path_cannot_change_the_host_of_an_operations_own_server() {
    let import = |servers: &Value| {
        let mut document: Value = serde_json::from_str(&document(
            &json!({ "@evil.test/x": { "get": { "operationId": "a", "servers": servers } } }),
            &json!({}),
        ))
        .unwrap();
        document["servers"] = json!([{ "url": "https://main.test/" }]);
        OpenApiConverter::new().convert_string(&document.to_string())
    };
    assert!(
        import(&json!([])).is_ok(),
        "premise: harmless after a slash"
    );
    assert!(import(&json!([{ "url": "https://own.test" }])).is_err());
}

/// Port 80 is the usual one for http only. A tool with a key calls https, and
/// there the same text names another port.
#[test]
fn a_path_cannot_change_the_port_that_gets_the_key() {
    let import = |security: Value| {
        let bearer = json!({ "auth": { "type": "http", "scheme": "bearer" } });
        let operation = json!({ "operationId": "a", "security": security });
        let text = document(&json!({ ":80/x": { "get": operation } }), &bearer);
        let mut document: Value = serde_json::from_str(&text).unwrap();
        document["servers"] = json!([{ "url": "http://main.test" }]);
        OpenApiConverter::new().convert_string(&document.to_string())
    };
    assert!(import(json!([{ "auth": [] }])).is_err());
}

/// An empty list says that the call needs no sign-in. The user's key would go
/// to an operation that does not ask for it.
#[test]
fn a_given_key_stays_away_from_an_operation_without_a_sign_in() {
    let given = OpenApiConverter::new().with_default_auth(AuthTemplate {
        auth_type: "bearer".to_string(),
        key: "env:MY_KEY".to_string(),
        description: "mine".to_string(),
    });
    let paths = json!({
        "/open": { "get": { "operationId": "open", "security": [] } },
        "/silent": { "get": { "operationId": "silent" } },
    });
    let mut document: Value = serde_json::from_str(&document(&paths, &json!({}))).unwrap();
    let made = given.convert_string(&document.to_string()).unwrap();
    assert!(!yaml_of(&made, "open").contains("MY_KEY"));
    assert!(yaml_of(&made, "silent").contains("MY_KEY"));

    document["security"] = json!([]);
    let made = given.convert_string(&document.to_string()).unwrap();
    assert!(!yaml_of(&made, "silent").contains("MY_KEY"));
}

/// The address would keep its `{id}`, and the loader refuses such a tool.
#[test]
fn a_path_name_no_parameter_declares_costs_the_operation() {
    let id = json!({ "name": "id", "in": "path", "required": true });
    let query = json!({ "name": "id", "in": "query" });
    let made = import(&document(
        &json!({
            "/a/{id}": { "get": { "operationId": "declared", "parameters": [id] } },
            "/b/{id}": { "get": { "operationId": "undeclared" } },
            "/c/{id}": { "get": { "operationId": "elsewhere", "parameters": [query] } }
        }),
        &json!({}),
    ));
    assert_eq!(names(&made), ["declared", "elsewhere"]);
}

/// Left out, `id` would go to the server as the text `{id}`; `view` has a
/// default that fills its place.
#[test]
fn an_input_the_address_names_is_required_unless_it_has_a_default() {
    let view = json!({ "type": "string", "default": "full" });
    let paths = json!({ "/a/{id}/{view}": { "get": { "operationId": "a", "parameters": [
        { "name": "id", "in": "query" },
        { "name": "view", "in": "path", "schema": view },
        { "name": "note", "in": "query" }
    ] } } });
    let made = import(&document(&paths, &json!({})));
    let tool: Value = crate::yaml::from_str(yaml_of(&made, "a")).expect("generated YAML");
    assert_eq!(tool["schema"]["input"]["required"], json!(["id"]));
}

/// An empty list names no server, so it takes nothing away from the path's.
#[test]
fn an_empty_list_on_the_operation_leaves_the_paths_server() {
    let own = json!({ "operationId": "own", "servers": [] });
    let paths = json!({ "/a": { "servers": [{ "url": "https://path.test" }], "get": own } });
    let made = import(&document(&paths, &json!({})));
    assert_eq!(address(&made, "own"), "https://path.test");
}

/// `v2` counts from the document's folder, and only its host is known here.
#[test]
fn a_relative_server_without_a_leading_slash_costs_the_operation() {
    let made = OpenApiConverter::new()
        .with_host_override("https://docs.test")
        .convert_string(&beside(&json!([{ "url": "v2" }]), &json!({})))
        .expect("converts");
    assert_eq!(names(&made), ["plain"]);
}

#[test]
fn a_path_name_declared_on_the_path_or_by_reference_is_declared() {
    let id = json!({ "name": "id", "in": "path", "required": true });
    let mut document: Value = serde_json::from_str(&document(
        &json!({
            "/a/{id}": { "parameters": [id], "get": { "operationId": "on_path" } },
            "/b/{id}": { "get": { "operationId": "referred",
                "parameters": [{ "$ref": "#/components/parameters/Id" }] } }
        }),
        &json!({}),
    ))
    .unwrap();
    document["components"]["parameters"] = json!({ "Id": id });
    assert_eq!(
        names(&import(&document.to_string())),
        ["on_path", "referred"]
    );
}
