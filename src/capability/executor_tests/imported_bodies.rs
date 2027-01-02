// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! What an imported tool sends for its inputs, seen from the server it calls.

use std::sync::Mutex;

use super::*;
use crate::capability::{
    IssueLog, OpenApiConverter, parse_capability, refuse_unloadable, validate_capability_definition,
};
use crate::config::{EnvOverlay, LiveEnv, ResolvedEnvFiles};
use serde_json::{Value, json};

#[path = "imported_methods.rs"]
mod imported_methods;
#[path = "imported_names.rs"]
mod imported_names;
#[path = "imported_texts.rs"]
mod imported_texts;

type Outcome<T> = std::result::Result<T, String>;

/// One request as it arrived.
#[derive(Debug)]
struct Got {
    path: String,
    query: Vec<(String, String)>,
    headers: axum::http::HeaderMap,
    body: String,
}

impl Got {
    fn header(&self, name: &str) -> Option<&str> {
        self.headers.get(name).and_then(|value| value.to_str().ok())
    }

    fn json(&self) -> Value {
        serde_json::from_str(&self.body).unwrap_or(Value::Null)
    }

    /// Every cookie, sorted.
    fn cookies(&self) -> Vec<&str> {
        let lines = self.headers.get_all("cookie").iter();
        let mut cookies: Vec<_> = lines
            .flat_map(|line| line.to_str().unwrap_or("?").split("; "))
            .collect();
        cookies.sort_unstable();
        cookies
    }
}

fn parameter(name: &str, place: &str) -> Value {
    json!({ "name": name, "in": place, "required": place == "path", "schema": { "type": "string" } })
}

/// An operation without a key, with these parameters.
fn takes(parameters: &Value) -> Value {
    json!({ "operationId": "a", "responses": {}, "security": [], "parameters": parameters })
}

/// The same with a body of this type, which a call must have.
fn takes_body(parameters: &Value, media: &str, schema: &Value) -> Value {
    let mut operation = takes(parameters);
    let content = json!({ media: { "schema": schema } });
    operation["requestBody"] = json!({ "required": true, "content": content });
    operation
}

const JSON: &str = "application/json";

fn object(properties: &Value) -> Value {
    json!({ "type": "object", "properties": properties })
}

/// The one tool of a document with this operation at `path`: a POST when it has
/// a body, or else a GET.
fn import(host: &str, path: &str, operation: &Value) -> Outcome<String> {
    let bare = operation["requestBody"].is_null();
    let method = if bare { "get" } else { "post" };
    let mut document = json!({
        "openapi": "3.0.0",
        "info": { "title": "T", "version": "1" },
        "servers": [{ "url": format!("http://{host}") }],
        "paths": { path: { method: operation } },
    });
    if operation["security"] != json!([]) {
        let session = json!({ "type": "apiKey", "in": "cookie", "name": "sid" });
        document["components"] = json!({ "securitySchemes": { "sid": session } });
    }
    let tools = OpenApiConverter::new().convert_string(&document.to_string());
    let tools = tools.map_err(|e| e.to_string())?;
    let tool = tools.into_iter().next().ok_or("no tool")?;
    Ok(tool.yaml)
}

/// The names of the tool's inputs, sorted.
fn inputs(path: &str, operation: &Value) -> Vec<String> {
    let yaml = import("127.0.0.1:9", path, operation).expect("a tool");
    let schema = parse_capability(&yaml).expect("it parses").schema.input;
    let properties = schema["properties"].as_object();
    let mut names: Vec<_> = properties
        .into_iter()
        .flat_map(|properties| properties.keys().cloned())
        .collect();
    names.sort();
    names
}

/// An executor in which every variable that `yaml` refers to is `secret`.
fn executor_for(yaml: &str) -> (tempfile::TempDir, CapabilityExecutor) {
    let named = yaml.split("{env.").skip(1).filter_map(|rest| {
        let (name, _) = rest.split_once('}')?;
        Some(format!("{name}=secret\n"))
    });
    let lines: String = named.collect();
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("keys.env");
    crate::gateway::test_helpers::write_owner_only(&file, &lines).unwrap();
    let env = LiveEnv::new(
        Arc::new(EnvOverlay::from_paths(&[file])),
        ResolvedEnvFiles::default(),
    );
    let mut executor = CapabilityExecutor::new().with_env(Arc::new(env));
    executor.client = reqwest::Client::builder()
        .timeout(Duration::from_secs(10))
        .build()
        .unwrap()
        .into();
    (dir, executor)
}

/// Calls the tool in the file that `file_for` gives for a server's address,
/// and shows the request.
async fn request_of(
    file_for: impl FnOnce(&str) -> Outcome<String>,
    arguments: Value,
) -> Outcome<Got> {
    let seen: Arc<Mutex<Option<Got>>> = Arc::default();
    let record = Arc::clone(&seen);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let host = listener.local_addr().unwrap().to_string();
    let app = Router::new().fallback(
        move |uri: axum::http::Uri, headers: axum::http::HeaderMap, body: String| {
            let query = uri.query().unwrap_or("").as_bytes();
            *record.lock().unwrap() = Some(Got {
                path: uri.path().to_string(),
                query: url::form_urlencoded::parse(query).into_owned().collect(),
                headers,
                body,
            });
            async { Json(json!({ "ok": true })) }
        },
    );
    tokio::spawn(async move { axum::serve(listener, app).await });
    let yaml = file_for(&host)?;
    let tool = parse_capability(&yaml).map_err(|e| e.to_string())?;
    let (_dir, executor) = executor_for(&yaml);
    let context = CapabilityExecutionContext::default().with_isolated_loopback_egress();
    let answer = executor.execute_with_context(&tool, arguments, context);
    answer.await.map_err(|e| e.to_string())?;
    let got = seen.lock().unwrap().take();
    got.ok_or_else(|| "nothing was sent".to_string())
}

/// Imports the operation, calls it with `arguments`, and shows the request.
async fn sent(path: &str, operation: &Value, arguments: Value) -> Outcome<Got> {
    request_of(|host| import(host, path, operation), arguments).await
}

#[tokio::test]
async fn a_body_holds_only_its_own_fields() {
    let parameters = json!([
        parameter("id", "path"),
        parameter("q", "query"),
        parameter("X-A", "header")
    ]);
    let body = object(&json!({ "name": { "type": "string" } }));
    let operation = takes_body(&parameters, JSON, &body);
    let arguments = json!({ "id": "1", "q": "2", "X-A": "3", "name": "n" });
    let got = sent("/t/{id}", &operation, arguments).await.unwrap();
    assert_eq!(got.path, "/t/1");
    assert_eq!(got.query, [("q".to_string(), "2".to_string())]);
    assert_eq!(got.header("x-a"), Some("3"));
    assert_eq!(got.json(), json!({ "name": "n" }));
}

/// The path keeps the plain name, and a real field called `id_body` its own.
#[tokio::test]
async fn values_of_one_name_each_go_to_their_own_place() {
    let text = json!({ "type": "string" });
    for fields in [["id", "id_body"], ["id_body", "id"]] {
        let mut properties = serde_json::Map::new();
        for field in fields {
            properties.insert(field.to_string(), text.clone());
        }
        let body = object(&properties.into());
        let operation = takes_body(&json!([parameter("id", "path")]), JSON, &body);
        let names = inputs("/t/{id}", &operation);
        assert_eq!(names.len(), 3, "{names:?}");
        let mut arguments = json!({ "id": "path", "id_body": "real" });
        for name in names {
            if name != "id" && name != "id_body" {
                arguments[name] = json!("body");
            }
        }
        let got = sent("/t/{id}", &operation, arguments).await.unwrap();
        assert_eq!(got.path, "/t/path");
        assert_eq!(got.json(), json!({ "id": "body", "id_body": "real" }));
    }
}

/// Guard.
#[tokio::test]
async fn unusual_names_arrive_as_the_document_writes_them() {
    let mut wrong = Vec::new();
    for name in ["a.b", "a[b]", "$top", "a-b"] {
        let in_query = takes(&json!([parameter(name, "query")]));
        let field = object(&json!({ name: { "type": "string" } }));
        let in_body = takes_body(&json!([]), JSON, &field);
        for (place, operation) in [("query", in_query), ("body", in_body)] {
            let names = inputs("/t", &operation);
            let [input] = names.as_slice() else {
                wrong.push(format!("{name} in the {place}: inputs {names:?}"));
                continue;
            };
            let got = sent("/t", &operation, json!({ input: "v" })).await;
            let arrived = got.as_ref().is_ok_and(|got| match place {
                "query" => got.query == [(name.to_string(), "v".to_string())],
                _ => got.json() == json!({ name: "v" }),
            });
            if !arrived {
                wrong.push(format!("{name} in the {place}: {got:?}"));
            }
        }
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
}

#[tokio::test]
async fn a_body_that_is_no_object_is_sent_as_it_is() {
    let numbers = json!({ "type": "array", "items": { "type": "integer" } });
    let mut wrong = Vec::new();
    for (schema, value) in [
        (numbers, json!([1, 2])),
        (json!({ "type": "string" }), json!("text")),
        (json!({ "type": "integer" }), json!(7)),
    ] {
        let operation = takes_body(&json!([]), JSON, &schema);
        let names = inputs("/t", &operation);
        let [input] = names.as_slice() else {
            wrong.push(format!("{value}: inputs {names:?}"));
            continue;
        };
        let got = sent("/t", &operation, json!({ input: value })).await;
        if !got.as_ref().is_ok_and(|got| got.json() == value) {
            wrong.push(format!("{value}: {got:?}"));
        }
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
}

#[tokio::test]
async fn a_body_of_several_parts_has_the_fields_of_all() {
    let part = |name: &str| object(&json!({ name: { "type": "string" } }));
    let mut whole = part("a");
    whole["allOf"] = json!([part("b"), { "allOf": [part("c")] }]);
    let operation = takes_body(&json!([]), JSON, &whole);
    assert_eq!(inputs("/t", &operation), ["a", "b", "c"]);
    let arguments = json!({ "a": "1", "b": "2", "c": "3" });
    let got = sent("/t", &operation, arguments.clone()).await.unwrap();
    assert_eq!(got.json(), arguments);
}

/// `additionalProperties: false` beside an `allOf` forbids the fields that the
/// `allOf` brings. The guide says to delete that line in the tool file.
#[tokio::test]
async fn a_field_the_document_forbids_itself_is_sent_once_its_file_is_corrected() {
    let parcel = json!({
        "allOf": [object(&json!({ "carrier": { "type": "string" } }))],
        "additionalProperties": false,
    });
    let operation = takes_body(&json!([]), JSON, &object(&json!({ "parcel": parcel })));
    let arguments = json!({ "parcel": { "carrier": "c" } });
    let line = "additionalProperties: false";
    let correct = |yaml: &str| {
        let lines = yaml.lines().filter(|text| text.trim() != line);
        lines.collect::<Vec<_>>().join("\n")
    };
    let checked = |yaml: &str| {
        let schema = parse_capability(yaml).expect("it parses").schema.input;
        let result = crate::capability::validate_arguments(&arguments, &schema);
        (result.is_valid(), result.format_error(&schema))
    };
    let written = import("127.0.0.1:9", "/t", &operation).expect("a tool");
    let (valid, error) = checked(&written);
    assert!(
        !valid && error.contains("unknown parameter"),
        "{error} {written}"
    );
    let corrected = correct(&written);
    let (valid, error) = checked(&corrected);
    assert!(valid, "{error} {corrected}");
    let file_for = |host: &str| Ok(correct(&import(host, "/t", &operation)?));
    let got = request_of(file_for, arguments.clone()).await.expect("sent");
    assert_eq!(got.json(), arguments);
}

/// Without named fields the caller gives the object as a whole.
#[tokio::test]
async fn a_body_without_named_fields_is_one_input() {
    let operation = takes_body(&json!([]), JSON, &json!({ "type": "object" }));
    let names = inputs("/t", &operation);
    assert_eq!(names.len(), 1, "{names:?}");
    let given = json!({ "any": 1 });
    let got = sent("/t", &operation, json!({ names[0].clone(): given })).await;
    assert_eq!(got.unwrap().json(), given);
}

/// The tool would refuse a name it does not list, and without a body of its own
/// it would send the query along.
#[tokio::test]
async fn a_body_that_describes_no_field_is_one_input() {
    let body = json!({ "type": "object", "required": ["id"] });
    let operation = takes_body(&json!([parameter("q", "query")]), JSON, &body);
    assert_eq!(inputs("/t", &operation), ["body", "q"]);
    let arguments = json!({ "body": { "id": "1" }, "q": "2" });
    let got = sent("/t", &operation, arguments).await.unwrap();
    assert_eq!(got.json(), json!({ "id": "1" }));
    assert_eq!(got.query, [("q".to_string(), "2".to_string())]);
}

/// A form can ask for a field that nothing describes.
#[test]
fn a_field_that_only_one_form_asks_for_is_not_lost() {
    let fields = json!({ "a": { "type": "string" } });
    for (asked, expected) in [("a", "a"), ("b", "body")] {
        let mut body = object(&fields);
        body["anyOf"] = json!([{ "allOf": [{ "required": [asked] }] }]);
        let operation = takes_body(&json!([]), JSON, &body);
        assert_eq!(inputs("/t", &operation), [expected]);
    }
}

/// A service can refuse a request that holds what only its answer has.
#[test]
fn a_field_of_the_answer_is_no_input() {
    let id = json!({ "id": { "type": "string", "readOnly": true }, "n": { "type": "string" } });
    let mut item = object(&id);
    item["required"] = json!(["id", "n"]);
    let body = json!({
        "required": ["id", "item"],
        "allOf": [item, { "properties": { "item": item, "list": { "items": item } } }],
    });
    let operation = takes_body(&json!([]), JSON, &body);
    assert_eq!(inputs("/t", &operation), ["item", "list", "n"]);
    let yaml = import("127.0.0.1:9", "/t", &operation).expect("a tool");
    let schema = parse_capability(&yaml).expect("it parses").schema.input;
    assert!(!schema.to_string().contains("\"id\""), "{schema}");
    assert!(!schema.to_string().contains("readOnly"), "{schema}");
}

/// A type that the gateway does not know is text when its schema says so.
#[test]
fn an_unknown_type_is_sent_when_it_is_text() {
    for (media, schema, sends) in [
        ("application/jwt", json!({ "type": "string" }), true),
        ("text/csv", json!({}), true),
        ("application/jwt", json!({}), false),
        ("application/x-own", json!({ "type": "integer" }), false),
        (
            "application/x-own",
            json!({ "type": "string", "format": "byte" }),
            false,
        ),
        (
            "application/x-own",
            json!({ "type": "string", "format": "binary" }),
            false,
        ),
    ] {
        let operation = takes_body(&json!([]), media, &schema);
        let made = import("127.0.0.1:9", "/t", &operation);
        assert_eq!(made.is_ok(), sends, "{media} {schema}: {made:?}");
    }
}

/// JSON is sent for both, so the schema is the one that is named for it.
#[test]
fn json_by_its_name_counts_before_any_type() {
    let text = json!({ "schema": { "type": "string" } });
    let named = json!({ "schema": object(&json!({ "n": { "type": "string" } })) });
    for any in ["application/*", "*/*"] {
        let mut operation = takes(&json!([]));
        operation["requestBody"] = json!({ "content": { any: text, JSON: named } });
        assert_eq!(inputs("/t", &operation), ["n"], "{any}");
    }
}

/// Guard.
#[tokio::test]
async fn only_given_fields_are_sent_and_empty_ones_count_as_given() {
    let fields = json!({
        "flag": { "type": "boolean" }, "count": { "type": "integer" },
        "text": { "type": "string" }, "list": { "type": "array", "items": {} },
        "absent": { "type": "string" },
    });
    let operation = takes_body(&json!([parameter("q", "query")]), JSON, &object(&fields));
    let given = json!({ "flag": false, "count": 0, "text": "", "list": [] });
    let got = sent("/t", &operation, given.clone()).await.unwrap();
    assert_eq!(got.json(), given);
    assert!(got.query.is_empty(), "{got:?}");
}

/// Beside the cookie of the sign-in, and nothing for one that was not given.
#[tokio::test]
async fn a_cookie_input_is_sent_beside_the_sign_ins_cookie() {
    let mut operation = takes(&json!([parameter("lang", "cookie")]));
    operation["security"] = json!([{ "sid": [] }]);
    let mut wrong = Vec::new();
    for (arguments, expected) in [
        (json!({ "lang": "fi" }), vec!["lang=fi", "sid=secret"]),
        (json!({}), vec!["sid=secret"]),
    ] {
        let got = sent("/t", &operation, arguments.clone()).await;
        if !got.as_ref().is_ok_and(|got| got.cookies() == expected) {
            wrong.push(format!("{arguments}: {got:?}"));
        }
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
}

/// A document may list the whole header beside single cookies.
#[tokio::test]
async fn a_cookie_header_is_sent_beside_the_cookies() {
    let parameters = json!([parameter("lang", "cookie"), parameter("Cookie", "header")]);
    let arguments = json!({ "lang": "fi", "Cookie": "a=1" });
    let got = sent("/t", &takes(&parameters), arguments).await.unwrap();
    assert_eq!(got.cookies(), ["a=1", "lang=fi"]);
}

/// The standard says that these three are not parameters.
#[tokio::test]
async fn reserved_headers_are_no_inputs() {
    let reserved = ["Accept", "Content-Type", "Authorization"];
    let parameters = json!(reserved.map(|name| parameter(name, "header")));
    let body = object(&json!({ "n": { "type": "string" } }));
    let operation = takes_body(&parameters, JSON, &body);
    assert_eq!(inputs("/t", &operation), ["n"]);
    let got = sent("/t", &operation, json!({ "n": "1" })).await.unwrap();
    assert_eq!(got.header("content-type"), Some(JSON));
    assert_eq!(got.header("authorization"), None);
}

#[tokio::test]
async fn a_body_is_sent_in_the_type_the_document_names() {
    let form = "application/x-www-form-urlencoded";
    let (upload, patch) = ("multipart/form-data", "application/merge-patch+json");
    let fields = object(&json!({
        "a": { "type": "string" },
        "file": { "type": "string", "format": "binary" },
    }));
    let mut wrong = Vec::new();
    for (media, arguments, parts) in [
        (form, json!({ "a": "x y" }), vec!["a=x+y"]),
        (patch, json!({ "a": "x" }), vec![r#"{"a":"x"}"#]),
        (
            upload,
            json!({ "a": "x", "file": "aGVsbG8=" }),
            vec!["name=\"a\"", "filename=\"file\"", "hello"],
        ),
    ] {
        let operation = takes_body(&json!([]), media, &fields);
        let got = sent("/t", &operation, arguments).await;
        let arrived = got.as_ref().is_ok_and(|got| {
            let named = got.header("content-type").unwrap_or("");
            named.starts_with(media) && parts.iter().all(|part| got.body.contains(part))
        });
        if !arrived {
            wrong.push(format!("{media}: {got:?}"));
        }
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
}

/// The importer and the call must agree on what JSON is: a text needs quotes.
#[tokio::test]
async fn a_whole_text_goes_out_as_json_under_every_json_type() {
    for media in ["text/json", "application/merge-patch+json"] {
        let operation = takes_body(&json!([]), media, &json!({ "type": "string" }));
        let names = inputs("/t", &operation);
        assert_eq!(names.len(), 1, "{media}: {names:?}");
        let got = sent("/t", &operation, json!({ names[0].clone(): "a b" })).await;
        let got = got.unwrap();
        assert_eq!(got.body, "\"a b\"", "{media}");
        assert_eq!(got.header("content-type"), Some(media));
    }
}

/// Without `explode: false` a list repeats the name.
#[tokio::test]
async fn a_query_list_is_sent_in_the_style_the_document_names() {
    let mut wrong = Vec::new();
    for (explode, expected) in [(true, vec!["1", "2"]), (false, vec!["1,2"])] {
        let mut list = parameter("f", "query");
        list["schema"] = json!({ "type": "array", "items": { "type": "string" } });
        list["explode"] = json!(explode);
        let operation = takes(&json!([list]));
        let got = sent("/t", &operation, json!({ "f": ["1", "2"] })).await;
        let expected = expected
            .into_iter()
            .map(|v| ("f".to_string(), v.to_string()));
        let expected: Vec<_> = expected.collect();
        if !got.as_ref().is_ok_and(|got| got.query == expected) {
            wrong.push(format!("explode {explode}: {got:?}"));
        }
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
}

/// Swagger 2 has the body and its fields among the parameters, and commas as
/// the usual style of a list.
#[tokio::test]
async fn a_swagger_document_names_its_body_and_lists_in_its_own_way() {
    let form = "application/x-www-form-urlencoded";
    let upload = "multipart/form-data";
    let field = |name: &str, kind: &str| json!({ "name": name, "in": "formData", "type": kind });
    let list = |style: &str| {
        json!({ "name": "f", "in": "query", "type": "array", "items": { "type": "string" },
            "collectionFormat": style })
    };
    let whole = json!({ "name": "payload", "in": "body", "required": true,
        "schema": { "$ref": "#/definitions/N" } });
    let named = json!({ "N": object(&json!({ "n": { "type": "string" } })) });
    let one_two = json!({ "f": ["1", "2"] });
    let mut wrong = Vec::new();
    for (row, media, parameters, arguments, query, parts) in [
        (
            "body",
            JSON,
            json!([parameter("q", "query"), whole]),
            json!({ "q": "1", "n": "v" }),
            vec![("q", "1")],
            vec![r#"{"n":"v"}"#],
        ),
        (
            "form",
            form,
            json!([field("a", "string")]),
            json!({ "a": "x y" }),
            vec![],
            vec!["a=x+y"],
        ),
        (
            "upload",
            upload,
            json!([field("a", "string"), field("file", "file")]),
            json!({ "a": "x", "file": "aGVsbG8=" }),
            vec![],
            vec!["name=\"a\"", "filename=\"file\"", "hello"],
        ),
        (
            "commas",
            JSON,
            json!([list("csv")]),
            one_two.clone(),
            vec![("f", "1,2")],
            vec![],
        ),
        (
            "repeated",
            JSON,
            json!([list("multi")]),
            one_two,
            vec![("f", "1"), ("f", "2")],
            vec![],
        ),
    ] {
        let file_for = |host: &str| -> Outcome<String> {
            let operation = json!({ "operationId": "a", "responses": {}, "consumes": [media],
                "parameters": parameters });
            let document = json!({ "swagger": "2.0", "info": { "title": "T", "version": "1" },
                "definitions": named,
                "host": host, "schemes": ["http"], "paths": { "/t": { "post": operation } } });
            let tools = OpenApiConverter::new().convert_string(&document.to_string());
            Ok(tools.map_err(|e| e.to_string())?.remove(0).yaml)
        };
        let got = request_of(file_for, arguments).await;
        let arrived = got.as_ref().is_ok_and(|got| {
            let sent: Vec<_> = got
                .query
                .iter()
                .map(|(n, v)| (n.as_str(), v.as_str()))
                .collect();
            let named = got.header("content-type").unwrap_or("");
            let body = match parts.as_slice() {
                [] => true,
                [whole] => named.starts_with(media) && got.body == *whole,
                parts => {
                    named.starts_with(media) && parts.iter().all(|part| got.body.contains(part))
                }
            };
            sent == query && body
        });
        if !arrived {
            wrong.push(format!("{row}: {got:?}"));
        }
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
}

/// Guard: a file as the importer wrote it before it knew `body:`.
#[tokio::test]
async fn an_older_imported_file_sends_what_it_always_sent() {
    const OLDER: &str = r#"
# Auto-generated from OpenAPI spec
fulcrum: "1.0"
name: "a"
description: "POST /t/{id}"
schema:
  input:
    type: object
    properties:
      "id": { type: string }
      "q": { type: string }
      "X-A": { type: string }
      "name": { type: string }
    required: ["id"]
  output:
    type: object
providers:
  primary:
    service: rest
    cost_per_call: 0
    timeout: 30
    config:
      base_url: "http://HOST"
      path: "/t/{id}"
      method: POST
      headers:
        "X-A": "{X-A}"
      params:
        "q": "{q}"
auth:
  required: false
  type: none
metadata:
  category: api
  tags: [openapi, generated]
  cost_category: unknown
  execution_time: medium
  read_only: false
"#;
    let arguments = json!({ "id": "1", "q": "2", "X-A": "3", "name": "n" });
    let file_for = |host: &str| Ok(OLDER.replace("HOST", host));
    let got = request_of(file_for, arguments.clone()).await.unwrap();
    assert_eq!(got.path, "/t/1");
    assert_eq!(got.query, [("q".to_string(), "2".to_string())]);
    assert_eq!(got.header("x-a"), Some("3"));
    assert_eq!(got.json(), arguments);
}

/// The loader takes every kind of file the importer writes, and finds a place
/// for each input.
#[test]
fn every_kind_of_written_file_loads() {
    let places = ["path", "query", "header", "cookie"].map(|place| parameter(place, place));
    let fixed = places.clone().map(|mut fixed| {
        fixed["required"] = json!(true);
        fixed["schema"]["enum"] = json!(["only"]);
        fixed
    });
    let named =
        ["page.size", "ids[]", "$top", "created[$gte]"].map(|name| parameter(name, "query"));
    let same = ["path", "query", "header"].map(|place| parameter("id", place));
    let mut fields = object(&json!({
        "id": { "type": "string" },
        "fixed": { "enum": [{ "deep": ["{env.OTHER}"] }] },
        "a: b": { "type": "string" },
        "list": { "type": "array", "items": { "type": "string" } },
        "file": { "type": "string", "format": "binary" },
    }));
    fields["required"] = json!(["fixed"]);
    let list = json!({ "type": "array", "items": {} });
    let form = "application/x-www-form-urlencoded";
    let mut wrong = Vec::new();
    for (row, path, operation) in [
        ("places", "/t/{path}", takes(&json!(places))),
        ("fixed values", "/t/{path}", takes(&json!(fixed))),
        ("unusual names", "/t", takes(&json!(named))),
        (
            "one name",
            "/t/{id}",
            takes_body(&json!(same), JSON, &fields),
        ),
        ("form", "/t", takes_body(&json!([]), form, &fields)),
        (
            "upload",
            "/t",
            takes_body(&json!([]), "multipart/form-data", &fields),
        ),
        ("list", "/t", takes_body(&json!([]), JSON, &list)),
        (
            "text",
            "/t",
            takes_body(&json!([]), "text/plain", &json!({ "type": "string" })),
        ),
    ] {
        let loads = import("api.kivi.test", path, &operation).and_then(|yaml| {
            let tool = parse_capability(&yaml).map_err(|e| e.to_string())?;
            let file = std::path::Path::new("a.yaml");
            refuse_unloadable(&tool, file, IssueLog::EachIssue).map_err(|e| e.to_string())?;
            let mut issues = validate_capability_definition(&tool, None).into_iter();
            let fault = issues.find(|issue| matches!(issue.code, "CAP-006" | "CAP-013"));
            fault.map_or(Ok(()), |issue| Err(issue.message))
        });
        if let Err(error) = loads {
            wrong.push(format!("{row}: {error}"));
        }
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
}
