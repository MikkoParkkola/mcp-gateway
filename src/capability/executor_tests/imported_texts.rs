// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! Text of a document stays text in every place an imported tool sends it, and
//! a value with one choice is sent unasked only where the document requires it.

use super::*;

/// The only choice there is needs no question. Neither a secret, which is set
/// here, nor another input is filled in for its text.
#[tokio::test]
async fn a_single_allowed_value_is_sent_as_plain_text() {
    let mut wrong = Vec::new();
    for value in [
        json!("fixed"),
        json!(["a", 1]),
        json!(["{env.OTHER}"]),
        json!({ "deep": ["{env.OTHER}"] }),
        json!("{keychain.other}"),
        json!("{name}"),
    ] {
        let fields = json!({ "kind": { "enum": [value] }, "name": { "type": "string" } });
        let mut body = object(&fields);
        body["required"] = json!(["kind"]);
        let operation = takes_body(&json!([]), JSON, &body);
        let got = sent("/t", &operation, json!({ "name": "n" })).await;
        let expected = json!({ "kind": value, "name": "n" });
        if !got.as_ref().is_ok_and(|got| got.json() == expected) {
            wrong.push(format!("{value}: {:?}", got.map(|got| got.body)));
        }
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
}

#[tokio::test]
async fn a_fixed_value_is_plain_text_in_every_other_place() {
    let mut wrong = Vec::new();
    for value in ["fixed", "{env.OTHER}", "{keychain.other}", "{name}"] {
        for place in ["path", "query", "header", "cookie"] {
            let mut fixed = parameter("v", place);
            fixed["schema"]["enum"] = json!([value]);
            fixed["required"] = json!(true);
            let operation = takes(&json!([fixed, parameter("name", "query")]));
            let path = if place == "path" { "/{v}" } else { "/t" };
            let got = sent(path, &operation, json!({ "name": "n" })).await;
            let arrived = got.as_ref().is_ok_and(|got| match place {
                // Reading it as a form undoes the percent signs.
                "path" => url::form_urlencoded::parse(got.path.as_bytes())
                    .next()
                    .is_some_and(|(path, _)| path == format!("/{value}")),
                "query" => got.query.contains(&("v".to_string(), value.to_string())),
                "header" => got.header("v") == Some(value),
                _ => got.cookies() == [format!("v={value}")],
            });
            // In its own place, and in no other.
            let fields = if place == "query" { 2 } else { 1 };
            if !arrived || got.as_ref().is_ok_and(|got| got.query.len() != fields) {
                wrong.push(format!("{value} in the {place}: {got:?}"));
            }
        }
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
}

/// What is wrong with an optional `force` in `place` whose one choice is
/// `value`: it is an input, and is sent when given and only then.
async fn faults_of_an_optional_choice(place: &str, value: &Value) -> Vec<String> {
    let schema = json!({ "enum": [value] });
    let operation = if place == "body" {
        takes_body(&json!([]), JSON, &object(&json!({ "force": schema })))
    } else {
        let mut force = parameter("force", place);
        force["schema"] = schema;
        takes(&json!([force]))
    };
    let text = value
        .as_str()
        .map_or_else(|| value.to_string(), String::from);
    let mut wrong = Vec::new();
    let names = inputs("/t", &operation);
    if names != ["force"] {
        wrong.push(format!("{value} in the {place}: inputs {names:?}"));
    }
    for (arguments, given) in [(json!({}), false), (json!({ "force": value }), true)] {
        let got = sent("/t", &operation, arguments).await;
        let right = got.as_ref().is_ok_and(|got| match place {
            "query" => {
                let given = given.then(|| ("force".to_string(), text.clone()));
                got.query == Vec::from_iter(given)
            }
            "header" => got.header("force") == given.then_some(text.as_str()),
            "cookie" => got.cookies() == Vec::from_iter(given.then(|| format!("force={text}"))),
            _ => got.json().get("force") == given.then_some(value),
        });
        if !right {
            wrong.push(format!("{value} in the {place}, given {given}: {got:?}"));
        }
    }
    wrong
}

/// Guard: `force: true` may change or delete data, so nobody but the caller
/// sends it.
#[tokio::test]
async fn an_optional_single_choice_is_sent_only_when_given() {
    let mut wrong = Vec::new();
    for place in ["query", "body"] {
        for value in [json!(true), json!("details")] {
            wrong.extend(faults_of_an_optional_choice(place, &value).await);
        }
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
}

#[tokio::test]
async fn an_optional_single_choice_in_the_headers_is_sent_only_when_given() {
    let mut wrong = Vec::new();
    for place in ["header", "cookie"] {
        for value in [json!(true), json!("details")] {
            wrong.extend(faults_of_an_optional_choice(place, &value).await);
        }
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
}

/// Guard: a field that an object requires is not sent without that object.
/// The body itself is such an object where the document leaves it optional.
#[tokio::test]
async fn a_required_choice_waits_for_the_optional_object_around_it() {
    let mut options = object(&json!({ "force": { "enum": [true] } }));
    options["required"] = json!(["force"]);

    let fields = json!({ "options": options, "name": { "type": "string" } });
    let inside = takes_body(&json!([]), JSON, &object(&fields));
    let got = sent("/t", &inside, json!({ "name": "n" })).await.unwrap();
    assert_eq!(got.json(), json!({ "name": "n" }));

    // A list is one input: not given, its place is not sent as text.
    let list = json!({ "type": "array", "items": {} });
    let mut optional_body = takes_body(&json!([]), JSON, &list);
    optional_body["requestBody"]["required"] = json!(false);
    let got = sent("/t", &optional_body, json!({})).await.unwrap();
    assert_eq!(got.body, "", "nobody gave a body");
}

/// Guard: authors often forget to mark a body as required, so its required
/// fields stay listed. The only choice is among them, and the caller gives it.
#[tokio::test]
async fn an_optional_body_lists_its_only_choice_as_required() {
    let mut choice = object(&json!({ "force": { "enum": [true] } }));
    choice["required"] = json!(["force"]);
    let mut operation = takes_body(&json!([]), JSON, &choice);
    operation["requestBody"]["required"] = json!(false);
    assert_eq!(inputs("/t", &operation), ["force"]);
    let yaml = import("127.0.0.1:9", "/t", &operation).unwrap();
    let input = parse_capability(&yaml).unwrap().schema.input;
    assert_eq!(input["required"], json!(["force"]));
    for given in [json!({}), json!({ "force": true })] {
        let got = sent("/t", &operation, given.clone()).await.unwrap();
        assert_eq!(got.json().get("force"), given.get("force"), "{got:?}");
    }
}

/// A `;` would add a second cookie, perhaps one named like the sign-in's.
#[tokio::test]
async fn a_cookie_value_that_could_add_a_cookie_is_refused() {
    let mut operation = takes(&json!([parameter("lang", "cookie")]));
    operation["security"] = json!([{ "sid": [] }]);
    let mut wrong = Vec::new();
    for value in [
        "fi; sid=mine",
        "fi sid=mine",
        "fi\r\nX-A: 1",
        "fi\n",
        "fi\r",
        "fi\t",
        "fi\u{1}",
        "fi\u{7f}",
    ] {
        // The server answers every request with success, so an error means
        // that nothing was sent.
        match sent("/t", &operation, json!({ "lang": value })).await {
            Err(refusal) if refusal.contains("lang") => {}
            other => wrong.push(format!("{value:?}: {other:?}")),
        }
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
}

/// Guard: `page.size` is an input of that name, never the field `size` of an
/// input `page`.
#[tokio::test]
async fn an_input_with_a_dot_is_sent_as_itself() {
    let size = parameter("page.size", "query");
    let alone = takes(&json!([size]));
    let beside = takes(&json!([parameter("page", "query"), size]));
    for operation in [alone, beside] {
        let arguments = json!({ "page": { "size": "9" }, "page.size": "50" });
        let got = sent("/t", &operation, arguments).await.unwrap();
        let sent: Vec<_> = got.query.iter().filter(|(n, _)| n == "page.size").collect();
        assert_eq!(sent, [&("page.size".to_string(), "50".to_string())]);
    }
}

/// Its place would arrive as text, also from a file that somebody wrote by hand.
#[tokio::test]
async fn a_header_that_nobody_filled_is_not_sent() {
    const WRITTEN: &str = r#"
name: by_hand
description: A tool with an optional header.
schema:
  input:
    type: object
    properties:
      mode: { type: string }
providers:
  primary:
    service: rest
    config:
      base_url: "http://HOST"
      path: /t
      method: GET
      headers:
        X-Mode: "{mode}"
auth:
  required: false
"#;
    for (arguments, expected) in [(json!({}), None), (json!({ "mode": "fast" }), Some("fast"))] {
        let file_for = |host: &str| Ok(WRITTEN.replace("HOST", host));
        let got = request_of(file_for, arguments).await.unwrap();
        assert_eq!(got.header("x-mode"), expected);
    }
}

/// Guard: only a field at the top of the body is filled in. An object that has
/// to be given is the caller's as a whole.
#[tokio::test]
async fn a_required_object_is_sent_as_the_caller_gives_it() {
    let mut options = object(&json!({
        "force": { "enum": [true] },
        "note": { "type": "string" },
    }));
    options["required"] = json!(["force"]);
    let mut body = object(&json!({ "options": options }));
    body["required"] = json!(["options"]);
    let operation = takes_body(&json!([]), JSON, &body);
    assert_eq!(inputs("/t", &operation), ["options"]);
    for given in [
        json!({ "force": true, "note": "x" }),
        json!({ "note": "x" }),
    ] {
        let arguments = json!({ "options": given });
        let got = sent("/t", &operation, arguments.clone()).await.unwrap();
        assert_eq!(got.json(), arguments);
    }
}

/// Such a name would make the gateway fill in one of its own secrets.
#[test]
fn a_cookie_or_field_named_like_a_secret_is_refused() {
    let mut taken = Vec::new();
    for name in ["env.OTHER", "keychain.other"] {
        let cookie = takes(&json!([parameter(name, "cookie")]));
        let field = object(&json!({ name: { "type": "string" } }));
        let field = takes_body(&json!([]), JSON, &field);
        for (place, operation) in [("cookie", cookie), ("field", field)] {
            match import("127.0.0.1:9", "/t", &operation) {
                Err(refusal) if refusal.contains("own secrets") => {}
                other => taken.push(format!("{name} as a {place}: {other:?}")),
            }
        }
    }
    assert!(taken.is_empty(), "{taken:#?}");
}

/// Guard: names that YAML would read as something else, or as more than a name.
#[tokio::test]
async fn a_field_name_is_only_a_name_in_the_file() {
    let mut wrong = Vec::new();
    for name in [
        "yes",
        "1",
        "null",
        "a: b",
        "a #b",
        "\"a\"",
        "a\n      method: PUT",
    ] {
        let field = object(&json!({ name: { "type": "string" } }));
        let operation = takes_body(&json!([]), JSON, &field);
        let names = inputs("/t", &operation);
        let [input] = names.as_slice() else {
            wrong.push(format!("{name:?}: inputs {names:?}"));
            continue;
        };
        let got = sent("/t", &operation, json!({ input: "v" })).await;
        if !got
            .as_ref()
            .is_ok_and(|got| got.json() == json!({ name: "v" }))
        {
            wrong.push(format!("{name:?}: {got:?}"));
        }
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
}
