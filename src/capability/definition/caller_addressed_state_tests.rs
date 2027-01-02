// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
use super::*;

fn def(method: &str, input: &serde_json::Value) -> CapabilityDefinition {
    named_def("create_webhook", method, input)
}

fn named_def(name: &str, method: &str, input: &serde_json::Value) -> CapabilityDefinition {
    // A read capability declares itself read-only, as the shipped ones do.
    // Leaving the flag at its default means "unknown", which is treated as
    // mutating: the safe direction for a rule about registering a
    // destination somebody else will deliver to.
    let read_only = method.eq_ignore_ascii_case("GET");
    let yaml = format!(
        "fulcrum: \"1.0\"\nname: {name}\ndescription: d\nschema:\n  input: {}\nproviders:\n  primary:\n    service: s\n    config:\n      endpoint: https://example.com/x\n      method: {method}\nauth:\n  required: false\n  type: none\nmetadata:\n  read_only: {read_only}\n",
        serde_json::to_string(input).unwrap()
    );
    crate::yaml::from_str(&yaml).expect("definition parses")
}

#[test]
fn the_shipped_capabilities_classify_as_expected() {
    // Run against the real files, not synthetic ones: the hand count that
    // justified deferring this was wrong, so the classifier has to be shown
    // against what actually ships.
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("capabilities");
    if !root.exists() {
        crate::test_wait::skip_or_fail("the capabilities directory of a repository checkout");
        return;
    }
    let mut flagged = Vec::new();
    let mut walked = 0usize;
    let mut stack = vec![root];
    while let Some(dir) = stack.pop() {
        let Ok(entries) = std::fs::read_dir(&dir) else {
            continue;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            if path.is_dir() {
                stack.push(path);
            } else if path.extension().is_some_and(|e| e == "yaml") {
                walked += 1;
                let Ok(text) = std::fs::read_to_string(&path) else {
                    continue;
                };
                if let Ok(def) = crate::yaml::from_str::<CapabilityDefinition>(&text)
                    && creates_caller_addressed_external_state(&def)
                {
                    flagged.push(def.name);
                }
            }
        }
    }
    assert!(
        walked > 100,
        "expected the full capability set, walked {walked}"
    );
    flagged.sort();
    // Every shipped registration, not only the one that prompted this.
    // `gws_gmail_watch` registers a Pub/Sub topic: no "webhook" in the name
    // and no URL in the schema, and the first version missed it.
    // Exactly these, so that a wider rule cannot take a shipped tool away.
    assert_eq!(flagged, ["gws_gmail_watch", "linear_create_webhook"]);
    // These register no address to deliver to. A capture still has a third
    // party fetch and run the address: that is the marker's question, not this.
    for ordinary in [
        "wayback_availability",
        "wayback_save",
        "linear_attach_url",
        "notion_create_page",
    ] {
        assert!(
            !flagged.contains(&ordinary.to_string()),
            "{ordinary} posts a URL as data and must stay open: {flagged:?}"
        );
    }
}

#[test]
fn a_posted_caller_url_creates_external_state() {
    let d = def(
        "POST",
        &serde_json::json!({"properties": {"url": {"type": "string"}}}),
    );
    assert!(creates_caller_addressed_external_state(&d));
}

fn flags(properties: &serde_json::Value) -> bool {
    let d = def("POST", &serde_json::json!({ "properties": properties }));
    creates_caller_addressed_external_state(&d)
}

/// APIs write the same name in many ways.
#[test]
fn a_destination_is_known_in_every_spelling() {
    let missed: Vec<_> = [
        "url",
        "callback_url",
        "webhookUrl",
        "callbackURL",
        "callbackURLs",
        "notifyurl",
        "notify-url",
        "Configuration.Url",
        "target_uri",
        "targetUris",
        "URLToNotify",
        "httpEndpoint",
        "delivery_addresses",
        "eventDestination",
        "queueName",
    ]
    .into_iter()
    .filter(|name| !flags(&serde_json::json!({ *name: {"type": "string"} })))
    .collect();
    assert!(missed.is_empty(), "{missed:?}");
}

/// "Subscription" does not contain "subscribe".
#[test]
fn a_subscription_with_a_destination_is_a_registration() {
    for (field, registers) in [("notificationUrl", true), ("plan", false)] {
        let fields = serde_json::json!({ field: { "type": "string" } });
        let input = serde_json::json!({ "properties": fields });
        let tool = named_def("createSubscription", "POST", &input);
        let found = creates_caller_addressed_external_state(&tool);
        assert_eq!(found, registers, "{field}");
    }
}

#[test]
fn a_destination_is_found_inside_other_inputs() {
    let url = serde_json::json!({"type": "object", "properties": {"url": {"type": "string"}}});
    let mut deep = url.clone();
    for _ in 0..40 {
        deep = serde_json::json!({"type": "object", "properties": {"x": deep}});
    }
    let missed: Vec<_> = [
        ("in an object", url.clone()),
        (
            "in a list",
            serde_json::json!({"type": "array", "items": url}),
        ),
        (
            "in one of the parts",
            serde_json::json!({"allOf": [{"type": "object"}, url]}),
        ),
        (
            "in a map",
            serde_json::json!({"type": "object", "additionalProperties": url}),
        ),
        ("far inside", deep),
        (
            "as a list of addresses",
            serde_json::json!({"type": "array", "items": {"type": "string", "format": "uri"}}),
        ),
    ]
    .into_iter()
    .filter(|(_, schema)| !flags(&serde_json::json!({ "config": schema })))
    .map(|(row, _)| row)
    .collect();
    assert!(missed.is_empty(), "{missed:?}");
}

/// A schema can name some fields and still take others.
#[test]
fn named_fields_do_not_close_an_input_that_takes_more() {
    let text = serde_json::json!({"type": "string"});
    let named = serde_json::json!({"type": "object", "properties": {"title": text}});
    let with = |key: &str, value: serde_json::Value| {
        let mut schema = named.clone();
        schema[key] = value;
        schema
    };
    let object = serde_json::json!({"type": "object"});
    let list = serde_json::json!({"type": "array", "items": text, "prefixItems": [object]});
    for schema in [
        with("anyOf", serde_json::json!([{"required": ["title"]}])),
        with("oneOf", serde_json::json!([object])),
        with("allOf", serde_json::json!([{"additionalProperties": true}])),
        with("patternProperties", serde_json::json!({"_url$": text})),
        serde_json::json!({"allOf": [{"type": "array"}]}),
        list,
        serde_json::json!({"type": "array", "items": [object], "additionalItems": false}),
        serde_json::json!({"type": "array", "items": [text]}),
        serde_json::json!({"prefixItems": [text]}),
        // A place for schemas that nothing here knows counts as open.
        with("dependentSchemas", serde_json::json!({"title": named})),
        with("one day", serde_json::json!([named])),
    ] {
        assert!(flags(&serde_json::json!({ "body": schema })), "{schema}");
    }
    // What only describes the input holds no schema.
    let described = with("x-note", serde_json::json!({"a": 1}));
    let described = serde_json::json!({"body": described, "kind": {"enum": ["a", {}]}});
    assert!(!flags(&described), "{described}");
}

/// Every schema word by which the check of a call (`closed_keys`) lets a field
/// through, each with a place for an address that only this word opens.
#[test]
fn every_word_the_check_of_a_call_follows_is_followed_here() {
    let text = serde_json::json!({"type": "string"});
    let address = serde_json::json!({
        "type": "object", "properties": {"callback_url": text}, "additionalProperties": false,
    });
    let mut missed = Vec::new();
    for (word, body) in [
        ("type", serde_json::json!({"type": ["object", "null"]})),
        ("properties", address.clone()),
        (
            "patternProperties",
            serde_json::json!({"patternProperties": {"_url$": text}}),
        ),
        (
            "additionalProperties",
            serde_json::json!({"additionalProperties": address}),
        ),
        ("items", serde_json::json!({"items": address})),
        (
            "prefixItems",
            serde_json::json!({"prefixItems": [address], "items": text}),
        ),
        (
            "additionalItems",
            serde_json::json!({"items": [text], "additionalItems": address}),
        ),
        ("allOf", serde_json::json!({"allOf": [address]})),
        ("anyOf", serde_json::json!({"anyOf": [text, address]})),
        ("oneOf", serde_json::json!({"oneOf": [text, address]})),
        // The check looks at the names in a listed object, not at what they hold.
        ("enum", serde_json::json!({"enum": [{"kind": "a"}]})),
        ("const", serde_json::json!({"const": {"kind": "a"}})),
        (
            "$ref",
            serde_json::json!({"$ref": "#/properties/body/x-other", "x-other": address}),
        ),
        (
            "$ref, past a definition",
            serde_json::json!({"$ref": "#/$defs/a/x-other"}),
        ),
        (
            "$ref, an escaped name",
            serde_json::json!({"$ref": "#/$defs/a%2Fx-other"}),
        ),
    ] {
        if !flags(&serde_json::json!({ "body": body })) {
            missed.push(word);
        }
    }
    assert!(missed.is_empty(), "{missed:?}");

    // A definition is looked at itself, whoever names it.
    for (part, expected) in [(&address, true), (&text, false)] {
        let input = serde_json::json!({
            "properties": {"body": {"$ref": "#/$defs/part"}}, "$defs": {"part": part},
        });
        let found = creates_caller_addressed_external_state(&def("POST", &input));
        assert_eq!(found, expected, "{input}");
    }
}

/// A call may put any field into an input whose fields are not named.
#[test]
fn an_input_without_named_fields_can_hold_a_destination() {
    let text = serde_json::json!({"type": "string"});
    let named = serde_json::json!({"type": "object", "properties": {"title": text}});
    let mut open_to_more = named.clone();
    open_to_more["additionalProperties"] = serde_json::json!(true);
    let mut together = named.clone();
    together["anyOf"] = serde_json::json!([{"required": ["title"]}]);
    let mut wrong = Vec::new();
    for (row, schema, expected) in [
        ("an object", serde_json::json!({"type": "object"}), true),
        (
            "no named field",
            serde_json::json!({"type": "object", "properties": {}}),
            true,
        ),
        (
            "a map",
            serde_json::json!({"type": "object", "additionalProperties": text}),
            true,
        ),
        ("more than it names", open_to_more, true),
        (
            "only a description",
            serde_json::json!({"description": "A part"}),
            true,
        ),
        (
            "one part",
            serde_json::json!({"allOf": [{"type": "object"}]}),
            false,
        ),
        (
            "a choice",
            serde_json::json!({"oneOf": [text, {"type": "object"}]}),
            true,
        ),
        (
            "a list",
            serde_json::json!({"type": "array", "items": {"type": "object"}}),
            true,
        ),
        (
            "a list of anything",
            serde_json::json!({"type": "array"}),
            true,
        ),
        // The check of a call's inputs takes any field here.
        ("which go together", together, true),
        (
            "closed",
            serde_json::json!({"type": "object", "additionalProperties": false}),
            false,
        ),
        ("named fields", named.clone(), false),
        (
            "named in one part",
            serde_json::json!({"allOf": [{"type": "object"}, named]}),
            false,
        ),
        (
            "a fixed choice",
            serde_json::json!({"enum": ["a", "b"]}),
            false,
        ),
        ("text", text.clone(), false),
    ] {
        let inside = serde_json::json!({"type": "object", "properties": {"config": schema}});
        for (place, field) in [("at the top", &schema), ("one level down", &inside)] {
            if flags(&serde_json::json!({ "body": field })) != expected {
                wrong.push(format!("{row}, {place}"));
            }
        }
        // What is called closed here must be closed for a call as well.
        let inputs = serde_json::json!({"type": "object", "properties": {"body": schema}});
        let call = serde_json::json!({"body": {"callback_url": "https://own.test"}});
        let taken = crate::capability::schema_validator::validate_arguments(&call, &inputs);
        if !expected && taken.is_valid() {
            wrong.push(format!("{row}, in a call"));
        }
    }
    assert!(wrong.is_empty(), "{wrong:?}");

    let any = serde_json::json!({"properties": {"body": {"type": "object"}}});
    let ordinary = named_def("create_page", "POST", &any);
    assert!(!creates_caller_addressed_external_state(&ordinary));
}

/// What the file does not declare is a destination only where it is sent.
#[test]
fn a_tool_without_inputs_counts_only_when_it_sends_what_it_is_given() {
    let mut wrong = Vec::new();
    for (row, service, method, body, expected) in [
        (
            "a fixed body",
            "rest",
            "POST",
            Some(serde_json::json!({"text": "done"})),
            false,
        ),
        (
            "an empty body",
            "rest",
            "POST",
            Some(serde_json::json!("")),
            false,
        ),
        ("every input", "rest", "POST", None, true),
        ("a command", "cli", "GET", None, false),
        ("an MCP tool", "mcp", "GET", None, false),
        (
            "GraphQL",
            "graphql",
            "GET",
            Some(serde_json::json!("{ ok }")),
            true,
        ),
        ("JSON-RPC", "jsonrpc", "hooks.create", None, true),
    ] {
        for input in [
            serde_json::json!({}),
            serde_json::json!({"type": "object"}),
            serde_json::json!({"type": "object", "properties": {}}),
        ] {
            let mut tool = named_def("notify_deploy_done", "POST", &input);
            let provider = tool.providers.named.get_mut("primary").expect("a provider");
            provider.service = service.to_string();
            provider.config.method = method.to_string();
            provider.config.body.clone_from(&body);
            if creates_caller_addressed_external_state(&tool) != expected {
                wrong.push(format!("{row}: {input}"));
            }
        }
    }
    assert!(wrong.is_empty(), "{wrong:?}");
}

/// Their files have no HTTP method that says whether they change data.
#[test]
fn a_tool_of_another_kind_than_rest_can_register_an_address() {
    let input = serde_json::json!({"properties": {"url": {"type": "string"}}});
    for (service, method) in [
        ("graphql", "GET"),
        ("jsonrpc", "hooks.create"),
        ("mcp", "GET"),
    ] {
        for (name, read_only, expected) in [
            ("create_webhook", false, true),
            ("create_webhook", true, false),
            ("create_page", false, false),
        ] {
            let mut tool = named_def(name, method, &input);
            tool.metadata.read_only = read_only;
            let provider = tool.providers.named.get_mut("primary");
            provider.expect("a provider").service = service.to_string();
            assert_eq!(
                creates_caller_addressed_external_state(&tool),
                expected,
                "{service}, {name}, read-only: {read_only}"
            );
        }
    }
}

/// `hourly` and `security` have the letters of `url` and `uri` inside them.
#[test]
fn letters_inside_another_word_are_no_destination() {
    let wrong: Vec<_> = ["hourly_rate", "security", "duringHours", "secret", "events"]
        .into_iter()
        .filter(|name| {
            let field = serde_json::json!({ *name: {"type": "string"} });
            let inside = serde_json::json!({"config": {"type": "object", "properties": field}});
            flags(&field) || flags(&inside)
        })
        .collect();
    assert!(wrong.is_empty(), "{wrong:?}");
}

#[test]
fn a_read_of_a_caller_url_does_not() {
    // wayback_availability asks a third party ABOUT a URL. Nothing is
    // created and nothing calls back.
    let d = def(
        "GET",
        &serde_json::json!({"properties": {"url": {"type": "string"}}}),
    );
    assert!(!creates_caller_addressed_external_state(&d));
}

#[test]
fn posting_a_url_as_data_is_not_registering_an_address() {
    // wayback_save registers no address to deliver to, so this check passes it.
    // Its capture does make the Archive fetch and run the page at the address;
    // the `service_loads_address` marker says so (address_marker.rs).
    let d = named_def(
        "wayback_save",
        "POST",
        &serde_json::json!({"properties": {"url": {"type": "string"}}}),
    );
    assert!(!creates_caller_addressed_external_state(&d));
}

#[test]
fn a_post_without_a_destination_does_not() {
    let d = def(
        "POST",
        &serde_json::json!({"properties": {"title": {"type": "string"}}}),
    );
    assert!(!creates_caller_addressed_external_state(&d));
}
#[test]
fn a_declared_registration_wins_over_the_name_heuristic() {
    // MIK-7262. `gws_gmail_watch` registers a Pub/Sub topic: the destination
    // is not a URL and the name carries no keyword, so inference alone
    // misses it. A capability author saying so must beat the heuristic, or
    // the declaration is decoration.
    let mut d = named_def(
        "notion_create_page",
        "POST",
        &serde_json::json!({"properties": {"title": {"type": "string"}}}),
    );
    assert!(
        !creates_caller_addressed_external_state(&d),
        "inference alone must not flag this, or the test proves nothing"
    );
    d.metadata.registers_external_callback = Some(true);
    assert!(creates_caller_addressed_external_state(&d));
}

#[test]
fn a_declared_non_registration_wins_over_the_name_heuristic() {
    // The other direction, and the one that costs a user a tool: a name and
    // a schema that both read as a webhook, on a capability whose author
    // says it registers nothing.
    let mut d = named_def(
        "linear_create_webhook",
        "POST",
        &serde_json::json!({"properties": {"url": {"type": "string"}}}),
    );
    assert!(
        creates_caller_addressed_external_state(&d),
        "inference alone must flag this, or the test proves nothing"
    );
    d.metadata.registers_external_callback = Some(false);
    assert!(!creates_caller_addressed_external_state(&d));
}

#[test]
fn a_declared_registration_survives_a_non_mutating_method() {
    // MIK-7262. The declaration used to be read AFTER the method inference
    // had already returned, so an author who said "this registers a
    // callback" on a GET-reached capability was silently overruled by the
    // heuristic the declaration exists to beat.
    let mut d = named_def(
        "gws_gmail_watch",
        "GET",
        &serde_json::json!({"properties": {"topic": {"type": "string"}}}),
    );
    d.metadata.read_only = false;
    d.metadata.registers_external_callback = Some(true);
    assert!(creates_caller_addressed_external_state(&d));
}

#[test]
fn a_declared_registration_survives_a_schema_without_properties() {
    // The second short-circuit: a definition whose input carries no
    // `properties` map bailed out before the declaration was read.
    let mut d = named_def("gws_gmail_watch", "POST", &serde_json::json!({}));
    d.metadata.registers_external_callback = Some(true);
    assert!(creates_caller_addressed_external_state(&d));
}

#[test]
fn read_only_still_beats_a_declared_registration() {
    // Precedence pin (design event, MIK-7262): `read_only` is ALSO an author
    // declaration, and the older one. Two explicit declarations in conflict
    // resolve to read-only, so the fix above cannot quietly reverse the
    // ruling recorded at the top of the function. Without this test the next
    // refactor re-hoists the callback check and nothing fails.
    let mut d = named_def(
        "linear_create_webhook",
        "POST",
        &serde_json::json!({"properties": {"url": {"type": "string"}}}),
    );
    d.metadata.read_only = true;
    d.metadata.registers_external_callback = Some(true);
    assert!(!creates_caller_addressed_external_state(&d));
}
