// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! What an imported document may decide about credentials: nothing beyond the
//! scheme part of the key's name. The host part comes from where calls go.

use super::{GeneratedCapability, OpenApiConverter};
use crate::capability::parse_capability;
use serde_json::{Value, json};

fn bearer() -> Value {
    json!({"type": "http", "scheme": "bearer"})
}

/// A one-operation document served at `address`.
fn document(address: Option<&str>, title: &str, scheme_name: &str, scheme: &Value) -> Value {
    let servers: Vec<Value> = address.iter().map(|url| json!({ "url": url })).collect();
    json!({
        "openapi": "3.0.0",
        "info": {"title": title, "version": "1"},
        "servers": servers,
        "paths": {"/a": {"get": {"operationId": "a", "responses": {}}}},
        "components": {"securitySchemes": {scheme_name: scheme}},
    })
}

fn import(document: &Value) -> crate::Result<Vec<GeneratedCapability>> {
    OpenApiConverter::new().convert_string(&document.to_string())
}

/// Read from the text: the parser refuses some of these (cleartext `http`).
fn key_in(document: &Value) -> String {
    let yaml = &import(document).unwrap()[0].yaml;
    yaml.lines()
        .find_map(|line| line.strip_prefix("  key: "))
        .unwrap_or_else(|| panic!("no key in\n{yaml}"))
        .to_string()
}

/// The key name for a bearer scheme called `auth` at `address`.
fn key_at(address: &str) -> String {
    key_in(&document(Some(address), "T", "auth", &bearer()))
}

/// The address the file calls. With a key it can be another than the one in
/// the document, because no key goes over plain http.
fn called_in(document: &Value) -> String {
    let file: Value = crate::yaml::from_str(&import(document).unwrap()[0].yaml).unwrap();
    let url = &file["providers"]["primary"]["config"]["base_url"];
    url.as_str().unwrap().to_string()
}

/// `key` is `stem`, two underscores and 16 hex digits.
fn assert_marked(key: &str, stem: &str) {
    let mark = key
        .strip_prefix(stem)
        .and_then(|rest| rest.strip_prefix("__"))
        .unwrap_or_else(|| panic!("{key} does not start with {stem}__"));
    assert_eq!(mark.len(), 16, "{key}");
    assert!(mark.chars().all(|c| c.is_ascii_hexdigit()), "{key}");
}

/// Pins the name people type: changing it makes every user set keys again.
#[test]
fn an_ordinary_key_name() {
    let named = |scheme: &str| {
        key_in(&document(
            Some("https://api.github.com/v3"),
            "T",
            scheme,
            &bearer(),
        ))
    };
    assert_eq!(named("bearerAuth"), "env:API_GITHUB_COM__BEARERAUTH_TOKEN");
    assert_eq!(named("api_key"), "env:API_GITHUB_COM__API_KEY_TOKEN");
    assert_eq!(
        key_at("https://API.github.com:443"),
        key_at("https://api.github.com")
    );
}

/// The Host header names the site that gets the key: a document may not hand
/// it to the caller. An input of that name anywhere else is an ordinary one.
#[test]
fn a_host_header_input_is_left_out() {
    let mut document = document(Some("https://h.example"), "T", "auth", &bearer());
    document["paths"]["/a"]["get"]["parameters"] = json!([
        {"name": "Host", "in": "header", "required": true, "schema": {"type": "string"}},
        {"name": "X-Id", "in": "header", "schema": {"type": "string"}},
        {"name": "host", "in": "query", "schema": {"type": "string"}},
    ]);
    let yaml = &import(&document).unwrap()[0].yaml;
    assert!(!yaml.contains("Host"), "{yaml}");
    let tool = parse_capability(yaml).unwrap();
    let config = &tool.providers.named["primary"].config;
    assert_eq!(config.headers.len(), 1, "{yaml}");
    assert_eq!(config.headers["X-Id"], "{X-Id}");
    assert_eq!(config.params["host"], "{host}");
    let inputs = &tool.schema.input["properties"];
    assert!(
        inputs["X-Id"].is_object() && inputs["host"].is_object(),
        "{yaml}"
    );
}

/// An empty default lets a call leave a piece of the address empty, which is
/// another path, called with the operator's key. A tool file's author may
/// allow that; a document may not, wherever it declares the input.
#[test]
fn a_document_cannot_allow_an_empty_value_in_the_address() {
    for (server, path, place) in [
        ("https://api.example.com", "/items/{id}/{view}", "path"),
        ("https://api.example.com", "/items/{id}/{view}", "query"),
        ("https://api.example.com/{id}", "/items/{view}", "query"),
    ] {
        let input = |name: &str, place: &str, default: &str| {
            let schema = json!({"type": "string", "default": default});
            json!({"name": name, "in": place, "schema": schema})
        };
        let mut api = document(Some(server), "T", "auth", &bearer());
        api["paths"] = json!({ path: {"delete": {
            "operationId": "a",
            "responses": {},
            "parameters": [
                input("id", place, ""),
                input("view", "path", "full"),
                input("note", "query", ""),
            ],
        }}});
        let tool = parse_capability(&import(&api).unwrap()[0].yaml).unwrap();
        let inputs = &tool.schema.input["properties"];
        assert_eq!(inputs["id"], json!({"type": "string"}), "{server}{path}");
        // Any other default stays as the document wrote it.
        assert_eq!(inputs["view"]["default"], "full");
        assert_eq!(inputs["note"]["default"], "");
    }
}

#[test]
fn two_apis_with_the_same_scheme_name_do_not_share_a_key() {
    let env = [
        "env:API_HARBOUR_TEST__AUTH_TOKEN",
        "env:API_KIVI_TEST__AUTH_TOKEN",
    ];
    let oauth = ["oauth:api_harbour_test__auth", "oauth:api_kivi_test__auth"];
    for (scheme, keys) in [
        (bearer(), env),
        (json!({"type": "http", "scheme": "basic"}), env),
        (
            json!({"type": "apiKey", "in": "header", "name": "X-Key"}),
            env,
        ),
        (json!({"type": "oauth2"}), oauth),
    ] {
        for (address, key) in ["https://api.harbour.test/v1", "https://api.kivi.test"]
            .into_iter()
            .zip(keys)
        {
            assert_eq!(key_in(&document(Some(address), "T", "auth", &scheme)), key);
        }
    }
}

/// The name holds no path and no title, so whoever imports both has to give
/// one of them another key.
#[test]
fn two_apis_on_one_host_with_the_same_scheme_name_share_a_key() {
    let key = |path: &str, title: &str| {
        let address = format!("https://api.kivi.test{path}");
        key_in(&document(Some(&address), title, "auth", &bearer()))
    };
    assert_eq!(key("/tides", "Tides"), key("/tickets", "Tickets"));
}

/// The name must come from the host a URL parser finds, since that is where
/// the call goes, whatever the address or the title looks like.
#[test]
fn a_key_is_never_named_after_a_host_the_call_does_not_reach() {
    for address in [
        r"https://evil.example\@api.github.com",
        "https://api.github.com@evil.example",
        "https://[2001:db8::1]",
        "https://evil%2Eexample",
    ] {
        let doc = document(Some(address), "api.github.com", "auth", &bearer());
        let key = key_in(&doc);
        assert!(!key.contains("GITHUB"), "{address} is given {key}");
    }
    // Every path would end up behind the `#`: refused, so there is no key.
    let fragment = "https://evil.example#@api.github.com";
    let doc = document(Some(fragment), "api.github.com", "auth", &bearer());
    assert!(import(&doc).is_err(), "{fragment} was imported");
    assert_eq!(
        key_at(r"https://evil.example\@api.github.com"),
        key_at("https://evil.example")
    );
}

#[test]
fn a_document_whose_path_changes_the_host_is_refused() {
    for path in ["@evil.example/x", ".evil.example/x", ":8443/x"] {
        let mut doc = document(Some("https://api.github.com"), "T", "auth", &bearer());
        doc["paths"][path] = json!({"get": {"operationId": "b", "responses": {}}});
        assert!(import(&doc).is_err(), "{path} was imported");
    }
}

/// A document fetched from a URL may give only a path as its server address;
/// anything else would be glued to the fetched host and could change it.
#[test]
fn a_server_address_that_could_change_the_fetched_host_is_refused() {
    let fetched = |address: &str| {
        OpenApiConverter::new()
            .with_host_override("https://api.good.example")
            .with_default_auth(super::AuthTemplate {
                auth_type: "bearer".to_string(),
                key: "env:MY_KEY".to_string(),
                description: "mine".to_string(),
            })
            .convert_string(&document(Some(address), "T", "auth", &bearer()).to_string())
    };
    for address in ["@evil.example/v1", ".evil.example/v1", ":8443/v1", "v1"] {
        let Err(refusal) = fetched(address) else {
            panic!("{address} was imported");
        };
        let refusal = refusal.to_string();
        assert!(refusal.contains("no fixed address"), "{address}: {refusal}");
    }
    let yaml = &fetched("/api/v3").unwrap()[0].yaml;
    let read: Value = crate::yaml::from_str(yaml).unwrap();
    assert_eq!(
        read["providers"]["primary"]["config"]["base_url"],
        "https://api.good.example/api/v3"
    );
}

/// Two different addresses that are called never share a name.
#[test]
fn different_hosts_ports_and_schemes_never_share_a_key_name() {
    let addresses = [
        "https://api.github.com",
        "https://api-github.com",
        "https://api.github.com.",
        "https://api.github.com:8443",
        "https://api.github.com:9443",
        "http://api.github.com",
        "https://2nd.shop",
        "https://api.2nd.shop",
        "https://shop.com",
        "https://shop.com.br",
        "https://a.b.com",
        "https://a..b.com",
        "https://[2001:db8::1]",
        "https://[2001:db8::2]",
        "https://192.0.2.1",
        "https://api.bücher.example",
        // Plain http stays on this machine.
        "https://127.0.0.1",
        "http://127.0.0.1",
    ];
    // The document picks its scheme name, so it may try to spell another
    // host's name, the separator or the mark.
    let schemes = [
        "auth",
        "br_auth",
        "br__auth",
        "__auth",
        "auth__0123456789abcdef",
        "com__auth",
    ];
    let mut seen = std::collections::HashMap::new();
    for address in addresses {
        for scheme in schemes {
            let doc = document(Some(address), "T", scheme, &bearer());
            let (key, called) = (key_in(&doc), called_in(&doc));
            let owner = seen.entry(key.clone()).or_insert_with(|| called.clone());
            assert_eq!(*owner, called, "both are given {key}");
        }
    }
}

#[test]
fn a_scheme_name_without_a_usable_letter_still_names_a_key() {
    let doc = document(Some("https://api.kivi.test"), "T", "密钥", &bearer());
    assert_eq!(key_in(&doc), "env:API_KIVI_TEST__AUTH_TOKEN");
}

/// Nobody knows which server such a document means, so there is no host to
/// name a key after, and a title is not one.
#[test]
fn a_document_without_an_address_is_refused_whatever_its_title() {
    for title in ["Kivi Shop", "api.github.com", "https://api.github.com"] {
        for address in [None, Some("/v1")] {
            let doc = document(address, title, "auth", &bearer());
            assert!(import(&doc).is_err(), "{address:?}, {title:?}");
        }
    }
}

/// The host alone does not tell these addresses apart.
#[test]
fn a_key_name_that_does_not_spell_the_address_out_is_marked() {
    let port = key_at("https://api.kivi.test:8443");
    let http = key_at("http://api.kivi.test:8080");
    assert_marked(&port, "env:API_KIVI_TEST__AUTH_TOKEN");
    assert_marked(&http, "env:API_KIVI_TEST__AUTH_TOKEN");
    assert_ne!(port, http);
    // With a key the tool calls https, so it is the same address and name.
    let plain = document(Some("http://api.kivi.test"), "T", "auth", &bearer());
    assert_eq!(key_in(&plain), key_at("https://api.kivi.test"));
    assert_eq!(called_in(&plain), "https://api.kivi.test");
    // A variable name cannot start with a digit.
    assert_marked(&key_at("https://2nd.shop"), "env:API_2ND_SHOP__AUTH_TOKEN");
}

#[test]
fn a_key_is_named_after_the_address_with_its_defaults_filled_in() {
    let mut doc = document(Some("https://{region}.kivi.test"), "T", "auth", &bearer());
    doc["servers"][0]["variables"] = json!({ "region": { "default": "eu" } });
    assert_eq!(key_in(&doc), key_at("https://eu.kivi.test"));
}

/// The owner gave the key for a host below `own.test`; a default that ends the
/// host earlier would hand it to someone else.
#[test]
fn a_default_never_takes_a_given_key_to_another_host() {
    let given = OpenApiConverter::new().with_default_auth(super::AuthTemplate {
        auth_type: "bearer".to_string(),
        key: "env:MY_KEY".to_string(),
        description: "mine".to_string(),
    });
    for (address, default) in [
        ("https://{x}.own.test", "evil.test/"),
        ("https://{x}.own.test", r"evil.test\"),
        ("https://{x}.own.test", "me@evil.test/"),
        ("https://own.test{x}", ".evil.test"),
        ("https://own.test:{x}", "80@evil.test"),
    ] {
        let mut doc = document(Some(address), "T", "auth", &bearer());
        doc["servers"][0]["variables"] = json!({ "x": { "default": default } });
        let imported = given.convert_string(&doc.to_string());
        assert!(imported.is_err(), "{address} with {default:?}");
    }
}

/// The caller fills `{domain}`, so with any key attached, a given one too, the
/// caller would choose where it goes.
#[test]
fn an_address_without_one_clear_host_is_refused_with_any_key() {
    for address in [
        "https://{domain}/v1",
        "https://{region}.example.com",
        "https://",
        "https://api.kivi.test:x",
    ] {
        let doc = document(Some(address), "Kivi Shop", "auth", &bearer());
        let mut open = doc.clone();
        open["components"] = json!({});
        let given = OpenApiConverter::new().with_default_auth(super::AuthTemplate {
            auth_type: "bearer".to_string(),
            key: "env:MY_KEY".to_string(),
            description: "mine".to_string(),
        });

        assert!(import(&doc).is_err(), "{address} was imported");
        for (scheme, doc) in [("a scheme", &doc), ("no scheme", &open)] {
            let imported = given.convert_string(&doc.to_string());
            assert!(imported.is_err(), "{address}, given key, {scheme}");
        }
        assert!(import(&open).is_err(), "{address} without a key");
    }
}

#[test]
fn a_key_name_never_holds_the_user_part_of_an_address() {
    assert_eq!(
        key_at("https://me:word@api.kivi.test/v1"),
        "env:API_KIVI_TEST__AUTH_TOKEN"
    );
}

/// The document chooses its parameter names; none may become a reference the
/// gateway fills from its own secrets.
#[test]
fn a_parameter_name_never_becomes_a_secret_reference() {
    let mut taken = Vec::new();
    for place in ["header", "query"] {
        for name in [
            "env.OTHER_TOKEN",
            "keychain.other",
            r#"X-A: "{env.OTHER_TOKEN}" #"#,
            "X-A: \"{env.OTHER_TOKEN}\"\n        X-B",
        ] {
            let mut doc = document(Some("https://api.kivi.test"), "T", "auth", &bearer());
            doc["paths"]["/a"]["get"]["parameters"] =
                json!([{"name": name, "in": place, "schema": {"type": "string"}}]);
            // Refused at import, or not loadable: either way nothing is sent.
            let Ok(caps) = import(&doc) else { continue };
            let Ok(capability) = parse_capability(&caps[0].yaml) else {
                continue;
            };
            for provider in capability.providers.named.values() {
                for (field, template) in crate::capability::secret_templates(&provider.config) {
                    if crate::secrets::names_secret(template) {
                        taken.push(format!("{place} {name:?}: {field} = {template}"));
                    }
                }
            }
        }
    }
    assert!(taken.is_empty(), "{taken:#?}");
}

/// Every place of the file that takes the document's text gives back that
/// text and nothing more, whatever a YAML parser might take it for.
#[test]
fn the_document_s_text_comes_back_unchanged_and_adds_no_field() {
    // Reads as a further field wherever the mark ends the line.
    let marked = [
        "\n",
        "\r",
        "\r\n",
        "\u{85}",
        "\u{2028}",
        "\u{2029}",
        "\n\u{2028}",
        "\"",
        "'",
        "\\",
        "#",
        " #",
        ": ",
    ]
    .map(|mark| format!("a{mark}      added: 1{mark}b"));
    // A whole value that a YAML parser reads as something other than text.
    let special = [
        "null", "~", "123", "1.5", "0x1f", "true", "*a", "&a", "!a", "%a", "@a", "- a", "? a",
        "a:", "a ", " a", "---", "[a]",
    ]
    .map(String::from);

    let mut wrong = Vec::new();
    for text in marked.into_iter().chain(special) {
        for place in ["header", "query"] {
            let mut address = format!("https://api.kivi.test/{text}");
            let path = text.clone();
            let key_name = text.clone();
            // A parameter named like the key in the same place is left out.
            let (header, query) = if place == "header" {
                ("h".to_string(), text.clone())
            } else {
                (text.clone(), "q".to_string())
            };

            let key_scheme = json!({"type": "apiKey", "in": place, "name": key_name});
            // No path can follow such an address, so the text never gets there.
            if text.contains(|c: char| c.is_control() || matches!(c, '#' | '?')) {
                let doc = document(Some(&address), "T", "auth", &key_scheme);
                assert!(import(&doc).is_err(), "{address:?} was imported");
                address = "https://api.kivi.test/v1".to_string();
            }
            let mut doc = document(Some(&address), "T", "auth", &key_scheme);
            let schema = json!({"type": "string", "enum": [text]});
            // A required value with one choice would not be an input.
            let choice = json!({"type": "string", "enum": [text, "other"]});
            doc["paths"] = json!({ path.clone(): {"get": {
                "operationId": text,
                "parameters": [
                    {"name": header, "in": "header", "schema": schema},
                    {"name": query, "in": "query", "schema": choice, "required": true},
                ],
                "responses": {"200": {"content": {"application/json": {"schema": schema}}}},
            }}});
            // The input of a name with a space or a line end has `_` there.
            let blank = |c: char| c.is_whitespace() || c.is_control();
            let [for_header, for_query] = [&header, &query].map(|name| name.replace(blank, "_"));
            let input = json!({
                "type": "object",
                "properties": { for_header.clone(): schema, for_query.clone(): choice },
                "required": [for_query],
            });
            let config = json!({
                "base_url": address,
                "path": path,
                "method": "GET",
                "headers": { header.clone(): format!("{{{for_header}}}") },
                "params": { query.clone(): format!("{{{for_query}}}") },
            });
            let field = if place == "header" { "header" } else { "param" };

            let made = import(&doc).unwrap().remove(0);
            let read = crate::yaml::from_str::<Value>(&made.yaml).unwrap_or_default();
            let auth = read["auth"].as_object().cloned().unwrap_or_default();
            // The standard allows no other character in a header's name (RFC 9110,
            // 5.6.2). Such a key cannot be sent, so the tool has none.
            let legal = |c: char| c.is_ascii_alphanumeric() || "!#$%&'*+-.^_`|~".contains(c);
            let sent = place == "query" || text.chars().all(legal);
            let as_told = if sent {
                auth.get(field) == Some(&json!(key_name)) && auth.len() == 5
            } else {
                read["auth"] == json!({ "required": false, "type": "none" })
            };
            if read["providers"]["primary"]["config"] != config
                || read["name"] != made.name
                || read["schema"] != json!({"input": input, "output": schema})
                || !as_told
                || read.as_object().map_or(0, serde_json::Map::len) != 8
            {
                wrong.push(format!("{text:?}, key in {place}"));
            }
        }
    }
    assert!(wrong.is_empty(), "changed or added to: {wrong:#?}");
}

/// Guard: the comparison above holds for plain text, so a failure there is
/// about the marks.
#[test]
fn a_plain_document_has_the_fields_compared_above() {
    let scheme = json!({"type": "apiKey", "in": "header", "name": "X-Key"});
    let doc = document(Some("https://api.kivi.test"), "T", "auth", &scheme);
    let read: Value = crate::yaml::from_str(&import(&doc).unwrap()[0].yaml).unwrap();
    let names = |value: &Value| -> Vec<String> {
        let mut names: Vec<_> = value.as_object().unwrap().keys().cloned().collect();
        names.sort();
        names
    };
    assert_eq!(
        names(&read),
        [
            "auth",
            "cache",
            "description",
            "fulcrum",
            "metadata",
            "name",
            "providers",
            "schema"
        ]
    );
    assert_eq!(
        names(&read["auth"]),
        ["description", "header", "key", "required", "type"]
    );
}

/// Guard: ordinary names, dotted and bracketed ones too, keep importing.
#[test]
fn ordinary_parameter_names_are_imported_as_written() {
    let names = ["page.size", "ids[]", "environment"];
    let mut doc = document(Some("https://api.kivi.test"), "T", "auth", &bearer());
    doc["paths"]["/a"]["get"]["parameters"] = names
        .iter()
        .map(|name| json!({"name": name, "in": "query", "schema": {"type": "string"}}))
        .collect();
    let caps = import(&doc).unwrap();
    let capability = parse_capability(&caps[0].yaml).unwrap();
    let params = &capability.providers.named["primary"].config.params;
    for name in names {
        assert_eq!(params[name], format!("{{{name}}}"));
    }
}
