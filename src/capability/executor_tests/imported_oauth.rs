// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! Two OAuth sign-ins that a document wants together. Many documents declare
//! two ways to get one and the same token; that is one key, not two.

use super::*;

const SIGN_IN: &str = "https://accounts.google.com/o/oauth2/auth";
const TOKEN: &str = "https://accounts.google.com/o/oauth2/token";

/// `a` wants both sign-ins at once, as Google's documents do: one hands out the
/// token in the browser, the other in exchange for a code.
fn both(kind: Kind) -> Api {
    let schemes = if kind == OpenApi3 {
        json!({
            "Oauth2": { "type": "oauth2", "flows": { "implicit": {
                "authorizationUrl": SIGN_IN, "scopes": { "read": "Read" },
            } } },
            "Oauth2c": { "type": "oauth2", "flows": { "authorizationCode": {
                "authorizationUrl": SIGN_IN, "tokenUrl": TOKEN, "scopes": { "read": "Read" },
            } } },
        })
    } else {
        json!({
            "Oauth2": { "type": "oauth2", "flow": "implicit",
                "authorizationUrl": SIGN_IN, "scopes": { "read": "Read" } },
            "Oauth2c": { "type": "oauth2", "flow": "accessCode",
                "authorizationUrl": SIGN_IN, "tokenUrl": TOKEN, "scopes": { "read": "Read" } },
        })
    };
    Api {
        schemes,
        a: Some(json!([{ "Oauth2": ["read"], "Oauth2c": ["read"] }])),
        b: Some(json!([])),
        ..api(kind)
    }
}

/// The same, with other addresses for the first sign-in; `None` leaves one out.
fn first_at(kind: Kind, sign_in: Option<&str>, token: Option<&str>) -> Api {
    let mut api = both(kind);
    let mut flow = json!({ "scopes": {} });
    for (field, address) in [("authorizationUrl", sign_in), ("tokenUrl", token)] {
        if let Some(address) = address {
            flow[field] = json!(address);
        }
    }
    let first = &mut api.schemes["Oauth2"];
    if kind == OpenApi3 {
        *first = json!({ "type": "oauth2", "flows": { "authorizationCode": flow } });
    } else {
        flow["type"] = json!("oauth2");
        *first = flow;
    }
    api
}

/// The key of the tool `a`, its scopes, and its whole file.
fn key_of(api: &Api, given: Option<&str>) -> Option<(String, Vec<String>, String)> {
    let tools = converter(given).convert_string(&api.at("api.kivi.test"));
    let tools = tools.expect("the document converts");
    let tool = tools.into_iter().find(|tool| tool.name == "a")?;
    let auth = parse_capability(&tool.yaml).expect("it loads").auth;
    Some((auth.key, auth.scopes, tool.yaml))
}

#[test]
fn two_ways_to_one_oauth_token_give_one_key() {
    let ours = "oauth:api_kivi_test__oauth2";
    let written_differently = "https://ACCOUNTS.google.com:443/o/oauth2/auth?x=1";
    let mut wrong = Vec::new();
    for kind in [OpenApi3, Swagger2] {
        for (row, api, given, wanted) in [
            ("as Google writes it", both(kind), None, ours),
            (
                "one address, written differently",
                first_at(kind, Some(written_differently), None),
                None,
                ours,
            ),
            (
                "only a token address, the same",
                first_at(kind, None, Some(TOKEN)),
                None,
                ours,
            ),
            ("a given key", both(kind), Some("MINE"), "env:MINE"),
        ] {
            let got = key_of(&api, given);
            let good = got.as_ref().is_some_and(|(key, scopes, yaml)| {
                key == wanted && scopes == &["read"] && !yaml.contains("oauth2c")
            });
            if !good {
                wrong.push(format!("{row}, {kind:?}: {got:?}"));
            }
        }
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
}

/// One token has to do for both, so the file names what either asks for.
#[test]
fn one_key_for_two_oauth_sign_ins_names_the_scopes_of_both_once() {
    for kind in [OpenApi3, Swagger2] {
        let mut api = both(kind);
        api.a = Some(json!([{ "Oauth2": ["write", "read"], "Oauth2c": ["admin", "write"] }]));
        let (_, scopes, _) = key_of(&api, None).expect("a tool");
        assert_eq!(scopes, ["admin", "read", "write"], "{kind:?}");
    }
}

/// Only what one entry of the list wants together is one key. The entries keep
/// their order, and another key beside the two is still needed.
#[test]
fn only_oauth_sign_ins_of_one_entry_become_one_key() {
    let mut api = both(OpenApi3);
    api.a = Some(json!([
        { "Oauth2": ["narrow"], "Oauth2c": ["narrow"] },
        { "Oauth2": ["broad"], "Oauth2c": ["broad"] },
    ]));
    let (_, scopes, _) = key_of(&api, None).expect("a tool");
    assert_eq!(scopes, ["narrow"]);

    api.schemes["first"] = json!({ "type": "apiKey", "in": "header", "name": "X-First" });
    api.a = Some(json!([{ "Oauth2": [], "Oauth2c": [], "first": [] }]));
    let (key, scopes, yaml) = key_of(&api, None).expect("a tool");
    assert_eq!(key, "oauth:api_kivi_test__oauth2");
    assert!(scopes.is_empty(), "{scopes:?}");
    assert!(yaml.contains("{env.API_KIVI_TEST__FIRST_TOKEN}"), "{yaml}");
}

/// One header holds one key, and here nothing says that one token does for both.
#[test]
fn two_sign_ins_for_one_header_that_differ_give_no_tool() {
    let mut wrong = Vec::new();
    for kind in [OpenApi3, Swagger2] {
        let mixed = |other: Value| {
            let mut api = both(kind);
            api.schemes["Oauth2c"] = other;
            api
        };
        let basic = if kind == OpenApi3 {
            json!({ "type": "http", "scheme": "basic" })
        } else {
            json!({ "type": "basic" })
        };
        let key = json!({ "type": "apiKey", "in": "header", "name": "Authorization" });
        let at = |sign_in: &str| first_at(kind, Some(sign_in), Some(TOKEN));
        for (row, api) in [
            ("another host", at("https://login.other.test/o/oauth2/auth")),
            ("another path", at("https://accounts.google.com/other")),
            (
                "another port",
                at("https://accounts.google.com:8443/o/oauth2/auth"),
            ),
            (
                "without TLS",
                at("http://accounts.google.com/o/oauth2/auth"),
            ),
            (
                "only a token address, another one",
                first_at(kind, None, Some("https://login.other.test/token")),
            ),
            (
                "the token from elsewhere",
                first_at(kind, Some(SIGN_IN), Some("https://login.other.test/token")),
            ),
            ("no address", first_at(kind, None, None)),
            ("an API key", mixed(key)),
            ("basic", mixed(basic)),
        ] {
            let (tools, reasons) = report(&api);
            if tools != ["b"] || !reasons.contains("it asks for a sign-in that is not supported") {
                wrong.push(format!("{row}, {kind:?}: {tools:?} {reasons}"));
            }
        }
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
}
