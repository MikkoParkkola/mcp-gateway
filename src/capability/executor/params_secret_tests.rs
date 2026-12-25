// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! What a caller sends is data. Text shaped like `{env.NAME}` or
//! `{keychain.NAME}` leaves the gateway as that text and never as a secret.
//! The keychain entry here is a fixture the resolver already holds, and `PATH`
//! plays the environment variable because every test process has one.

use std::collections::HashMap;
use std::sync::Arc;

use serde_json::{Value, json};

use super::super::super::{AuthConfig, RestConfig};
use super::super::CapabilityExecutor;
use super::TemplateParams;
use crate::secrets::SecretResolver;

const OWNED: &str = "gateway-owned";
const REFERENCES: [&str; 2] = ["{env.PATH}", "{keychain.fixture}"];

fn executor() -> CapabilityExecutor {
    let mut executor = CapabilityExecutor::new();
    executor.secret_resolver = Arc::new(SecretResolver::holding("fixture", OWNED));
    executor
}

fn path_variable() -> String {
    let path = std::env::var("PATH").expect("PATH is set");
    assert!(!path.is_empty(), "premise: the variable holds a value");
    path
}

/// Neither secret the references name is in `sent`.
fn assert_no_secret(sent: &str, place: &str) {
    assert!(
        !sent.contains(OWNED),
        "{place}: the keychain entry went out"
    );
    assert!(
        !sent.contains(&path_variable()),
        "{place}: the environment variable went out"
    );
}

/// The body `config` sends for `params`.
fn sent_body(
    executor: &CapabilityExecutor,
    config: &RestConfig,
    params: TemplateParams<'_>,
) -> String {
    let request = executor.client.post("https://api.example.com/");
    let request = executor
        .attach_request_body(request, config, params)
        .expect("a body")
        .build()
        .expect("a request");
    let bytes = request.body().and_then(reqwest::Body::as_bytes);
    String::from_utf8(bytes.expect("a buffered body").to_vec()).expect("UTF-8")
}

fn one(name: &str, template: &str) -> HashMap<String, String> {
    HashMap::from([(name.to_string(), template.to_string())])
}

#[test]
fn a_query_parameter_sends_a_caller_reference_as_text() {
    for reference in REFERENCES {
        let caller = format!("see {reference}");
        let sent = executor()
            .substitute_params(
                &one("q", "{q}"),
                TemplateParams::from_caller(&json!({ "q": caller })),
            )
            .expect("substitutes");
        assert_no_secret(&sent[0].1, "query");
        assert_eq!(sent, [("q".to_string(), caller)]);
    }
}

/// A query value that begins with `{` counts as an unfilled placeholder and is
/// left out, as before. It must not be filled from the gateway's secrets.
#[test]
fn a_bare_caller_reference_in_a_query_parameter_is_left_out() {
    for reference in REFERENCES {
        let sent = executor()
            .substitute_params(
                &one("q", "{q}"),
                TemplateParams::from_caller(&json!({ "q": reference })),
            )
            .expect("substitutes");
        assert!(sent.is_empty(), "{reference} was sent expanded");
    }
}

#[tokio::test]
async fn a_header_sends_a_caller_reference_as_text() {
    for reference in REFERENCES {
        let caller = format!("see {reference}");
        let config = RestConfig {
            headers: one("x-note", "{q}"),
            ..RestConfig::default()
        };
        let sent = executor()
            .build_headers(
                &config,
                &AuthConfig::default(),
                TemplateParams::from_caller(&json!({ "q": caller })),
            )
            .await
            .expect("headers");
        let sent = sent["x-note"].to_str().expect("text");
        assert_no_secret(sent, "header");
        assert_eq!(sent, caller);
    }
}

/// Paths never resolved references, and this row keeps it so.
#[test]
fn a_path_sends_a_caller_reference_as_text() {
    for reference in REFERENCES {
        let config = RestConfig {
            base_url: "https://api.example.com".to_string(),
            path: "/items/{q}".to_string(),
            ..RestConfig::default()
        };
        let sent = executor()
            .build_url(&config, &json!({ "q": reference }))
            .expect("a URL");
        assert_no_secret(&sent, "path");
        assert_eq!(sent, format!("https://api.example.com/items/{reference}"));
    }
}

#[test]
fn a_text_body_sends_a_caller_reference_as_text() {
    for reference in REFERENCES {
        let config = RestConfig {
            body: Some(json!("SELECT '{q}'")),
            body_content_type: "text/plain".to_string(),
            ..RestConfig::default()
        };
        let sent = sent_body(
            &executor(),
            &config,
            TemplateParams::from_caller(&json!({ "q": reference })),
        );
        assert_no_secret(&sent, "text body");
        assert_eq!(sent, format!("SELECT '{reference}'"));
    }
}

#[test]
fn a_json_body_sends_a_caller_reference_as_text_at_every_depth() {
    for reference in REFERENCES {
        let config = RestConfig {
            body: Some(json!({ "note": "x {q}", "outer": { "list": [{ "deep": "y {q}" }] } })),
            ..RestConfig::default()
        };
        let sent = sent_body(
            &executor(),
            &config,
            TemplateParams::from_caller(&json!({ "q": reference })),
        );
        assert_no_secret(&sent, "JSON body");
        let sent: Value = serde_json::from_str(&sent).expect("JSON");
        assert_eq!(
            sent,
            json!({
                "note": format!("x {reference}"),
                "outer": { "list": [{ "deep": format!("y {reference}") }] },
            })
        );
    }
}

#[test]
fn a_reference_in_the_template_still_resolves() {
    let sent = executor()
        .substitute_string(
            "{q}:{keychain.fixture}:{env.PATH}",
            TemplateParams::from_caller(&json!({ "q": "cats" })),
        )
        .expect("substitutes");
    assert_eq!(sent, format!("cats:{OWNED}:{}", path_variable()));
}

/// Naming an argument after the template's own reference does not let a caller
/// take that reference's place.
#[test]
fn a_caller_argument_named_like_a_reference_does_not_replace_it() {
    let params = json!({ "keychain.fixture": "caller", "env.PATH": "caller" });
    let sent = executor()
        .substitute_string(
            "{keychain.fixture}:{env.PATH}",
            TemplateParams::from_caller(&params),
        )
        .expect("substitutes");
    assert_eq!(sent, format!("{OWNED}:{}", path_variable()));
}

/// Each value names the other, so the order of the arguments cannot hide it.
#[test]
fn a_value_that_names_another_argument_is_not_expanded_again() {
    let params = json!({ "a": "{b}", "b": "{a}" });
    let sent = executor()
        .substitute_string("{a}/{b}", TemplateParams::from_caller(&params))
        .expect("substitutes");
    assert_eq!(sent, "{b}/{a}");
}

/// Two arguments side by side, and an argument beside the template's own
/// brace, can spell a reference between them. It stays text.
#[test]
fn pieces_that_spell_a_reference_together_stay_text() {
    let params = json!({ "a": "{en", "b": "v.PATH}", "open": "{env.", "name": "env.PATH" });
    for template in ["{a}{b}", "{open}PATH}", "{{name}}"] {
        let sent = executor()
            .substitute_string(template, TemplateParams::from_caller(&params))
            .expect("substitutes");
        assert_eq!(sent, "{env.PATH}", "{template}");
    }
}

#[path = "params_static_tests.rs"]
mod static_rows;
