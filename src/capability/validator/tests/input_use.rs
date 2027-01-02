// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! A declared input the request never carries is dropped without a word, and so
//! is a body field whose placeholder names no input. Both must be reported
//! (CAP-013, CAP-006), and so must plain text that is read as JSON (CAP-014).

use super::*;

/// A capability with the inputs `q` and `page`; `config` is its provider block.
fn yaml(config: &str) -> String {
    format!(
        "name: input_cap\ndescription: Reads one endpoint.\n\
         schema:\n  input:\n    type: object\n    properties:\n\
         \x20     q: {{type: string}}\n      page: {{type: integer}}\n\
         providers:\n  primary:\n{config}"
    )
}

const REST: &str = "    config:\n      base_url: https://api.example.com\n      path: /v1/{q}\n";

fn issues(yaml: &str, code: &str) -> Vec<Issue> {
    let cap = crate::capability::parse_capability(yaml).expect("parses");
    validate_capability_definition(&cap, None)
        .into_iter()
        .filter(|i| i.code == code)
        .collect()
}

fn assert_all_sent(config: &str) {
    let found = issues(&yaml(config), "CAP-013");
    assert!(found.is_empty(), "every input is sent: {found:?}");
}

#[test]
fn an_input_that_is_never_sent_is_warned_by_name_with_what_to_do() {
    let found = issues(&yaml(REST), "CAP-013");
    assert_eq!(found.len(), 1, "only `page` is unsent: {found:?}");
    assert_eq!(found[0].severity, IssueSeverity::Warning, "{found:?}");
    let text = &found[0].message;
    assert!(text.contains("input 'page' is never sent"), "{text}");
    assert!(text.contains("{page}"), "says how to use it: {text}");
    assert!(text.contains("schema.input.properties"), "{text}");
}

#[test]
fn an_input_used_anywhere_in_a_rest_request_is_sent() {
    for used in [
        "      params: {p: '{page}'}\n",
        "      headers: {X-Page: '{page}'}\n",
        "      param_map: {page: p}\n",
        "      method: POST\n      body: {a: [{b: '{page}'}]}\n",
        "      method: POST\n      body: 'RUN { page: {page} };'\n",
        "      method: POST\n",
        "      save_file: {data: d, encoding: base64url, filename: '{page}', max_bytes: 9}\n",
    ] {
        assert_all_sent(&format!("{REST}{used}"));
    }
}

/// The fixed value goes out, and the caller's value of that name does not.
#[test]
fn an_input_that_only_names_a_static_param_is_warned() {
    let text = yaml(&format!("{REST}      static_params: {{page: 1}}\n"));
    assert_eq!(issues(&text, "CAP-013").len(), 1);
}

#[test]
fn an_input_that_chooses_the_path_is_sent() {
    let selector = "      path_selector:\n        parameter: q\n        default: a\n        paths: {a: '/a/{page}'}\n";
    let base = "    config:\n      base_url: https://api.example.com\n";
    assert_all_sent(&format!("{base}{selector}"));
}

#[test]
fn an_input_of_a_command_or_a_tool_call_is_sent() {
    assert_all_sent(
        "    service: cli\n    config:\n      command: tool\n      args:\n        - each: q\n          arg: --q={item}\n        - arg: --paged\n          if: page\n",
    );
    assert_all_sent(
        "    service: mcp\n    config:\n      command: server\n      tool_selector:\n        param: q\n        tools:\n          a: {tool: t, arguments: {n: '{page}'}}\n",
    );
}

#[test]
fn an_input_of_a_graphql_or_json_rpc_call_is_sent() {
    let endpoint = "    config:\n      endpoint: https://api.example.com/v1\n";
    assert_all_sent(&format!("    service: jsonrpc\n{endpoint}"));
    for used in [
        "      body: {query: 'query { a(q: \"{q}\", p: {page}) { id } }'}\n",
        "      body: 'query { a(q: \"{q}\", p: {page}) { id } }'\n",
        "      headers: {X-Page: '{page}'}\n      body: {query: 'query { a(q: \"{q}\") { id } }'}\n",
    ] {
        assert_all_sent(&format!("    service: graphql\n{endpoint}{used}"));
    }
}

/// A GraphQL call sends the query, the headers and the inputs named `query`
/// and `variables`. Any other input it does not name is lost.
#[test]
fn a_graphql_input_that_the_query_does_not_name_is_warned() {
    let call = "    service: graphql\n    config:\n      endpoint: https://api.example.com/v1\n      body: {query: 'query { a(first: 5) { id } }', note: '{page}'}\n      static_params: {n: '{page}'}\n";
    let found = issues(&yaml(call), "CAP-013");
    assert_eq!(found.len(), 2, "{found:?}");
    let own = yaml(call)
        .replace("q: {type: string}", "query: {type: string}")
        .replace("page: {type: integer}", "variables: {type: object}");
    let found = issues(&own, "CAP-013");
    assert!(found.is_empty(), "{found:?}");
}

#[test]
fn a_body_placeholder_that_names_no_input_is_warned() {
    for (body, name) in [
        ("{raw: '{encoded}', p: '{page}'}", "{encoded}"),
        ("{n: '{page|50}', p: '{page}'}", "{page|50}"),
    ] {
        let found = issues(
            &yaml(&format!("{REST}      method: POST\n      body: {body}\n")),
            "CAP-006",
        );
        assert_eq!(found.len(), 1, "{body}: {found:?}");
        assert_eq!(found[0].severity, IssueSeverity::Warning, "{found:?}");
        assert!(found[0].message.contains(name), "{found:?}");
    }
}

/// The executor fills values, never keys, so a placeholder there is sent as
/// written, even when it names an input.
#[test]
fn a_placeholder_in_a_body_key_is_warned_and_does_not_count_as_sent() {
    let text = yaml(&format!(
        "{REST}      method: POST\n      body: {{parent: {{'{{page}}': '{{q}}'}}}}\n"
    ));
    let found = issues(&text, "CAP-006");
    assert_eq!(found.len(), 1, "{found:?}");
    assert!(found[0].message.contains("key '{page}'"), "{found:?}");
    assert_eq!(issues(&text, "CAP-013").len(), 1, "`page` is unsent");
}

#[test]
fn plain_text_without_a_response_format_is_warned() {
    let text = yaml(&format!("{REST}      headers: {{Accept: text/plain}}\n"));
    let found = issues(&text, "CAP-014");
    assert_eq!(found.len(), 1, "{found:?}");
    assert_eq!(found[0].severity, IssueSeverity::Warning, "{found:?}");
    assert!(found[0].message.contains("response_format: text"));
    let set = format!("{text}      response_format: text\n");
    assert!(issues(&set, "CAP-014").is_empty(), "the format is set");
    assert!(
        issues(&yaml(REST), "CAP-014").is_empty(),
        "JSON is asked for"
    );
}

/// The key a file repeats, if any. The loader reads a schema into JSON, where
/// the last of two equal keys wins; read as YAML, a repeated key is refused.
fn repeated_key(text: &str) -> Option<String> {
    crate::yaml::from_str::<crate::yaml::Value>(text)
        .err()
        .map(|e| e.to_string())
}

#[test]
fn a_key_repeated_inside_a_schema_is_found() {
    let text = yaml(REST);
    assert_eq!(repeated_key(&text), None);
    let twice = text.replace("q: {type: string}", "q: {type: string, type: integer}");
    crate::capability::parse_capability(&twice).expect("the loader does not see it");
    let found = repeated_key(&twice).expect("the check sees it");
    assert!(found.contains("type"), "names the key: {found}");
}

/// An input the schema marks `deprecated` is kept so that old calls still
/// pass, and one with a single allowed value carries nothing to lose.
#[test]
fn an_unsent_input_with_nothing_to_lose_is_not_warned() {
    for (page, warnings) in [
        ("{type: integer, deprecated: true}", 0),
        ("{type: integer, deprecated: false}", 1),
        ("{type: string, enum: [only]}", 0),
        ("{type: string, enum: [one, two]}", 1),
    ] {
        let text = yaml(REST).replace("page: {type: integer}", &format!("page: {page}"));
        assert_eq!(issues(&text, "CAP-013").len(), warnings, "{page}");
    }
}

/// A root that is not an object is published under `items`, so only a type
/// that JSON Schema does not have is a mistake.
#[test]
fn an_output_that_is_no_object_is_warned_only_for_an_unknown_type() {
    for (ty, warnings) in [("object", 0), ("array", 0), ("string", 0), ("arrray", 1)] {
        let text = yaml(REST).replace(
            "providers:\n",
            &format!("  output: {{type: {ty}}}\nproviders:\n"),
        );
        assert_eq!(issues(&text, "CAP-004").len(), warnings, "{ty}");
    }
}

/// No file the product ships gives a warning when it loads, names a service
/// the loader does not know, or repeats a key.
#[test]
fn the_shipped_catalog_loads_without_a_warning() {
    let mut stack = vec![std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("capabilities")];
    let (mut caps, mut wrong) = (Vec::new(), Vec::new());
    while let Some(dir) = stack.pop() {
        for entry in std::fs::read_dir(&dir).expect("read capabilities/") {
            let path = entry.expect("entry").path();
            if path.is_dir() {
                stack.push(path);
                continue;
            }
            if path.extension().is_none_or(|e| e != "yaml" && e != "yml") {
                continue;
            }
            let shown = path.display().to_string();
            let text = std::fs::read_to_string(&path).expect("read capability");
            if let Some(found) = repeated_key(&text) {
                wrong.push(format!("{shown}: {found}"));
            }
            let cap = crate::capability::parse_capability(&text).expect("parses");
            for provider in cap.providers.named.values() {
                let service = provider.service.as_str();
                // An unknown service is run as REST, with a warning.
                if provider.protocol_config().protocol_name() == "rest"
                    && !matches!(service, "rest" | "cli" | "mcp")
                {
                    wrong.push(format!("{shown}: unknown service '{service}'"));
                }
            }
            caps.push((shown, cap));
        }
    }
    assert!(
        caps.len() > 100,
        "the catalog was read: {} files",
        caps.len()
    );
    for (path, found) in validate_capabilities(&caps) {
        wrong.extend(found.iter().map(|issue| format!("{path}: {issue}")));
    }
    wrong.sort();
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}
