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
    for service in ["graphql", "jsonrpc"] {
        assert_all_sent(&format!(
            "    service: {service}\n    config:\n      endpoint: https://api.example.com/v1\n"
        ));
    }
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

/// Every file the product ships sends what it declares, and repeats no key. An
/// input kept on purpose is named here, and its description says that it is
/// not sent.
#[test]
fn the_shipped_catalog_sends_every_input_it_declares() {
    const ON_PURPOSE: &[(&str, &str)] = &[
        ("cisco_scanner", "operation"),
        ("linear_create_issue", "createAsUser"),
        ("linear_create_issue", "displayIconUrl"),
    ];
    let mut stack = vec![std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("capabilities")];
    let (mut checked, mut wrong) = (0, Vec::new());
    while let Some(dir) = stack.pop() {
        for entry in std::fs::read_dir(&dir).expect("read capabilities/") {
            let path = entry.expect("entry").path();
            if path.is_dir() {
                stack.push(path);
                continue;
            }
            if path.extension().is_none_or(|e| e != "yaml") {
                continue;
            }
            checked += 1;
            let text = std::fs::read_to_string(&path).expect("read capability");
            if let Some(found) = repeated_key(&text) {
                wrong.push(format!("{}: {found}", path.display()));
            }
            for code in ["CAP-006", "CAP-013", "CAP-014"] {
                for issue in issues(&text, code) {
                    let stem = path.file_stem().unwrap_or_default().to_string_lossy();
                    let kept = ON_PURPOSE.iter().any(|(file, input)| {
                        *file == stem && issue.message.contains(&format!("input '{input}'"))
                    });
                    if !kept {
                        wrong.push(format!("{}: {issue}", path.display()));
                    }
                }
            }
        }
    }
    assert!(checked > 100, "the catalog was read: {checked} files");
    wrong.sort();
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}
