// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! `styles` says how one field writes a list or an object, in a form and in
//! the query. Without it a form uses brackets and a query repeats the name.

use super::*;
use serde_json::{Value, json};

fn tool(yaml: &str) -> std::result::Result<RestConfig, String> {
    crate::yaml::from_str(yaml).map_err(|error| error.to_string())
}

/// The body a form tool sends for the field `f`, still encoded.
fn form_text(style: Option<&str>, value: &Value) -> crate::Result<String> {
    let styles = style.map_or_else(String::new, |s| format!("\nstyles: {{ f: {s} }}"));
    let config = tool(&format!(
        "body_content_type: application/x-www-form-urlencoded{styles}"
    ))
    .unwrap();
    let executor = CapabilityExecutor::new();
    let request = executor.client.post("https://api.invalid/");
    let request = executor
        .attach_request_body(request, &config, &json!({ "f": value }), &[])?
        .build()
        .unwrap();
    let body = request.body().and_then(reqwest::Body::as_bytes).unwrap();
    Ok(String::from_utf8(body.to_vec()).unwrap())
}

/// The query fields `config` sends for `args`, sorted.
fn query(config: &RestConfig, args: &Value) -> Vec<(String, String)> {
    let mut fields = CapabilityExecutor::new()
        .query_fields(config, args)
        .unwrap();
    fields.sort();
    fields
}

fn pairs(expected: &[(&str, &str)]) -> Vec<(String, String)> {
    expected
        .iter()
        .map(|(name, value)| ((*name).to_string(), (*value).to_string()))
        .collect()
}

#[test]
fn a_form_field_is_written_in_its_own_style() {
    let list = json!(["x", "y z"]);
    let object = json!({ "b": 1 });
    for (style, value, sent) in [
        (None, &list, "f%5B%5D=x&f%5B%5D=y+z"),
        (Some("brackets"), &list, "f%5B%5D=x&f%5B%5D=y+z"),
        (Some("repeat"), &list, "f=x&f=y+z"),
        (Some("commas"), &list, "f=x%2Cy+z"),
        (Some("json"), &list, "f=%5B%22x%22%2C%22y+z%22%5D"),
        (None, &object, "f%5Bb%5D=1"),
        (Some("json"), &object, "f=%7B%22b%22%3A1%7D"),
    ] {
        assert_eq!(form_text(style, value).unwrap(), sent, "{style:?}");
    }
}

/// The standard encodes the entries of such a list and not what parts them.
#[test]
fn only_a_list_with_commas_keeps_them_plain_in_the_query() {
    let config = tool("styles: { f: commas, g: json }").unwrap();
    let plain = |query: &str| {
        let mut url = url::Url::parse("https://api.invalid/").unwrap();
        url.set_query(Some(query).filter(|query| !query.is_empty()));
        super::super::request::plain_commas(&mut url, &config.styles);
        url.query().unwrap_or_default().to_string()
    };
    let sent = "f=x%2Cy+%26&g=%5B1%2C2%5D&h=a%2Cb";
    assert_eq!(plain(sent), "f=x,y+%26&g=%5B1%2C2%5D&h=a%2Cb");
    assert_eq!(plain(""), "");
}

/// One plain value has one spelling, whatever the style.
#[test]
fn a_style_leaves_a_single_value_alone() {
    for style in ["brackets", "repeat", "commas"] {
        assert_eq!(form_text(Some(style), &json!("x")).unwrap(), "f=x");
    }
}

/// A comma inside an entry would read as two entries, and neither `repeat`
/// nor `commas` has a way to write an object. Only an upload carries a file.
#[test]
fn a_value_its_style_cannot_write_is_refused_by_field() {
    for (style, value) in [
        ("commas", json!(["a,b", "c"])),
        ("commas", json!([{ "b": 1 }])),
        ("commas", json!({ "b": 1 })),
        ("repeat", json!({ "b": 1 })),
        ("repeat", json!([["x"]])),
        ("repeat", json!([])),
        ("file", json!("YQ==")),
    ] {
        let refusal = form_text(Some(style), &value).expect_err(style).to_string();
        assert!(refusal.contains("'f'"), "{style} {value}: {refusal}");
    }
}

#[test]
fn a_query_list_is_written_in_its_own_style() {
    let args = json!({ "f": ["x", "y"] });
    for (style, sent) in [
        ("", pairs(&[("f", "x"), ("f", "y")])),
        ("styles: { f: repeat }", pairs(&[("f", "x"), ("f", "y")])),
        ("styles: { f: commas }", pairs(&[("f", "x,y")])),
        (
            "styles: { f: brackets }",
            pairs(&[("f[]", "x"), ("f[]", "y")]),
        ),
        ("styles: { f: json }", pairs(&[("f", r#"["x","y"]"#)])),
    ] {
        let config = tool(&format!("params: {{ f: '{{f}}' }}\n{style}")).unwrap();
        assert_eq!(query(&config, &args), sent, "{style:?}");
    }
}

/// `param_map` renames an input; its style goes by the name that is sent. An
/// input that was not given, or has nothing in it, sends nothing.
#[test]
fn a_renamed_query_field_has_a_style_and_nothing_sends_nothing() {
    let config = tool(
        "param_map: { tags: t }\n\
         params: { f: '{f}', fixed: 'v' }\n\
         styles: { t: commas, f: commas }",
    )
    .unwrap();
    for (args, sent) in [
        (
            json!({ "tags": ["x", "y"] }),
            pairs(&[("fixed", "v"), ("t", "x,y")]),
        ),
        (json!({ "tags": [], "f": null }), pairs(&[("fixed", "v")])),
        (json!({ "f": "" }), pairs(&[("fixed", "v")])),
    ] {
        assert_eq!(query(&config, &args), sent, "{args}");
    }
}

/// A misspelt style must not fall back to another one: the service would then
/// drop the field without a word.
#[test]
fn an_unknown_style_name_is_refused_with_the_known_ones() {
    let refusal = tool("styles: { f: comma }").unwrap_err();
    for word in ["brackets", "repeat", "commas", "json", "file"] {
        assert!(refusal.contains(word), "{word}: {refusal}");
    }
}
