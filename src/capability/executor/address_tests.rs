// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! What a caller's value can do to the URL of a REST tool: fill its own piece,
//! and nothing beyond it.

use serde_json::{Value, json};

use super::CapabilityExecutor;
use crate::capability::RestConfig;

fn at(endpoint: &str, params: &Value) -> crate::Result<String> {
    let config = RestConfig {
        endpoint: endpoint.to_string(),
        ..RestConfig::default()
    };
    CapabilityExecutor::new().build_url(&config, params)
}

fn below(path: &str, params: &Value) -> crate::Result<String> {
    at(&format!("https://h.example/v1{path}"), params)
}

#[test]
fn a_path_value_is_one_segment() {
    for (value, sent) in [
        ("a/b", "a%2Fb"),
        ("a?b", "a%3Fb"),
        ("a#b", "a%23b"),
        ("../x", "..%2Fx"),
        (r"..\x", "..%5Cx"),
        ("%2e%2e", "%252e%252e"),
        ("a b", "a%20b"),
        ("é", "%C3%A9"),
        ("{b}", "%7Bb%7D"),
        ("A-z_0.9~", "A-z_0.9~"),
    ] {
        let url = below("/items/{id}/parts", &json!({ "id": value, "b": "B" })).unwrap();
        assert_eq!(url, format!("https://h.example/v1/items/{sent}/parts"));
        let parsed = url::Url::parse(&url).unwrap();
        assert_eq!(parsed.path(), format!("/v1/items/{sent}/parts"));
        assert_eq!((parsed.query(), parsed.fragment()), (None, None));
    }
}

#[test]
fn a_value_that_would_name_another_path_is_refused() {
    for (path, value) in [
        ("/items/{id}", json!(".")),
        ("/items/{id}/parts", json!("..")),
        ("/items/{id}?full=1", json!("..")),
        ("/items/.{id}", json!(".")),
        ("/items/%2e{id}", json!(".")),
        ("/items/{id}%2E", json!(".")),
        ("/items/{id}", json!("")),
        ("/items/{id}.json", json!("")),
        ("/items/{id}/parts", json!(null)),
    ] {
        match below(path, &json!({ "id": value })) {
            Ok(url) => panic!("{path} {value} gave {url}"),
            Err(refusal) => assert!(refusal.to_string().contains("{id}"), "{refusal}"),
        }
    }
}

/// A URL parser drops tabs and line breaks, and blanks at both ends, before it
/// reads the path, and takes `\` for `/`. A YAML `|` block ends in a line break.
#[test]
fn what_a_url_parser_drops_hides_no_dot_segment() {
    let url = below("/items/{id}\n", &json!({ "id": "a b" })).unwrap();
    let parsed = url::Url::parse(&url).unwrap();
    assert_eq!(parsed.as_str(), "https://h.example/v1/items/a%20b");

    let mut fails = Vec::new();
    for (endpoint, value) in [
        ("https://h.example/v1/items/{id}\n", ".."),
        ("https://h.example/v1/items/{id} ", ".."),
        ("https://h.example/v1/items/\t{id}", ".."),
        ("https://h.example/v1/items/\r\n{id}", ".."),
        ("https://h.example/v1/items/.\t{id}", "."),
        (r"https://h.example/v1/files\{id}", ".."),
        (r"https://h.example\a\%2e%2{id}", "e"),
    ] {
        match at(endpoint, &json!({ "id": value })) {
            Ok(url) => {
                let reached = url::Url::parse(&url).unwrap();
                fails.push(format!("{endpoint:?} reached {reached}"));
            }
            Err(refusal) if !refusal.to_string().contains("{id}") => {
                fails.push(format!("{endpoint:?}: {refusal}"));
            }
            Err(_) => {}
        }
    }
    assert!(fails.is_empty(), "{fails:#?}");
}

#[test]
fn a_query_value_adds_no_parameter() {
    for (value, sent) in [
        ("a&n=9#x", "a%26n%3D9%23x"),
        // A form decoder reads a bare `+` as a space.
        ("C++", "C%2B%2B"),
        ("", ""),
        ("..", ".."),
    ] {
        let url = below("/find?q={q}&n=1", &json!({ "q": value })).unwrap();
        assert_eq!(url, format!("https://h.example/v1/find?q={sent}&n=1"));
    }
}

/// Guard: only values are changed, not what the file's author wrote.
#[test]
fn the_written_path_is_unchanged() {
    for path in ["/a//b/", "/a/../b", "/a/{left_out}"] {
        let url = below(path, &json!({})).unwrap();
        assert_eq!(url, format!("https://h.example/v1{path}"));
    }
}

/// The refusal names the argument and does not repeat its value.
#[test]
fn a_server_value_stays_inside_the_server_name() {
    let endpoint = "https://{region}.h.example/x";
    for region in ["eu-west-1", "a.b", "7"] {
        let url = at(endpoint, &json!({ "region": region })).unwrap();
        assert_eq!(url, format!("https://{region}.h.example/x"));
    }
    for region in [
        "evil.test/",
        "evil.test?",
        "evil.test#",
        r"evil.test\",
        "evil.test:8443",
        "evil.test%2F",
        "user@evil.test",
        "evil .test",
        "évil",
        ".evil",
        "evil.",
        "",
    ] {
        let refusal = at(endpoint, &json!({ "region": region }))
            .expect_err(region)
            .to_string();
        assert!(refusal.contains("{region}"), "{refusal}");
        assert!(!refusal.contains("evil"), "{refusal}");
    }
    assert!(at(endpoint, &json!({ "region": null })).is_err());
}

/// One argument alone is the address. With text after it, that text still
/// says where the call goes.
#[test]
fn only_an_argument_that_stands_alone_is_the_address() {
    let file = "https://files.example/v/1.mp4?sig=a%2Fb&x=1";
    for (endpoint, first, url) in [
        ("{first}", file, file),
        (
            "{first}/x",
            "https://h.example/v1",
            "https://h.example/v1/x",
        ),
        ("{first}://h.example/x", "https", "https://h.example/x"),
    ] {
        assert_eq!(at(endpoint, &json!({ "first": first })).unwrap(), url);
    }
    for endpoint in ["{first}://h.example/x", "{first}.h.example/x"] {
        let refusal = at(endpoint, &json!({ "first": "https://other.test/?" }))
            .expect_err(endpoint)
            .to_string();
        assert!(refusal.contains("{first}"), "{refusal}");
        assert!(!refusal.contains("other"), "{refusal}");
    }
}

/// The shipped archive tool takes a whole address after `/save/`, and none
/// that leads out of it.
#[test]
fn the_archive_tool_saves_the_address_it_was_given() {
    let file = include_str!("../../../capabilities/knowledge/wayback_save.yaml");
    let tool = crate::capability::parse_capability(file).unwrap();
    let config = &tool.providers.named["primary"].config;
    let saved = |page: &str| CapabilityExecutor::new().build_url(config, &json!({ "url": page }));
    for (page, sent) in [
        ("https://n.example/i?a=1&b=2", "https://n.example/i?a=1&b=2"),
        ("https://n.example/a#part", "https://n.example/a"),
        ("https://n.example/../../../x", "https://n.example/x"),
        ("https://n.example/%2e%2e/%2E%2E/x", "https://n.example/x"),
    ] {
        let url = saved(page).unwrap();
        assert_eq!(url, format!("https://web.archive.org/save/{sent}"));
        let parsed = url::Url::parse(&url).unwrap();
        assert!(
            parsed.path().starts_with("/save/https://n.example/"),
            "{url}"
        );
    }
    for page in [
        "",
        "..",
        "../account/s3.php",
        "n.example/a",
        "file:///etc/hosts",
    ] {
        assert!(saved(page).is_err(), "{page:?} was built");
    }
}
