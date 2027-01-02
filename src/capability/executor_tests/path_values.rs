// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! A caller's value fills one piece of a tool's path and nothing more: it
//! cannot add a segment, climb out of the path, or start a query.

use super::*;

/// Builds the URL of a tool on `https://h.example/v1` with `path`.
fn url_of(path: &str, params: &Value) -> crate::Result<String> {
    let config = RestConfig {
        base_url: "https://h.example/v1".to_string(),
        path: path.to_string(),
        ..Default::default()
    };
    CapabilityExecutor::new().build_url(&config, params)
}

#[test]
fn a_path_value_stays_one_segment() {
    for (value, sent) in [
        ("a/b", "a%2Fb"),
        ("a?b", "a%3Fb"),
        ("a#b", "a%23b"),
        ("../x", "..%2Fx"),
        (r"..\x", "..%5Cx"),
        ("%2e%2e", "%252e%252e"),
        ("a b", "a%20b"),
        ("é", "%C3%A9"),
        ("A-z_0.9~", "A-z_0.9~"),
    ] {
        let url = url_of("/items/{id}/parts", &serde_json::json!({ "id": value })).unwrap();
        assert_eq!(url, format!("https://h.example/v1/items/{sent}/parts"));
        // What the HTTP client makes of it is what the path says.
        let parsed = url::Url::parse(&url).unwrap();
        assert_eq!(parsed.path(), format!("/v1/items/{sent}/parts"));
        assert_eq!((parsed.query(), parsed.fragment()), (None, None));
    }
}

/// The message names the argument, not what the caller put in it.
#[test]
fn a_dot_segment_or_an_empty_value_is_refused() {
    for (path, params) in [
        ("/items/{id}", serde_json::json!({ "id": "." })),
        ("/items/{id}", serde_json::json!({ "id": ".." })),
        ("/items/{id}/parts", serde_json::json!({ "id": ".." })),
        ("/items/{id}{b}", serde_json::json!({ "id": ".", "b": "." })),
        ("/items/.{id}", serde_json::json!({ "id": "." })),
        ("/items/%2e{id}", serde_json::json!({ "id": "." })),
        ("/items/{id}%2E", serde_json::json!({ "id": "." })),
        (r"/files\{id}", serde_json::json!({ "id": ".." })),
        ("/items/{id}?full=1", serde_json::json!({ "id": ".." })),
        ("/items/{id}", serde_json::json!({ "id": "" })),
        ("/items/{id}.json", serde_json::json!({ "id": "" })),
        ("/items/{id}/parts", serde_json::json!({ "id": null })),
    ] {
        match url_of(path, &params) {
            Ok(url) => panic!("{path} {params} gave {url}"),
            Err(refusal) => assert!(refusal.to_string().contains("{id}"), "{refusal}"),
        }
    }
    // The path starts at a `\` right after the server's name too.
    let config = RestConfig {
        endpoint: r"https://h.example\%2{id}".to_string(),
        ..Default::default()
    };
    let params = serde_json::json!({ "id": "e" });
    let refusal = CapabilityExecutor::new().build_url(&config, &params);
    assert!(refusal.unwrap_err().to_string().contains("{id}"));
}

/// A URL parser drops tabs and line breaks, and blanks at both ends, before it
/// reads the path. A YAML `|` block ends in a line break.
#[test]
fn what_a_url_parser_drops_hides_no_dot_segment() {
    let url = url_of("/items/{id}\n", &serde_json::json!({ "id": "a b" })).unwrap();
    let parsed = url::Url::parse(&url).unwrap();
    assert_eq!(parsed.as_str(), "https://h.example/v1/items/a%20b");

    let mut fails = Vec::new();
    for (path, value) in [
        ("/items/{id}\n", ".."),
        ("/items/{id} ", ".."),
        ("/items/\t{id}", ".."),
        ("/items/\r\n{id}", ".."),
        ("/items/.\t{id}", "."),
    ] {
        match url_of(path, &serde_json::json!({ "id": value })) {
            Ok(url) => {
                let reached = url::Url::parse(&url).unwrap();
                fails.push(format!("{path:?} reached {reached}"));
            }
            Err(refusal) if !refusal.to_string().contains("{id}") => {
                fails.push(format!("{path:?}: {refusal}"));
            }
            Err(_) => {}
        }
    }
    assert!(fails.is_empty(), "{fails:#?}");
}

#[test]
fn a_value_in_the_query_of_a_path_cannot_add_a_parameter() {
    let url = url_of("/find?q={q}&n=1", &serde_json::json!({ "q": "a&n=9#x" })).unwrap();
    assert_eq!(url, "https://h.example/v1/find?q=a%26n%3D9%23x&n=1");
    // A form decoder reads a bare `+` as a space.
    let url = url_of("/find?q={q}", &serde_json::json!({ "q": "C++" })).unwrap();
    assert_eq!(url, "https://h.example/v1/find?q=C%2B%2B");
    // Only a path needs a value there; `..` and nothing are fine in a query.
    for q in ["", ".."] {
        let url = url_of("/find?q={q}", &serde_json::json!({ "q": q })).unwrap();
        assert_eq!(url, format!("https://h.example/v1/find?q={q}"));
    }
}

/// Guard: a path whose own text has dots or empty segments, and an argument
/// the caller left out, stay as the file's author wrote them.
#[test]
fn the_text_of_the_path_itself_is_unchanged() {
    for path in ["/a//b/", "/a/../b", "/a/{left_out}"] {
        let url = url_of(path, &serde_json::json!({})).unwrap();
        assert_eq!(url, format!("https://h.example/v1{path}"));
    }
}

/// A value inside the server's name is letters, digits, hyphens and dots, so
/// it cannot end the name early. The refusal does not repeat the value.
#[test]
fn a_value_in_the_host_cannot_change_the_host_around_it() {
    let region_url = |region: Value| {
        let config = RestConfig {
            endpoint: "https://{region}.h.example/{id}".to_string(),
            ..Default::default()
        };
        let params = serde_json::json!({ "region": region, "id": 7 });
        CapabilityExecutor::new().build_url(&config, &params)
    };
    for region in ["eu-west-1", "a.b", "7"] {
        let url = region_url(region.into()).unwrap();
        assert_eq!(url, format!("https://{region}.h.example/7"));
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
        ".",
        "",
    ] {
        let refusal = region_url(region.into()).expect_err(region).to_string();
        assert!(refusal.contains("{region}"), "{refusal}");
        assert!(!refusal.contains("evil"), "{refusal}");
    }
    assert!(region_url(Value::Null).is_err());
}

/// Coming first does not make an argument the address: the author's text after
/// it still says where the call goes.
#[test]
fn a_first_argument_cannot_replace_the_host_written_after_it() {
    let sent = |endpoint: &str, first: &str| {
        let config = RestConfig {
            endpoint: endpoint.to_string(),
            ..Default::default()
        };
        CapabilityExecutor::new().build_url(&config, &serde_json::json!({ "first": first }))
    };
    for (endpoint, first, url) in [
        ("{first}://h.example/x", "https", "https://h.example/x"),
        (
            "{first}/x",
            "https://h.example/v1",
            "https://h.example/v1/x",
        ),
    ] {
        assert_eq!(sent(endpoint, first).unwrap(), url);
    }
    for endpoint in ["{first}://h.example/x", "{first}.h.example/x"] {
        let refusal = sent(endpoint, "https://other.test/?")
            .expect_err(endpoint)
            .to_string();
        assert!(refusal.contains("{first}"), "{refusal}");
        assert!(!refusal.contains("other"), "{refusal}");
    }
}

/// Guard: an argument that is the whole address is not a path value.
#[test]
fn an_endpoint_that_is_one_argument_is_sent_as_given() {
    let config = RestConfig {
        endpoint: "{video_url}".to_string(),
        ..Default::default()
    };
    let address = "https://files.example/v/1.mp4?sig=a%2Fb&x=1";
    let url = CapabilityExecutor::new()
        .build_url(&config, &serde_json::json!({ "video_url": address }))
        .unwrap();
    assert_eq!(url, address);
}
