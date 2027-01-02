// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! Which address the tools of a document call.

use serde_json::{Value, json};

use super::OpenApiConverter;
use super::servers::Source;

/// One operation, `GET /x`, in a document with these fields beside it.
fn document(fields: &Value) -> Value {
    let mut document = json!({
        "info": { "title": "t", "version": "1" },
        "paths": { "/x": { "get": { "operationId": "x" } } },
    });
    for (name, value) in fields.as_object().expect("fields") {
        document[name] = value.clone();
    }
    document
}

/// The same with this list of servers.
fn served_by(servers: &Value) -> Value {
    document(&json!({ "openapi": "3.0.0", "servers": servers }))
}

fn base_url(yaml: &str) -> String {
    let tool: Value = crate::yaml::from_str(yaml).expect("generated YAML");
    let url = &tool["providers"]["primary"]["config"]["base_url"];
    url.as_str().expect("an address").to_string()
}

/// The one tool file made from `document`.
fn file(document: &Value) -> crate::Result<String> {
    let made = OpenApiConverter::new().convert_string(&document.to_string())?;
    assert_eq!(made.len(), 1, "one operation, one tool");
    Ok(made[0].yaml.clone())
}

fn address(document: &Value) -> crate::Result<String> {
    file(document).map(|yaml| base_url(&yaml))
}

/// The address when `document` came from the server `origin`.
fn address_from(origin: &str, document: &Value) -> String {
    let made = OpenApiConverter::new()
        .with_host_override(origin)
        .convert_string(&document.to_string())
        .expect("converts");
    base_url(&made[0].yaml)
}

#[test]
fn a_swagger_2_document_names_its_server_in_three_fields() {
    for (fields, wanted) in [
        (
            json!({ "basePath": "/v1", "schemes": ["http", "https"] }),
            "https://own.test/v1",
        ),
        (json!({ "basePath": "/v1/" }), "https://own.test/v1"),
        (json!({ "basePath": "/" }), "https://own.test"),
        (json!({ "basePath": "v1" }), "https://own.test/v1"),
        // Behind a slash it is a path, whatever it looks like.
        (
            json!({ "basePath": ":443@evil.test" }),
            "https://own.test/:443@evil.test",
        ),
        (json!({ "schemes": ["http"] }), "http://own.test"),
        (json!({ "host": "own.test:8443" }), "https://own.test:8443"),
    ] {
        let mut described = document(&json!({ "swagger": "2.0", "host": "own.test" }));
        for (name, value) in fields.as_object().expect("fields") {
            described[name] = value.clone();
        }
        assert_eq!(address(&described).expect("imported"), wanted, "{fields}");
    }
}

/// Without `host`, the host that served the document counts.
#[test]
fn a_swagger_2_document_without_a_host_uses_the_one_it_came_from() {
    let described = document(&json!({ "swagger": "2.0", "basePath": "/v1" }));
    let joined = address_from("https://docs.test", &described);
    assert_eq!(joined, "https://docs.test/v1");
    assert!(address(&described).is_err(), "nobody knows the host");
}

/// Without `schemes`, the one the document was fetched with counts.
#[test]
fn a_swagger_2_document_without_schemes_uses_the_one_it_came_with() {
    let described = document(&json!({ "swagger": "2.0", "host": "own.test" }));
    let joined = address_from("http://docs.test", &described);
    assert_eq!(joined, "http://own.test");
}

#[test]
fn a_swagger_2_host_that_is_more_than_a_name_and_a_port_is_refused() {
    for host in [
        "own.test@evil.test",
        "own.test/x",
        "own.test?x",
        "own.test#x",
        r"own.test\x",
        "{name}.test",
        "",
    ] {
        let described = document(&json!({ "swagger": "2.0", "host": host }));
        assert!(address(&described).is_err(), "{host:?} was imported");
    }
    for base in ["/v1?x", "/v1#x", r"\evil.test"] {
        let fields = json!({ "swagger": "2.0", "host": "own.test", "basePath": base });
        assert!(
            address(&document(&fields)).is_err(),
            "{base:?} was imported"
        );
    }
    // A tool speaks http; a document with web sockets alone names no address.
    for schemes in [json!(["ws"]), json!(["wss", "ws"])] {
        let described =
            document(&json!({ "swagger": "2.0", "host": "own.test", "schemes": schemes }));
        assert!(address(&described).is_err(), "{schemes} was imported");
    }
}

/// The file is the one of a document that writes the address out.
#[test]
fn a_server_variable_takes_its_default() {
    for (url, variables, written) in [
        (
            "https://{region}.own.test/{version}",
            json!({ "region": { "default": "eu" }, "version": { "default": 2 } }),
            "https://eu.own.test/2",
        ),
        (
            "https://api.own.test:{port}{path}",
            json!({ "port": { "default": "8443" }, "path": { "default": "/a/b" } }),
            "https://api.own.test:8443/a/b",
        ),
        (
            "{scheme}://{host}",
            json!({ "scheme": { "default": "https" }, "host": { "default": "api.own.test" } }),
            "https://api.own.test",
        ),
        // Empty is a value too.
        (
            "https://api.own.test/v1{suffix}",
            json!({ "suffix": { "default": "" } }),
            "https://api.own.test/v1",
        ),
        // The whole address is the variable: nothing fixed stands beside it.
        (
            "{server}/v1",
            json!({ "server": { "default": "https://api.own.test" } }),
            "https://api.own.test/v1",
        ),
    ] {
        let open = served_by(&json!([{ "url": url, "variables": variables }]));
        let plain = served_by(&json!([{ "url": written }]));
        let made = file(&open).unwrap_or_else(|refusal| panic!("{url}: {refusal}"));
        assert_eq!(base_url(&made), written);
        assert_eq!(made, file(&plain).expect("imported"), "{url}");
    }
}

/// `{x}.own.test` promises a host below `own.test`. A default that ends the
/// host earlier would send the calls somewhere else.
#[test]
fn a_default_cannot_leave_the_fixed_part_of_the_host() {
    for (url, default) in [
        ("https://{x}.own.test", "evil.test/"),
        ("https://{x}.own.test", "evil.test?"),
        ("https://{x}.own.test", "evil.test#"),
        ("https://{x}.own.test", r"evil.test\"),
        ("https://{x}.own.test", "evil.test:80"),
        ("https://{x}.own.test", "me@evil.test/"),
        ("https://{x}.own.test", "{y}"),
        ("https://own.test{x}", ".evil.test"),
        ("https://own.test{x}", "@evil.test"),
        ("https://own.test:{x}", "80@evil.test"),
        ("https://{x}.own.test", ""),
        ("{x}://own.test", "https://evil.test/x#"),
        ("{x}/v1", "ftp://own.test"),
        ("https://own.test/v1{x}", "?tenant=blue"),
        // A URL parser drops a tab and a line break without a word.
        ("https://{x}.own.test", "e\tu"),
        ("https://{x}.own.test", "evil.test\n/"),
        ("https://own.test{x}", "\t.evil.test"),
    ] {
        let variables = json!({ "x": { "default": default } });
        let described = served_by(&json!([{ "url": url, "variables": variables }]));
        assert!(address(&described).is_err(), "{url} with {default:?}");
    }
}

#[test]
fn a_variable_without_a_default_is_refused_with_the_way_out() {
    for variables in [
        json!(null),
        json!({}),
        json!({ "region": {} }),
        json!({ "region": { "default": null } }),
    ] {
        let server = json!({ "url": "https://{region}.own.test", "variables": variables });
        let Err(refusal) = address(&served_by(&json!([server]))) else {
            panic!("{variables} was imported");
        };
        let refusal = refusal.to_string();
        assert!(
            refusal.contains("the whole address in `servers`"),
            "{refusal}"
        );
        // The document says the same wherever it is read from.
        assert!(!refusal.contains("by its web address"), "{refusal}");
    }
}

/// Many documents list http first and the same address with https after it.
#[test]
fn https_is_taken_when_the_list_has_the_same_address_with_both() {
    let url = |url: &str| json!({ "url": url });
    let region = json!({ "region": { "default": "eu" } });
    for (servers, wanted) in [
        (
            json!([url("http://own.test/v1"), url("https://own.test/v1")]),
            "https://own.test/v1",
        ),
        (
            json!([url("http://own.test:80"), url("https://own.test")]),
            "https://own.test",
        ),
        (
            json!([
                { "url": "http://{region}.own.test", "variables": region },
                { "url": "https://{region}.own.test", "variables": region },
            ]),
            "https://eu.own.test",
        ),
        (
            json!([url("http://own.test/v1"), url("https://OWN.TEST:443/v1/")]),
            "https://OWN.TEST:443/v1",
        ),
        // Another address is another server: never picked silently.
        (
            json!([url("http://own.test/v1"), url("https://own.test/v2")]),
            "http://own.test/v1",
        ),
        (
            json!([url("http://own.test"), url("https://sandbox.own.test")]),
            "http://own.test",
        ),
        (
            json!([url("http://own.test:8080"), url("https://own.test")]),
            "http://own.test:8080",
        ),
        // A relative one names no host, and none is made up for it.
        (
            json!([url("http://own.test/v1"), url("/v2")]),
            "http://own.test/v1",
        ),
    ] {
        let described = served_by(&servers);
        assert_eq!(address(&described).expect("imported"), wanted, "{servers}");
    }
}

#[test]
fn an_address_without_a_scheme_takes_the_one_of_the_document() {
    let described = served_by(&json!([{ "url": "//own.test/v2" }]));
    assert_eq!(
        address(&described).expect("imported"),
        "https://own.test/v2"
    );
    for scheme in ["https", "http"] {
        let joined = address_from(&format!("{scheme}://docs.test"), &described);
        assert_eq!(joined, format!("{scheme}://own.test/v2"));
    }
}

/// The path is put behind the address as text: after a `?` or a `#` it would
/// be no path any more.
#[test]
fn an_address_that_no_path_can_follow_is_refused() {
    for url in [
        "https://own.test/v1?tenant=blue",
        "https://own.test/v1#x",
        "https://.own.test",
        "https://own.test:99999",
    ] {
        let described = served_by(&json!([{ "url": url }]));
        assert!(address(&described).is_err(), "{url} was imported");
    }
}

/// The standard reads both as a server at `/`.
#[test]
fn no_list_of_servers_and_an_empty_one_mean_the_documents_host() {
    for described in [
        document(&json!({ "openapi": "3.0.0" })),
        served_by(&json!([])),
    ] {
        let joined = address_from("https://docs.test", &described);
        assert_eq!(joined, "https://docs.test");
        assert!(address(&described).is_err(), "nobody knows the host");
    }
}

/// The path is appended as text, and it mostly starts with a slash of its own.
#[test]
fn a_slash_at_the_end_of_the_address_is_dropped() {
    for (url, wanted) in [
        ("https://own.test/", "https://own.test"),
        ("https://own.test/v1/", "https://own.test/v1"),
    ] {
        let described = served_by(&json!([{ "url": url }]));
        assert_eq!(address(&described).expect("imported"), wanted);
    }
    // Not every document writes that slash; the address then keeps its own.
    let mut described = served_by(&json!([{ "url": "https://own.test/" }]));
    described["paths"] = json!({ "x": { "get": { "operationId": "x" } } });
    let made = file(&described).expect("imported");
    let tool: Value = crate::yaml::from_str(&made).expect("generated YAML");
    let path = tool["providers"]["primary"]["config"]["path"].as_str();
    let called = base_url(&made) + path.expect("a path");
    assert_eq!(called, "https://own.test/x");
}

#[test]
fn a_document_needs_no_server_when_every_operation_has_one() {
    let mut described = document(&json!({ "openapi": "3.0.0" }));
    described["paths"]["/x"]["get"]["servers"] = json!([{ "url": "https://own.test" }]);
    assert_eq!(address(&described).expect("imported"), "https://own.test");
}

#[test]
fn an_origin_note_beside_the_servers_changes_nothing() {
    let mut described = served_by(&json!([{ "url": "https://own.test" }]));
    let plain = file(&described).expect("imported");
    let origin = json!([{ "format": "openapi", "url": "https://other.test/api.json" }]);
    described["x-origin"] = origin.clone();
    described["info"]["x-origin"] = origin;
    assert_eq!(file(&described).expect("imported"), plain);
    described["servers"] = json!([]);
    assert!(address(&described).is_err(), "it stands in for a server");
}

#[test]
fn a_server_of_an_operations_own_follows_the_same_rules() {
    let region = json!({ "region": { "default": "eu" } });
    for (own, wanted) in [
        (
            json!([{ "url": "https://{region}.own.test", "variables": region }]),
            "https://eu.own.test",
        ),
        (
            json!([{ "url": "http://own.test" }, { "url": "https://own.test" }]),
            "https://own.test",
        ),
        (json!([{ "url": "//own.test/v2" }]), "https://own.test/v2"),
        (json!([{ "url": "https://own.test/" }]), "https://own.test"),
    ] {
        let mut described = served_by(&json!([{ "url": "https://main.test" }]));
        described["paths"]["/x"]["get"]["servers"] = own.clone();
        assert_eq!(address(&described).expect("imported"), wanted, "{own}");
        // The same on the path, unless the operation has its own.
        let get = described["paths"]["/x"]["get"].as_object_mut().unwrap();
        get.remove("servers");
        described["paths"]["/x"]["servers"] = own.clone();
        assert_eq!(address(&described).expect("imported"), wanted, "{own}");
        described["paths"]["/x"]["get"]["servers"] = json!([{ "url": "https://first.test" }]);
        let first = address(&described).expect("imported");
        assert_eq!(first, "https://first.test");
    }
}

/// An input of the tool fills such a name; the importer chose nothing. Without
/// that input the gateway would refuse the tool, so none is made.
#[test]
fn a_name_left_open_in_the_path_is_not_shown_as_filled_in() {
    let mut described = served_by(&json!([{ "url": "https://own.test/{id}" }]));
    let convert = |document: &Value| {
        let converted = OpenApiConverter::new().report_string(&document.to_string());
        converted.expect("converts")
    };
    assert!(convert(&described).tools.is_empty());
    let id = json!({ "name": "id", "in": "query", "schema": { "type": "string" } });
    described["paths"]["/x"]["get"]["parameters"] = json!([id]);
    let converted = convert(&described);
    assert_eq!(base_url(&converted.tools[0].yaml), "https://own.test/{id}");
    let shown = converted.servers.to_string();
    assert_eq!(shown, "Server: https://own.test/{id}\n");
}

/// The document can choose text that a terminal would obey, or a password.
#[test]
fn a_server_line_shows_no_password_and_no_control_character() {
    let line = |url: &str, default: &str| {
        let variables = json!({ "x": { "default": default } });
        let described = served_by(&json!([{ "url": url, "variables": variables }]));
        let converted = OpenApiConverter::new().report_string(&described.to_string());
        converted.expect("converts").servers.to_string()
    };
    let shown = line("https://me:{x}@own.test/v1", "word");
    assert_eq!(
        shown,
        "Server: https://own.test/v1 (user name and password not shown)\n"
    );
    // Nothing the document says can pass for a sentence of ours.
    let shown = line("https://own.test/{x}", "v\"). Checked (");
    assert!(shown.ends_with("(x = \"v\\\"). Checked (\")\n"), "{shown}");
    let shown = line("https://own.test/{x}", "a\u{202e}b");
    assert!(!shown.contains('\u{202e}'), "{shown}");
}

/// A document may name a server for every operation.
#[test]
fn at_most_five_servers_of_single_operations_are_named() {
    let mut described = served_by(&json!([{ "url": "https://main.test" }]));
    for n in 0..7 {
        let own = json!([{ "url": format!("//own{n}.test") }]);
        described["paths"][format!("/{n}")] = json!({ "get": { "servers": own } });
    }
    let converted = OpenApiConverter::new().report_string(&described.to_string());
    let lines = converted.expect("converts").servers.to_string();
    assert!(lines.starts_with("Server: https://main.test\n"), "{lines}");
    assert_eq!(lines.lines().count(), 7, "{lines}");
    assert!(lines.ends_with("and 2 more\n"), "{lines}");
}

/// Between two variables a name is as fixed as at the end, and the key of a
/// tool goes to the host that comes out.
#[test]
fn a_default_cannot_drop_a_name_between_two_variables() {
    let called = |tenant: &str, url: &str| {
        let variables = json!({
            "tenant": { "default": tenant }, "port": { "default": "443" },
        });
        address(&served_by(&json!([{ "url": url, "variables": variables }])))
    };
    let url = "https://{tenant}.own.test:{port}/v1";
    for tenant in ["evil.test/", "evil.test:80/", "evil.test#"] {
        let got = called(tenant, url);
        assert!(got.is_err(), "{tenant} gives {got:?}");
    }
    for url in [url, "https://{tenant}.{tenant}.own.test:{port}/v1"] {
        let got = called("blue", url).expect("the name is kept");
        assert!(got.contains(".own.test"), "{got}");
    }
}

/// Another port can be another service, and the user only named the first.
#[test]
fn a_redirect_to_another_port_counts_as_another_address() {
    for (typed, last, joined) in [
        ("https://docs.test/a", "https://docs.test:8443/a", false),
        ("https://docs.test:8443/a", "https://docs.test/a", false),
        ("http://docs.test:8080/a", "https://docs.test:8443/a", false),
        ("https://docs.test:8443/a", "https://docs.test:8443/b", true),
        ("http://docs.test/a", "https://docs.test/a", true),
        ("http://docs.test:80/a", "https://docs.test:443/a", true),
    ] {
        let described = served_by(&json!([{ "url": "/v1" }])).to_string();
        let source = Source::fetched(typed, last);
        let read = OpenApiConverter::new().report_from(&described, &source);
        assert_eq!(read.is_ok(), joined, "{typed} to {last}");
    }
}

/// The document asks for https, also where it leaves the host open.
#[test]
fn a_swagger_2_document_without_a_host_keeps_its_https() {
    let described = document(&json!({
        "swagger": "2.0", "basePath": "/v1", "schemes": ["https"],
    }));
    let joined = address_from("http://docs.test", &described);
    assert_eq!(joined, "https://docs.test/v1");
    // Never the other way round: that would be a step down.
    let plain = document(&json!({
        "swagger": "2.0", "basePath": "/v1", "schemes": ["http"],
    }));
    let joined = address_from("https://docs.test", &plain);
    assert_eq!(joined, "https://docs.test/v1");
}

/// Tools joined to the plain address would send every call in clear text.
#[test]
fn a_redirect_from_https_to_http_counts_as_another_address() {
    let read = |url: &str, typed: &str, last: &str| {
        let described = served_by(&json!([{ "url": url }])).to_string();
        let source = Source::fetched(typed, last);
        OpenApiConverter::new().report_from(&described, &source)
    };
    let (plain, secure) = ("http://docs.test/api.json", "https://docs.test/api.json");
    let up = read("/v1", plain, secure).expect("https is what the user meant");
    assert_eq!(base_url(&up.tools[0].yaml), "https://docs.test/v1");

    let target = "http://me:word@docs.test/api.json";
    let refusal = read("/v1", secure, target).expect_err("a step down");
    let refusal = refusal.to_string();
    assert!(refusal.contains(plain), "{refusal}");
    assert!(!refusal.contains("me:word"), "{refusal}");
    let whole = read("https://own.test", secure, target);
    assert!(whole.is_ok(), "it needs no host");
}
