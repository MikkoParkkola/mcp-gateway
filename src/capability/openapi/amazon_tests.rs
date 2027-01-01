// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! What an import makes of a document whose calls Amazon wants signed.

use std::path::Path;

use serde_json::{Value, json};

use super::OpenApiConverter;
use super::report::Converted;
use crate::capability::{
    AuthTemplate, CapabilityDefinition, IssueLog, parse_capability, refuse_unloadable,
    validate_capability_definition,
};

const OTHER_HOST: &str = "it needs Amazon's request signing, which only Amazon's own servers get";
const NO_SERVICE: &str =
    "it needs Amazon's request signing, and the document names no service that can be signed for";
const NO_REGION: &str = "it needs Amazon's request signing, and its address names no region";
const NOT_FOR_S3: &str = "it needs Amazon's request signing, which is not supported for S3";

/// One call as Amazon's documents describe it: a plain address before its
/// https twin, the region as a variable, and the signing headers as inputs.
fn amazon(info: &Value, host: &str) -> Value {
    let server = |scheme: &str| {
        json!({ "url": format!("{scheme}://{host}"), "variables": { "region": {
            "default": "us-east-1", "enum": ["us-east-1", "eu-west-1"],
        } } })
    };
    let header =
        |name: &str| json!({ "name": name, "in": "header", "schema": { "type": "string" } });
    let mut document = json!({
        "openapi": "3.0.0",
        "info": { "title": "T", "version": "1" },
        "servers": [server("http"), server("https")],
        "components": { "securitySchemes": { "hmac": {
            "type": "apiKey", "in": "header", "name": "Authorization",
            "x-amazon-apigateway-authtype": "awsSigv4",
        } } },
        "security": [{ "hmac": [] }],
        "paths": { "/keys": {
            "parameters": [
                header("X-Amz-Content-Sha256"), header("X-Amz-Date"), header("X-Amz-Algorithm"),
                header("X-Amz-Credential"), header("X-Amz-Security-Token"),
                header("X-Amz-Signature"), header("X-Amz-SignedHeaders"),
            ],
            "get": { "operationId": "a", "parameters": [header("x-amz-client-token")] },
        } },
    });
    for (name, value) in info.as_object().expect("fields") {
        document["info"][name] = value.clone();
    }
    document
}

fn converted(document: &Value) -> Converted {
    let converted = OpenApiConverter::new().report_string(&document.to_string());
    converted.expect("the document converts")
}

/// Whether the gateway would load the tool.
fn loads(tool: &CapabilityDefinition) -> bool {
    refuse_unloadable(tool, Path::new("a.yaml"), IssueLog::EachIssue).is_ok()
}

/// The one tool, which must load as it was written, or why there is none.
fn made(document: &Value) -> Result<CapabilityDefinition, String> {
    let converted = converted(document);
    let Some(tool) = converted.tools.first() else {
        return Err(converted.not_imported.to_string());
    };
    let tool = parse_capability(&tool.yaml).expect("it parses");
    assert!(loads(&tool), "{tool:?}");
    // An input without a place in the request.
    let mut issues = validate_capability_definition(&tool, None).into_iter();
    let lost = issues.find(|issue| matches!(issue.code, "CAP-006" | "CAP-013"));
    assert!(lost.is_none(), "{lost:?}");
    Ok(tool)
}

/// Lists the rows whose region and service, or whose reason, are not as wanted.
fn assert_scopes(rows: &[(&str, Value, Result<&str, &str>)]) {
    let mut wrong = Vec::new();
    for (row, document, wanted) in rows {
        let got = made(document).map(|tool| (tool.auth.auth_type, tool.auth.scopes));
        let good = match (&got, wanted) {
            (Ok((kind, scopes)), Ok(scope)) => kind == "aws_sigv4" && scopes == &[*scope],
            (Err(reasons), Err(reason)) => reasons.contains(reason),
            _ => false,
        };
        if !good {
            wrong.push(format!("{row}: {got:?}"));
        }
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
}

/// For 29 of 213 real calls the host starts with another word than the name
/// the signature needs.
#[test]
fn an_amazon_tool_signs_for_the_service_the_document_names() {
    let at = |info: Value| amazon(&info, "email.{region}.amazonaws.com");
    let long = "a".repeat(65);
    assert_scopes(&[
        (
            "the signing name first",
            at(json!({ "x-aws-signingName": "ses", "x-serviceName": "sesv2" })),
            Ok("us-east-1/ses"),
        ),
        (
            "else the service name",
            at(json!({ "x-serviceName": "kms" })),
            Ok("us-east-1/kms"),
        ),
        ("neither", at(json!({})), Err(NO_SERVICE)),
        (
            "a slash",
            at(json!({ "x-serviceName": "a/b" })),
            Err(NO_SERVICE),
        ),
        (
            "a line break",
            at(json!({ "x-serviceName": "a\nb" })),
            Err(NO_SERVICE),
        ),
        (
            "a reference",
            at(json!({ "x-serviceName": "{env.X}" })),
            Err(NO_SERVICE),
        ),
        (
            "too long",
            at(json!({ "x-serviceName": long })),
            Err(NO_SERVICE),
        ),
        (
            "no text",
            at(json!({ "x-serviceName": ["kms"] })),
            Err(NO_SERVICE),
        ),
        (
            "file storage",
            at(json!({ "x-serviceName": "s3" })),
            Err(NOT_FOR_S3),
        ),
    ]);
}

#[test]
fn the_region_is_the_one_in_the_address() {
    let at = |host: &str| amazon(&json!({ "x-serviceName": "kms" }), host);
    let mut other = at("kms.{region}.amazonaws.com");
    for server in other["servers"].as_array_mut().expect("servers") {
        server["variables"]["region"]["default"] = json!("eu-west-1");
    }
    assert_scopes(&[
        (
            "the default",
            at("kms.{region}.amazonaws.com"),
            Ok("us-east-1/kms"),
        ),
        ("another default", other, Ok("eu-west-1/kms")),
        ("no region", at("kms.vpce.amazonaws.com"), Err(NO_REGION)),
        ("for all", at("iam.amazonaws.com"), Ok("us-east-1/kms")),
    ]);
}

/// A session token is sent as it is, so no other host may get one.
#[test]
fn only_amazons_own_hosts_get_a_signature() {
    let at = |host: &str| amazon(&json!({ "x-serviceName": "kms" }), host);
    assert_scopes(&[
        (
            "China",
            at("kms.{region}.amazonaws.com.cn"),
            Ok("us-east-1/kms"),
        ),
        (
            "its name in front",
            at("kms.{region}.amazonaws.com.evil.example"),
            Err(OTHER_HOST),
        ),
        (
            "its name without the dot",
            at("{region}.evil-amazonaws.com"),
            Err(OTHER_HOST),
        ),
        (
            "a port",
            at("kms.{region}.amazonaws.com:8443"),
            Err(OTHER_HOST),
        ),
    ]);
}

#[test]
fn signing_headers_are_no_inputs() {
    let document = amazon(
        &json!({ "x-serviceName": "kms" }),
        "kms.{region}.amazonaws.com",
    );
    let input = made(&document).expect("a tool").schema.input;
    let inputs = input["properties"].as_object().expect("inputs");
    assert_eq!(inputs.keys().collect::<Vec<_>>(), ["x-amz-client-token"]);
}

/// The default region may not be the user's. Every way to import shows these
/// lines.
#[test]
fn the_import_names_the_region_it_signs_for() {
    let mut document = amazon(
        &json!({ "x-serviceName": "kms" }),
        "kms.{region}.amazonaws.com",
    );
    let one = converted(&document).sign_in.lines("x");
    let line = "1 tool signs for the region us-east-1; to use another, change `base_url` and \
                `scopes` in its file";
    assert_eq!(one[1..], [line]);
    let sets = |said: &str| one[0].starts_with("Sign-in: ") && one[0].contains(said);
    assert!(sets("_ACCESS_KEY_ID and ") && sets("_SECRET_ACCESS_KEY"));
    document["paths"]["/more"] = json!({ "get": { "operationId": "b" } });
    let two = converted(&document).sign_in.lines("x");
    let line = "2 tools sign for the region us-east-1; to use another, change `base_url` and \
                `scopes` in their files";
    assert_eq!(two[1..], [line]);
}

/// A user who changes one of the two learns it here, not from Amazon's answer.
#[test]
fn a_file_whose_region_does_not_fit_its_address_is_refused() {
    let document = amazon(
        &json!({ "x-serviceName": "kms" }),
        "kms.{region}.amazonaws.com",
    );
    let written = made(&document).expect("a tool");
    let mut wrong = Vec::new();
    for (row, address, scopes, wanted) in [
        (
            "as written",
            "https://kms.us-east-1.amazonaws.com",
            &["us-east-1/kms"][..],
            true,
        ),
        (
            "both changed",
            "https://kms.eu-west-1.amazonaws.com",
            &["eu-west-1/kms"],
            true,
        ),
        // Only for the gateway's own tests and the trust lab: a running gateway
        // refuses to call this machine.
        (
            "this machine",
            "http://127.0.0.1:4566",
            &["us-east-1/kms"],
            true,
        ),
        (
            "only the address",
            "https://kms.eu-west-1.amazonaws.com",
            &["us-east-1/kms"],
            false,
        ),
        (
            "only the region",
            "https://kms.us-east-1.amazonaws.com",
            &["eu-west-1/kms"],
            false,
        ),
        (
            "for all regions",
            "https://iam.amazonaws.com",
            &["us-east-1/iam"],
            true,
        ),
        (
            "S3",
            "https://s3.us-east-1.amazonaws.com",
            &["us-east-1/S3"],
            false,
        ),
        (
            "a piece of it",
            "https://kms.us-east-1.amazonaws.com",
            &["us-east/kms"],
            false,
        ),
        (
            "another host",
            "https://kms.us-east-1.example.com",
            &["us-east-1/kms"],
            false,
        ),
        (
            "no scope",
            "https://kms.us-east-1.amazonaws.com",
            &[],
            false,
        ),
        (
            "no service",
            "https://kms.us-east-1.amazonaws.com",
            &["us-east-1"],
            false,
        ),
        (
            "an empty service",
            "https://kms.us-east-1.amazonaws.com",
            &["us-east-1/"],
            false,
        ),
        (
            "two",
            "https://kms.us-east-1.amazonaws.com",
            &["us-east-1/kms", "us-east-1/s3"],
            false,
        ),
    ] {
        let mut tool = written.clone();
        tool.auth.key = "env:K".to_string();
        tool.auth.scopes = scopes.iter().map(ToString::to_string).collect();
        let provider = tool.providers.named.get_mut("primary").expect("a provider");
        provider.config.base_url = address.to_string();
        if loads(&tool) != wanted {
            wrong.push(row);
        }
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
}

/// What the import wrote loads, as `made` checks; each of these changes does not.
#[test]
fn a_file_that_would_not_sign_with_its_key_is_refused() {
    let document = amazon(
        &json!({ "x-serviceName": "kms" }),
        "kms.{region}.amazonaws.com",
    );
    let written = made(&document).expect("a tool");
    let mut wrong = Vec::new();
    // Three names start with it, so it must be one of a variable.
    let mut tool = written.clone();
    tool.auth.key = "keychain:k".to_string();
    if loads(&tool) {
        wrong.push("no variable");
    }
    // Only a REST call is signed. Another kind would send the key as it is.
    let mut tool = written.clone();
    let provider = tool.providers.named.get_mut("primary").expect("a provider");
    provider.service = "graphql".to_string();
    if loads(&tool) {
        wrong.push("another kind");
    }
    let mut tool = written.clone();
    let provider = tool.providers.named.get_mut("primary").expect("a provider");
    let host = ("Host".to_string(), "other.example".to_string());
    provider.config.headers.extend([host]);
    if loads(&tool) {
        wrong.push("a fixed host");
    }
    let mut tool = written;
    tool.auth.param = Some("key".to_string());
    if loads(&tool) {
        wrong.push("a key in the query");
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
}

/// The two variables start with the name, so a key from elsewhere is not one.
#[test]
fn a_given_key_that_is_no_variable_does_not_sign() {
    let document = amazon(
        &json!({ "x-serviceName": "kms" }),
        "kms.{region}.amazonaws.com",
    );
    let given = AuthTemplate {
        auth_type: "bearer".to_string(),
        key: "keychain:k".to_string(),
        description: "mine".to_string(),
    };
    let importer = OpenApiConverter::new().with_default_auth(given);
    let converted = importer.report_string(&document.to_string()).unwrap();
    let tool = parse_capability(&converted.tools[0].yaml).unwrap();
    assert!(loads(&tool), "{tool:?}");
    let name = tool.auth.key.strip_prefix("env:").expect("its own name");
    let line = format!(
        "a signs for Amazon, which takes only `env:NAME`, so your key is not used: \
         set {name}_ACCESS_KEY_ID and {name}_SECRET_ACCESS_KEY"
    );
    let lines = converted.sign_in.lines("x");
    assert!(lines.contains(&line), "{lines:#?}");
}

/// A call that works without a sign-in is no reason to refuse it, and a key the
/// user gives does not turn the signature on.
#[test]
fn an_optional_signature_is_left_out() {
    let mut wrong = Vec::new();
    for host in ["kms.{region}.amazonaws.com", "kms.kivi.test"] {
        let mut document = amazon(&json!({ "x-serviceName": "kms" }), host);
        document["security"] = json!([{ "hmac": [] }, {}]);
        let given = AuthTemplate {
            auth_type: "bearer".to_string(),
            key: "env:AWS".to_string(),
            description: "mine".to_string(),
        };
        let converter = OpenApiConverter::new().with_default_auth(given);
        let converted = converter.report_string(&document.to_string()).unwrap();
        let tool = converted.tools.first();
        let auth = tool.map(|tool| parse_capability(&tool.yaml).unwrap().auth);
        if !auth.as_ref().is_some_and(|auth| !auth.required) {
            wrong.push(format!("{host}: {auth:?} {}", converted.not_imported));
        }
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
}

/// The key of an API beside the signature: Amazon's own gateway asks for both.
#[test]
fn a_second_key_goes_out_beside_the_signature() {
    let mut document = amazon(
        &json!({ "x-serviceName": "execute-api" }),
        "x.execute-api.{region}.amazonaws.com",
    );
    // Its name comes before the other one, so the order of names does not help.
    document["components"]["securitySchemes"]["first"] =
        json!({ "type": "apiKey", "in": "header", "name": "x-api-key" });
    document["security"] = json!([{ "hmac": [], "first": [] }]);
    let tool = made(&document).expect("a tool");
    assert_eq!(tool.auth.auth_type, "aws_sigv4");
    let headers = &tool.providers.named["primary"].config.headers;
    assert!(headers["x-api-key"].starts_with("{env."), "{headers:?}");
    // One in a header that the signature fills would never arrive.
    document["components"]["securitySchemes"]["first"]["name"] = json!("X-Amz-Date");
    made(&document).expect_err("a tool that loses a key");
}
