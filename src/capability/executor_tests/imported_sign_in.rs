// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! Which sign-in an imported tool sends, seen from the server it calls.

use std::collections::BTreeSet;
use std::sync::Mutex;

use super::*;
use crate::capability::{AuthTemplate, GeneratedCapability, OpenApiConverter, parse_capability};
use crate::config::{EnvOverlay, LiveEnv, ResolvedEnvFiles};
use serde_json::{Value, json};

#[path = "imported_calls.rs"]
mod imported_calls;
#[path = "imported_oauth.rs"]
mod imported_oauth;

#[derive(Clone, Copy, Debug, PartialEq)]
enum Kind {
    OpenApi3,
    Swagger2,
}
use Kind::{OpenApi3, Swagger2};

/// A document with the operations `a` and `b`; `None` leaves `security` out.
#[derive(Clone)]
struct Api {
    kind: Kind,
    schemes: Value,
    root: Option<Value>,
    a: Option<Value>,
    b: Option<Value>,
}

/// Two keys, a bearer token and basic; Swagger 2 has no bearer.
fn api(kind: Kind) -> Api {
    let mut schemes = json!({
        "first": { "type": "apiKey", "in": "header", "name": "X-First" },
        "second": { "type": "apiKey", "in": "header", "name": "X-Second" },
        "asked": { "type": "apiKey", "in": "query", "name": "key" },
        "main": { "type": "basic" },
    });
    if kind == OpenApi3 {
        schemes["main"] = json!({ "type": "http", "scheme": "basic" });
        schemes["token"] = json!({ "type": "http", "scheme": "bearer" });
        schemes["login"] = json!({ "type": "oauth2", "flows": {} });
        schemes["sid"] = json!({ "type": "apiKey", "in": "cookie", "name": "sid" });
        schemes["lang"] = json!({ "type": "apiKey", "in": "cookie", "name": "lang" });
    }
    Api {
        kind,
        schemes,
        root: None,
        a: None,
        b: None,
    }
}

impl Api {
    fn at(&self, host: &str) -> String {
        let operation = |id: &str, security: &Option<Value>| {
            let mut operation = json!({ "operationId": id, "responses": {} });
            if let Some(security) = security {
                operation["security"] = security.clone();
            }
            json!({ "get": operation })
        };
        let scheme = if host.starts_with("127.") {
            "http"
        } else {
            "https"
        };
        let mut document = json!({
            "info": { "title": "T", "version": "1" },
            "paths": { "/a": operation("a", &self.a), "/b": operation("b", &self.b) },
        });
        if self.kind == Swagger2 {
            document["swagger"] = json!("2.0");
            document["host"] = json!(host);
            document["schemes"] = json!([scheme]);
            document["securityDefinitions"] = self.schemes.clone();
        } else {
            document["openapi"] = json!("3.0.0");
            document["servers"] = json!([{ "url": format!("{scheme}://{host}") }]);
            document["components"] = json!({ "securitySchemes": self.schemes });
        }
        if let Some(root) = &self.root {
            document["security"] = root.clone();
        }
        document.to_string()
    }
}

fn converter(given: Option<&str>) -> OpenApiConverter {
    let converter = OpenApiConverter::new();
    match given {
        None => converter,
        Some(name) => converter.with_default_auth(AuthTemplate {
            auth_type: "bearer".to_string(),
            key: format!("env:{name}"),
            description: "mine".to_string(),
        }),
    }
}

/// Every environment variable a tool file reads, in `key:` or in a template.
fn variables(yaml: &str) -> BTreeSet<String> {
    ["env:", "env."]
        .iter()
        .flat_map(|mark| yaml.split(mark).skip(1))
        .map(|rest| {
            rest.chars()
                .take_while(|c| c.is_ascii_alphanumeric() || *c == '_')
                .collect::<String>()
        })
        .filter(|name| !name.is_empty())
        .collect()
}

/// `FIRST` for `HOST__FIRST_TOKEN`, with or without a mark behind it. It is the
/// value the variable gets, so a request shows whose key it carries.
fn owner(variable: &str) -> &str {
    let scheme = variable.split("__").nth(1).unwrap_or(variable);
    scheme.strip_suffix("_TOKEN").unwrap_or(scheme)
}

/// Imports `api` and calls its operation `a` with every key set but `unset`:
/// what the server saw of the keys, or why nothing was sent.
async fn call(
    api: &Api,
    given: Option<&str>,
    unset: &str,
) -> std::result::Result<Vec<String>, String> {
    let seen: Arc<Mutex<Vec<(String, String)>>> = Arc::default();
    let requests = Arc::new(AtomicUsize::new(0));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let host = listener.local_addr().unwrap().to_string();
    let (record, count) = (Arc::clone(&seen), Arc::clone(&requests));
    tokio::spawn(async move {
        let app = Router::new().fallback(
            move |uri: axum::http::Uri, headers: axum::http::HeaderMap| {
                let (record, count) = (Arc::clone(&record), Arc::clone(&count));
                async move {
                    count.fetch_add(1, Ordering::SeqCst);
                    let mut record = record.lock().unwrap();
                    for (name, value) in &headers {
                        let value = String::from_utf8_lossy(value.as_bytes()).into_owned();
                        record.push((format!("{name}: "), value));
                    }
                    let query = uri.query().unwrap_or("").as_bytes();
                    for (name, value) in url::form_urlencoded::parse(query).into_owned() {
                        record.push((format!("?{name}="), value));
                    }
                    Json(json!({ "ok": true }))
                }
            },
        );
        axum::serve(listener, app).await.unwrap();
    });

    let tools = converter(given)
        .convert_string(&api.at(&host))
        .map_err(|e| e.to_string())?;
    let tool = tools
        .iter()
        .find(|tool| tool.name == "a")
        .ok_or("no tool")?;
    let owners = variables(&tool.yaml);
    let set = owners.iter().filter(|name| owner(name) != unset);
    let lines: Vec<_> = set
        .map(|name| format!("{name}={}\n", owner(name)))
        .collect();
    let lines = lines.concat();
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("keys.env");
    crate::gateway::test_helpers::write_owner_only(&file, &lines).unwrap();
    let env = LiveEnv::new(
        Arc::new(EnvOverlay::from_paths(&[file])),
        ResolvedEnvFiles::default(),
    );
    let mut executor = CapabilityExecutor::new().with_env(Arc::new(env));
    executor.client = reqwest::Client::builder()
        .timeout(Duration::from_secs(10))
        .build()
        .unwrap()
        .into();
    let context = CapabilityExecutionContext::default().with_isolated_loopback_egress();
    let capability = parse_capability(&tool.yaml).map_err(|e| e.to_string())?;
    let answer = executor
        .execute_with_context(&capability, json!({}), context)
        .await;
    let count = requests.load(Ordering::SeqCst);
    if let Err(error) = answer {
        assert_eq!(count, 0, "a request went out before: {error}");
        return Err(error.to_string());
    }
    assert_eq!(count, 1);
    let mut carried: Vec<_> = seen
        .lock()
        .unwrap()
        .iter()
        .filter(|(_, value)| owners.iter().any(|name| value.contains(owner(name))))
        .map(|(place, value)| format!("{place}{value}"))
        .collect();
    carried.sort();
    Ok(carried)
}

/// What is tested, the document, a given key, and what the server must see.
type Row<'a> = (&'a str, Api, Option<&'a str>, &'a [&'a str]);

/// Calls each row and lists the ones that sent something else.
async fn assert_sent(rows: Vec<Row<'_>>) {
    let mut wrong = Vec::new();
    for (row, api, given, expected) in rows {
        let sent = call(&api, given, "").await;
        if sent.as_ref().ok().is_none_or(|sent| *sent != expected) {
            wrong.push(format!("{row}, {:?}: {sent:?}", api.kind));
        }
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
}

/// The operation's own `security` counts, then the document's. An empty list
/// asks for nothing, and so does an operation that is silent where others are
/// not.
#[tokio::test]
async fn the_operations_own_sign_in_counts_then_the_documents() {
    let first = Some(json!([{ "first": [] }]));
    let second = Some(json!([{ "second": [] }]));
    let main = Some(json!([{ "main": [] }]));
    let none = Some(json!([]));
    let mut rows: Vec<Row<'_>> = Vec::new();
    for kind in [OpenApi3, Swagger2] {
        let with = |root: &Option<Value>, a: &Option<Value>, b: &Option<Value>| Api {
            root: root.clone(),
            a: a.clone(),
            b: b.clone(),
            ..api(kind)
        };
        rows.extend::<[Row<'_>; 6]>([
            (
                "the document's",
                with(&main, &None, &None),
                None,
                &["authorization: Basic MAIN"],
            ),
            (
                "its own first",
                with(&first, &second, &None),
                None,
                &["x-second: SECOND"],
            ),
            (
                "only its own",
                with(&None, &second, &None),
                None,
                &["x-second: SECOND"],
            ),
            ("its own is empty", with(&first, &none, &None), None, &[]),
            (
                "the document's is empty",
                with(&none, &None, &None),
                None,
                &[],
            ),
            ("only the other's", with(&None, &None, &first), None, &[]),
        ]);
    }
    assert_sent(rows).await;
}

/// A document that never says where its sign-in is used: every tool gets it.
#[tokio::test]
async fn a_silent_document_gives_every_tool_its_sign_in() {
    let only = |kind: Kind, name: &str| {
        let all = api(kind);
        Api {
            schemes: json!({ name: all.schemes[name] }),
            ..all
        }
    };
    assert_sent(vec![
        (
            "bearer",
            only(OpenApi3, "token"),
            None,
            &["authorization: Bearer TOKEN"],
        ),
        ("a key", only(OpenApi3, "first"), None, &["x-first: FIRST"]),
        (
            "a query key",
            only(OpenApi3, "asked"),
            None,
            &["?key=ASKED"],
        ),
        (
            "basic",
            only(OpenApi3, "main"),
            None,
            &["authorization: Basic MAIN"],
        ),
    ])
    .await;
}

/// The same for Swagger 2, which keeps its sign-ins in another place. Of all
/// four, a key comes before basic, and of the three keys the one whose name in
/// the document sorts first: `asked`, `first`, `second`.
#[tokio::test]
async fn a_silent_swagger_document_gives_every_tool_its_sign_in() {
    let mut basic = api(Swagger2);
    basic.schemes = json!({ "main": { "type": "basic" } });
    let rows: Vec<Row<'_>> = vec![
        ("the best of all", api(Swagger2), None, &["?key=ASKED"]),
        ("basic", basic, None, &["authorization: Basic MAIN"]),
    ];
    assert_sent(rows).await;
}

/// The order in which the document lists its sign-ins never decides.
#[test]
fn a_silent_document_gives_one_key_in_every_order_of_its_sign_ins() {
    let scheme = |name: &str| {
        format!(r#""{name}": {{ "type": "apiKey", "in": "header", "name": "X-{name}" }}"#)
    };
    let mut wrong = Vec::new();
    for order in [
        ["asked", "first", "second"],
        ["asked", "second", "first"],
        ["first", "asked", "second"],
        ["first", "second", "asked"],
        ["second", "asked", "first"],
        ["second", "first", "asked"],
    ] {
        // Written as text: a map in between could sort the names.
        let schemes = order.map(scheme).join(", ");
        for start in [
            format!(
                r#""openapi": "3.0.0", "servers": [{{ "url": "https://api.kivi.test" }}],
                "components": {{ "securitySchemes": {{ {schemes} }} }}"#
            ),
            format!(
                r#""swagger": "2.0", "host": "api.kivi.test", "schemes": ["https"],
                "securityDefinitions": {{ {schemes} }}"#
            ),
        ] {
            let document = format!(
                r#"{{ {start}, "info": {{ "title": "T", "version": "1" }},
                "paths": {{ "/a": {{ "get": {{ "operationId": "a", "responses": {{}} }} }} }} }}"#
            );
            let tools = converter(None).convert_string(&document).unwrap();
            let auth = parse_capability(&tools[0].yaml).unwrap().auth;
            if auth.key != "env:API_KIVI_TEST__ASKED_TOKEN"
                || auth.header.as_deref() != Some("X-asked")
            {
                wrong.push(format!("{order:?}: {} {:?}", auth.key, auth.header));
            }
        }
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
}

/// The document never says that a call needs it, so the tools stay, without a
/// key. A sign-in we can do is taken before one we cannot.
#[tokio::test]
async fn a_silent_document_whose_sign_in_we_cannot_do_keeps_its_tools() {
    let odd = json!({ "type": "http", "scheme": "digest" });
    let certificate = json!({ "type": "mutualTLS" });
    let main = json!({ "type": "http", "scheme": "basic" });
    let with = |schemes: Value| Api {
        schemes,
        ..api(OpenApi3)
    };
    assert_sent(vec![
        ("digest", with(json!({ "odd": odd })), None, &[]),
        (
            "a client certificate",
            with(json!({ "certificate": certificate })),
            None,
            &[],
        ),
        (
            "one we can do beside it",
            with(json!({ "certificate": certificate, "main": main, "odd": odd })),
            None,
            &["authorization: Basic MAIN"],
        ),
    ])
    .await;
}

/// Several ways are offered: bearer, then a key, then OAuth, then basic. A way
/// that is declared but not offered never counts.
#[tokio::test]
async fn the_first_way_we_can_do_is_taken() {
    let offered = |ways: Value| Api {
        a: Some(ways),
        ..api(OpenApi3)
    };
    assert_sent(vec![
        (
            "bearer",
            offered(json!([{ "main": [] }, { "first": [] }, { "token": [] }])),
            None,
            &["authorization: Bearer TOKEN"],
        ),
        (
            "a key",
            offered(json!([{ "main": [] }, { "first": [] }])),
            None,
            &["x-first: FIRST"],
        ),
    ])
    .await;
    let document = offered(json!([{ "main": [] }, { "login": [] }])).at("api.kivi.test");
    let tools = converter(None).convert_string(&document).unwrap();
    let tool = parse_capability(&tools[0].yaml).unwrap();
    assert_eq!(tool.auth.key, "oauth:api_kivi_test__login");
}

/// `{}` beside other ways: the call works without a sign-in.
#[tokio::test]
async fn an_optional_sign_in_is_left_out() {
    let mut rows: Vec<Row<'_>> = Vec::new();
    for kind in [OpenApi3, Swagger2] {
        for ways in [json!([{}, { "first": [] }]), json!([{ "first": [] }, {}])] {
            let optional = Api {
                a: Some(ways),
                ..api(kind)
            };
            rows.push(("optional", optional.clone(), None, &[]));
            rows.push(("given", optional, Some("MY_KEY"), &["x-first: MY_KEY"]));
        }
    }
    assert_sent(rows).await;
}

/// Keys that are needed together, each in its own place.
#[tokio::test]
async fn keys_that_belong_together_are_all_sent() {
    let together = |ways: Value| Api {
        a: Some(ways),
        ..api(OpenApi3)
    };
    assert_sent(vec![
        (
            "two headers",
            together(json!([{ "first": [], "second": [] }])),
            None,
            &["x-first: FIRST", "x-second: SECOND"],
        ),
        (
            "a header and the query",
            together(json!([{ "first": [], "asked": [] }])),
            None,
            &["?key=ASKED", "x-first: FIRST"],
        ),
        (
            "a token, the query and a cookie",
            together(json!([{ "token": [], "asked": [], "sid": [] }])),
            None,
            &[
                "?key=ASKED",
                "authorization: Bearer TOKEN",
                "cookie: sid=SID",
            ],
        ),
    ])
    .await;
}

/// Without one of them the call would be refused: it is not made, and the
/// message says which one is missing.
#[tokio::test]
async fn one_missing_key_of_two_stops_the_call() {
    let both = Api {
        a: Some(json!([{ "first": [], "asked": [] }])),
        ..api(OpenApi3)
    };
    for missing in ["FIRST", "ASKED"] {
        let refusal = call(&both, None, missing).await.expect_err(missing);
        assert!(
            refusal.contains(&format!("__{missing}_TOKEN")),
            "{missing}: {refusal}"
        );
    }
}

#[tokio::test]
async fn a_key_in_a_cookie_is_sent_in_the_cookie_header() {
    let cookie = |ways: Value| Api {
        a: Some(ways),
        ..api(OpenApi3)
    };
    assert_sent(vec![
        (
            "one",
            cookie(json!([{ "sid": [] }])),
            None,
            &["cookie: sid=SID"],
        ),
        (
            "two in one header",
            cookie(json!([{ "lang": [], "sid": [] }])),
            None,
            &["cookie: lang=LANG; sid=SID"],
        ),
    ])
    .await;
}

/// The names of the tools, and what the report says of the rest.
fn report(api: &Api) -> (Vec<String>, String) {
    report_with(api, None)
}

fn report_with(api: &Api, given: Option<&str>) -> (Vec<String>, String) {
    let converted = converter(given).report_string(&api.at("api.kivi.test"));
    let converted = converted.expect("the document converts");
    let name = |tool: &GeneratedCapability| tool.name.clone();
    (
        converted.tools.iter().map(name).collect(),
        converted.not_imported.to_string(),
    )
}

/// A bearer token in its place would be a wrong call with a real key.
#[test]
fn a_sign_in_we_cannot_do_gives_no_tool_and_a_reason() {
    let mut wrong = Vec::new();
    for (row, ways) in [
        ("digest", json!([{ "odd": [] }])),
        ("a client certificate", json!([{ "certificate": [] }])),
        ("not declared", json!([{ "gone": [] }])),
        ("one of two", json!([{ "first": [], "odd": [] }])),
        ("two in one header", json!([{ "token": [], "main": [] }])),
    ] {
        let mut api = Api {
            a: Some(ways),
            b: Some(json!([])),
            ..api(OpenApi3)
        };
        api.schemes["odd"] = json!({ "type": "http", "scheme": "digest" });
        api.schemes["certificate"] = json!({ "type": "mutualTLS" });
        let (tools, reasons) = report(&api);
        // The document's fault is not told as a lack of the gateway.
        let why = if row == "not declared" {
            "a sign-in the document does not declare"
        } else {
            "a sign-in that is not supported"
        };
        if tools != ["b"] || !reasons.contains(why) || !reasons.contains("GET /a") {
            wrong.push(format!("{row}: {tools:?} {reasons}"));
        }
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
}

/// How Amazon's documents declare their sign-in: as a key, with one field more.
fn with_amazon(kind: Kind) -> Api {
    let mut api = api(kind);
    api.schemes["amazon"] = json!({
        "type": "apiKey", "in": "header", "name": "Authorization",
        "x-amazon-apigateway-authtype": "awsSigv4",
    });
    api
}

/// The key signs the call and is never sent. As a plain key it would leave the
/// gateway, also when the user names it.
#[test]
fn an_amazon_document_gives_no_tool_and_a_reason() {
    let mut wrong = Vec::new();
    for (row, kind, ways, given) in [
        ("alone", OpenApi3, json!([{ "amazon": [] }]), None),
        ("Swagger 2", Swagger2, json!([{ "amazon": [] }]), None),
        (
            "a given key",
            OpenApi3,
            json!([{ "amazon": [] }]),
            Some("MINE"),
        ),
        (
            "with a key",
            OpenApi3,
            json!([{ "amazon": [], "first": [] }]),
            None,
        ),
    ] {
        let api = Api {
            a: Some(ways),
            b: Some(json!([])),
            ..with_amazon(kind)
        };
        let (tools, reasons) = report_with(&api, given);
        let why = "it needs Amazon's request signing";
        if tools != ["b"] || !reasons.contains(why) || !reasons.contains("GET /a") {
            wrong.push(format!("{row}: {tools:?} {reasons}"));
        }
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
}

/// Beside another way that one is taken, and a silent document keeps its tools
/// without a key. The last row has no such field: an ordinary key.
#[tokio::test]
async fn an_amazon_key_is_never_sent_as_it_is() {
    let beside = Api {
        a: Some(json!([{ "amazon": [] }, { "main": [] }])),
        ..with_amazon(OpenApi3)
    };
    let mut silent = with_amazon(OpenApi3);
    silent.schemes = json!({ "amazon": silent.schemes["amazon"] });
    let mut ordinary = silent.clone();
    ordinary.schemes = json!({ "own": {
        "type": "apiKey", "in": "header", "name": "Authorization",
    } });
    assert_sent(vec![
        ("beside", beside, None, &["authorization: Basic MAIN"]),
        ("silent", silent.clone(), None, &[]),
        ("silent, a given key", silent, Some("MINE"), &[]),
        ("ordinary", ordinary, None, &["authorization: OWN"]),
    ])
    .await;
}

/// The next way is taken instead, and the name of a scheme has no case.
#[tokio::test]
async fn a_sign_in_we_cannot_do_is_passed_over() {
    let mut other = Api {
        a: Some(json!([{ "odd": [] }, { "main": [] }])),
        ..api(OpenApi3)
    };
    other.schemes["odd"] = json!({ "type": "http", "scheme": "digest" });
    other.schemes["main"] = json!({ "type": "http", "scheme": "Basic" });
    let mut openid = Api {
        a: Some(json!([{ "id": [] }])),
        ..api(OpenApi3)
    };
    openid.schemes = json!({ "id": {
        "type": "openIdConnect",
        "openIdConnectUrl": "https://id.example/x",
    }});
    assert_sent(vec![
        ("basic", other, None, &["authorization: Basic MAIN"]),
        // Its token is a bearer token.
        ("openid", openid, None, &["authorization: Bearer ID"]),
    ])
    .await;
}

/// `--auth-key` names the key; where it goes is the document's to say.
#[tokio::test]
async fn a_given_key_goes_where_the_document_wants_it() {
    let asks = |kind: Kind, name: &str| Api {
        a: Some(json!([{ name: [] }])),
        ..api(kind)
    };
    let mut rows: Vec<Row<'_>> = Vec::new();
    for kind in [OpenApi3, Swagger2] {
        let given = Some("MY_KEY");
        rows.extend::<[Row<'_>; 3]>([
            ("a header", asks(kind, "first"), given, &["x-first: MY_KEY"]),
            ("the query", asks(kind, "asked"), given, &["?key=MY_KEY"]),
            (
                "basic",
                asks(kind, "main"),
                given,
                &["authorization: Basic MY_KEY"],
            ),
        ]);
    }
    assert_sent(rows).await;
}

/// One given key cannot be two. The tool keeps the two names of its own, and
/// the given key goes to neither place.
#[tokio::test]
async fn a_given_key_is_not_used_for_keys_that_belong_together() {
    let mut rows: Vec<Row<'_>> = Vec::new();
    for kind in [OpenApi3, Swagger2] {
        let both = Api {
            a: Some(json!([{ "first": [], "asked": [] }])),
            ..api(kind)
        };
        rows.push((
            "together",
            both,
            Some("MY_KEY"),
            &["?key=ASKED", "x-first: FIRST"],
        ));
    }
    assert_sent(rows).await;
}

/// An operation that asks for no sign-in gets no key, a given one too. A
/// document that declares none leaves it to the user.
#[tokio::test]
async fn a_given_key_stays_out_where_the_document_wants_none() {
    let mut rows: Vec<Row<'_>> = Vec::new();
    for kind in [OpenApi3, Swagger2] {
        let empty = Api {
            root: Some(json!([{ "first": [] }])),
            a: Some(json!([])),
            ..api(kind)
        };
        let undeclared = Api {
            schemes: json!({}),
            ..api(kind)
        };
        rows.push(("empty", empty, Some("MY_KEY"), &[]));
        rows.push((
            "none declared",
            undeclared,
            Some("MY_KEY"),
            &["authorization: Bearer MY_KEY"],
        ));
    }
    assert_sent(rows).await;
}

#[test]
fn two_hosts_never_share_a_key_name_when_keys_belong_together() {
    let both = Api {
        a: Some(json!([{ "first": [], "asked": [] }])),
        b: Some(json!([])),
        ..api(OpenApi3)
    };
    let names = |host: &str| {
        let tools = converter(None).convert_string(&both.at(host)).unwrap();
        variables(&tools[0].yaml)
    };
    let (kivi, harbour) = (names("api.kivi.test"), names("api.harbour.test"));
    assert_eq!(kivi.len(), 2, "{kivi:?}");
    assert_eq!(harbour.len(), 2, "{harbour:?}");
    assert!(kivi.is_disjoint(&harbour), "{kivi:?} {harbour:?}");
}

/// The name of a cookie stands in the same text as the reference to its key.
#[test]
fn the_name_of_a_cookie_never_becomes_a_reference_or_a_second_cookie() {
    let mut wrong = Vec::new();
    for name in [
        "{env.OTHER_TOKEN}",
        "{keychain.other}",
        "a; b",
        "a=b",
        "a\r\nX-B",
        "",
    ] {
        let mut api = Api {
            a: Some(json!([{ "sid": [] }])),
            b: Some(json!([])),
            ..api(OpenApi3)
        };
        api.schemes["sid"]["name"] = json!(name);
        let (tools, reasons) = report(&api);
        if tools != ["b"] {
            wrong.push(format!("{name:?}: {tools:?} {reasons}"));
        }
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
}

/// Read past it, every tool could go out without its key.
#[test]
fn a_document_whose_security_cannot_be_read_is_refused() {
    for security in [json!("first"), json!([["first"]]), json!({ "first": [] })] {
        let api = Api {
            root: Some(security.clone()),
            ..api(OpenApi3)
        };
        let refusal = converter(None).convert_string(&api.at("api.kivi.test"));
        let refusal = refusal.expect_err(&security.to_string()).to_string();
        assert!(refusal.contains("security"), "{refusal}");
    }
}
