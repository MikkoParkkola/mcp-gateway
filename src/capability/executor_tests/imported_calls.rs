// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! Where the keys of an imported tool may go, and what is said when one is
//! missing.

use super::*;
use crate::capability::CapabilityBackend;

/// The two operations of `api`, imported from a document at `host`.
fn imported(api: &Api, host: &str, given: Option<&str>) -> Vec<GeneratedCapability> {
    let tools = converter(given).convert_string(&api.at(host));
    tools.expect("the document converts")
}

/// `a` asks for `ways` and `b` for nothing.
fn asks(kind: Kind, ways: &Value) -> Api {
    Api {
        a: Some(ways.clone()),
        b: Some(json!([])),
        ..api(kind)
    }
}

/// An executor that has every key `yaml` names, but `unset`.
fn executor_for(yaml: &str, unset: &str) -> (tempfile::TempDir, CapabilityExecutor) {
    let lines: Vec<_> = variables(yaml)
        .iter()
        .filter(|name| owner(name) != unset)
        .map(|name| match owner(name) {
            // The user's whole header, with a word in front.
            "AUTHORIZATION" => format!("{name}=\"Token AUTHORIZATION\"\n"),
            own => format!("{name}={own}\n"),
        })
        .collect();
    let lines = lines.concat();
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("keys.env");
    crate::gateway::test_helpers::write_owner_only(&file, &lines).unwrap();
    let env = LiveEnv::new(
        Arc::new(EnvOverlay::from_paths(&[file])),
        ResolvedEnvFiles::default(),
    );
    (dir, CapabilityExecutor::new().with_env(Arc::new(env)))
}

/// The headers and query of each request, as `name: value` and `?name=value`.
type Seen = Arc<Mutex<Vec<Vec<String>>>>;

/// A server that answers `status` to everything.
async fn listen(status: u16) -> (String, Seen) {
    let seen = Seen::default();
    let record = Arc::clone(&seen);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let host = listener.local_addr().unwrap().to_string();
    let app = Router::new().fallback(
        move |uri: axum::http::Uri, headers: axum::http::HeaderMap| {
            let mut lines: Vec<_> = headers
                .iter()
                .map(|(name, value)| format!("{name}: {}", value.to_str().unwrap_or("?")))
                .collect();
            let query = uri.query().unwrap_or("").split('&');
            lines.extend(query.map(|pair| format!("?{pair}")));
            record.lock().unwrap().push(lines);
            async move {
                let status = axum::http::StatusCode::from_u16(status).unwrap();
                (status, Json(json!({ "ok": true })))
            }
        },
    );
    tokio::spawn(async move { axum::serve(listener, app).await });
    (host, seen)
}

/// Calls the tool in `yaml` with all of its keys set.
async fn send(yaml: &str) -> std::result::Result<Value, String> {
    let (_dir, mut executor) = executor_for(yaml, "");
    executor.client = reqwest::Client::builder()
        .timeout(Duration::from_secs(10))
        .build()
        .unwrap()
        .into();
    let context = CapabilityExecutionContext::default().with_isolated_loopback_egress();
    let answer = executor
        .execute_with_context(&parse_capability(yaml).unwrap(), json!({}), context)
        .await;
    answer.map_err(|e| e.to_string())
}

/// 401 and 403 usually mean a missing key. Where the tool sends one, that text
/// would point to the wrong place.
#[tokio::test]
async fn a_refusal_says_when_the_tool_sends_no_key() {
    let mut wrong = Vec::new();
    for (row, ways, status, says) in [
        ("no key", json!([]), 401, true),
        ("no key", json!([]), 403, true),
        ("optional", json!([{ "first": [] }, {}]), 401, true),
        ("no key, another status", json!([]), 500, false),
        ("a key", json!([{ "first": [] }]), 401, false),
        ("a key", json!([{ "first": [] }]), 403, false),
        ("a cookie", json!([{ "sid": [] }]), 401, false),
        ("a cookie", json!([{ "sid": [] }]), 403, false),
    ] {
        let (host, seen) = listen(status).await;
        let tools = imported(&asks(OpenApi3, &ways), &host, None);
        let error = send(&tools[0].yaml).await.expect_err(row);
        assert!(!seen.lock().unwrap().is_empty(), "premise: sent: {error}");
        if !error.contains(&status.to_string()) || error.contains("sends no key") != says {
            wrong.push(format!("{row}, {status}: {error}"));
        }
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
}

/// Guard: two keys of an operation with a server of its own reach that server
/// and no other, under names of their own.
#[tokio::test]
async fn both_keys_go_to_the_operations_own_server_only() {
    let ((main, at_main), (own, at_own)) = (listen(200).await, listen(200).await);
    let both = json!([{ "first": [], "asked": [] }]);
    let api = Api {
        b: Some(both.clone()),
        ..asks(OpenApi3, &both)
    };
    let mut document: Value = serde_json::from_str(&api.at(&main)).unwrap();
    document["paths"]["/a"]["get"]["servers"] = json!([{ "url": format!("http://{own}") }]);
    let tools = converter(None)
        .convert_string(&document.to_string())
        .unwrap();
    let (a, b) = (variables(&tools[0].yaml), variables(&tools[1].yaml));
    assert_eq!((a.len(), b.len()), (2, 2), "{a:?} {b:?}");
    assert!(a.is_disjoint(&b), "{a:?} {b:?}");

    send(&tools[0].yaml).await.expect("the call works");
    assert!(at_main.lock().unwrap().is_empty());
    let seen = at_own.lock().unwrap();
    assert_eq!(seen.len(), 1);
    for key in ["x-first: FIRST", "?key=ASKED"] {
        assert!(seen[0].iter().any(|line| line == key), "{key}: {seen:?}");
    }
}

/// The document requires `Authorization` for a whole path and defines no
/// sign-in: the user's value is all of the header, and only the server of the
/// operation sees it.
#[tokio::test]
async fn a_whole_authorization_value_goes_unchanged_to_its_own_server_only() {
    let ((main, at_main), (own, at_own)) = (listen(200).await, listen(200).await);
    let api = Api {
        schemes: json!({}),
        ..api(OpenApi3)
    };
    let mut document: Value = serde_json::from_str(&api.at(&main)).unwrap();
    let header = json!([{
        "name": "Authorization", "in": "header", "required": true, "schema": { "type": "string" },
    }]);
    for path in ["/a", "/b"] {
        document["paths"][path]["parameters"] = header.clone();
    }
    document["paths"]["/a"]["get"]["servers"] = json!([{ "url": format!("http://{own}") }]);
    let tools = converter(None)
        .convert_string(&document.to_string())
        .unwrap();
    let (a, b) = (variables(&tools[0].yaml), variables(&tools[1].yaml));
    assert_eq!((a.len(), b.len()), (1, 1), "{a:?} {b:?}");
    assert!(a.is_disjoint(&b), "{a:?} {b:?}");

    send(&tools[0].yaml).await.expect("the call works");
    assert!(at_main.lock().unwrap().is_empty());
    let seen = at_own.lock().unwrap();
    assert_eq!(seen.len(), 1);
    let whole = "authorization: Token AUTHORIZATION";
    assert!(seen[0].iter().any(|line| line == whole), "{seen:?}");
}

/// Guard: `required: false` in a file still means that its key is not sent.
#[tokio::test]
async fn a_key_that_is_not_required_is_still_not_sent() {
    let (host, seen) = listen(200).await;
    let tools = imported(&asks(OpenApi3, &json!([{ "first": [] }])), &host, None);
    assert_eq!(tools[0].yaml.matches("  required: true").count(), 1);
    let yaml = tools[0]
        .yaml
        .replace("  required: true", "  required: false");
    send(&yaml).await.expect("the call works");
    let seen = seen.lock().unwrap();
    assert_eq!(seen.len(), 1);
    assert!(
        !seen[0].iter().any(|line| line.contains("FIRST")),
        "{seen:?}"
    );
}

fn base_url(tool: &GeneratedCapability) -> String {
    let file: Value = crate::yaml::from_str(&tool.yaml).unwrap();
    let url = &file["providers"]["primary"]["config"]["base_url"];
    url.as_str().unwrap().to_string()
}

/// `api` as a document whose server is `url`, which is plain http.
fn over_http(api: &Api, url: &str) -> String {
    let mut document: Value = serde_json::from_str(&api.at("api.kivi.test")).unwrap();
    if api.kind == Swagger2 {
        document["schemes"] = json!(["http"]);
    } else {
        document["servers"][0]["url"] = json!(url);
    }
    document.to_string()
}

/// A key never goes over plain http, and the loader refuses such a file. So a
/// tool with a key calls https; one without keeps what the document says.
#[test]
fn a_tool_with_a_key_calls_https_where_the_document_says_http() {
    let first = json!([{ "first": [] }]);
    let optional = json!([{ "first": [] }, {}]);
    let (http, https) = ("http://api.kivi.test", "https://api.kivi.test");
    let (port, secure_port) = ("http://api.kivi.test:8080", "https://api.kivi.test:8080");
    let local = "http://127.0.0.1:9";
    let given = Some("MY_KEY");
    let mut wrong = Vec::new();
    for (row, kind, ways, given, url, expected) in [
        ("a key", OpenApi3, &first, None, http, https),
        ("Swagger 2", Swagger2, &first, None, http, https),
        (
            "a cookie",
            OpenApi3,
            &json!([{ "sid": [] }]),
            None,
            http,
            https,
        ),
        ("a given key", OpenApi3, &optional, given, http, https),
        ("with a port", OpenApi3, &first, None, port, secure_port),
        (
            "port 80",
            OpenApi3,
            &first,
            None,
            "http://api.kivi.test:80",
            https,
        ),
        ("optional", OpenApi3, &optional, None, http, http),
        ("no key", OpenApi3, &json!([]), None, http, http),
        ("this machine", OpenApi3, &first, None, local, local),
    ] {
        let document = over_http(&asks(kind, ways), url);
        let tools = converter(given).convert_string(&document).unwrap();
        // `b` needs no key, whatever its neighbour does.
        let called = (base_url(&tools[0]), base_url(&tools[1]));
        if called != (expected.to_string(), url.to_string()) {
            wrong.push(format!("{row}: {called:?}"));
        }
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
}

/// The key is named after the address the tool calls, and the import says that
/// it is not the one in the document.
#[test]
fn a_change_to_https_is_told_and_names_the_key() {
    let report = |ways: &Value| {
        let document = over_http(&asks(OpenApi3, ways), "http://api.kivi.test");
        converter(None).report_string(&document).unwrap()
    };
    let changed = report(&json!([{ "first": [] }]));
    let names: Vec<_> = variables(&changed.tools[0].yaml).into_iter().collect();
    assert_eq!(names, ["API_KIVI_TEST__FIRST_TOKEN"]);
    let said = changed.servers.to_string();
    assert!(
        said.contains("Server: https://api.kivi.test") && said.contains("http in the document"),
        "{said:?}"
    );
    let kept = report(&json!([])).servers.to_string();
    assert_eq!(kept, "Server: http://api.kivi.test\n");
}

/// The call stops without any one of its keys, so the listing leaves the tool
/// out, and `cap list` names the key to set.
#[test]
fn a_tool_is_off_when_any_of_its_keys_is_missing() {
    let both = json!([{ "first": [], "asked": [] }]);
    let cookies = json!([{ "lang": [], "sid": [] }]);
    let mut wrong = Vec::new();
    for (row, ways, unset) in [
        ("two keys", &both, "FIRST"),
        ("two keys", &both, "ASKED"),
        ("two cookies", &cookies, "LANG"),
        ("two cookies", &cookies, "SID"),
        ("two keys", &both, ""),
        ("two cookies", &cookies, ""),
    ] {
        let tools = imported(&asks(OpenApi3, ways), "api.kivi.test", None);
        let (_dir, executor) = executor_for(&tools[0].yaml, unset);
        let tool = parse_capability(&tools[0].yaml).unwrap();
        let line = executor.list_line(&tool);
        let backend = CapabilityBackend::new("caps", Arc::new(executor));
        backend.register_capability(tool).unwrap();
        let listed = backend.listed_names() == ["a"];
        let named = line.contains(&format!("off: needs API_KIVI_TEST__{unset}_TOKEN"));
        let on = unset.is_empty();
        if listed != on || named == on || line.contains("off:") == on {
            wrong.push(format!("{row} without {unset:?}: listed {listed}, {line}"));
        }
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
}
