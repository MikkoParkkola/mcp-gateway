// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! Which address the tools of an imported document call, in the command line
//! and in the web editor alike, and what the user is told about it.

use super::openapi_import::{fetching_router, serving};
use super::*;

const PREVIEW: &str = "/ui/api/import/openapi/preview";
const IMPORT: &str = "/ui/api/import/openapi";

fn document(servers: &Value) -> Value {
    json!({
        "openapi": "3.0.0",
        "info": { "title": "t", "version": "1" },
        "servers": servers,
        "paths": { "/x": { "get": { "operationId": "x" } } },
    })
}

fn cap_import(document: &Value, work: &TempDir) -> std::process::Output {
    let spec = work.path().join("api.json");
    std::fs::write(&spec, document.to_string()).unwrap();
    let out = work.path().join("out");
    std::fs::create_dir_all(&out).unwrap();
    let paths = [&spec, &out].map(|path| path.to_str().expect("utf-8 path"));
    crate::gateway_bin::run_cli(
        &["cap", "import", paths[0], "--output", paths[1]],
        &[],
        None,
    )
}

fn assert_two_ways_out(text: &str) {
    for way in ["the whole address in `servers`", "by its web address"] {
        assert!(text.contains(way), "{way:?} is not in\n{text}");
    }
}

/// Nobody can tell which server is meant, from a file or from pasted text.
#[tokio::test]
async fn a_document_that_names_no_host_is_refused_from_a_file_and_pasted() {
    let dir = TempDir::new().unwrap();
    let (state, _store) = make_app_state(dir.path().to_str(), None).await;
    let router = create_router(state);
    for servers in [json!(null), json!([]), json!([{ "url": "/v1" }])] {
        let mut document = document(&servers);
        if servers.is_null() {
            document.as_object_mut().unwrap().remove("servers");
        }
        let work = TempDir::new().unwrap();
        let ran = cap_import(&document, &work);
        assert_eq!(ran.status.code(), Some(1), "{servers}");
        assert_two_ways_out(&String::from_utf8_lossy(&ran.stderr));
        let written = std::fs::read_dir(work.path().join("out")).unwrap().count();
        assert_eq!(written, 0, "{servers}");

        for path in [PREVIEW, IMPORT] {
            let body = json!({ "spec": document.to_string() });
            let (status, answer) = send_json(&router, Method::POST, path, Some(body)).await;
            assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{answer}");
            assert_two_ways_out(&answer.to_string());
        }
    }
    assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 0);
}

/// The host is known then. A user name and password in the address are for the
/// fetch only.
#[tokio::test]
async fn a_web_import_by_address_joins_a_path_to_the_documents_host() {
    let dir = TempDir::new().unwrap();
    let (router, _store) = fetching_router(dir.path()).await;
    let text = document(&json!([{ "url": "/v1" }])).to_string();
    let (url, _hits) = serving(vec![text.into_bytes()]).await;
    let host = url.trim_end_matches("/spec.yaml");
    let typed = url.replace("http://", "http://me:word@");

    let body = json!({ "url": typed });
    let (status, preview) = send_json(&router, Method::POST, PREVIEW, Some(body)).await;
    assert_eq!(status, StatusCode::OK, "{preview}");
    let line = format!("{host}/v1 (the document gives only a path)");
    assert_eq!(preview["servers"], json!([line]));

    let body = json!({ "url": typed, "digest": preview["digest"] });
    let (status, import) = send_json(&router, Method::POST, IMPORT, Some(body)).await;
    assert_eq!(status, StatusCode::OK, "{import}");
    assert_eq!(import["servers"], json!([line]));
    let yaml = std::fs::read_to_string(dir.path().join("x.yaml")).unwrap();
    assert!(yaml.contains(&format!("{host}/v1")), "{yaml}");
    for text in [yaml, preview.to_string(), import.to_string()] {
        assert!(!text.contains("me:word"), "{text}");
    }
}

/// A server that sends every request to `target`; the address of a document
/// there.
async fn sending_to(target: String) -> String {
    let away = move || async move {
        let to = [(axum::http::header::LOCATION, target)];
        (StatusCode::FOUND, to)
    };
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let app = axum::Router::new().fallback(away);
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    format!("http://{address}/spec.yaml")
}

/// One server that sends `/old` on to `/spec.yaml`, where it has `text`: the
/// address typed and the last one.
async fn moved_within_one_server(text: String) -> (String, String) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let host = format!("http://{}", listener.local_addr().unwrap());
    let on = [(axum::http::header::LOCATION, "/spec.yaml")];
    let app = axum::Router::new()
        .route(
            "/old",
            axum::routing::get(move || async move { (StatusCode::FOUND, on) }),
        )
        .route(
            "/spec.yaml",
            axum::routing::get(move || async move { text }),
        );
    tokio::spawn(async move { axum::serve(listener, app).await });
    (format!("{host}/old"), format!("{host}/spec.yaml"))
}

/// The same host at its final address is what the user meant. Another host is
/// neither called unseen nor mixed up with the typed one: the refusal names it.
#[tokio::test]
async fn a_redirect_decides_which_host_a_path_is_joined_to() {
    let dir = TempDir::new().unwrap();
    let (router, _store) = fetching_router(dir.path()).await;
    let needs_host = document(&json!([{ "url": "/v1" }])).to_string();
    let (typed, last) = moved_within_one_server(needs_host).await;

    let body = json!({ "url": typed });
    let (status, answer) = send_json(&router, Method::POST, PREVIEW, Some(body)).await;
    assert_eq!(status, StatusCode::OK, "{answer}");
    let host = last.trim_end_matches("/spec.yaml");
    let line = format!("{host}/v1 (the document gives only a path)");
    assert_eq!(answer["servers"], json!([line]));

    let elsewhere = last.replace("127.0.0.1", "localhost");
    let target = elsewhere.replace("http://", "http://me:word@");
    let body = json!({ "url": sending_to(target).await });
    let (status, answer) = send_json(&router, Method::POST, PREVIEW, Some(body)).await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{answer}");
    assert!(answer.to_string().contains(&elsewhere), "{answer}");
    assert!(!answer.to_string().contains("me:word"), "{answer}");
}

#[tokio::test]
async fn a_document_with_a_full_address_may_come_from_another_host() {
    let dir = TempDir::new().unwrap();
    let (router, _store) = fetching_router(dir.path()).await;
    let text = document(&json!([{ "url": "https://main.test" }])).to_string();
    let (last, _hits) = serving(vec![text.into_bytes()]).await;
    let target = last.replace("127.0.0.1", "localhost");
    let body = json!({ "url": sending_to(target).await });
    let (status, answer) = send_json(&router, Method::POST, PREVIEW, Some(body)).await;
    assert_eq!(status, StatusCode::OK, "{answer}");
}

/// The same text from another host gives other tools.
#[tokio::test]
async fn a_preview_from_one_address_does_not_confirm_another() {
    let dir = TempDir::new().unwrap();
    let (router, _store) = fetching_router(dir.path()).await;
    let text = document(&json!([{ "url": "/v1" }])).to_string();
    let (seen, _hits) = serving(vec![text.clone().into_bytes()]).await;
    let (other, _hits) = serving(vec![text.into_bytes()]).await;
    let body = json!({ "url": seen });
    let (_, preview) = send_json(&router, Method::POST, PREVIEW, Some(body)).await;
    let body = json!({ "url": other, "digest": preview["digest"] });
    let (status, answer) = send_json(&router, Method::POST, IMPORT, Some(body)).await;
    assert_eq!(status, StatusCode::CONFLICT, "{answer}");
    assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 0);
}

/// Loopback is refused before any fetch, so this is the failure text.
#[test]
fn cap_import_never_prints_a_password_from_the_address() {
    let url = "http://me:word@127.0.0.1:9/spec.json?token=hidden";
    let ran = crate::gateway_bin::run_cli(&["cap", "import", url], &[], None);
    assert_eq!(ran.status.code(), Some(1));
    for text in [&ran.stdout, &ran.stderr] {
        let text = String::from_utf8_lossy(text);
        assert!(!text.contains("me:word"), "{text}");
        assert!(!text.contains("hidden"), "{text}");
    }
}

/// Every server the importer had to fill in or choose, and the lines that tell
/// the user. A default may be a stand-in, and only the user can know.
fn chosen() -> (Value, [&'static str; 2]) {
    let region = json!({ "region": { "default": "us-east-1" } });
    let mut document = document(&json!([
        { "url": "http://{region}.main.test", "variables": region },
        { "url": "https://{region}.main.test", "variables": region },
    ]));
    let host = json!({ "host": { "default": "HOSTNAME" } });
    let own = json!([{ "url": "https://{host}/api", "variables": host }]);
    for path in ["/y", "/z"] {
        document["paths"][path] = json!({ "get": { "servers": own } });
    }
    let lines = [
        "https://us-east-1.main.test (region = us-east-1; https instead of http)",
        "https://HOSTNAME/api (host = HOSTNAME)",
    ];
    (document, lines)
}

#[test]
fn cap_import_names_a_server_it_had_to_choose() {
    let work = TempDir::new().unwrap();
    let (document, lines) = chosen();
    let ran = cap_import(&document, &work);
    let stdout = String::from_utf8_lossy(&ran.stdout);
    assert_eq!(ran.status.code(), Some(0), "{stdout}");
    for line in lines {
        let line = format!("Server: {line}\n");
        assert_eq!(stdout.matches(&line).count(), 1, "{line:?} in\n{stdout}");
    }
}

#[tokio::test]
async fn the_web_preview_and_import_name_a_server_they_had_to_choose() {
    let dir = TempDir::new().unwrap();
    let (state, _store) = make_app_state(dir.path().to_str(), None).await;
    let router = create_router(state);
    let (document, lines) = chosen();
    for path in [PREVIEW, IMPORT] {
        let body = json!({ "spec": document.to_string() });
        let (status, answer) = send_json(&router, Method::POST, path, Some(body)).await;
        assert_eq!(status, StatusCode::OK, "{answer}");
        assert_eq!(answer["servers"], json!(lines), "{path}");
    }
}

/// An address taken word for word needs no line.
#[tokio::test]
async fn a_server_written_out_in_the_document_gets_no_line() {
    let written = document(&json!([{ "url": "https://main.test/v1" }]));
    let work = TempDir::new().unwrap();
    let ran = cap_import(&written, &work);
    assert_eq!(ran.status.code(), Some(0));
    assert!(!String::from_utf8_lossy(&ran.stdout).contains("Server:"));

    let dir = TempDir::new().unwrap();
    let (state, _store) = make_app_state(dir.path().to_str(), None).await;
    let body = json!({ "spec": written.to_string() });
    let (status, answer) = send_json(&create_router(state), Method::POST, IMPORT, Some(body)).await;
    assert_eq!(status, StatusCode::OK, "{answer}");
    assert!(answer.get("servers").is_none(), "{answer}");
}
