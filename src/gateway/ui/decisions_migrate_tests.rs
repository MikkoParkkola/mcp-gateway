// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! Migration, the read side: a missing lock is listed as one item, and the
//! candidates the operator may approve are read through their own route.

use std::path::PathBuf;

use axum::body::Body;
use axum::http::{Method, Request};
use tower::ServiceExt;

use super::lock::{Bench, LockFile, cap, of_kind};
use super::*;

const MISSING: &str = "capability_lock_missing";

/// Two files to migrate besides the bench's approved `a.yaml`.
fn files() -> Vec<(&'static str, String)> {
    vec![
        ("b.yaml", cap("one", "first")),
        ("sub/c.yaml", cap("two", "second")),
    ]
}

fn sha(text: &str) -> String {
    crate::hashing::sha256_hex(text.as_bytes())
}

fn lock_path(bench: &Bench) -> PathBuf {
    bench.cfg.path().join("capabilities.lock")
}

/// The one listed item of `kind`.
async fn item(bench: &Bench, kind: &str) -> Value {
    let body = bench.listed(kind).await;
    let found = of_kind(&body, kind);
    assert_eq!(found.len(), 1, "one {kind} item: {body}");
    found[0].clone()
}

/// The candidates route, through the router as an admin key.
async fn candidates(bench: &Bench, id: &str) -> (StatusCode, Value) {
    candidates_as(bench, id, Some("Bearer scoped-key")).await
}

/// The candidates route with the given `authorization` header, if any.
async fn candidates_as(bench: &Bench, id: &str, auth: Option<&str>) -> (StatusCode, Value) {
    let mut request = Request::builder()
        .method(Method::GET)
        .uri(format!("/ui/api/decisions/{id}/candidates"));
    if let Some(auth) = auth {
        request = request.header("authorization", auth);
    }
    let request = request.body(Body::empty()).expect("request");
    let response = crate::gateway::router::create_router(Arc::clone(&bench.state))
        .oneshot(request)
        .await
        .expect("response");
    let status = response.status();
    let bytes = axum::body::to_bytes(response.into_body(), 1 << 26)
        .await
        .expect("body");
    let body = serde_json::from_slice(&bytes)
        .unwrap_or_else(|_| Value::String(String::from_utf8_lossy(&bytes).into_owned()));
    (status, body)
}

/// MIGRATE.1: no lock lists one upgrade item, and loading wrote no lock.
#[tokio::test]
async fn a_missing_lock_lists_one_upgrade_item_and_loading_writes_none() {
    let bench = Bench::start_with_lock(&files(), LockFile::Absent).await;
    let item = item(&bench, MISSING).await;
    assert_eq!(item["kind"], json!(MISSING), "{item}");
    assert!(!lock_path(&bench).exists(), "loading wrote a lock");
}

/// The list item shows no path, digest or content of any file.
#[tokio::test]
async fn the_upgrade_item_shows_no_path_digest_or_content() {
    let bench = Bench::start_with_lock(&files(), LockFile::Absent).await;
    let shown = item(&bench, MISSING).await.to_string();
    let root = bench.root.path().to_str().expect("utf-8 root");
    for hidden in [
        root,
        "b.yaml",
        "sub",
        &sha(&files()[0].1),
        "first",
        "second",
    ] {
        assert!(!shown.contains(hidden), "{hidden} is in {shown}");
    }
}

/// MIGRATE.1: the candidates answer lists every eligible file with its content,
/// and none is preselected.
#[tokio::test]
async fn the_candidates_list_every_eligible_file_with_its_content_and_select_none() {
    let bench = Bench::start_with_lock(&files(), LockFile::Absent).await;
    let item = item(&bench, MISSING).await;
    let (status, answer) = candidates(&bench, item["id"].as_str().unwrap()).await;
    assert_eq!(status, StatusCode::OK, "{answer}");
    let listed = answer["files"].as_array().expect("a files list");
    assert_eq!(listed.len(), 3, "a.yaml, b.yaml and sub/c.yaml: {answer}");
    let root = bench.root.path().to_str().expect("utf-8 root");
    let mut every = files();
    every.push(("a.yaml", cap("approved", "the approved one")));
    for (path, text) in &every {
        let found = listed
            .iter()
            .find(|file| file["path"] == json!(path))
            .unwrap_or_else(|| panic!("{path} is listed: {answer}"));
        assert_eq!(found["root"], json!(root), "{found}");
        assert_eq!(found["digest"], json!(sha(text)), "{found}");
        assert_eq!(found["content"], json!(text), "{found}");
        assert_eq!(found["selectable"], json!(true), "{found}");
        assert_eq!(found["selected"], json!(false), "preselected: {found}");
        assert!(found["name"].is_string(), "{found}");
        assert!(found.get("pin").is_some(), "the pin status: {found}");
    }
    assert!(answer["snapshot_digest"].is_string(), "{answer}");
    assert_eq!(answer["partial"], json!(false), "{answer}");
}

/// The candidates carry every file's content: a caller with no key, an
/// unknown key, or a key that is not an admin's gets none of it.
#[tokio::test]
async fn the_candidates_are_refused_without_an_admin_key() {
    let bench = Bench::start_with_lock(&files(), LockFile::Absent).await;
    let item = item(&bench, MISSING).await;
    let id = item["id"].as_str().unwrap();
    let root = bench.root.path().to_str().expect("utf-8 root");
    for auth in [None, Some("Bearer another-key"), Some("Bearer plain-key")] {
        let (status, body) = candidates_as(&bench, id, auth).await;
        assert!(status.is_client_error(), "{auth:?}: {status} {body}");
        let text = body.to_string();
        for hidden in [root, "b.yaml", "first", "second", &sha(&files()[0].1)] {
            assert!(!text.contains(hidden), "{auth:?}: {hidden} in {text}");
        }
    }
}

/// Only the lock's own items have candidates: an unapproved capability's id is
/// not found on this route.
#[tokio::test]
async fn another_kind_of_item_has_no_candidates() {
    let bench = Bench::start(&[("b.yaml", cap("fresh", "a new one"))], &[]).await;
    let body = bench.listed("capability_unapproved").await;
    let id = of_kind(&body, "capability_unapproved")[0]["id"]
        .as_str()
        .expect("an id")
        .to_owned();
    let (status, reply) = candidates(&bench, &id).await;
    assert_eq!(status, StatusCode::NOT_FOUND, "{reply}");
}
