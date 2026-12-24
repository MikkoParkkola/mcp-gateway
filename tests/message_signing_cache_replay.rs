// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! #2352 (MIK-7406 SIGNING.3): a response served from the response cache or
//! from an idempotent replay is signed for THIS delivery, over THIS request's
//! nonce and id, never handed back with a stored signature.
//!
//! Each delivered wire is checked by the independent ECMAScript oracle
//! (`tests/common/signing_verifier.mjs`), not by the gateway's own signer. The
//! backend call count proves the second request really was served from the
//! cache or the replay store; without it these tests could pass on two plain
//! dispatches.

#![allow(
    clippy::disallowed_methods,
    reason = "test code reads the host clock (MIK-8202 AC.14)"
)]
#[path = "common/signing_gateway.rs"]
pub mod signing_gateway;
// `common/signing_gateway.rs` names `crate::yaml`, so every crate that
// includes it declares the module once, here.
#[path = "common/yaml.rs"]
mod yaml;

#[path = "common/signing_oracle.rs"]
mod signing_oracle;

use std::time::{Duration, SystemTime, UNIX_EPOCH};

use serde_json::{Value, json};
use signing_gateway::{BackendFixture, HttpGateway, KEY, fixture_config, invoke};

const KEY_ID: &str = "signing-test-current";
const IO_TIMEOUT: Duration = Duration::from_secs(30);
const IDEMPOTENCY_KEY_META: &str = "io.mcp-gateway/idempotency-key";
const BEARER: &str = "signing-replay-bearer-2352-0123456789abcdef";

fn backend_result() -> Value {
    json!({"content": [{"type": "text", "text": "signing cache sentinel"}]})
}

fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("system clock")
        .as_secs()
}

/// Verify `response` with the independent oracle, for `request_id` and `nonce`.
async fn verify(response: &Value, request_id: &str, nonce: &str) {
    let (accepted, stderr) = oracle(response, request_id, nonce).await;
    assert!(
        accepted,
        "oracle refused the {request_id} delivery: stderr={stderr} wire={response}"
    );
}

/// The oracle's verdict on `response`, and what it printed to stderr.
async fn oracle(response: &Value, request_id: &str, nonce: &str) -> (bool, String) {
    let input = json!({
        "wire": serde_json::to_string(response).expect("serialize delivered wire"),
        "options": {
            "key": KEY,
            "keyId": KEY_ID,
            "expectedId": {"kind": "string", "value": request_id},
            "expectedNonce": nonce,
            "now": now_unix()
        }
    });
    let run = signing_oracle::verify(&input, IO_TIMEOUT).await;
    let Some(status) = run.status else {
        panic!("{}", run.timeout_message());
    };
    (status.success(), run.stderr)
}

/// A fresh random nonce per request, made at run time rather than written
/// into the test: each `RandomState` is seeded anew, so no two calls repeat.
fn fresh_nonce() -> String {
    use std::hash::{BuildHasher as _, Hasher as _};
    format!(
        "{:016x}",
        std::collections::hash_map::RandomState::new()
            .build_hasher()
            .finish()
    )
}

/// A client that presents [`BEARER`] on every request.
fn bearer_client() -> reqwest::Client {
    let mut headers = reqwest::header::HeaderMap::new();
    headers.insert(
        reqwest::header::AUTHORIZATION,
        format!("Bearer {BEARER}").parse().expect("header"),
    );
    reqwest::Client::builder()
        .default_headers(headers)
        .timeout(IO_TIMEOUT)
        .build()
        .expect("client")
}

fn signature_of(response: &Value) -> String {
    response["result"]["_signature"]["sig"]
        .as_str()
        .unwrap_or_else(|| panic!("a signed result is required: {response}"))
        .to_owned()
}

/// Cache on: the second request is a cache hit, yet it carries a signature
/// over its own nonce and id, and the two signatures differ.
#[tokio::test]
async fn a_cache_hit_is_signed_for_its_own_nonce() {
    let backend = BackendFixture::start(backend_result()).await;
    let mut config = fixture_config(&backend.url);
    config["cache"] = json!({"enabled": true, "default_ttl": "5m", "max_entries": 100});
    let gateway = HttpGateway::start(config).await;
    let session = gateway.initialize().await;
    let cache_nonce_1 = fresh_nonce();
    let cache_nonce_2 = fresh_nonce();

    let first = gateway
        .call(
            &session,
            &invoke(json!("cache-1"), json!(cache_nonce_1), json!({})),
        )
        .await;
    let second = gateway
        .call(
            &session,
            &invoke(json!("cache-2"), json!(cache_nonce_2), json!({})),
        )
        .await;

    assert_eq!(
        backend.calls().len(),
        1,
        "the second request must be a cache hit, or this proves nothing: {second}"
    );
    // The hit says it is cached, and that member is inside what is signed:
    // the oracle below verifies the wire as delivered, marker included.
    let marker = |response: &Value| {
        response["result"]["_meta"]
            .get("io.mcp-gateway/cache")
            .cloned()
    };
    assert!(
        marker(&second).is_some(),
        "the hit carries no cache marker: {second}"
    );
    assert!(marker(&first).is_none(), "a live answer is marked: {first}");
    verify(&first, "cache-1", &cache_nonce_1).await;
    verify(&second, "cache-2", &cache_nonce_2).await;
    // The signature covers the marker: the hit with only its age changed is
    // refused, and refused for its MAC, not for a crash of the oracle.
    let mut aged = second.clone();
    let age = aged
        .pointer_mut("/result/_meta/io.mcp-gateway~1cache/age_secs")
        .unwrap_or_else(|| panic!("premise: the signed hit carries the marker: {second}"));
    *age = json!(9999);
    let (accepted, stderr) = oracle(&aged, "cache-2", &cache_nonce_2).await;
    assert!(!accepted, "a hit with a changed age verified: {aged}");
    assert!(
        stderr.contains("MAC mismatch"),
        "the oracle failed for another reason: {stderr}"
    );
    assert_ne!(signature_of(&first), signature_of(&second));
    gateway.stop().await;
}

/// A synchronous idempotent replay: the same key served from the replay store
/// is signed over the replaying request's own nonce and id.
#[tokio::test]
async fn an_idempotent_replay_is_signed_for_its_own_nonce() {
    let backend = BackendFixture::start(backend_result()).await;
    // An idempotency key needs a verified caller to scope it to, so auth is on.
    let mut config = fixture_config(&backend.url);
    config["auth"] = json!({"enabled": true, "bearer_token": BEARER});
    // Auth on requires the audit log (UPGRADING item 43).
    let audit = tempfile::tempdir().expect("audit dir");
    config["security"]["transparency_log"] =
        json!({"enabled": true, "path": audit.path().join("audit").join("log.jsonl")});
    let mut gateway = HttpGateway::start(config).await;
    gateway.client = bearer_client();
    let session = gateway.initialize().await;
    let replay_nonce_1 = fresh_nonce();
    let replay_nonce_2 = fresh_nonce();
    let keyed = |id: &str, nonce: &str| {
        let mut request = invoke(json!(id), json!(nonce), json!({}));
        request["params"]["_meta"] = json!({(IDEMPOTENCY_KEY_META): "signing-replay-key-2352"});
        request
    };

    let first = gateway
        .call(&session, &keyed("replay-1", &replay_nonce_1))
        .await;
    let second = gateway
        .call(&session, &keyed("replay-2", &replay_nonce_2))
        .await;

    assert_eq!(
        backend.calls().len(),
        1,
        "the second request must be an idempotent replay, or this proves nothing: {second}"
    );
    verify(&first, "replay-1", &replay_nonce_1).await;
    verify(&second, "replay-2", &replay_nonce_2).await;
    assert_ne!(signature_of(&first), signature_of(&second));
    gateway.stop().await;
}
