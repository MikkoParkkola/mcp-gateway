// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! `mcp-gateway api` rows, part validate: a capability save with the `validate`
//! query checks and writes nothing, so its failures are a read's.

use super::*;

/// The error a send returns when the connection died before the reply came.
fn reply_lost() -> AdminCallError {
    AdminCallError {
        detail: "peer hung up".to_owned(),
        kind: AdminFailureKind::ResponseLost,
        request_id: None,
        status: None,
    }
}

fn put_yaml(path: &str) -> ApiArgs {
    let mut put = args(path);
    put.method = ApiMethod::Put;
    put.data = Some("-".to_string());
    put
}

/// PUT of YAML to `path` whose reply never arrives: the outcome and each target sent.
async fn lost_put(path: &str) -> (CliOutcome, Vec<String>) {
    let wire = Mutex::new(Vec::new());
    let out = run_api_with(
        &put_yaml(path),
        "http://127.0.0.1:1",
        &LinkTls::default(),
        credential,
        || Ok(b"name: x\n".to_vec()),
        |sent| {
            let target = match sent.url.query() {
                Some(query) => format!("{}?{query}", sent.url.path()),
                None => sent.url.path().to_owned(),
            };
            wire.lock().expect("wire").push(target);
            async { Err(reply_lost()) }
        },
    )
    .await;
    (out, wire.into_inner().expect("wire"))
}

/// The gateway validates on a `validate` key of any value, an empty one too.
#[tokio::test]
async fn a_lost_reply_to_a_capability_save_validate_is_a_lost_read() {
    assert_lost_read("/ui/api/capabilities/x?validate=1").await;
}

#[tokio::test]
async fn a_lost_reply_to_a_bare_validate_key_is_a_lost_read() {
    assert_lost_read("/ui/api/capabilities/x?validate").await;
}

/// The key counts wherever it sits in the query, not only as its first pair.
#[tokio::test]
async fn a_lost_reply_with_validate_after_another_pair_is_a_lost_read() {
    assert_lost_read("/ui/api/capabilities/x?x=1&validate=1").await;
}

/// The gateway reads `validate=false` as present too: the key counts, not its value.
#[tokio::test]
async fn a_lost_reply_to_a_validate_key_valued_false_is_a_lost_read() {
    assert_lost_read("/ui/api/capabilities/x?validate=false").await;
}

/// The gateway decodes the query's keys (axum `Query` over `form_urlencoded`), as does
/// `Url::query_pairs`, so `%76alidate` is the `validate` key to both.
#[tokio::test]
async fn a_lost_reply_to_a_percent_encoded_validate_key_is_a_lost_read() {
    assert_lost_read("/ui/api/capabilities/x?%76alidate=1").await;
}

/// Only the exact key counts: another key whose value says `validate`, or the same
/// word in another case, is a plain save.
#[tokio::test]
async fn a_lost_reply_without_the_exact_validate_key_stays_uncertain() {
    for path in [
        "/ui/api/capabilities/x?mode=validate",
        "/ui/api/capabilities/x?Validate=1",
    ] {
        let (out, wire) = lost_put(path).await;
        assert_eq!(
            out.exit(),
            CliExit::UncertainOutcome,
            "{path}: {}",
            out.stderr()
        );
        assert_eq!(wire, [path], "{path}");
    }
}

async fn assert_lost_read(path: &str) {
    let (out, wire) = lost_put(path).await;
    assert_eq!(out.exit().code(), 5, "{path}: {}", out.stderr());
    assert!(out.stderr().contains("Repeat the read request."), "{path}");
    assert_eq!(wire, [path], "sent once, query as written");
}

/// A plain save may have been applied: its lost reply stays an uncertain write.
#[tokio::test]
async fn a_lost_reply_to_a_plain_capability_save_stays_uncertain() {
    let (out, wire) = lost_put("/ui/api/capabilities/x").await;
    assert_eq!(out.exit(), CliExit::UncertainOutcome, "{}", out.stderr());
    assert_eq!(out.exit().code(), 8);
    assert_eq!(wire, ["/ui/api/capabilities/x"]);
}

#[tokio::test]
async fn a_5xx_to_a_capability_save_validate_is_a_gateway_error() {
    let stand = stand_in(StatusCode::INTERNAL_SERVER_ERROR, "application/json", "{}").await;
    let out = run_api_with(
        &put_yaml("/ui/api/capabilities/x?validate=1"),
        &stand.base,
        &LinkTls::default(),
        credential,
        || Ok(b"name: x\n".to_vec()),
        send,
    )
    .await;
    assert_eq!(out.exit().code(), 6, "{}", out.stderr());
    let seen = stand.seen.lock().expect("requests");
    assert_eq!(seen.len(), 1, "sent once");
    assert_eq!(seen[0].method, reqwest::Method::PUT);
    assert_eq!(seen[0].path, "/ui/api/capabilities/x?validate=1");
}
