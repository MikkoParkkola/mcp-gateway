// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! The browser variant of `DELETE /accounts/v1/connections/{account_id}`
//! (design §8.3, rows T-REV browser half and the conflicting-credential
//! rule): the Open `WebUI` session names the principal, same-origin only.

use super::*;
use crate::test_pause::within;

fn browser_delete(account: &str, token: &str) -> axum::http::request::Builder {
    Request::delete(format!("/accounts/v1/connections/{account}"))
        .header("host", HOSTED_HOST)
        .header("origin", "https://chat.fixture.test")
        .header("sec-fetch-site", "same-origin")
        .header("sec-fetch-mode", "cors")
        .header("sec-fetch-dest", "empty")
        .header("cookie", cookie_of(token))
}

async fn json_of(gw: &Gateway, request: Request<Body>) -> (StatusCode, Value) {
    let (status, _, body) = send(gw, request).await;
    (status, serde_json::from_str(&body).unwrap_or(Value::Null))
}

/// T-REV (browser credential): A's own session revokes A's grant at the
/// provider and leaves B connected.
#[tokio::test(flavor = "multi_thread")]
async fn t_rev_browser_session_revokes_only_its_own_account() {
    // GIVEN
    let (_owui, gw) = journey_gateway(RevocationEndpoint::Configured).await;
    let alice = begin(&gw, ALICE, ALICE_TOKEN, WORK).await;
    assert_outcome(&complete(&gw, &alice).await, "connected");
    let bob = begin(&gw, BOB, BOB_TOKEN, WORK).await;
    assert_outcome(&complete(&gw, &bob).await, "connected");
    // WHEN
    let request = browser_delete(WORK, ALICE_TOKEN)
        .body(Body::empty())
        .unwrap();
    let (status, body) = json_of(&gw, request).await;
    // THEN
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(
        body,
        json!({"schema_version": "accounts.v1", "account_id": WORK, "status": "revoked",
               "provider_revocation": "confirmed"})
    );
    let sent: Vec<String> = gw.fixture.received().into_iter().map(|(t, _)| t).collect();
    assert!(
        sent.contains(&"fresh-refresh-1-5c1d".to_owned()),
        "{sent:?}"
    );
    assert!(
        !sent.iter().any(|token| token.contains("-2-")),
        "B's tokens: {sent:?}"
    );
    assert_eq!(gw.fixture.state(&key_of(&gw, ALICE, WORK)).await, "revoked");
    assert_eq!(gw.fixture.state(&key_of(&gw, BOB, WORK)).await, "connected");
}

/// Runs the manage page's own script under node with `fetch` answering `body`,
/// clicks Disconnect, and returns the button's text and the text put after it.
/// As in a browser, a redirect is followed to some other page's 200 unless the
/// script asks for an error.
async fn shown_for(status: StatusCode, body: &str) -> (String, String) {
    let program = format!(
        r"
let click, label = 'Disconnect', after = '';
const button = {{
  dataset: {{ account: 'work' }},
  set textContent(text) {{ label = text; }},
  after(text) {{ after += text; }},
  addEventListener(_, handler) {{ click = handler; }},
}};
globalThis.document = {{ querySelectorAll: () => [button] }};
globalThis.fetch = async (_, options) => {{
  if ({status} !== 302) return new Response({body}, {{ status: {status} }});
  if (options.redirect === 'error') throw new TypeError('redirected');
  return new Response('another page');
}};
{script}
await click();
console.log(JSON.stringify([label, after]));
",
        body = json!(body),
        status = status.as_u16(),
        script = include_str!("../../accounts/complete.js"),
    );
    let mut node = tokio::process::Command::new("node");
    node.args(["--input-type=module", "-e", &program])
        .kill_on_drop(true);
    let ran = within("the page's script", node.output())
        .await
        .expect("this row runs the page's script, so node must be on PATH");
    assert!(
        ran.status.success(),
        "{}",
        String::from_utf8_lossy(&ran.stderr)
    );
    serde_json::from_slice(&ran.stdout).expect("one JSON line")
}

/// The page repeats what the gateway's own answer says about the provider: a
/// plain "Disconnected" only when nothing can be left there, else a warning
/// that the access may still be active and where to remove it.
#[tokio::test(flavor = "multi_thread")]
async fn the_page_warns_when_the_provider_may_still_grant_access() {
    for (endpoint, answer, outcome, warned) in [
        (RevocationEndpoint::Configured, 200, "confirmed", false),
        (RevocationEndpoint::Configured, 503, "failed", true),
        (RevocationEndpoint::Absent, 200, "unsupported", true),
    ] {
        // GIVEN
        let (_owui, gw) = journey_gateway(endpoint).await;
        let alice = begin(&gw, ALICE, ALICE_TOKEN, WORK).await;
        assert_outcome(&complete(&gw, &alice).await, "connected");
        gw.fixture.answer(answer);
        // WHEN
        let request = browser_delete(WORK, ALICE_TOKEN)
            .body(Body::empty())
            .unwrap();
        let (status, _, body) = send(&gw, request).await;
        let (label, after) = shown_for(status, &body).await;
        // THEN
        assert_eq!(status, StatusCode::OK, "{body}");
        assert!(body.contains(&format!("\"{outcome}\"")), "{body}");
        assert_eq!(label, "Disconnected", "{outcome}");
        assert_eq!(after.contains("may still be active"), warned, "{after}");
        assert_eq!(
            after.contains("myaccount.google.com/connections"),
            warned,
            "{after}"
        );
    }
}

/// The answers the row above does not produce: Google deliberately not asked,
/// nothing held to revoke, a cut-off answer, a refused disconnect, a redirect,
/// after which nobody knows whether anything was disconnected, and a 503 for
/// the audit record alone, when the account is already disconnected.
#[tokio::test(flavor = "multi_thread")]
async fn the_page_never_claims_more_than_the_answer_says() {
    for (status, body, label, warned) in [
        (
            StatusCode::OK,
            r#"{"provider_revocation":"not_sent"}"#,
            "Disconnected",
            true,
        ),
        (
            StatusCode::OK,
            r#"{"provider_revocation":"not_applicable"}"#,
            "Disconnected",
            false,
        ),
        (StatusCode::OK, "{", "Disconnected", true),
        (
            StatusCode::SERVICE_UNAVAILABLE,
            "{}",
            "Failed; reload and retry",
            false,
        ),
        (StatusCode::FOUND, "", "Failed; reload and retry", false),
        (
            StatusCode::SERVICE_UNAVAILABLE,
            r#"{"schema_version":"accounts.v1","error":{"code":"audit_unavailable","message":"audit_unavailable","retryable":true},"local_status":"revoked","provider_revocation":"failed"}"#,
            "Disconnected",
            true,
        ),
        (
            StatusCode::SERVICE_UNAVAILABLE,
            r#"{"schema_version":"accounts.v1","error":{"code":"audit_unavailable","message":"audit_unavailable","retryable":true},"local_status":"revoked","provider_revocation":"confirmed"}"#,
            "Disconnected",
            false,
        ),
    ] {
        let (shown, after) = shown_for(status, body).await;
        assert_eq!(shown, label, "{body}");
        assert_eq!(after.contains("may still be active"), warned, "{body}");
    }
}

/// §8.3: both credentials at once, a missing `Origin`, and no credential are
/// each refused in the §9.1 envelope, and nothing is revoked.
#[tokio::test(flavor = "multi_thread")]
async fn browser_delete_refuses_conflicting_or_missing_credentials() {
    // GIVEN
    let (_owui, gw) = journey_gateway(RevocationEndpoint::Configured).await;
    let alice = begin(&gw, ALICE, ALICE_TOKEN, WORK).await;
    assert_outcome(&complete(&gw, &alice).await, "connected");
    let both = browser_delete(WORK, ALICE_TOKEN)
        .header("authorization", format!("Bearer {API_KEY}"))
        .header("x-openwebui-assertion", assertion(ALICE))
        .body(Body::empty())
        .unwrap();
    let no_origin = Request::delete(format!("/accounts/v1/connections/{WORK}"))
        .header("host", HOSTED_HOST)
        .header("sec-fetch-site", "same-origin")
        .header("cookie", cookie_of(ALICE_TOKEN))
        .body(Body::empty())
        .unwrap();
    let anonymous = Request::delete(format!("/accounts/v1/connections/{WORK}"))
        .body(Body::empty())
        .unwrap();
    // WHEN
    let refusals = [
        (json_of(&gw, both).await, StatusCode::FORBIDDEN, "forbidden"),
        (
            json_of(&gw, no_origin).await,
            StatusCode::FORBIDDEN,
            "forbidden",
        ),
        (
            json_of(&gw, anonymous).await,
            StatusCode::UNAUTHORIZED,
            "unauthenticated",
        ),
    ];
    // THEN
    for ((status, body), expected, code) in refusals {
        assert_eq!(status, expected, "{body}");
        assert_eq!(body["schema_version"], "accounts.v1", "{body}");
        assert_eq!(body["error"]["code"], code, "{body}");
    }
    assert!(gw.fixture.received().is_empty());
    assert_eq!(
        gw.fixture.state(&key_of(&gw, ALICE, WORK)).await,
        "connected"
    );
}

/// A session cookie Open `WebUI` does not recognise names no principal: 401
/// in the §9.1 envelope, and the connected grant is untouched.
#[tokio::test(flavor = "multi_thread")]
async fn browser_delete_with_a_rejected_session_is_unauthenticated() {
    // GIVEN
    let (_owui, gw) = journey_gateway(RevocationEndpoint::Configured).await;
    let alice = begin(&gw, ALICE, ALICE_TOKEN, WORK).await;
    assert_outcome(&complete(&gw, &alice).await, "connected");
    let request = browser_delete(WORK, "owui-session-stranger-1f2e")
        .body(Body::empty())
        .unwrap();
    // WHEN
    let (status, body) = json_of(&gw, request).await;
    // THEN
    assert_eq!(status, StatusCode::UNAUTHORIZED, "{body}");
    assert_eq!(body["schema_version"], "accounts.v1", "{body}");
    assert_eq!(body["error"]["code"], "unauthenticated", "{body}");
    assert!(gw.fixture.received().is_empty());
    assert_eq!(
        gw.fixture.state(&key_of(&gw, ALICE, WORK)).await,
        "connected"
    );
}

/// A bare API key authenticates the call but is not a principal: with no
/// adapter assertion the API half refuses, and nothing is revoked.
#[tokio::test(flavor = "multi_thread")]
async fn api_delete_without_an_adapter_assertion_is_unauthenticated() {
    // GIVEN
    let (_owui, gw) = journey_gateway(RevocationEndpoint::Configured).await;
    let alice = begin(&gw, ALICE, ALICE_TOKEN, WORK).await;
    assert_outcome(&complete(&gw, &alice).await, "connected");
    let request = Request::delete(format!("/accounts/v1/connections/{WORK}"))
        .header("authorization", format!("Bearer {API_KEY}"))
        .body(Body::empty())
        .unwrap();
    // WHEN
    let (status, body) = json_of(&gw, request).await;
    // THEN
    assert_eq!(status, StatusCode::UNAUTHORIZED, "{body}");
    assert_eq!(body["error"]["code"], "unauthenticated", "{body}");
    assert!(gw.fixture.received().is_empty());
    assert_eq!(
        gw.fixture.state(&key_of(&gw, ALICE, WORK)).await,
        "connected"
    );
}
