// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! Form-shape tests for the consent-journey half of the provider: the authorize
//! URL, the authorization-code exchange and RFC 7009 revocation.
//!
//! Same fixtures as the refresh rows, so the same limits apply: these prove the
//! request each call COMPOSES and the endpoint it is sent to, never the wire.
//! Queries are parsed, not string-compared, and every pinned key is asserted to
//! appear exactly once -- a duplicate `state` or `code_challenge_method` is the
//! defect an appended "extra" parameter would introduce.

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use sha2::{Digest as _, Sha256};

use super::super::consent_identity::{ConsentIdentity, nonce_for};
use super::super::grant_flow::{
    ProviderRevocation, TokenTypeHint, code_challenge_s256, new_code_verifier, new_state,
    revoke_tokens,
};
use super::*;
use crate::key_server::email_trust::GoogleDomains;
use crate::personal_accounts::{AccountError, JourneyError, JourneyRefusal};

const REDIRECT: &str = "https://gateway.example.com/oauth/callback";
const SCOPE: &str = "https://www.googleapis.com/auth/drive.readonly";
const STATE: &str = "state-0123456789";
/// The journey's sealed PKCE verifier; the URL carries only values derived
/// from it.
const VERIFIER: &str = "verifier-abcdef";

const GOOGLE_EXTRA: &str = r#"{"access_type":"offline","prompt":"consent"}"#;

/// Google at its RFC 8414 location, with `authorize_extra` parsed through the
/// config type itself, so the rows exercise the vocabulary operators write.
async fn extras_rig(extra: &str, send_resource: bool) -> (Trace, TestProvider) {
    let mut d = descriptor(GOOGLE_ISSUER, RESOURCE, send_resource);
    d.authorize_extra = Some(serde_json::from_str(extra).expect("closed extra parses"));
    let http = TraceHttp::new(vec![(GOOGLE_RFC8414, ok(&google_doc()))], token_ok(""));
    expect_bootstrap(vec![("workspace", d)], http, NOW).await
}

/// Every query value for `key`, in order.
fn values(url: &url::Url, key: &str) -> Vec<String> {
    url.query_pairs()
        .filter(|(k, _)| k == key)
        .map(|(_, v)| v.into_owned())
        .collect()
}

fn one(url: &url::Url, key: &str) -> String {
    let found = values(url, key);
    assert_eq!(found.len(), 1, "`{key}` must appear exactly once in {url}");
    found[0].clone()
}

fn sorted(form: &[(String, String)]) -> Vec<(String, String)> {
    let mut form = form.to_vec();
    form.sort();
    form
}

fn pairs(expected: &[(&str, &str)]) -> Vec<(String, String)> {
    let mut form: Vec<_> = expected
        .iter()
        .map(|(k, v)| ((*k).to_string(), (*v).to_string()))
        .collect();
    form.sort();
    form
}

/// Google shape: resource withheld, offline access and forced consent. The
/// base is the PINNED endpoint and building the URL touches no transport and
/// reads no secret -- a client secret has no business near a browser URL.
#[tokio::test]
async fn authorize_url_is_the_pinned_endpoint_with_every_pinned_parameter_once() {
    let (trace, provider) = extras_rig(GOOGLE_EXTRA, false).await;
    let before = trace.all().len();

    let url = provider
        .authorize_url_for_verifier("workspace", STATE, VERIFIER, &GoogleDomains::default())
        .expect("managed descriptor builds an authorize URL");

    assert_eq!(url.as_str().split('?').next(), Some(GOOGLE_AUTH));
    assert_eq!(one(&url, "response_type"), "code");
    assert_eq!(one(&url, "client_id"), CLIENT_ID);
    assert_eq!(one(&url, "redirect_uri"), REDIRECT);
    // A Google descriptor also asks which account consents.
    assert_eq!(one(&url, "scope"), format!("{SCOPE} openid"));
    assert_eq!(one(&url, "nonce"), nonce_for(VERIFIER));
    assert_eq!(one(&url, "nonce").len(), 43);
    assert_ne!(one(&url, "nonce"), code_challenge_s256(VERIFIER));
    assert!(
        !url.as_str().contains(VERIFIER),
        "the verifier stays in custody"
    );
    assert_eq!(one(&url, "state"), STATE);
    assert_eq!(one(&url, "code_challenge"), code_challenge_s256(VERIFIER));
    assert_eq!(one(&url, "code_challenge_method"), "S256");
    assert_eq!(one(&url, "access_type"), "offline");
    assert_eq!(one(&url, "prompt"), "consent select_account");
    assert!(
        values(&url, "resource").is_empty(),
        "explicit false omits it"
    );
    assert!(values(&url, "include_granted_scopes").is_empty());
    assert!(!url.as_str().contains(SECRET_VALUE));
    assert_eq!(trace.all().len(), before, "no HTTP and no secret read");
}

/// `resource` follows the descriptor's declared boolean; an undeclared one is
/// refused rather than defaulted. Scopes are space-joined. No extra adds
/// nothing, and every closed value renders its wire spelling.
#[tokio::test]
async fn authorize_url_honours_send_resource_parameter_and_the_closed_extras() {
    let mut d = descriptor(GOOGLE_ISSUER, RESOURCE, true);
    d.scopes = Some(vec!["a.read".to_string(), "b.write".to_string()]);
    let mut undeclared = descriptor(LOGIN_ISSUER, RESOURCE, true);
    undeclared.authorization_endpoint = Some("https://login.example.com/authorize".into());
    undeclared.token_endpoint = Some(LOGIN_TOKEN.into());
    undeclared.revocation_endpoint = None;
    undeclared.send_resource_parameter = None;
    let login_doc = format!(
        r#"{{"issuer":"{LOGIN_ISSUER}","authorization_endpoint":"https://login.example.com/authorize","token_endpoint":"{LOGIN_TOKEN}","code_challenge_methods_supported":["S256"]}}"#
    );
    let http = TraceHttp::new(
        vec![
            (GOOGLE_RFC8414, ok(&google_doc())),
            (LOGIN_RFC8414, ok(&login_doc)),
        ],
        token_ok(""),
    );
    let (_, provider) =
        expect_bootstrap(vec![("workspace", d), ("login", undeclared)], http, NOW).await;

    let url = provider
        .authorize_url_for_verifier("workspace", STATE, VERIFIER, &GoogleDomains::default())
        .expect("declared true builds");
    assert_eq!(one(&url, "resource"), RESOURCE);
    assert_eq!(one(&url, "scope"), "a.read b.write openid");
    for key in ["access_type", "include_granted_scopes"] {
        assert!(values(&url, key).is_empty(), "no extra adds no `{key}`");
    }
    assert_eq!(one(&url, "prompt"), "select_account", "Google always");

    let rows = [
        (
            r#"{"access_type":"online","prompt":"select_account","include_granted_scopes":true}"#,
            [
                ("access_type", "online"),
                ("prompt", "select_account"),
                ("include_granted_scopes", "true"),
            ],
        ),
        (
            r#"{"prompt":"none","include_granted_scopes":false,"access_type":"offline"}"#,
            [
                ("access_type", "offline"),
                // Google is never asked for a silent connect.
                ("prompt", "select_account"),
                ("include_granted_scopes", "false"),
            ],
        ),
    ];
    for (extra, expected) in rows {
        let (_, provider) = extras_rig(extra, false).await;
        let url = provider
            .authorize_url_for_verifier("workspace", STATE, VERIFIER, &GoogleDomains::default())
            .expect("extras build");
        for (key, value) in expected {
            assert_eq!(one(&url, key), value, "{extra}");
        }
        assert_eq!(one(&url, "state"), STATE, "an extra never shadows state");
    }

    let any = GoogleDomains::default();
    assert_eq!(
        provider.authorize_url_for_verifier("login", STATE, VERIFIER, &any),
        Err(JourneyError::Storage(AccountError::InvalidConfiguration)),
        "undeclared send_resource_parameter is refused, not defaulted"
    );
    assert_eq!(
        provider.authorize_url_for_verifier("other-account", STATE, VERIFIER, &any),
        Err(JourneyError::Storage(AccountError::InvalidConfiguration))
    );
}

/// The provider over a Google document announcing `methods` as its PKCE
/// methods, or leaving the field out for `None`.
async fn announcing_rig(methods: Option<&[&str]>) -> (Trace, TestProvider) {
    let mut doc: serde_json::Value = serde_json::from_str(&google_doc()).unwrap();
    doc.as_object_mut()
        .unwrap()
        .remove("code_challenge_methods_supported");
    if let Some(methods) = methods {
        doc["code_challenge_methods_supported"] = methods.into();
    }
    let http = TraceHttp::new(vec![(GOOGLE_RFC8414, ok(&doc.to_string()))], token_ok(""));
    let d = descriptor(GOOGLE_ISSUER, RESOURCE, false);
    expect_bootstrap(vec![("workspace", d)], http, NOW).await
}

/// A provider that announces no PKCE methods, or only `plain`, gets no
/// sign-in; the log names the account and the fix. A person already signed in
/// there still renews: only the sign-in is refused, never the bootstrap.
#[test]
fn a_provider_without_s256_refuses_sign_in_and_still_renews() {
    for methods in [None, Some(&["plain"][..])] {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let (_, provider) = runtime.block_on(announcing_rig(methods));

        let (refused, logged) = crate::test_log_capture::capture_warnings(|| {
            let any = GoogleDomains::default();
            provider.authorize_url_for_verifier("workspace", STATE, VERIFIER, &any)
        });

        assert_eq!(
            refused,
            Err(JourneyError::Refused(
                JourneyRefusal::SignInServerUnsupported
            )),
            "{methods:?}"
        );
        for part in [
            "workspace",
            "does not announce S256",
            "Ask that server's operator to support S256, then list it",
        ] {
            assert!(logged.contains(part), "{methods:?}: {part:?} in {logged}");
        }

        let renewed = runtime
            .block_on(provider.refresh(&account("workspace", GOOGLE_ISSUER, RESOURCE), &grant()))
            .expect("a signed-in person still renews");
        assert_eq!(renewed.access_token, "fresh-access", "{methods:?}");
    }
}

/// S256 alone, or beside `plain`, builds the sign-in URL.
#[tokio::test]
async fn a_provider_announcing_s256_gets_a_sign_in() {
    for methods in [&["S256"][..], &["plain", "S256"][..]] {
        let (_, provider) = announcing_rig(Some(methods)).await;
        let url = provider
            .authorize_url_for_verifier("workspace", STATE, VERIFIER, &GoogleDomains::default())
            .expect("S256 is announced");
        assert_eq!(one(&url, "code_challenge_method"), "S256", "{methods:?}");
    }
}

/// 256 bits of state: 43 unpadded URL-safe characters that decode to exactly
/// 32 bytes, fresh per call.
#[test]
fn state_is_256_bits_of_url_safe_randomness() {
    let (a, b) = (new_state(), new_state());
    assert_eq!(a.len(), 43);
    assert_eq!(URL_SAFE_NO_PAD.decode(&a).map(|bytes| bytes.len()), Ok(32));
    assert_ne!(a, b);
}

/// S256 against the RFC 7636 Appendix B vector, and a fresh verifier is a
/// 43-character, 256-bit value whose challenge is its own SHA-256.
#[test]
fn code_challenge_is_s256_and_the_verifier_is_256_bits() {
    assert_eq!(
        code_challenge_s256("dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"),
        "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"
    );
    let (a, b) = (new_code_verifier(), new_code_verifier());
    assert_eq!(a.len(), 43);
    assert_eq!(URL_SAFE_NO_PAD.decode(&a).map(|bytes| bytes.len()), Ok(32));
    assert_ne!(a, b);
    assert_eq!(
        code_challenge_s256(&a),
        URL_SAFE_NO_PAD.encode(Sha256::digest(a.as_bytes()))
    );
}

/// The exchange form is exactly RFC 6749 §4.1.3 plus PKCE and client
/// authentication, sent to the PINNED token endpoint, with the same
/// `redirect_uri` the authorize URL carried. `resource` follows the declared
/// boolean. The secret is read only after the pinned snapshot existed.
#[tokio::test]
async fn exchange_posts_the_authorization_code_form_to_the_pinned_token_endpoint() {
    let issued = token_ok(r#","refresh_token":"fresh-refresh""#);
    let (trace, provider) = google_rig(issued, false, NOW).await;
    let authorize = provider
        .authorize_url_for_verifier("workspace", STATE, VERIFIER, &GoogleDomains::default())
        .expect("authorize URL");

    let exchanged = provider
        .exchange_code("workspace", "code-xyz", "verifier-abc")
        .await
        .expect("200 maps to tokens");
    // A Google answer without an ID token proves no account.
    assert_eq!(exchanged.identity, ConsentIdentity::Unverified);
    let tokens = exchanged.tokens;

    assert_eq!(tokens.access_token, "fresh-access");
    assert_eq!(tokens.refresh_token.as_deref(), Some("fresh-refresh"));
    assert_eq!(tokens.expires_at, NOW + 3600);
    let sent = trace.token_calls();
    assert_eq!(sent.len(), 1);
    assert_eq!(sent[0].0, GOOGLE_TOKEN);
    let redirect = one(&authorize, "redirect_uri");
    assert_eq!(
        sorted(&sent[0].1),
        pairs(&[
            ("grant_type", "authorization_code"),
            ("code", "code-xyz"),
            ("redirect_uri", &redirect),
            ("client_id", CLIENT_ID),
            ("code_verifier", "verifier-abc"),
            ("client_secret", SECRET_VALUE),
        ])
    );
    let calls = trace.all();
    let secret_at = calls.iter().position(|c| matches!(c, Call::Secret(_)));
    let last_metadata = calls.iter().rposition(|c| matches!(c, Call::Metadata(_)));
    assert!(
        secret_at > last_metadata,
        "secret read after pinning: {calls:?}"
    );

    let (with_trace, with_provider) = google_rig(token_ok(""), true, NOW).await;
    with_provider
        .exchange_code("workspace", "code-xyz", "verifier-abc")
        .await
        .expect("200 maps to tokens");
    let (_, form) = with_trace.token_calls().remove(0);
    assert!(form.contains(&("resource".into(), RESOURCE.into())));
}

/// Refusals map through the refresh mapping: `invalid_grant` stays distinct,
/// any other failure is `Unavailable`, and an unconfigured account sends
/// nothing.
#[tokio::test]
async fn exchange_refusals_map_like_refresh_and_unconfigured_accounts_send_nothing() {
    let (_, provider) = google_rig(status(400, r#"{"error":"invalid_grant"}"#), false, NOW).await;
    assert_eq!(
        provider.exchange_code("workspace", "c", "v").await,
        Err(ProviderRefreshError::InvalidGrant)
    );
    let (trace, provider) = google_rig(status(503, "upstream detail"), false, NOW).await;
    assert_eq!(
        provider.exchange_code("workspace", "c", "v").await,
        Err(ProviderRefreshError::Unavailable)
    );
    assert_eq!(
        trace.token_calls().len(),
        1,
        "the refusal came from the POST"
    );
    assert_eq!(
        provider.exchange_code("other-account", "c", "v").await,
        Err(ProviderRefreshError::Unavailable)
    );
    assert_eq!(
        trace.token_calls().len(),
        1,
        "unconfigured account: no POST"
    );
}

/// RFC 7009 §2.1: the token, its hint and client authentication, posted to the
/// PINNED revocation endpoint; 200 confirms.
#[tokio::test]
async fn revoke_posts_the_rfc7009_form_to_the_pinned_revocation_endpoint() {
    let (trace, provider) = google_rig(ok(""), false, NOW).await;

    let refresh = provider
        .revoke_token("workspace", REFRESH_TOKEN, TokenTypeHint::RefreshToken)
        .await;
    let access = provider
        .revoke_token("workspace", "access-1", TokenTypeHint::AccessToken)
        .await;

    assert_eq!(
        (refresh, access),
        (ProviderRevocation::Confirmed, ProviderRevocation::Confirmed)
    );
    let sent = trace.token_calls();
    assert_eq!(sent.len(), 2);
    assert_eq!(sent[0].0, GOOGLE_REVOKE);
    assert_eq!(
        sorted(&sent[0].1),
        pairs(&[
            ("token", REFRESH_TOKEN),
            ("token_type_hint", "refresh_token"),
            ("client_id", CLIENT_ID),
            ("client_secret", SECRET_VALUE),
        ])
    );
    assert_eq!(sent[1].0, GOOGLE_REVOKE, "the access token too");
    assert!(sent[1].1.contains(&("token".into(), "access-1".into())));
    assert!(
        sent[1]
            .1
            .contains(&("token_type_hint".into(), "access_token".into()))
    );
}

/// Anything but 200 or 400 `invalid_token`, a transport failure, or an account
/// the provider does not manage is `Failed` -- never `Confirmed`.
#[tokio::test]
async fn revoke_reports_failed_for_every_non_confirmation() {
    let outcomes = [
        status(400, r#"{"error":"unsupported_token_type"}"#),
        status(400, r#"{"error":"invalid_request"}"#),
        status(400, r#"{"error":"invalid_client"}"#),
        status(400, ""),
        status(400, "invalid_token"),
        status(401, r#"{"error":"invalid_token"}"#),
        status(503, r#"{"error":"invalid_token"}"#),
        status(503, ""),
        Err(HttpError::Terminal(TerminalFailure::Unclassified)),
    ];
    for outcome in outcomes {
        let (trace, provider) = google_rig(outcome.clone(), false, NOW).await;
        let revoked = provider
            .revoke_token("workspace", REFRESH_TOKEN, TokenTypeHint::RefreshToken)
            .await;
        assert_eq!(revoked, ProviderRevocation::Failed, "{outcome:?}");
        assert_eq!(
            trace.token_calls().len(),
            1,
            "{outcome:?} came from the POST"
        );
    }
    let (trace, provider) = google_rig(ok(""), false, NOW).await;
    let revoked = provider
        .revoke_token("other-account", REFRESH_TOKEN, TokenTypeHint::RefreshToken)
        .await;
    assert_eq!(revoked, ProviderRevocation::Failed);
    assert!(trace.token_calls().is_empty());
}

/// Log lines emitted while `run` executes. `set_default` is thread-local,
/// so this relies on `#[tokio::test]`'s current-thread runtime.
async fn logged(run: impl std::future::Future<Output = ()>) -> String {
    use std::sync::{Arc, Mutex};
    #[derive(Clone, Default)]
    struct Sink(Arc<Mutex<Vec<u8>>>);
    impl std::io::Write for Sink {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(buf);
            Ok(buf.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    // A callsite first reached with no subscriber caches "never", which skips
    // its field expressions here too; a TRACE-level global keeps interest live.
    crate::test_log_capture::keep_interest_open();
    let sink = Sink::default();
    let writer = sink.clone();
    let subscriber = tracing_subscriber::fmt()
        .without_time()
        .with_ansi(false)
        .with_writer(move || writer.clone())
        .finish();
    let guard = tracing::subscriber::set_default(subscriber);
    run.await;
    drop(guard);
    String::from_utf8(sink.0.lock().unwrap().clone()).unwrap()
}

/// A client secret that no longer resolves ends the revocation before any
/// request: the pinned endpoint never receives a half-authenticated form.
#[tokio::test]
async fn revoke_without_a_resolvable_client_secret_posts_nothing() {
    let mut descriptor = descriptor(GOOGLE_ISSUER, RESOURCE, false);
    descriptor.client_secret_ref = Some("env:ABSENT_CLIENT_SECRET".to_string());
    let http = TraceHttp::new(
        vec![
            (GOOGLE_RFC8414, status(404, "")),
            (GOOGLE_OIDC, ok(&google_doc())),
        ],
        ok(""),
    );
    let (trace, provider) = expect_bootstrap(vec![("workspace", descriptor)], http, NOW).await;

    let lines = logged(async {
        let revoked = provider
            .revoke_token("workspace", REFRESH_TOKEN, TokenTypeHint::RefreshToken)
            .await;
        assert_eq!(revoked, ProviderRevocation::Failed);
    })
    .await;

    assert!(trace.token_calls().is_empty(), "no POST left the process");
    assert!(lines.contains("client credentials unavailable"), "{lines}");
    assert!(!lines.contains(REFRESH_TOKEN), "{lines}");
}

/// A refused revocation names the provider's HTTP status and OAuth error
/// code, so the operator can tell a revoked grant from a rejected request;
/// the token, the client secret and free-text descriptions never appear.
#[tokio::test]
async fn a_refused_revocation_logs_the_status_and_error_code_only() {
    let body = r#"{"error":"invalid_client","error_description":"echo refresh-SECRET-1"}"#;
    let (_trace, provider) = google_rig(status(400, body), false, NOW).await;

    let lines = logged(async {
        let revoked = provider
            .revoke_token("workspace", REFRESH_TOKEN, TokenTypeHint::RefreshToken)
            .await;
        assert_eq!(revoked, ProviderRevocation::Failed);
    })
    .await;

    assert!(lines.contains("status=400"), "{lines}");
    assert!(lines.contains("invalid_client"), "{lines}");
    for secret in [REFRESH_TOKEN, SECRET_VALUE, "echo refresh-SECRET-1"] {
        assert!(!lines.contains(secret), "{secret} leaked: {lines}");
    }
}

/// RFC 7009 §2.2 answers 200 for an invalid token; Google answers 400
/// `invalid_token` for one it already revoked (the access token after its
/// refresh token). The token is unusable either way, so that exact pair is a
/// confirmation, logged without the token or the provider's description.
#[tokio::test]
async fn revoke_treats_400_invalid_token_as_already_revoked() {
    let body = r#"{"error":"invalid_token","error_description":"echo access-SECRET-2"}"#;
    let (trace, provider) = google_rig(status(400, body), false, NOW).await;

    let lines = logged(async {
        let revoked = provider
            .revoke_token("workspace", "access-1", TokenTypeHint::AccessToken)
            .await;
        assert_eq!(revoked, ProviderRevocation::Confirmed);
    })
    .await;

    assert_eq!(trace.token_calls().len(), 1);
    assert!(lines.contains("already invalid"), "{lines}");
    assert!(!lines.contains("refused"), "{lines}");
    for secret in ["access-1", SECRET_VALUE, "echo access-SECRET-2"] {
        assert!(!lines.contains(secret), "{secret} leaked: {lines}");
    }
}

/// An error code outside RFC 6749's plain vocabulary is not echoed.
#[tokio::test]
async fn an_unexpected_revocation_error_code_is_not_echoed() {
    let body = r#"{"error":"bad \"code\" with spaces"}"#;
    let (_trace, provider) = google_rig(status(400, body), false, NOW).await;

    let lines = logged(async {
        provider
            .revoke_token("workspace", REFRESH_TOKEN, TokenTypeHint::RefreshToken)
            .await;
    })
    .await;

    assert!(lines.contains("status=400"), "{lines}");
    assert!(lines.contains("unrecognized"), "{lines}");
    assert!(!lines.contains("with spaces"), "{lines}");
}

/// A request that never got an answer is named as such, with no token or
/// client secret in the line.
#[tokio::test]
async fn a_failed_revocation_request_logs_no_request_material() {
    let failure = Err(HttpError::Retryable(RetrievalFailure::Unreachable));
    let (_trace, provider) = google_rig(failure, false, NOW).await;

    let lines = logged(async {
        let revoked = provider
            .revoke_token("workspace", REFRESH_TOKEN, TokenTypeHint::RefreshToken)
            .await;
        assert_eq!(revoked, ProviderRevocation::Failed);
    })
    .await;

    assert!(lines.contains("revocation request failed"), "{lines}");
    assert!(lines.contains("Unreachable"), "{lines}");
    for secret in [REFRESH_TOKEN, SECRET_VALUE] {
        assert!(!lines.contains(secret), "{secret} leaked: {lines}");
    }
}

/// Disconnecting an account the provider offers no way to revoke leaves a line
/// that names the account and the reason.
#[tokio::test]
async fn an_account_that_cannot_be_revoked_is_named_in_the_log() {
    let mut account = descriptor(GOOGLE_ISSUER, RESOURCE, false);
    account.revocation_endpoint = None;
    let document = google_doc().replace("\"revocation_endpoint\"", "\"nothing\"");
    let answers = TraceHttp::new(vec![(GOOGLE_RFC8414, ok(&document))], ok(""));
    let (_trace, mail) = expect_bootstrap(vec![("mail", account)], answers, NOW).await;
    let tokens = [
        (REFRESH_TOKEN, TokenTypeHint::RefreshToken),
        ("access-token-alpha", TokenTypeHint::AccessToken),
    ];
    let log = logged(async {
        let outcome = mail.revoke_each("mail", &tokens).await;
        assert_eq!(outcome, ProviderRevocation::Unsupported);
    })
    .await;
    let line = log.lines().find(|l| l.contains("no revocation endpoint"));
    let named = line.is_some_and(|l| l.contains(r#" account_id="mail""#));
    assert!(named, "mail: a line names the account and the reason");
    for (token, hint) in tokens {
        let leaked = log.contains(token);
        assert!(!leaked, "mail: no {hint:?} in the log");
    }
}

/// A provider that never answers ends each request at the limit, and the log
/// says so without a token. The paused clock jumps over the wait.
#[tokio::test(start_paused = true)]
async fn a_provider_that_never_answers_is_logged_as_no_answer_in_time() {
    let tokens = [
        (REFRESH_TOKEN, TokenTypeHint::RefreshToken),
        ("access-token-alpha", TokenTypeHint::AccessToken),
    ];
    let log = logged(async {
        let never = |_form| std::future::pending();
        let revoked = revoke_tokens("workspace", &tokens, &[], never).await;
        assert_eq!(revoked, ProviderRevocation::Failed);
    })
    .await;

    let unanswered = log.lines().filter(|l| l.contains("no answer in time"));
    let lines: Vec<&str> = unanswered.collect();
    assert_eq!(lines.len(), 2, "workspace: one line for each token");
    let named = lines.iter().all(|l| l.contains(r#" name="workspace""#));
    assert!(named, "workspace: each line names the account");
    for (token, hint) in tokens {
        let leaked = log.contains(token);
        assert!(!leaked, "workspace: no {hint:?} in the log");
    }
}

/// The endpoint the issuer's own metadata lists is used when the operator
/// configured none.
#[tokio::test]
async fn revoke_uses_an_advertised_endpoint_the_operator_did_not_configure() {
    let mut d = descriptor(GOOGLE_ISSUER, RESOURCE, false);
    d.revocation_endpoint = None;
    let http = TraceHttp::new(vec![(GOOGLE_RFC8414, ok(&google_doc()))], ok(""));
    let (trace, provider) = expect_bootstrap(vec![("workspace", d)], http, NOW).await;

    let revoked = provider
        .revoke_token("workspace", REFRESH_TOKEN, TokenTypeHint::RefreshToken)
        .await;

    assert_eq!(revoked, ProviderRevocation::Confirmed);
    let calls = trace.token_calls();
    assert_eq!(calls.len(), 1, "one request");
    assert_eq!(calls[0].0, GOOGLE_REVOKE);
}

/// With no endpoint configured or listed, nothing is sent and no client
/// secret is read.
#[tokio::test]
async fn revoke_without_an_advertised_endpoint_is_unsupported_and_sends_nothing() {
    let mut d = descriptor(GOOGLE_ISSUER, RESOURCE, false);
    d.revocation_endpoint = None;
    let unlisted = google_doc().replace("\"revocation_endpoint\"", "\"other_endpoint\"");
    let http = TraceHttp::new(vec![(GOOGLE_RFC8414, ok(&unlisted))], ok(""));
    let (trace, provider) = expect_bootstrap(vec![("workspace", d)], http, NOW).await;

    let revoked = provider
        .revoke_token("workspace", REFRESH_TOKEN, TokenTypeHint::RefreshToken)
        .await;

    assert_eq!(revoked, ProviderRevocation::Unsupported);
    assert!(trace.token_calls().is_empty());
    assert!(trace.secret_reads().is_empty());
}

/// Custody holds the provider behind an `Arc` so the journey can share the
/// same pinned snapshot; refreshing through the `Arc` is the provider's own
/// refresh, with no second discovery.
#[tokio::test]
async fn an_arc_shared_provider_refreshes_through_the_same_pinned_snapshot() {
    let (trace, provider) = google_rig(token_ok(""), false, NOW).await;
    let fetched = trace.metadata_calls().len();
    let shared = Arc::new(provider);

    let refreshed = RefreshProvider::refresh(
        &shared,
        &account("workspace", GOOGLE_ISSUER, RESOURCE),
        &grant(),
    )
    .await;

    assert_eq!(
        refreshed.map(|t| t.access_token),
        Ok("fresh-access".to_string())
    );
    assert_eq!(trace.token_calls()[0].0, GOOGLE_TOKEN);
    assert_eq!(trace.metadata_calls().len(), fetched);
}

/// MIK-8202: on a clock before 1970 the authorization code is never sent, so
/// the provider issues nothing the gateway would have to drop or revoke.
/// (`FixedClock` answers its fixed time only while the real clock reads.)
#[tokio::test]
async fn a_clock_before_the_epoch_never_reaches_the_token_endpoint() {
    let issued = token_ok(r#","refresh_token":"fresh-refresh""#);
    let (trace, provider) = google_rig(issued, false, NOW).await;
    let _clock = crate::clock::test_clock::before_epoch();
    assert!(
        provider
            .exchange_code("workspace", "code-xyz", "verifier-abc")
            .await
            .is_err(),
        "an unreadable clock exchanged a code"
    );
    assert!(
        trace.token_calls().is_empty(),
        "an unreadable clock sent the authorization code to the provider"
    );
}

/// MIK-8202: a refresh on a clock before 1970 never reaches the token
/// endpoint, so a rotated refresh token is never issued and then lost.
#[tokio::test]
async fn a_clock_before_the_epoch_never_sends_a_refresh() {
    let (trace, provider) = google_rig(token_ok(""), false, NOW).await;
    let _clock = crate::clock::test_clock::before_epoch();
    let refreshed = RefreshProvider::refresh(
        &provider,
        &account("workspace", GOOGLE_ISSUER, RESOURCE),
        &grant(),
    )
    .await;
    assert!(refreshed.is_err(), "an unreadable clock refreshed a grant");
    assert!(
        trace.token_calls().is_empty(),
        "an unreadable clock sent a refresh to the provider"
    );
}
