// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! What a Google connect asks for (sign-in time, account chooser) and what the
//! callback refuses: an old login, and an account outside the domains the key
//! server allows for Google.

use super::super::abort::{page_of, queue_or_exchange, spawn_callback};
use super::*;
use crate::config::KeyServerProviderConfig;
use crate::personal_accounts::config::{GOOGLE_ISSUER, Prompt};
use crate::personal_accounts::store_probe::StoreOp;
use crate::test_pause::within;

const COMPANY: &str = "company.example";
const BRANCH: &str = "branch.example";
const NOT_FRESH: &str = "login_not_fresh";
const WRONG_DOMAIN: &str = "domain_not_allowed";
/// Where a person ends an access the gateway did not end.
const CONNECTIONS: &str = "myaccount.google.com/connections";

/// A gateway with one Google account whose descriptor sets `prompt`.
async fn prompting(prompt: Option<Prompt>) -> (FakeOwui, Gateway) {
    let owui = FakeOwui::start(users(), Answer::Session).await;
    let fixture = RevokeFixture::start_google_prompt(WORK, RESOURCE, prompt).await;
    let gw = gateway_on(&owui, 20, fixture).await;
    (owui, gw)
}

/// A key-server entry for `issuer` that allows `domains`.
fn provider(issuer: &str, domains: &[&str]) -> KeyServerProviderConfig {
    serde_json::from_value(json!({
        "issuer": issuer,
        "audiences": ["fixture-audience"],
        "allowed_domains": domains,
    }))
    .expect("a provider entry")
}

/// A Google gateway whose key server has `entries`.
async fn restricted(entries: Vec<KeyServerProviderConfig>) -> (FakeOwui, Gateway) {
    let (owui, gw) = prompting(None).await;
    gw.state.live_config.edit(|config| {
        config.key_server.enabled = true;
        config.key_server.oidc = entries;
    });
    (owui, gw)
}

/// [`restricted`] to `domains` through one Google entry.
async fn allowing(domains: &[&str]) -> (FakeOwui, Gateway) {
    restricted(vec![provider(GOOGLE_ISSUER, domains)]).await
}

/// Consent as Alice with `extra` claims; the exchange answers grant `n`.
async fn signs_in(
    gw: &Gateway,
    n: u32,
    extra: &Value,
) -> ((StatusCode, HeaderMap, String), String) {
    let (outcome, flow) = consent(gw, |nonce| {
        let mut claims = json!({"sub": ALICE_GOOGLE, "nonce": nonce});
        for (name, value) in extra.as_object().expect("claims") {
            claims[name] = value.clone();
        }
        gw.fixture.google_grant(n, &claims)
    })
    .await;
    (outcome, flow.id)
}

async fn connects(gw: &Gateway, n: u32, extra: &Value) {
    let (outcome, _) = signs_in(gw, n, extra).await;
    assert_outcome(&outcome, "connected");
    let token = gw.fixture.access_token(&key_of(gw, ALICE, WORK)).await;
    assert_eq!(token, Some(format!("fresh-access-{n}-9e4a")));
}

/// The consent is refused for `reason`, on the page and in the journey. The
/// page, for what else it must say.
async fn refuses(gw: &Gateway, n: u32, extra: &Value, reason: &str) -> String {
    let (outcome, id) = signs_in(gw, n, extra).await;
    let status = journey_status(gw, ALICE, &id).await;
    assert_eq!(status["status"], "failed", "{extra}: {status}");
    assert_eq!(status["reason"], reason, "{extra}: {status}");
    outcome.2
}

/// A login one hour before the connect began.
fn old_login() -> Value {
    json!({"auth_time": unix_now() - 3600})
}

/// The two new refusals: the claims that cause each, and its reason. Both
/// gateways restrict to [`COMPANY`], so the old login carries its domain.
fn both_refusals() -> [(Value, &'static str); 2] {
    let old = json!({"auth_time": unix_now() - 3600, "hd": COMPANY});
    [(old, NOT_FRESH), (json!({"hd": BRANCH}), WRONG_DOMAIN)]
}

// ── What the consent asks for ───────────────────────────────────────────────

#[tokio::test(flavor = "multi_thread")]
async fn google_authorize_url_asks_for_the_sign_in_time() {
    let (_owui, gw) = prompting(None).await;
    let (_, query) = begin_at(&gw, WORK).await;
    let claims: Value = serde_json::from_str(&param(&query, "claims")).unwrap_or_default();
    assert_eq!(
        claims,
        json!({"id_token": {"auth_time": {"essential": true}}}),
        "{query:?}"
    );
    assert!(query.iter().all(|(key, _)| key != "max_age"), "{query:?}");
}

#[tokio::test(flavor = "multi_thread")]
async fn google_authorize_url_always_asks_for_the_account_chooser() {
    let cases = [
        (Some(Prompt::Consent), "consent select_account"),
        (Some(Prompt::SelectAccount), "select_account"),
        (Some(Prompt::Silent), "select_account"),
        (None, "select_account"),
    ];
    for (configured, sent) in cases {
        let (_owui, gw) = prompting(configured).await;
        let (_, query) = begin_at(&gw, WORK).await;
        assert_eq!(param(&query, "prompt"), sent, "{configured:?}");
    }
}

#[test]
fn a_google_prompt_of_none_is_logged_at_start() {
    let (_fixture, log) = crate::test_log_capture::capture_at(tracing::Level::INFO, || {
        tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build()
            .expect("runtime")
            .block_on(RevokeFixture::start_google_prompt(
                WORK,
                RESOURCE,
                Some(Prompt::Silent),
            ))
    });
    let line = log
        .lines()
        .find(|line| line.contains("authorize_extra.prompt"))
        .unwrap_or_default();
    assert!(
        line.contains(WORK) && line.contains("none") && line.contains("select_account"),
        "the start names the account, its setting and what is sent: {log}"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn google_authorize_url_asks_for_email_only_when_domains_are_restricted() {
    let asks = |query: &[(String, String)]| {
        let scope = param(query, "scope");
        scope.split_whitespace().any(|one| one == "email")
    };
    let (_owui, open) = prompting(None).await;
    let (_, query) = begin_at(&open, WORK).await;
    assert!(!asks(&query), "no domain list: {query:?}");
    let (_owui, listed) = allowing(&[COMPANY]).await;
    let (_, query) = begin_at(&listed, WORK).await;
    assert!(asks(&query), "a domain list: {query:?}");
}

// ── The sign-in time ────────────────────────────────────────────────────────

#[tokio::test(flavor = "multi_thread")]
async fn google_consent_with_an_old_login_is_refused() {
    let (_owui, gw) = prompting(None).await;
    refuses(&gw, 1, &old_login(), NOT_FRESH).await;
    assert_eq!(gw.fixture.state(&key_of(&gw, ALICE, WORK)).await, "absent");
}

#[tokio::test(flavor = "multi_thread")]
async fn google_consent_with_a_malformed_auth_time_is_refused() {
    let (_owui, gw) = prompting(None).await;
    for auth_time in [json!("today"), json!(null), json!(-1), json!({})] {
        refuses(&gw, 1, &json!({ "auth_time": auth_time }), NOT_FRESH).await;
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn an_old_login_page_says_how_to_get_out() {
    let (_owui, gw) = prompting(None).await;
    let page = refuses(&gw, 1, &old_login(), NOT_FRESH).await;
    let page = page.to_lowercase();
    assert!(page.contains("sign out of google"), "{page}");
    assert!(page.contains("connect again"), "{page}");
}

/// Guard: a login made for this connect, and one inside the 60 s leeway.
#[tokio::test(flavor = "multi_thread")]
async fn google_consent_with_a_fresh_login_connects() {
    let (_owui, gw) = prompting(None).await;
    connects(&gw, 1, &json!({"auth_time": unix_now()})).await;
    connects(&gw, 2, &json!({"auth_time": unix_now() - 20})).await;
}

/// Guard: Google sends the claim only when the app's owner switched it on.
#[tokio::test(flavor = "multi_thread")]
async fn google_consent_without_auth_time_connects() {
    let (_owui, gw) = prompting(None).await;
    connects(&gw, 1, &json!({})).await;
}

// ── The domain ──────────────────────────────────────────────────────────────

#[tokio::test(flavor = "multi_thread")]
async fn google_consent_outside_the_allowed_domains_is_refused() {
    let (_owui, gw) = allowing(&[COMPANY]).await;
    refuses(&gw, 1, &json!({"hd": BRANCH}), WRONG_DOMAIN).await;
}

/// Anyone can open a personal Google account under an outside address, so a
/// listed domain in the address alone proves nothing.
#[tokio::test(flavor = "multi_thread")]
async fn google_consent_with_an_outside_address_and_no_hd_is_refused() {
    let (_owui, gw) = allowing(&[COMPANY]).await;
    let claims = json!({"email": format!("alice@{COMPANY}"), "email_verified": true});
    refuses(&gw, 1, &claims, WRONG_DOMAIN).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn google_consent_with_an_unverified_gmail_address_is_refused() {
    let (_owui, gw) = allowing(&["gmail.com"]).await;
    let claims = json!({"email": "alice@gmail.com", "email_verified": false});
    refuses(&gw, 1, &claims, WRONG_DOMAIN).await;
}

/// A present `hd` must name a listed domain, even when it is JSON null.
#[tokio::test(flavor = "multi_thread")]
async fn google_consent_with_a_null_hd_is_refused() {
    let (_owui, gw) = allowing(&["gmail.com"]).await;
    let claims = json!({"hd": null, "email": "alice@gmail.com", "email_verified": true});
    refuses(&gw, 1, &claims, WRONG_DOMAIN).await;
}

/// Google documents two spellings of its issuer in an ID token.
#[tokio::test(flavor = "multi_thread")]
async fn google_consent_naming_googles_other_issuer_spelling_connects() {
    let (_owui, gw) = prompting(None).await;
    connects(&gw, 1, &json!({"iss": "accounts.google.com"})).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_verified_gmail_address_is_refused_when_gmail_is_not_listed() {
    let (_owui, gw) = allowing(&[COMPANY]).await;
    let claims = json!({"email": "alice@gmail.com", "email_verified": true});
    refuses(&gw, 1, &claims, WRONG_DOMAIN).await;
}

/// Google's issuer has two spellings, so its domains can sit in two entries.
#[tokio::test(flavor = "multi_thread")]
async fn two_google_entries_join_their_domain_lists() {
    let entries = vec![
        provider(GOOGLE_ISSUER, &[COMPANY]),
        provider("accounts.google.com", &[BRANCH]),
    ];
    let (_owui, gw) = restricted(entries).await;
    refuses(&gw, 1, &json!({"hd": "other.example"}), WRONG_DOMAIN).await;
    connects(&gw, 2, &json!({"hd": COMPANY})).await;
    connects(&gw, 3, &json!({"hd": BRANCH})).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn an_empty_list_does_not_lift_the_other_entrys_list() {
    let entries = vec![
        provider(GOOGLE_ISSUER, &[COMPANY]),
        provider("accounts.google.com", &[]),
    ];
    let (_owui, gw) = restricted(entries).await;
    refuses(&gw, 1, &json!({"hd": BRANCH}), WRONG_DOMAIN).await;
}

/// Guard.
#[tokio::test(flavor = "multi_thread")]
async fn google_consent_in_an_allowed_domain_connects() {
    let (_owui, gw) = allowing(&[COMPANY]).await;
    connects(&gw, 1, &json!({"hd": COMPANY})).await;
}

/// Guard.
#[tokio::test(flavor = "multi_thread")]
async fn a_verified_gmail_address_connects_when_gmail_is_listed() {
    for domain in ["gmail.com", "googlemail.com"] {
        let (_owui, gw) = allowing(&[domain]).await;
        let claims = json!({"email": format!("alice@{domain}"), "email_verified": true});
        connects(&gw, 1, &claims).await;
    }
}

/// Guard: no list anywhere is no restriction.
#[tokio::test(flavor = "multi_thread")]
async fn google_consent_connects_when_every_domain_list_is_empty() {
    let entries = vec![
        provider(GOOGLE_ISSUER, &[]),
        provider("accounts.google.com", &[]),
    ];
    let (_owui, gw) = restricted(entries).await;
    connects(&gw, 1, &json!({"hd": BRANCH})).await;
}

// ── What becomes of a refused consent's access ──────────────────────────────

/// Nothing else here uses Google, so the access just bought is ended.
#[tokio::test(flavor = "multi_thread")]
async fn a_refused_first_consent_is_revoked() {
    for (claims, reason) in both_refusals() {
        let (_owui, gw) = allowing(&[COMPANY]).await;
        refuses(&gw, 1, &claims, reason).await;
        assert_eq!(sent(&gw), FRESH_1, "{reason}");
    }
}

/// The saved connection shares the grant, so Google is not asked to end it.
#[tokio::test(flavor = "multi_thread")]
async fn a_refused_reconnect_is_withheld_and_keeps_the_saved_connection() {
    for (claims, reason) in both_refusals() {
        let (_owui, gw) = allowing(&[COMPANY]).await;
        connects(&gw, 1, &json!({"hd": COMPANY})).await;
        let page = refuses(&gw, 2, &claims, reason).await;
        assert!(sent(&gw).is_empty(), "{reason}: {:?}", sent(&gw));
        assert!(page.contains(CONNECTIONS), "{reason}: {page}");
        let token = gw.fixture.access_token(&key_of(&gw, ALICE, WORK)).await;
        assert_eq!(token.as_deref(), Some("fresh-access-1-9e4a"), "{reason}");
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn an_unverified_identity_on_a_first_consent_is_revoked() {
    let (_owui, gw) = prompting(None).await;
    let (_, flow) = consent(&gw, |_| RevokeFixture::google_tokens(1)).await;
    let status = journey_status(&gw, ALICE, &flow.id).await;
    assert_eq!(status["reason"], "identity_unverified", "{status}");
    assert_eq!(sent(&gw), FRESH_1);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_wrong_google_account_page_says_where_to_end_the_access() {
    let (_owui, gw) = prompting(None).await;
    connects(&gw, 1, &json!({})).await;
    let page = refuses(&gw, 2, &json!({"sub": OTHER_GOOGLE}), "account_mismatch").await;
    assert!(page.contains(CONNECTIONS), "{page}");
}

/// Guard: a server here may use the same grant, so Google is not asked to end
/// a refused consent's access, and the page says where to.
#[tokio::test(flavor = "multi_thread")]
async fn a_refused_consent_is_withheld_while_a_google_server_is_configured() {
    let (_owui, gw) = prompting(None).await;
    let config = json!({
        "http_url": "https://mail.fixture.test/mcp",
        "oauth": {"enabled": true},
    });
    let server = crate::backend::Backend::new(
        "google-server",
        serde_json::from_value(config).expect("a server config"),
        &crate::config::FailsafeConfig::default(),
        std::time::Duration::from_secs(60),
    );
    assert!(gw.state.backends.register(Arc::new(server)));
    let page = refuses(&gw, 1, &old_login(), NOT_FRESH).await;
    assert!(sent(&gw).is_empty(), "{:?}", sent(&gw));
    assert!(page.contains(CONNECTIONS), "{page}");
}

/// A started connect whose exchange will answer grant 1 with an old login.
async fn old_login_flow(gw: &Gateway) -> Flow {
    let (flow, query) = begin_at(gw, WORK).await;
    let mut claims = old_login();
    claims["sub"] = json!(ALICE_GOOGLE);
    claims["nonce"] = json!(param(&query, "nonce"));
    let grant = gw.fixture.google_grant(1, &claims);
    gw.fixture.token.queue(200, grant);
    flow
}

/// The gateway stops after the revoke was decided and before it is sent: the
/// callback sends it through the provider it already holds. One runtime
/// thread, so the close runs before the callback goes on.
#[tokio::test]
async fn a_refused_consent_is_still_revoked_when_custody_closes_meanwhile() {
    let (_owui, gw) = prompting(None).await;
    let flow = old_login_flow(&gw).await;
    let hold = gw.fixture.token.hold();
    let pending = spawn_callback(&gw, &flow);
    within("the callback reaches /token", hold.entered.notified()).await;
    // After the exchange the store is asked twice: whether anything else uses
    // Google, then to record the refusal. Custody closes during the second.
    let recording = gw.fixture.watch_store();
    let mut asked = recording.park(StoreOp::AuthorityAcquired);
    hold.release.notify_one();
    asked.wait_entered().await;
    let mut recorded = recording.park(StoreOp::AuthorityAcquired);
    asked.release();
    recorded.wait_entered().await;
    let mut closing = Box::pin(gw.fixture.close());
    assert!(
        futures::poll!(closing.as_mut()).is_pending(),
        "the close waits for the store work under way"
    );
    recorded.release();
    within("custody closes", closing).await;
    let (_, page) = page_of(pending).await;
    drop(recording);
    assert!(page.contains("the provider has ended"), "{page}");
    assert_eq!(sent(&gw), FRESH_1);
}

/// Guard: Google ends a whole grant at once, so a new connect of the same
/// account waits for the last revoke call, and only the refused tokens go out.
#[tokio::test(flavor = "multi_thread")]
async fn a_second_connect_waits_for_the_revoke_of_a_refused_one() {
    let (_owui, gw) = prompting(None).await;
    let refused = old_login_flow(&gw).await;
    let parked = gw.fixture.hold_final_revoke();
    let first = spawn_callback(&gw, &refused);
    within("the last revoke call is sent", parked.entered.notified()).await;
    let (again, query) = begin_at(&gw, WORK).await;
    let claims = json!({"sub": ALICE_GOOGLE, "nonce": param(&query, "nonce")});
    let grant = gw.fixture.google_grant(2, &claims);
    gw.fixture.token.queue(200, grant);
    let (queued, second) = queue_or_exchange(&gw, &again).await;
    assert!(queued, "the second connect exchanged during the revoke");
    parked.release.notify_one();
    let (_, page) = page_of(first).await;
    assert!(page.contains(NOT_FRESH), "{page}");
    let (_, page) = page_of(second).await;
    assert!(page.contains("Account connection: connected"), "{page}");
    assert_eq!(sent(&gw), FRESH_1);
}

// ── The issuer decides, not the descriptor's label ──────────────────────────

/// A gateway with one account whose free-text `provider` is `label`.
async fn labelled(label: &'static str, issuer: &'static str) -> (FakeOwui, Gateway) {
    let owui = FakeOwui::start(users(), Answer::Session).await;
    let fixture = RevokeFixture::start_google_label(WORK, RESOURCE, label, issuer).await;
    let gw = gateway_on(&owui, 20, fixture).await;
    (owui, gw)
}

#[tokio::test(flavor = "multi_thread")]
async fn google_under_another_label_is_asked_like_google() {
    let (_owui, gw) = labelled("work", GOOGLE_ISSUER).await;
    let (_, query) = begin_at(&gw, WORK).await;
    assert_eq!(param(&query, "prompt"), "select_account", "{query:?}");
    assert!(!param(&query, "nonce").is_empty(), "{query:?}");
    assert!(param(&query, "claims").contains("auth_time"), "{query:?}");
    let scope = param(&query, "scope");
    assert!(scope.split(' ').any(|one| one == "openid"), "{scope}");
}

#[tokio::test(flavor = "multi_thread")]
async fn an_old_login_at_google_under_another_label_is_refused() {
    let (_owui, gw) = labelled("work", GOOGLE_ISSUER).await;
    refuses(&gw, 1, &old_login(), NOT_FRESH).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_foreign_domain_at_google_under_another_label_is_refused() {
    let (_owui, gw) = labelled("work", GOOGLE_ISSUER).await;
    gw.state.live_config.edit(|config| {
        config.key_server.enabled = true;
        config.key_server.oidc = vec![provider(GOOGLE_ISSUER, &[COMPANY])];
    });
    refuses(&gw, 1, &json!({"hd": BRANCH}), WRONG_DOMAIN).await;
}

/// Guard: `openid`, which the gateway added, is no unwanted scope.
#[tokio::test(flavor = "multi_thread")]
async fn a_fresh_login_at_google_under_another_label_connects() {
    let (_owui, gw) = labelled("work", GOOGLE_ISSUER).await;
    connects(&gw, 1, &json!({"auth_time": unix_now()})).await;
}

/// Guard: with a domain list the gateway also adds `email`, which Google
/// answers under its long name.
#[tokio::test(flavor = "multi_thread")]
async fn an_allowed_domain_at_google_under_another_label_connects() {
    let (_owui, gw) = labelled("work", GOOGLE_ISSUER).await;
    gw.state.live_config.edit(|config| {
        config.key_server.enabled = true;
        config.key_server.oidc = vec![provider(GOOGLE_ISSUER, &[COMPANY])];
    });
    let (outcome, _) = consent(&gw, |nonce| {
        let claims = json!({"sub": ALICE_GOOGLE, "nonce": nonce, "hd": COMPANY});
        let mut grant = gw.fixture.google_grant(1, &claims);
        let email = "https://www.googleapis.com/auth/userinfo.email";
        grant["scope"] = json!(format!("openid {GOOGLE_SCOPE} {email}"));
        grant
    })
    .await;
    assert_outcome(&outcome, "connected");
}

/// Another provider is asked for no identity, whatever its label says, and a
/// sign-in that proves none is neither refused nor ended.
#[tokio::test(flavor = "multi_thread")]
async fn a_google_label_on_another_issuer_asks_for_no_identity() {
    let issuer = crate::personal_accounts::revoke_fixture::ISSUER;
    let (_owui, gw) = labelled("google", issuer).await;
    let (outcome, _) = consent(&gw, |_| RevokeFixture::google_tokens(1)).await;
    assert_outcome(&outcome, "connected");
    assert!(sent(&gw).is_empty(), "{:?}", sent(&gw));
    let (_, query) = begin_at(&gw, WORK).await;
    let asked = |name: &str| query.iter().any(|(key, _)| key == name);
    assert!(!asked("nonce") && !asked("claims"), "{query:?}");
}

/// The tokens of grant 1, in the order a revoke sends them.
const FRESH_1: [&str; 2] = ["fresh-refresh-1-5c1d", "fresh-access-1-9e4a"];

/// Each token the provider was asked to end, in order.
fn sent(gw: &Gateway) -> Vec<String> {
    let received = gw.fixture.received();
    received.into_iter().map(|(token, _)| token).collect()
}
