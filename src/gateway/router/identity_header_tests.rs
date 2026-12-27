// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! A8: identity headers are honoured only from where the mode says.
//!
//! Cells drive [`caller_grant_subject`] with a header map, a peer and a mode.
//! The Access cells sign ES256 assertions with a local [`GatewayKeyPair`] and
//! serve its JWKS on a loopback port through the verifier's test HTTP seam.

#![cfg_attr(
    test,
    allow(
        clippy::disallowed_methods,
        reason = "test code reads the host clock (MIK-8202 AC.14)"
    )
)]
use std::net::SocketAddr;
use std::sync::Arc;

use axum::http::{HeaderMap, HeaderValue, StatusCode};
use serde_json::json;

use super::test_fixture::*;
use super::*;
use crate::config::{
    KeyServerConfig, KeyServerPolicyConfig, PolicyMatchConfig, PolicyScopesConfig,
};
use crate::gateway::oauth::GatewayKeyPair;
use crate::key_server::oidc::cloudflare_access_provider;

async fn resolve(
    headers: &HeaderMap,
    peer: Option<SocketAddr>,
    config: &CallerIdentityConfig,
    access: Option<&OidcVerifier>,
) -> Result<Option<GrantSubject>, IdentityHeaderRefusal> {
    caller_grant_subject(None, headers, peer, config, access, None, None)
        .await
        .map(|admission| admission.subject)
}

fn subject_pair(subject: Option<GrantSubject>) -> Option<(String, String)> {
    subject.map(|s| (s.authority().to_owned(), s.subject().to_owned()))
}

fn verified_oidc() -> VerifiedIdentity {
    VerifiedIdentity::for_test(
        "oidc-subject".to_string(),
        "owner@corp.example".to_string(),
        None,
        Vec::new(),
        "https://issuer.example".to_string(),
    )
}

// ── trusted_proxy ───────────────────────────────────────────────────────────

/// A8-T1: a subject header from a peer that is not a trusted proxy is 403.
#[tokio::test]
async fn untrusted_peer_identity_header_is_refused() {
    let h = headers(&[(HEADER_GATEWAY_IDENTITY_SUBJECT, "alice")]);
    let refusal = resolve(&h, Some(peer(OUTSIDER)), &proxy_mode(), None).await;
    assert_eq!(refusal, Err(IdentityHeaderRefusal::UntrustedPeer));
    assert_eq!(
        IdentityHeaderRefusal::UntrustedPeer.status(),
        StatusCode::FORBIDDEN
    );
}

/// A8-T2: the authority never comes from the request, so a caller cannot
/// name an OIDC issuer and land on that issuer's subject.
#[tokio::test]
async fn caller_cannot_set_authority() {
    let h = headers(&[
        (HEADER_GATEWAY_IDENTITY_SUBJECT, "victim-sub"),
        (
            HEADER_GATEWAY_IDENTITY_AUTHORITY,
            "https://accounts.google.com",
        ),
    ]);
    let result = resolve(&h, Some(peer(TRUSTED)), &proxy_mode(), None).await;
    assert_eq!(result, Err(IdentityHeaderRefusal::RemovedHeader));
    assert_eq!(
        IdentityHeaderRefusal::RemovedHeader.status(),
        StatusCode::BAD_REQUEST
    );
}

/// A8-T3 (positive control): the proxy's subject lands under the configured
/// authority.
#[tokio::test]
async fn trusted_peer_gets_configured_authority() {
    let h = headers(&[(HEADER_GATEWAY_IDENTITY_SUBJECT, "alice")]);
    let subject = resolve(&h, Some(peer(TRUSTED)), &proxy_mode(), None)
        .await
        .unwrap();
    assert_eq!(
        subject_pair(subject),
        Some(("corp-sso".to_string(), "alice".to_string()))
    );
}

/// A8-T8: over 512 bytes (also when under 512 characters) or repeated is 400,
/// never truncated or first-wins.
#[tokio::test]
async fn overlong_or_repeated_header_is_refused() {
    let ascii = "a".repeat(513);
    let wide = "\u{20ac}".repeat(200); // 200 characters, 600 bytes
    for value in [ascii.as_str(), wide.as_str()] {
        let mut h = HeaderMap::new();
        h.insert(
            HEADER_GATEWAY_IDENTITY_SUBJECT,
            HeaderValue::from_bytes(value.as_bytes()).unwrap(),
        );
        let result = resolve(&h, Some(peer(TRUSTED)), &proxy_mode(), None).await;
        assert_eq!(
            result,
            Err(IdentityHeaderRefusal::Malformed),
            "{} bytes",
            value.len()
        );
    }
    let repeated = headers(&[
        (HEADER_GATEWAY_IDENTITY_SUBJECT, "alice"),
        (HEADER_GATEWAY_IDENTITY_SUBJECT, "bob"),
    ]);
    let result = resolve(&repeated, Some(peer(TRUSTED)), &proxy_mode(), None).await;
    assert_eq!(result, Err(IdentityHeaderRefusal::Malformed));
    assert_eq!(
        IdentityHeaderRefusal::Malformed.status(),
        StatusCode::BAD_REQUEST
    );
}

/// A8-T9 (positive control): mode `off` reads no identity header and refuses
/// none, whatever the peer.
#[tokio::test]
async fn mode_off_ignores_all_identity_headers() {
    let h = headers(&[
        (HEADER_GATEWAY_IDENTITY_SUBJECT, "alice"),
        (HEADER_GATEWAY_IDENTITY, "alice"),
        (
            HEADER_GATEWAY_IDENTITY_AUTHORITY,
            "https://accounts.google.com",
        ),
        (HEADER_GATEWAY_IDENTITY_SUBJECT, "bob"),
        (HEADER_CF_ACCESS_USER_ID, "u1"),
        (HEADER_CF_ACCESS_EMAIL, "u1@corp.example"),
    ]);
    let off = CallerIdentityConfig::default();
    for p in [Some(peer(OUTSIDER)), Some(peer(TRUSTED)), None] {
        assert_eq!(resolve(&h, p, &off, None).await, Ok(None));
    }
}

/// A8-T10 (positive control): verified OIDC wins over a valid header
/// identity, and the ignored header is counted.
#[tokio::test]
async fn oidc_outranks_header_identity() {
    let h = headers(&[(HEADER_GATEWAY_IDENTITY_SUBJECT, "alice")]);
    let (config, oidc) = (proxy_mode(), verified_oidc());
    let (result, ignored) = count(
        "mcp_identity_header_ignored_total",
        "oidc_precedence",
        async {
            caller_grant_subject(
                Some(&oidc),
                &h,
                Some(peer(TRUSTED)),
                &config,
                None,
                None,
                None,
            )
            .await
            .map(|admission| admission.subject)
        },
    )
    .await;
    assert_eq!(
        subject_pair(result.unwrap()),
        Some((
            "https://issuer.example".to_string(),
            "oidc-subject".to_string()
        ))
    );
    assert_eq!(ignored, 1, "the outranked header identity was not counted");
}

/// A8-T12: no `ConnectInfo` means no proven peer, so the header is refused.
#[tokio::test]
async fn missing_connect_info_is_untrusted() {
    let h = headers(&[(HEADER_GATEWAY_IDENTITY_SUBJECT, "alice")]);
    let result = resolve(&h, None, &proxy_mode(), None).await;
    assert_eq!(result, Err(IdentityHeaderRefusal::UntrustedPeer));
}

/// A8-T12b: an IPv4-mapped IPv6 peer is the same host as its IPv4 entry.
#[tokio::test]
async fn ipv4_mapped_peer_matches_ipv4_entry() {
    let h = headers(&[(HEADER_GATEWAY_IDENTITY_SUBJECT, "alice")]);
    let subject = resolve(&h, Some(peer("::ffff:10.0.0.5")), &proxy_mode(), None).await;
    assert_eq!(
        subject_pair(subject.unwrap()),
        Some(("corp-sso".to_string(), "alice".to_string()))
    );
}

/// A8-T17: `Cf-Access-*` in `trusted_proxy` mode is ignored and counted.
#[tokio::test]
async fn cf_access_headers_counted_in_trusted_proxy_mode() {
    let h = headers(&[(HEADER_CF_ACCESS_USER_ID, "u1")]);
    let config = proxy_mode();
    let (result, ignored) = count(
        "mcp_identity_header_ignored_total",
        "cf_access_in_trusted_proxy",
        resolve(&h, Some(peer(TRUSTED)), &config, None),
    )
    .await;
    assert_eq!(result, Ok(None));
    assert_eq!(ignored, 1, "the ignored Cf-Access header was not counted");
}

// ── cloudflare_access ───────────────────────────────────────────────────────

/// The team domain becomes Cloudflare's issuer and certs URL.
#[test]
fn access_provider_derives_issuer_and_certs_from_team_domain() {
    let provider = cloudflare_access_provider(&access_mode().cloudflare_access);
    assert_eq!(provider.issuer, format!("https://{TEAM}"));
    assert_eq!(
        provider.jwks_uri.as_deref(),
        Some("https://acme.cloudflareaccess.com/cdn-cgi/access/certs")
    );
    assert_eq!(provider.audiences, vec![AUD.to_string()]);
}

/// A8-T4: Access user headers without an assertion are 401.
#[tokio::test]
async fn cf_user_headers_without_assertion_are_refused() {
    let idp = AccessIdp::start().await;
    let verifier = idp.verifier();
    let h = headers(&[(HEADER_CF_ACCESS_USER_ID, "u1")]);
    let result = resolve(&h, Some(peer(OUTSIDER)), &access_mode(), Some(&verifier)).await;
    assert_eq!(result, Err(IdentityHeaderRefusal::AccessAssertion));
    assert_eq!(
        IdentityHeaderRefusal::AccessAssertion.status(),
        StatusCode::UNAUTHORIZED
    );
}

/// A8-T5 (positive control): a valid assertion yields `(https://<team>, sub)`.
/// The label is not asserted.
#[tokio::test]
async fn cf_assertion_verified_yields_team_subject() {
    let idp = AccessIdp::start().await;
    let verifier = idp.verifier();
    let jwt = idp.sign(&access_claims("u1", AUD, 10, 3600));
    let h = headers(&[(HEADER_CF_ACCESS_JWT, jwt.as_str())]);
    let subject = resolve(&h, Some(peer(OUTSIDER)), &access_mode(), Some(&verifier)).await;
    assert_eq!(
        subject_pair(subject.unwrap()),
        Some((format!("https://{TEAM}"), "u1".to_string()))
    );
}

/// A8-T6: a foreign `aud`, or a signature by another key, is 401.
#[tokio::test]
async fn cf_assertion_wrong_aud_or_signature_is_refused() {
    let idp = AccessIdp::start().await;
    let verifier = idp.verifier();
    let stranger = GatewayKeyPair::generate().unwrap();
    let foreign_aud = idp.sign(&access_claims("u1", "other-app", 10, 3600));
    // The forgery names the team's own kid, so only the signature check stops it.
    let team_kid = idp.key.key_info().kid;
    let foreign_key = sign_with(&stranger, &team_kid, &access_claims("u1", AUD, 10, 3600));
    for (case, jwt) in [("aud", foreign_aud), ("key", foreign_key)] {
        let h = headers(&[(HEADER_CF_ACCESS_JWT, jwt.as_str())]);
        let result = resolve(&h, Some(peer(OUTSIDER)), &access_mode(), Some(&verifier)).await;
        assert_eq!(
            result,
            Err(IdentityHeaderRefusal::AccessAssertion),
            "{case}"
        );
    }
}

/// A8-T7: the subject is the assertion's `sub`, never the user-id header.
#[tokio::test]
async fn cf_mode_ignores_user_id_header_for_subject() {
    let idp = AccessIdp::start().await;
    let verifier = idp.verifier();
    let jwt = idp.sign(&access_claims("u1", AUD, 10, 3600));
    let h = headers(&[
        (HEADER_CF_ACCESS_JWT, jwt.as_str()),
        (HEADER_CF_ACCESS_USER_ID, "u2"),
    ]);
    let subject = resolve(&h, Some(peer(OUTSIDER)), &access_mode(), Some(&verifier)).await;
    assert_eq!(
        subject.unwrap().map(|s| s.subject().to_owned()).as_deref(),
        Some("u1")
    );
}

/// A8-T14: an assertion issued two hours ago and still unexpired is
/// accepted; `iat` is the Access session start, not a replay signal.
#[tokio::test]
async fn aged_unexpired_access_assertion_is_accepted() {
    let idp = AccessIdp::start().await;
    let verifier = idp.verifier();
    let jwt = idp.sign(&access_claims("u1", AUD, 7200, 3600));
    let h = headers(&[(HEADER_CF_ACCESS_JWT, jwt.as_str())]);
    let subject = resolve(&h, Some(peer(OUTSIDER)), &access_mode(), Some(&verifier)).await;
    assert_eq!(
        subject.unwrap().map(|s| s.subject().to_owned()).as_deref(),
        Some("u1")
    );
}

/// Access-shaped claims with Cloudflare's usual extra fields; `custom`
/// carries `pad` bytes so the signed assertion reaches a realistic size.
fn full_access_claims(iss: &str, pad: usize) -> serde_json::Value {
    json!({
        "iss": iss,
        "sub": "7335d417-61da-459d-899c-0a01c76a2f94",
        "aud": [AUD],
        "email": "user@corp.example",
        "email_verified": true,
        "iat": now() - 60,
        "nbf": now() - 60,
        "exp": now() + 3600,
        "type": "app",
        "identity_nonce": "6ei69kawdKzMIAPF",
        "country": "NL",
        "custom": { "groups": "x".repeat(pad) },
    })
}

/// A real Access assertion is well over 512 bytes; it must verify.
#[tokio::test]
async fn realistic_size_access_assertion_is_accepted() {
    let idp = AccessIdp::start().await;
    let verifier = idp.verifier();
    let jwt = idp.sign(&full_access_claims(&format!("https://{TEAM}"), 1200));
    assert!(
        (1536..8192).contains(&jwt.len()),
        "assertion is {} bytes",
        jwt.len()
    );
    let h = headers(&[(HEADER_CF_ACCESS_JWT, jwt.as_str())]);
    let subject = resolve(&h, Some(peer(OUTSIDER)), &access_mode(), Some(&verifier)).await;
    assert_eq!(
        subject.unwrap().map(|s| s.subject().to_owned()).as_deref(),
        Some("7335d417-61da-459d-899c-0a01c76a2f94")
    );
}

/// The assertion header still has a bound: over 8 KiB is refused unread.
#[tokio::test]
async fn oversized_access_assertion_is_refused() {
    let idp = AccessIdp::start().await;
    let verifier = idp.verifier();
    let jwt = idp.sign(&full_access_claims(&format!("https://{TEAM}"), 9000));
    assert!(jwt.len() > 8192);
    let h = headers(&[(HEADER_CF_ACCESS_JWT, jwt.as_str())]);
    let result = resolve(&h, Some(peer(OUTSIDER)), &access_mode(), Some(&verifier)).await;
    assert_eq!(result, Err(IdentityHeaderRefusal::Malformed));
}

/// A token signed by the team key, naming its kid, but issued for another
/// issuer is refused.
#[tokio::test]
async fn access_assertion_with_wrong_issuer_is_refused() {
    let idp = AccessIdp::start().await;
    let verifier = idp.verifier();
    let jwt = idp.sign(&full_access_claims("https://other.cloudflareaccess.com", 0));
    let h = headers(&[(HEADER_CF_ACCESS_JWT, jwt.as_str())]);
    let result = resolve(&h, Some(peer(OUTSIDER)), &access_mode(), Some(&verifier)).await;
    assert_eq!(result, Err(IdentityHeaderRefusal::AccessAssertion));
}

/// A8-T15: an assertion expired beyond the 60 s leeway is 401.
#[tokio::test]
async fn expired_access_assertion_is_refused() {
    let idp = AccessIdp::start().await;
    let verifier = idp.verifier();
    let jwt = idp.sign(&access_claims("u1", AUD, 3600, -120));
    let h = headers(&[(HEADER_CF_ACCESS_JWT, jwt.as_str())]);
    let result = resolve(&h, Some(peer(OUTSIDER)), &access_mode(), Some(&verifier)).await;
    assert_eq!(result, Err(IdentityHeaderRefusal::AccessAssertion));
}

/// A8-T16 (positive control): the key server's delegated-bearer path still
/// caps `iat`. A fresh token resolves, the same token 600 s old does not.
#[tokio::test]
async fn key_server_still_enforces_iat_cap() {
    let idp = AccessIdp::start().await;
    let provider = crate::config::KeyServerProviderConfig {
        issuer: "https://idp.example".to_string(),
        jwks_uri: Some(idp.jwks_uri.clone()),
        discovery_url: None,
        auto_discover: false,
        audiences: vec!["client".to_string()],
        allowed_domains: Vec::new(),
        // The domain rule below needs a provider trusted for email.
        email_trusted: true,
    };
    let policy = KeyServerPolicyConfig {
        match_criteria: PolicyMatchConfig {
            domain: Some("corp.example".to_string()),
            issuer: "https://idp.example".to_string(),
            email: None,
            group: None,
        },
        scopes: PolicyScopesConfig {
            backends: vec!["*".to_string()],
            tools: vec!["*".to_string()],
            rate_limit: 0,
        },
    };
    let config = KeyServerConfig {
        enabled: true,
        oidc: vec![provider.clone()],
        policies: vec![policy],
        max_oidc_token_age_secs: 300,
        ..KeyServerConfig::default()
    };
    let key_server = crate::key_server::KeyServer {
        store: Arc::new(crate::key_server::InMemoryTokenStore::for_config(&config)),
        oidc: Arc::new(OidcVerifier::with_http_client(
            vec![provider],
            reqwest::Client::new(),
        )),
        policy: Arc::new(crate::key_server::policy::PolicyEngine::new(
            config.policies.clone(),
        )),
        config,
        email_key: crate::key_server::email_hash::EmailHashKey::for_test(),
        issuance_log: None,
        revocation_signals: std::sync::atomic::AtomicU64::new(0),
    };
    let token = |iat_ago| {
        idp.sign(&json!({
            "iss": "https://idp.example", "sub": "alice", "aud": "client",
            "email": "alice@corp.example", "email_verified": true,
            "iat": now() - iat_ago, "exp": now() + 3600,
        }))
    };
    let (client, identity) = key_server
        .verify_bearer_identity(&token(10))
        .await
        .expect("a fresh token resolves");
    // MIK-8006 RTPRIN.2: an API key configured with key_sha256 = sha256(actor)
    // has principal hex(digest[..6]); this caller must not share it.
    let digest = <sha2::Sha256 as sha2::Digest>::digest(identity.stable_actor_id().as_bytes());
    assert_ne!(client.principal.storage_form(), hex::encode(&digest[..6]));
    assert_eq!(
        client.principal.storage_form(),
        format!("oidc:{}", hex::encode(digest))
    );
    assert!(
        key_server
            .verify_bearer_identity(&token(600))
            .await
            .is_none()
    );

    // The `/auth/token` exchange is the other key-server caller.
    let live = Arc::new(crate::config_reload::LiveConfig::new(
        crate::config::Config::default(),
    ));
    let routes = crate::key_server::handler::key_server_routes(Arc::new(key_server), live);
    let exchange = |subject_token: String| {
        let body = format!(
            "grant_type=urn%3Aietf%3Aparams%3Aoauth%3Agrant-type%3Atoken-exchange&subject_token={subject_token}"
        );
        let request = axum::http::Request::post("/auth/token")
            .header("content-type", "application/x-www-form-urlencoded")
            .body(axum::body::Body::from(body))
            .unwrap();
        tower::ServiceExt::oneshot(routes.clone(), request)
    };
    assert_eq!(exchange(token(10)).await.unwrap().status(), StatusCode::OK);
    assert_ne!(exchange(token(600)).await.unwrap().status(), StatusCode::OK);
}

/// The `security.caller_identity` examples in `docs/identity_grants.md`
/// parse, load, and (for `trusted_proxy`) resolve a proxy's subject under the
/// documented authority.
#[tokio::test]
async fn documented_caller_identity_examples_load_and_resolve() {
    const DOC: &str = include_str!("../../../docs/identity_grants.md");
    // A Windows checkout converts the doc to CRLF; the fences are matched on LF.
    let blocks: Vec<crate::config::SecurityConfig> = DOC
        .replace("\r\n", "\n")
        .split("```yaml\n")
        .skip(1)
        .map(|block| textwrap_dedent(block.split("```").next().unwrap()))
        .filter(|block| block.starts_with("security:\n  caller_identity:"))
        .map(|block| {
            let root: crate::yaml::Value = crate::yaml::from_str(&block).unwrap();
            crate::yaml::from_value(root["security"].clone()).expect("doc example parses")
        })
        .collect();
    assert_eq!(
        blocks.len(),
        2,
        "expected the trusted_proxy and cloudflare_access examples"
    );
    for security in &blocks {
        let mut config = crate::config::Config::default();
        config.security.caller_identity = security.caller_identity.clone();
        config.validate().expect("doc example loads");
    }
    let proxy = &blocks[0].caller_identity;
    assert_eq!(proxy.mode, CallerIdentityMode::TrustedProxy);
    let h = headers(&[(HEADER_GATEWAY_IDENTITY_SUBJECT, "alice")]);
    let peer_ip = proxy.trusted_proxies[0].to_string();
    let subject = resolve(&h, Some(peer(&peer_ip)), proxy, None)
        .await
        .unwrap();
    assert_eq!(
        subject,
        Some(GrantSubject::for_test("corp-sso", "alice", None))
    );
}

/// Strip the indent a list-nested fenced block carries.
fn textwrap_dedent(block: &str) -> String {
    let indent = block.len() - block.trim_start_matches(' ').len();
    block
        .lines()
        .map(|line| line.get(indent..).unwrap_or(line.trim_start()))
        .collect::<Vec<_>>()
        .join("\n")
}

// ── cert_subject_id: verbatim (#2243) ───────────────────────────────────────

/// A padded CN or SAN keys its own grant subject; trimming would merge it with
/// the certificate that carries the bare name.
#[test]
fn cert_subject_id_keeps_padding() {
    let cn = crate::mtls::identity::CertIdentity::for_test(crate::mtls::identity::CertFields {
        common_name: Some(" admin ".to_string()),
        ..Default::default()
    });
    assert_eq!(cert_subject_id(&cn).as_deref(), Some(" admin "));

    let san = crate::mtls::identity::CertIdentity::for_test(crate::mtls::identity::CertFields {
        san_uris: vec![" spiffe://cluster/admin ".to_string()],
        ..Default::default()
    });
    assert_eq!(
        cert_subject_id(&san).as_deref(),
        Some(" spiffe://cluster/admin ")
    );
}

/// A proven subject longer than the header cap keys whole; truncation would
/// merge two certificates whose SANs share a 512-character prefix (#2279).
#[test]
fn cert_subject_id_keeps_long_san_whole() {
    let long = format!("spiffe://cluster/{}", "a".repeat(HEADER_IDENTITY_MAX_LEN));
    let san = crate::mtls::identity::CertIdentity::for_test(crate::mtls::identity::CertFields {
        san_uris: vec![long.clone()],
        ..Default::default()
    });
    assert_eq!(cert_subject_id(&san), Some(long));
}

/// The verified agent JWT `sub` becomes the grant subject verbatim, as the OIDC
/// path already does; the label is display-only and still trimmed (#2279).
#[test]
fn oauth_agent_grant_subject_keeps_padding() {
    let identity = OAuthAgentIdentity {
        quota_principal: None,
        client_id: " admin ".to_string(),
        agent_name: " Admin ".to_string(),
        scopes: Vec::new(),
        raw_scopes: Vec::new(),
    };
    let subject = grant_subject_from_oauth_agent(&identity).expect("non-empty sub");
    assert_eq!(subject.subject(), " admin ");
    assert_eq!(subject.label(), Some("Admin"));
    assert_eq!(
        grant_subject_from_oauth_agent(&OAuthAgentIdentity {
            client_id: String::new(),
            ..identity
        }),
        None
    );
}

/// Grants and the firewall key pick the same subject from a certificate as
/// agent identity does: the first non-empty SAN URI, else the CN (#2285).
#[test]
fn cert_subject_id_skips_an_empty_first_san_like_agent_identity() {
    let cert = crate::mtls::identity::CertIdentity::for_test(crate::mtls::identity::CertFields {
        san_uris: vec![String::new(), "spiffe://cluster/b".to_string()],
        common_name: Some("c".to_string()),
        ..Default::default()
    });
    assert_eq!(
        cert_subject_id(&cert).as_deref(),
        Some("spiffe://cluster/b")
    );

    // A whitespace-only SAN names no one, like an empty one: the next is the
    // subject.
    let blank = crate::mtls::identity::CertIdentity::for_test(crate::mtls::identity::CertFields {
        san_uris: vec![" ".to_string(), "spiffe://cluster/b".to_string()],
        common_name: Some("c".to_string()),
        ..Default::default()
    });
    assert_eq!(
        cert_subject_id(&blank).as_deref(),
        Some("spiffe://cluster/b")
    );

    let empty_sans =
        crate::mtls::identity::CertIdentity::for_test(crate::mtls::identity::CertFields {
            san_uris: vec![String::new(), String::new()],
            common_name: Some("c".to_string()),
            ..Default::default()
        });
    assert_eq!(cert_subject_id(&empty_sans).as_deref(), Some("c"));

    let nothing =
        crate::mtls::identity::CertIdentity::for_test(crate::mtls::identity::CertFields {
            san_uris: vec![String::new()],
            common_name: Some(String::new()),
            ..Default::default()
        });
    assert_eq!(cert_subject_id(&nothing), None);
}

// C0 T3 rows, in a file of their own to hold this file near its ceiling;
// they reuse the fixtures above through the parent module.
#[cfg(test)]
#[path = "identity_header_c0_tests.rs"]
mod c0_tests;
