// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! Browser-login ID token rules and the issuer-picked subject rule.

use std::time::{Duration, Instant};

use jsonwebtoken::{Algorithm, EncodingKey, Header};
use serde_json::{Value, json};

use super::super::es256_tests::{KID, ec_issuer_key};
use super::super::{CachedJwks, OidcVerifier};
use super::*;
use crate::config::KeyServerProviderConfig;

const PLAIN: &str = "https://idp.example";
const TENANT: &str = "9188040d-6c67-4c5b-b112-36a304b66dad";
const ENTRA: &str = "https://login.microsoftonline.com/9188040d-6c67-4c5b-b112-36a304b66dad/v2.0";
const CLIENT: &str = "browser-login";
const NONCE: &str = "n-0123456789abcdef";

struct Harness {
    key: EncodingKey,
    verifier: OidcVerifier,
}

/// One verifier trusting `PLAIN` and `ENTRA`, both with `domains` and the
/// login client `CLIENT`, JWKS seeded.
fn harness(domains: &[&str]) -> Harness {
    let (key, jwks) = ec_issuer_key(&rcgen::PKCS_ECDSA_P384_SHA384);
    let providers = [PLAIN, ENTRA]
        .iter()
        .map(|iss| KeyServerProviderConfig {
            issuer: (*iss).to_string(),
            jwks_uri: Some(format!("{iss}/jwks-not-fetched")),
            discovery_url: None,
            auto_discover: false,
            audiences: vec!["gw".to_string()],
            allowed_domains: domains.iter().map(|d| (*d).to_string()).collect(),
            allowed_tenants: Vec::new(),
            login: Some(crate::config::KeyServerLoginConfig {
                client_id: CLIENT.to_string(),
                client_secret: "unused".to_string(),
            }),
        })
        .collect();
    let verifier = OidcVerifier::new(providers);
    for iss in [PLAIN, ENTRA] {
        let cached = CachedJwks {
            keys: jwks.clone(),
            fetched_at: Instant::now(),
            ttl: Duration::from_secs(3600),
        };
        verifier.jwks_cache.inner.insert(iss.to_string(), cached);
    }
    Harness { key, verifier }
}

/// A login token from `iss`, with `extra` merged over the baseline claims.
fn mint(h: &Harness, iss: &str, extra: Value) -> String {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let mut claims = json!({
        "iss": iss, "sub": "sub-1", "aud": CLIENT, "nonce": NONCE,
        "email": "ann@example.com", "email_verified": true,
        "iat": now, "exp": now + 300,
    });
    let Value::Object(extra) = extra else {
        panic!("extra is an object")
    };
    for (k, v) in extra {
        claims[k] = v;
    }
    let mut header = Header::new(Algorithm::ES384);
    header.kid = Some(KID.to_string());
    jsonwebtoken::encode(&header, &claims, &h.key).expect("sign")
}

fn block_on<F: std::future::Future>(f: F) -> F::Output {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap()
        .block_on(f)
}

fn config() -> KeyServerOidcConfig {
    KeyServerOidcConfig {
        max_token_age_secs: 300,
    }
}

fn login(h: &Harness, iss: &str, extra: Value) -> Result<VerifiedIdentity, LoginError> {
    let expected = LoginExpectation {
        issuer: iss,
        client_id: CLIENT,
        nonce: NONCE,
    };
    let token = mint(h, iss, extra);
    block_on(h.verifier.verify_login(&token, &config(), &expected))
}

fn bearer(h: &Harness, iss: &str, extra: Value) -> Result<VerifiedIdentity, OidcError> {
    let token = mint(h, iss, extra);
    block_on(h.verifier.verify(&token, &config()))
}

#[test]
fn login_token_with_exact_audience_is_accepted() {
    let h = harness(&[]);
    let id = login(&h, PLAIN, json!({})).expect("exact aud accepted");
    assert_eq!((id.issuer.as_str(), id.subject.as_str()), (PLAIN, "sub-1"));
}

#[test]
fn login_token_with_one_element_audience_array_is_accepted() {
    let h = harness(&[]);
    login(&h, PLAIN, json!({ "aud": [CLIENT] })).expect("one-element array accepted");
}

#[test]
fn login_token_audience_other_than_login_client_is_refused() {
    let h = harness(&[]);
    for aud in [json!([CLIENT, "gw"]), json!("gw"), json!([]), json!(7)] {
        let r = login(&h, PLAIN, json!({ "aud": aud }));
        assert!(matches!(r, Err(LoginError::Audience)), "{aud}: {r:?}");
    }
}

#[test]
fn login_token_azp_mismatch_is_refused() {
    let h = harness(&[]);
    let r = login(&h, PLAIN, json!({ "azp": "other-client" }));
    assert!(matches!(r, Err(LoginError::AuthorizedParty)), "{r:?}");
    login(&h, PLAIN, json!({ "azp": CLIENT })).expect("matching azp accepted");
}

#[test]
fn login_token_nonce_mismatch_or_absence_is_refused() {
    let h = harness(&[]);
    for nonce in [json!("n-other"), Value::Null, json!(1)] {
        let r = login(&h, PLAIN, json!({ "nonce": nonce }));
        assert!(matches!(r, Err(LoginError::Nonce)), "{nonce}: {r:?}");
    }
}

#[test]
fn login_token_from_another_trusted_issuer_is_refused() {
    let h = harness(&[]);
    let expected = LoginExpectation {
        issuer: ENTRA,
        client_id: CLIENT,
        nonce: NONCE,
    };
    let token = mint(&h, PLAIN, json!({}));
    let r = block_on(h.verifier.verify_login(&token, &config(), &expected));
    assert!(matches!(r, Err(LoginError::Issuer)), "{r:?}");
}

#[test]
fn restricted_login_requires_boolean_true_email_verified() {
    let h = harness(&["example.com"]);
    for v in [json!(false), json!("true"), Value::Null] {
        let r = login(&h, PLAIN, json!({ "email_verified": v }));
        assert!(
            matches!(
                r,
                Err(LoginError::Membership(MembershipError::EmailUnverified))
            ),
            "{v}: {r:?}"
        );
    }
    login(&h, PLAIN, json!({})).expect("verified email in an allowed domain");
}

#[test]
fn restricted_login_requires_exact_email_domain() {
    let h = harness(&["example.com"]);
    for email in [
        "ann@sub.example.com",
        "ann@EXAMPLE.com",
        "example.com",
        "@example.com",
    ] {
        let r = login(&h, PLAIN, json!({ "email": email }));
        assert!(
            matches!(
                r,
                Err(LoginError::Membership(MembershipError::DomainNotAllowed))
            ),
            "{email}: {r:?}"
        );
    }
}

/// The harness with `allowed_domains: ["example.com"]` everywhere and
/// `tenants` as the Entra provider's `allowed_tenants`.
fn entra_restricted(tenants: &[&str]) -> Harness {
    let mut h = harness(&["example.com"]);
    h.verifier.providers[1].allowed_tenants = tenants.iter().map(|t| (*t).to_string()).collect();
    h
}

const TENANT_REFUSED: Result<(), MembershipError> = Err(MembershipError::Tenant);

fn login_membership(r: &Result<VerifiedIdentity, LoginError>) -> Result<(), MembershipError> {
    match r {
        Err(LoginError::Membership(m)) => Err(*m),
        _ => Ok(()),
    }
}

fn bearer_membership(r: &Result<VerifiedIdentity, OidcError>) -> Result<(), MembershipError> {
    match r {
        Err(OidcError::Membership(m)) => Err(*m),
        _ => Ok(()),
    }
}

/// nOAuth: an attacker-set Entra `email` in an allowed domain never admits a
/// tenant outside `allowed_tenants`, even its own issuer-path tenant.
#[test]
fn entra_login_email_in_allowed_domain_does_not_admit_unlisted_tenant() {
    let h = entra_restricted(&["another-tenant"]);
    let forged = json!({ "tid": TENANT, "oid": "o-1", "email": "ceo@example.com" });
    let r = login(&h, ENTRA, forged.clone());
    assert_eq!(login_membership(&r), TENANT_REFUSED, "{r:?}");
    // Falsifier: listing the tenant admits the same token.
    let h = entra_restricted(&[TENANT]);
    login(&h, ENTRA, forged).expect("listed tenant accepted");
}

/// On Entra `tid` decides; the email domain and `email_verified` are unread.
#[test]
fn entra_login_listed_tenant_ignores_email() {
    let h = entra_restricted(&[TENANT]);
    let other = json!({ "tid": TENANT, "email": "ann@other.test", "email_verified": Value::Null });
    login(&h, ENTRA, other).expect("listed tenant, any email");
    // A listed tenant that is not the issuer-path tenant is still refused.
    let h = entra_restricted(&[TENANT, "other"]);
    let r = login(&h, ENTRA, json!({ "tid": "other" }));
    assert_eq!(login_membership(&r), TENANT_REFUSED, "{r:?}");
}

/// Fail closed: Entra with `allowed_domains` but no tenant list (refused at
/// startup) admits nobody rather than trusting `email`.
#[test]
fn entra_login_domains_without_tenants_admits_nobody() {
    let h = entra_restricted(&[]);
    let r = login(&h, ENTRA, json!({ "tid": TENANT }));
    assert_eq!(login_membership(&r), TENANT_REFUSED, "{r:?}");
}

/// Pre-existing on the bearer path: an Entra bearer with an allowed-domain
/// `email` from a foreign tenant was accepted on `email` alone.
#[test]
fn entra_bearer_email_in_allowed_domain_does_not_admit_foreign_tenant() {
    let h = entra_restricted(&[TENANT]);
    let forged = json!({ "aud": "gw", "tid": "attacker-tenant", "email": "ceo@example.com" });
    let r = bearer(&h, ENTRA, forged);
    assert_eq!(bearer_membership(&r), TENANT_REFUSED, "{r:?}");
    // Falsifier: the listed tenant is accepted.
    bearer(&h, ENTRA, json!({ "aud": "gw", "tid": TENANT })).expect("listed tenant");
}

/// The bearer path now asks for a verified email, as the login path does.
#[test]
fn restricted_bearer_requires_verified_email() {
    let h = harness(&["example.com"]);
    let r = bearer(
        &h,
        PLAIN,
        json!({ "aud": "gw", "email_verified": Value::Null }),
    );
    assert_eq!(
        bearer_membership(&r),
        Err(MembershipError::EmailUnverified),
        "{r:?}"
    );
    // Falsifier: the verified-email path (Google and others) still works.
    bearer(&h, PLAIN, json!({ "aud": "gw" })).expect("verified email in allowed domain");
    let r = bearer(&h, PLAIN, json!({ "aud": "gw", "email": "ann@other.test" }));
    assert_eq!(
        bearer_membership(&r),
        Err(MembershipError::DomainNotAllowed),
        "{r:?}"
    );
}

#[test]
fn login_token_null_azp_is_refused() {
    let h = harness(&[]);
    let r = login(&h, PLAIN, json!({ "azp": Value::Null }));
    assert!(matches!(r, Err(LoginError::AuthorizedParty)), "{r:?}");
    // A bearer carrying `azp: null` still parses and verifies.
    bearer(&h, PLAIN, json!({ "aud": "gw", "azp": Value::Null })).expect("bearer null azp");
}

#[test]
fn login_expected_client_must_be_the_providers_login_client() {
    let h = harness(&[]);
    let expected = LoginExpectation {
        issuer: PLAIN,
        client_id: "other-client",
        nonce: NONCE,
    };
    let token = mint(&h, PLAIN, json!({ "aud": "other-client" }));
    let r = block_on(h.verifier.verify_login(&token, &config(), &expected));
    assert!(matches!(r, Err(LoginError::Client)), "{r:?}");
    // A provider with no `login` refuses every login token.
    let mut h = harness(&[]);
    h.verifier.providers[0].login = None;
    let r = login(&h, PLAIN, json!({}));
    assert!(matches!(r, Err(LoginError::Client)), "{r:?}");
}

#[test]
fn verified_tokens_keep_oid_and_tid_only_for_entra_issuers() {
    let h = harness(&[]);
    let ids = json!({ "aud": "gw", "oid": "o-1", "tid": TENANT });
    let entra = bearer(&h, ENTRA, ids.clone()).expect("Entra bearer");
    assert_eq!(entra.entra.oid.as_deref(), Some("o-1"));
    assert_eq!(entra.entra.tid.as_deref(), Some(TENANT));
    let plain = bearer(&h, PLAIN, ids).expect("plain bearer");
    assert_eq!(plain.entra, EntraIds::default());
}

#[test]
fn entra_ids_serialize_only_when_present() {
    let plain = serde_json::to_value(VerifiedIdentity::default()).unwrap();
    assert!(
        plain.get("oid").is_none() && plain.get("entra").is_none(),
        "{plain}"
    );
    let stored = json!({"subject":"s","email":"","issuer":"i","oid":"o","tid":"t"});
    let back: VerifiedIdentity = serde_json::from_value(stored).unwrap();
    assert_eq!(back.entra.oid.as_deref(), Some("o"));
}

fn who(iss: &str, sub: &str, oid: Option<&str>, tid: Option<&str>) -> VerifiedIdentity {
    VerifiedIdentity {
        issuer: iss.to_string(),
        subject: sub.to_string(),
        entra: EntraIds {
            oid: oid.map(str::to_string),
            tid: tid.map(str::to_string),
        },
        ..Default::default()
    }
}

#[test]
fn default_rule_binds_equal_issuer_and_subject() {
    let me = who(PLAIN, "sub-1", None, None);
    assert_eq!(match_subject(&me, &me.clone()), Ok(()));
    let other_iss = who("https://other.example", "sub-1", None, None);
    assert_eq!(
        match_subject(&me, &other_iss),
        Err(SubjectMismatch::Different)
    );
}

/// T17d: a non-Entra issuer never reads `oid`.
#[test]
fn t17d_non_entra_same_oid_different_sub_is_refused() {
    let requester = who(PLAIN, "sub-1", Some("o-1"), Some(TENANT));
    let login = who(PLAIN, "sub-2", Some("o-1"), Some(TENANT));
    assert_eq!(
        match_subject(&requester, &login),
        Err(SubjectMismatch::Different)
    );
}

/// T17b: Entra `sub` differs per application; `tid` and `oid` decide.
#[test]
fn t17b_entra_different_sub_same_tid_and_oid_binds() {
    let requester = who(ENTRA, "sub-bearer-app", Some("o-1"), Some(TENANT));
    let login = who(ENTRA, "sub-login-app", Some("o-1"), Some(TENANT));
    assert_eq!(match_subject(&requester, &login), Ok(()));
}

/// T17c: every Entra mismatch refuses, and nothing falls back to `sub`.
#[test]
fn t17c_entra_mismatches_are_refused_without_sub_fallback() {
    let requester = who(ENTRA, "same-sub", Some("o-1"), Some(TENANT));
    let cases = [
        (
            "oid differs",
            who(ENTRA, "same-sub", Some("o-2"), Some(TENANT)),
        ),
        (
            "login tid not the path tenant",
            who(ENTRA, "same-sub", Some("o-1"), Some("t-2")),
        ),
        (
            "login lacks oid",
            who(ENTRA, "same-sub", None, Some(TENANT)),
        ),
    ];
    for (what, login) in cases {
        assert_eq!(
            match_subject(&requester, &login),
            Err(SubjectMismatch::Different),
            "{what}"
        );
    }
    let foreign = who(ENTRA, "same-sub", Some("o-1"), Some("t-2"));
    let login = who(ENTRA, "same-sub", Some("o-1"), Some(TENANT));
    assert_eq!(
        match_subject(&foreign, &login),
        Err(SubjectMismatch::Different)
    );
    let no_oid = who(ENTRA, "same-sub", None, Some(TENANT));
    assert_eq!(
        match_subject(&no_oid, &login),
        Err(SubjectMismatch::RequesterLacksOid)
    );
}

#[test]
fn entra_shape_requires_exact_host_and_tenant_v2_path() {
    for host in super::ENTRA_HOSTS {
        let iss = format!("https://{host}/{TENANT}/v2.0");
        assert_eq!(super::entra_tenant(&iss), Some(TENANT), "{iss}");
    }
    for iss in [
        "https://login.microsoftonline.com.evil.test/t/v2.0",
        "https://evil.login.microsoftonline.com/t/v2.0",
        "http://login.microsoftonline.com/t/v2.0",
        "https://login.microsoftonline.com:8443/t/v2.0",
        "https://login.microsoftonline.com/t/v2.0/",
        "https://login.microsoftonline.com/t/oauth2/v2.0",
        "https://login.microsoftonline.com//v2.0",
        "https://login.microsoftonline.com/t",
        "https://sts.windows.net/t/",
    ] {
        assert_eq!(super::entra_tenant(iss), None, "{iss}");
    }
}

#[path = "login_reserved_tests.rs"]
mod reserved;
