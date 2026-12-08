// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! Membership on the login and bearer paths: Entra is bounded by its
//! issuer-path tenant and never reads `email`; Google needs `hd`; elsewhere a
//! verified email in an exact domain decides.

use super::*;

const TENANT_REFUSED: Result<(), MembershipError> = Err(MembershipError::Tenant);
const HD_REFUSED: Result<(), MembershipError> = Err(MembershipError::HostedDomain);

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

/// The domain a deprecated bearer refusal names, if it is one.
#[allow(deprecated)]
fn bearer_domain_refusal(r: &Result<VerifiedIdentity, OidcError>) -> Option<&str> {
    match r {
        Err(OidcError::DomainNotAllowed(d)) => Some(d),
        _ => None,
    }
}

/// nOAuth on the login path: an attacker-set `email` in an allowed domain
/// from the wrong tenant is refused; the issuer-path tenant is accepted
/// whatever its `email` says, because Entra's `email` is never read.
#[test]
fn entra_login_tenant_decides_and_email_is_unread() {
    let h = harness(&["example.com"]);
    let forged = json!({ "tid": "attacker-tenant", "email": "ceo@example.com" });
    let r = login(&h, ENTRA, forged);
    assert_eq!(login_membership(&r), TENANT_REFUSED, "{r:?}");
    // Falsifier: the issuer-path tenant with an email outside every domain.
    let own = json!({ "tid": TENANT, "email": "ann@other.test", "email_verified": Value::Null });
    login(&h, ENTRA, own).expect("issuer-path tenant accepted, email unread");
}

/// The same on the bearer path, where `email` alone used to decide.
#[test]
fn entra_bearer_email_in_allowed_domain_does_not_admit_foreign_tenant() {
    let h = harness(&["example.com"]);
    let forged = json!({ "aud": "gw", "tid": "attacker-tenant", "email": "ceo@example.com" });
    let r = bearer(&h, ENTRA, forged);
    assert_eq!(bearer_membership(&r), TENANT_REFUSED, "{r:?}");
    let own = json!({ "aud": "gw", "tid": TENANT, "email": "ann@other.test" });
    bearer(&h, ENTRA, own).expect("issuer-path tenant accepted, email unread");
}

/// The bearer path asks for a verified email, as the login path does, and a
/// domain refusal is still the variant callers matched before this change.
#[test]
fn restricted_bearer_requires_verified_email_and_keeps_domain_variant() {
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
    bearer(&h, PLAIN, json!({ "aud": "gw" })).expect("verified email in allowed domain");
    let r = bearer(&h, PLAIN, json!({ "aud": "gw", "email": "ann@other.test" }));
    assert_eq!(bearer_domain_refusal(&r), Some("other.test"), "{r:?}");
}

/// A bearer email needs a non-empty local part before its domain counts.
#[test]
fn restricted_bearer_email_needs_a_local_part() {
    let h = harness(&["example.com"]);
    for email in ["@example.com", "example.com"] {
        let r = bearer(&h, PLAIN, json!({ "aud": "gw", "email": email }));
        assert!(bearer_domain_refusal(&r).is_some(), "{email}: {r:?}");
    }
    // Falsifier: a full address in the domain is accepted.
    bearer(&h, PLAIN, json!({ "aud": "gw", "email": "a@example.com" })).expect("full address");
}

/// Google: a consumer account (no `hd`) with a verified email at an allowed
/// domain is refused on both paths; a matching `hd` is accepted.
#[test]
fn google_requires_hosted_domain_matching_the_email() {
    let h = harness(&["example.com", "example.org"]);
    let r = login(&h, GOOGLE, json!({}));
    assert_eq!(login_membership(&r), HD_REFUSED, "login, no hd: {r:?}");
    let r = bearer(&h, GOOGLE, json!({ "aud": "gw" }));
    assert_eq!(bearer_membership(&r), HD_REFUSED, "bearer, no hd: {r:?}");
    // `hd` naming another allowed domain than the email's.
    let r = login(&h, GOOGLE, json!({ "hd": "example.org" }));
    assert_eq!(login_membership(&r), HD_REFUSED, "login, other hd: {r:?}");
    let r = bearer(&h, GOOGLE, json!({ "aud": "gw", "hd": "example.org" }));
    assert_eq!(bearer_membership(&r), HD_REFUSED, "bearer, other hd: {r:?}");
    // Falsifier: the matching `hd` is accepted on both paths.
    login(&h, GOOGLE, json!({ "hd": "example.com" })).expect("login, matching hd");
    bearer(&h, GOOGLE, json!({ "aud": "gw", "hd": "example.com" })).expect("bearer, matching hd");
    // And a non-Google issuer never asks for `hd`.
    login(&h, PLAIN, json!({})).expect("plain issuer, no hd");
}

/// The scheme-less Google issuer gets the same `hd` rule.
#[test]
fn bare_google_issuer_requires_hosted_domain() {
    let h = harness(&["example.com"]);
    let r = login(&h, GOOGLE_BARE, json!({}));
    assert_eq!(login_membership(&r), HD_REFUSED, "{r:?}");
    let r = bearer(&h, GOOGLE_BARE, json!({ "aud": "gw" }));
    assert_eq!(bearer_membership(&r), HD_REFUSED, "{r:?}");
    // Falsifier: a matching `hd` is accepted.
    login(&h, GOOGLE_BARE, json!({ "hd": "example.com" })).expect("matching hd");
}

/// A verified identity carries the evidence the email-trust rule reads.
#[test]
fn verified_identity_carries_email_evidence() {
    let h = harness(&[]);
    let id = bearer(&h, GOOGLE, json!({ "aud": "gw", "hd": "example.com" })).unwrap();
    assert!(id.email_verified);
    assert_eq!(id.hosted_domain.as_deref(), Some("example.com"));
    // Falsifier: anything but the JSON boolean `true` is not evidence.
    let id = bearer(&h, GOOGLE, json!({ "aud": "gw", "email_verified": "true" })).unwrap();
    assert!(!id.email_verified);
    assert_eq!(id.hosted_domain, None);
}

#[test]
fn entra_v1_issuer_is_recognised_exactly() {
    let v1 = format!("https://sts.windows.net/{TENANT}/");
    assert_eq!(super::super::entra_tenant(&v1), Some(TENANT));
    for iss in [
        format!("https://sts.windows.net/{TENANT}"),
        format!("https://sts.windows.net/{TENANT}/v2.0"),
        format!("https://sts.windows.net.evil.test/{TENANT}/"),
        format!("http://sts.windows.net/{TENANT}/"),
        "https://sts.windows.net//".to_string(),
    ] {
        assert_eq!(super::super::entra_tenant(&iss), None, "{iss}");
    }
}
