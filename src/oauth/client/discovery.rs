// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! Discovery checks: the protected-resource `resource` binding and the
//! operator issuer pin.

use url::Url;

use crate::{Error, Result};

/// Two identifiers differ only by one trailing `/`: compared as raw strings,
/// never parsed, so userinfo, encodings and every other spelling must match.
/// Neither may carry a query or fragment, so the slash is on the path.
fn one_trailing_slash_apart(a: &str, b: &str) -> bool {
    let plain = |s: &str| !s.contains(['?', '#']) && !s.ends_with("//");
    plain(a) && plain(b) && (a.strip_suffix('/') == Some(b) || b.strip_suffix('/') == Some(a))
}

/// Refuse protected-resource metadata whose `resource` is none of `expected`.
///
/// The error names neither URL: a configured backend URL can carry
/// credentials in its userinfo or query.
pub(super) fn require_resource(named: &str, expected: &[&str]) -> Result<()> {
    if expected
        .iter()
        .any(|e| named == *e || one_trailing_slash_apart(named, e))
    {
        return Ok(());
    }
    Err(Error::OAuth(
        "protected resource metadata names a different resource than this backend".to_string(),
    ))
}

/// `scheme://authority` with at most a single trailing `/`, judged on the raw
/// string: no path, query, fragment or userinfo.
fn origin_only(s: &str) -> bool {
    s.split_once("://").is_some_and(|(_, rest)| {
        let rest = rest.strip_suffix('/').unwrap_or(rest);
        !rest.is_empty() && !rest.contains(['/', '\\', '?', '#', '@'])
    })
}

/// Check an operator issuer pin: `https` (or `http` on loopback), and equal to
/// the authorization server the resource advertises, or one trailing `/`
/// apart from it when both are origin-only. A pin can fix a spelling; it can
/// never choose a discovery target, so a resource that advertises nothing
/// refuses the pin. Refusals name no URL.
pub(super) fn check_pin(pin: &str, advertised: Option<&str>) -> Result<()> {
    let refuse = |why: &str| Err(Error::OAuth(format!("OAuth issuer pin refused: {why}")));
    let Ok(url) = Url::parse(pin) else {
        return refuse("not an absolute URL");
    };
    let loopback = crate::gateway::is_loopback_host(url.host_str().unwrap_or_default());
    if url.scheme() != "https" && !(url.scheme() == "http" && loopback) {
        return refuse("must be https");
    }
    let Some(adv) = advertised else {
        return refuse("the resource advertises no authorization server to pin");
    };
    if pin == adv || (origin_only(pin) && origin_only(adv) && one_trailing_slash_apart(pin, adv)) {
        Ok(())
    } else {
        refuse("it differs from the authorization server the resource advertises")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resource_identity_allows_only_zero_or_one_trailing_slash() {
        let ok = |a: &str, b: &str| require_resource(a, &[b]).is_ok();
        assert!(ok("https://h/mcp", "https://h/mcp/"));
        assert!(ok("https://h", "https://h/"));
        assert!(!ok("https://h/mcp", "https://h/mcp//"));
        assert!(!ok("https://h/mcp/", "https://h/mcp//"));
        assert!(!ok("https://h/mcp?a=1", "https://h/mcp?a=1/"));
        assert!(!ok("https://h/a", "https://h/b"));
        assert!(!ok("https://user@h/mcp", "https://h/mcp"));
        assert!(!ok("https://H/mcp", "https://h/mcp"));
    }

    #[test]
    fn the_errors_name_no_url() {
        let secret = "https://user:hunter2@h/mcp?token=hunter2";
        let e = require_resource("https://elsewhere/", &[secret]).unwrap_err();
        assert!(!e.to_string().contains("hunter2"), "leaked: {e}");
        let e = check_pin("https://hunter2.example", Some("https://idp/")).unwrap_err();
        assert!(!e.to_string().contains("hunter2"), "leaked: {e}");
    }

    #[test]
    fn a_one_slash_difference_is_allowed_only_on_an_origin() {
        assert!(check_pin("https://idp/tenant", Some("https://idp/tenant/")).is_err());
        assert!(check_pin("https://idp", Some("https://idp/")).is_ok());
        assert!(check_pin("https://idp?x", Some("https://idp?x/")).is_err());
        assert!(check_pin("https://u@idp", Some("https://u@idp/")).is_err());
        assert!(check_pin("https://idp\\x", Some("https://idp\\x/")).is_err());
        assert!(check_pin("https://idp#f", Some("https://idp#f/")).is_err());
        assert!(check_pin("https://idp/", Some("https://idp//")).is_err());
    }

    #[test]
    fn a_cleartext_pin_off_this_machine_is_refused_for_its_scheme() {
        let e = check_pin("http://idp.example", Some("http://idp.example")).unwrap_err();
        assert!(e.to_string().contains("must be https"), "{e}");
    }

    #[test]
    fn a_pin_with_nothing_advertised_is_refused() {
        assert!(check_pin("https://accounts.google.com", None).is_err());
    }
}
