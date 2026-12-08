// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! Discovery checks: the protected-resource `resource` binding and the
//! operator issuer pin.

use url::Url;

use crate::{Error, Result};

/// Two resource identifiers name the same resource: equal, or equal apart
/// from exactly one trailing `/` on the path. Scheme, host, port, query and
/// fragment must match as parsed, so no other spelling difference passes.
fn same_resource(a: &str, b: &str) -> bool {
    if a == b {
        return true;
    }
    let (Ok(x), Ok(y)) = (Url::parse(a), Url::parse(b)) else {
        return false;
    };
    let (px, py) = (x.path(), y.path());
    let one_slash = px.strip_suffix('/') == Some(py) || py.strip_suffix('/') == Some(px);
    x.scheme() == y.scheme()
        && x.host_str() == y.host_str()
        && x.port_or_known_default() == y.port_or_known_default()
        && x.query() == y.query()
        && x.fragment() == y.fragment()
        && (px == py || one_slash)
}

/// Refuse protected-resource metadata whose `resource` is none of `expected`.
///
/// The error names neither URL: a configured backend URL can carry
/// credentials in its userinfo or query.
pub(super) fn require_resource(named: &str, expected: &[&str]) -> Result<()> {
    if expected.iter().any(|e| same_resource(named, e)) {
        return Ok(());
    }
    Err(Error::OAuth(
        "protected resource metadata names a different resource than this backend".to_string(),
    ))
}

/// Check an operator issuer pin: `https` (or `http` on loopback), and equal to
/// the authorization server the resource advertises apart from one trailing
/// `/` on an origin-only identifier. A pin can fix a spelling; it can never
/// choose a discovery target, so a resource that advertises nothing refuses
/// the pin.
pub(super) fn check_pin(pin: &str, advertised: Option<&str>) -> Result<()> {
    let refuse = |why: &str| {
        Err(Error::OAuth(format!(
            "OAuth issuer pin '{pin}' refused: {why}"
        )))
    };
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
    let origin_only = |s: &str| Url::parse(s).is_ok_and(|u| u.path() == "/");
    let slash_only = adv.strip_suffix('/') == Some(pin) || pin.strip_suffix('/') == Some(adv);
    if pin == adv || (slash_only && origin_only(pin) && origin_only(adv)) {
        Ok(())
    } else {
        refuse(&format!("the resource advertises '{adv}'"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resource_identity_allows_only_one_trailing_slash_on_the_path() {
        assert!(same_resource("https://h/mcp", "https://h/mcp/"));
        assert!(same_resource("https://h", "https://h/"));
        assert!(!same_resource("https://h/mcp", "https://h/mcp//"));
        assert!(!same_resource("https://h/mcp?a=1", "https://h/mcp?a=2"));
        assert!(!same_resource("https://h/a", "https://h/b"));
        assert!(!same_resource("https://h/mcp", "https://other/mcp"));
    }

    #[test]
    fn the_resource_error_names_no_url() {
        let secret = "https://user:hunter2@h/mcp?token=hunter2";
        let e = require_resource("https://elsewhere/", &[secret]).unwrap_err();
        assert!(!e.to_string().contains("hunter2"), "leaked: {e}");
    }

    #[test]
    fn a_one_slash_difference_on_a_real_path_is_refused() {
        assert!(check_pin("https://idp/tenant", Some("https://idp/tenant/")).is_err());
        assert!(check_pin("https://idp", Some("https://idp/")).is_ok());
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
