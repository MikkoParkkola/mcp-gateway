// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! Discovery checks: the protected-resource `resource` binding and the
//! operator issuer pin.

use crate::{Error, Result};

/// Refuse protected-resource metadata whose `resource` is none of `expected`.
///
/// One trailing `/` is ignored, the only spelling difference an origin or an
/// endpoint URL is published with in practice.
pub(super) fn require_resource(named: &str, expected: &[&str]) -> Result<()> {
    let same = |a: &str, b: &str| a.trim_end_matches('/') == b.trim_end_matches('/');
    if expected.iter().any(|e| same(named, e)) {
        return Ok(());
    }
    Err(Error::OAuth(format!(
        "protected resource metadata names resource '{named}', not this backend ({})",
        expected.join(" or ")
    )))
}

/// Check an operator issuer pin: `https` (or loopback), and equal to the
/// advertised authorization server apart from one trailing `/` on an empty
/// path, so a pin can fix a spelling but never redirect discovery.
pub(super) fn check_pin(pin: &str, advertised: Option<&str>) -> Result<()> {
    let refuse = |why: &str| {
        Err(Error::OAuth(format!(
            "OAuth issuer pin '{pin}' refused: {why}"
        )))
    };
    let Ok(url) = url::Url::parse(pin) else {
        return refuse("not an absolute URL");
    };
    let loopback = crate::gateway::is_loopback_host(url.host_str().unwrap_or_default());
    if url.scheme() != "https" && !(url.scheme() == "http" && loopback) {
        return refuse("must be https");
    }
    let Some(adv) = advertised else {
        return Ok(());
    };
    let origin_only = |s: &str| url::Url::parse(s).is_ok_and(|u| u.path() == "/");
    let slash_only = adv.strip_suffix('/') == Some(pin) || pin.strip_suffix('/') == Some(adv);
    if pin == adv || (slash_only && origin_only(pin) && origin_only(adv)) {
        Ok(())
    } else {
        refuse(&format!("the resource advertises '{adv}'"))
    }
}
