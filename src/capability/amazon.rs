// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! What a tool file must say so that its calls are signed for Amazon. The
//! importer, the loader and the executor ask here, so they cannot differ.

use url::Url;

use super::definition::{AuthConfig, RestConfig};

/// The `auth.type` of such a tool.
pub(crate) const SIGNED: &str = "aws_sigv4";

/// Headers that the signature brings. A document can list them as inputs.
const FILLED: [&str; 7] = [
    "x-amz-algorithm",
    "x-amz-content-sha256",
    "x-amz-credential",
    "x-amz-date",
    "x-amz-security-token",
    "x-amz-signature",
    "x-amz-signedheaders",
];

/// Whether the caller has no say in the header `name` of a signed call.
pub(crate) fn fills(name: &str) -> bool {
    FILLED.iter().any(|own| own.eq_ignore_ascii_case(name))
}

/// Whether the calls of a tool with this `auth` are signed.
pub(crate) fn signs(auth: &AuthConfig) -> bool {
    auth.required && auth.auth_type == SIGNED
}

/// The variables behind `name`: the key's id, the secret, the session token.
pub(crate) fn variables(name: &str) -> [String; 3] {
    ["ACCESS_KEY_ID", "SECRET_ACCESS_KEY", "SESSION_TOKEN"].map(|end| format!("{name}_{end}"))
}

/// Whether `url` is one of Amazon's own servers. A session token is sent as it
/// is, so nobody else may get one.
pub(crate) fn is_amazons(url: &Url) -> bool {
    let host = url.host_str().unwrap_or_default();
    let own = [".amazonaws.com", ".amazonaws.com.cn"];
    url.scheme() == "https" && url.port().is_none() && own.iter().any(|end| host.ends_with(end))
}

/// Whether a call to `url` may be signed. This machine is there for tests: what
/// is signed for it is worth nothing at Amazon.
pub(crate) fn may_sign(url: &Url) -> bool {
    is_amazons(url) || (url.scheme() == "http" && crate::gateway::is_tls_or_loopback(url))
}

/// Whether `region` is a part of the host of `url`, or the host is the one for
/// all regions, such as `iam.amazonaws.com`.
pub(crate) fn has_region(url: &Url, region: &str) -> bool {
    let host = url.host_str().unwrap_or_default();
    let service = host.strip_suffix(".amazonaws.com");
    host.split('.').any(|part| part == region) || service.is_some_and(|name| !name.contains('.'))
}

/// Whether `service` can stand in a signature.
pub(crate) fn is_service(service: &str) -> bool {
    let plain = |byte: u8| byte.is_ascii_alphanumeric() || byte == b'-';
    (1..=64).contains(&service.len()) && service.bytes().all(plain)
}

/// The one entry of `scopes`, whole and as its region and service.
pub(crate) fn scope(auth: &AuthConfig) -> Option<(&str, &str)> {
    let [scope] = auth.scopes.as_slice() else {
        return None;
    };
    let (region, service) = scope.split_once('/')?;
    (is_service(region) && is_service(service)).then_some((scope.as_str(), region))
}

/// Why the calls of a tool with this `auth` cannot be signed; `None` when they
/// can, or when it asks for no signature.
pub(crate) fn fault(auth: &AuthConfig, service: &str, config: &RestConfig) -> Option<&'static str> {
    if auth.auth_type != SIGNED {
        return None;
    }
    if !matches!(service, "rest" | "") {
        return Some("only a `rest` tool can be signed for Amazon");
    }
    if auth.key.strip_prefix("env:").is_none_or(str::is_empty) {
        return Some("a call signed for Amazon takes its keys from variables: `key: env:NAME`");
    }
    if auth.param.is_some() || auth.account.is_some() {
        return Some("a call signed for Amazon takes no `param` and no `account`");
    }
    let Some((whole, region)) = scope(auth) else {
        return Some(
            "a call signed for Amazon needs one entry in `scopes`, such as `us-east-1/ses`",
        );
    };
    if whole.to_ascii_lowercase().ends_with("/s3") {
        return Some("calls to S3 are signed by a rule of their own, which is not supported");
    }
    // The signature is made for the host in the address.
    if config
        .headers
        .keys()
        .any(|h| h.eq_ignore_ascii_case("host"))
    {
        return Some("a call signed for Amazon takes no `Host` header");
    }
    let Some(url) = Url::parse(&config.base_url).ok().filter(may_sign) else {
        return Some("only Amazon's own servers get a signature");
    };
    (is_amazons(&url) && !has_region(&url, region))
        .then_some("the region in `scopes` is not the one in `base_url`")
}
