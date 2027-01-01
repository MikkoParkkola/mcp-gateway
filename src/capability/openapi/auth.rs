// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! Auth-scheme resolution.
//!
//! Single responsibility: turn an `OpenAPI` `securitySchemes` entry into the
//! internal `ResolvedAuth` used while emitting capability YAML.

use url::Url;

use super::generated::AuthTemplate;
use super::model::OpenApiSecurityScheme;
use crate::capability::amazon;

/// Auth scheme resolved from an `OpenAPI` `securitySchemes` entry.
///
/// This is the internal representation used while building the capability
/// YAML. It captures the scheme name, mcp-gateway auth type, optional HTTP
/// header, optional query parameter (for `apiKey in: query`), and a
/// human-readable description pointing at the credential env var.
#[derive(Debug, Clone)]
pub(crate) struct ResolvedAuth {
    /// mcp-gateway auth type (`bearer`, `api_key`, `oauth`, `basic`, `aws_sigv4`).
    pub(crate) auth_type: String,
    /// Credential reference (e.g. `env:MYAPI_TOKEN`). Overridden by the
    /// `--auth-key` CLI flag via `with_default_auth`.
    pub(crate) key: String,
    /// Human-readable description.
    pub(crate) description: String,
    /// HTTP header name when the scheme places the credential in a header.
    pub(crate) header: Option<String>,
    /// Query parameter name when the scheme places the credential in the
    /// query string (apiKey `in: query`).
    pub(crate) query_param: Option<String>,
    /// Header prefix (e.g. `Bearer`).
    pub(crate) prefix: Option<String>,
    /// What the token must allow, for the reader of the file. Only set when one
    /// token stands for two sign-ins, and for Amazon's region and service.
    pub(crate) scopes: Vec<String>,
}

/// What the user has to know of [`ResolvedAuth::whole_header`].
pub(super) const WHOLE_VALUE: &str =
    "put in the whole value, with a word such as Bearer in front if the service wants one";

impl ResolvedAuth {
    pub(crate) fn bearer(scheme_name: &str) -> Self {
        Self {
            auth_type: "bearer".to_string(),
            key: format!("env:{}", env_var_from_scheme(scheme_name)),
            description: format!("Bearer token from OpenAPI security scheme '{scheme_name}'"),
            header: Some("Authorization".to_string()),
            query_param: None,
            prefix: Some("Bearer".to_string()),
            scopes: Vec::new(),
        }
    }

    pub(crate) fn api_key(scheme_name: &str, scheme: &OpenApiSecurityScheme) -> Self {
        let header_name = scheme
            .location
            .as_deref()
            .filter(|l| l.eq_ignore_ascii_case("header"))
            .and(scheme.name.clone());
        let query_name = scheme
            .location
            .as_deref()
            .filter(|l| l.eq_ignore_ascii_case("query"))
            .and(scheme.name.clone());
        Self {
            auth_type: "api_key".to_string(),
            key: format!("env:{}", env_var_from_scheme(scheme_name)),
            description: format!("API key from OpenAPI security scheme '{scheme_name}'"),
            header: header_name,
            query_param: query_name,
            prefix: None,
            scopes: Vec::new(),
        }
    }

    /// For a document that wants an `Authorization` header and does not say of
    /// which kind: the key is all of the header, sent as it is.
    pub(super) fn whole_header() -> Self {
        Self {
            auth_type: "api_key".to_string(),
            key: format!("env:{}", env_var_from_scheme("Authorization")),
            description: format!("The Authorization header: {WHOLE_VALUE}"),
            header: Some("Authorization".to_string()),
            query_param: None,
            prefix: None,
            scopes: Vec::new(),
        }
    }

    pub(crate) fn oauth2(scheme_name: &str) -> Self {
        Self {
            auth_type: "oauth".to_string(),
            key: format!("oauth:{}", scheme_slug(scheme_name)),
            description: format!("OAuth2 token for security scheme '{scheme_name}'"),
            header: Some("Authorization".to_string()),
            query_param: None,
            prefix: Some("Bearer".to_string()),
            scopes: Vec::new(),
        }
    }

    pub(crate) fn basic(scheme_name: &str) -> Self {
        Self {
            auth_type: "basic".to_string(),
            key: format!("env:{}", env_var_from_scheme(scheme_name)),
            description: format!("HTTP Basic auth for security scheme '{scheme_name}'"),
            header: Some("Authorization".to_string()),
            query_param: None,
            prefix: Some("Basic".to_string()),
            scopes: Vec::new(),
        }
    }

    /// The keys that sign a call for Amazon. The region and the service follow
    /// once its server is known.
    pub(super) fn amazon(scheme_name: &str) -> Self {
        Self {
            auth_type: amazon::SIGNED.to_string(),
            key: format!("env:{}", env_var_from_scheme(scheme_name)),
            description: format!(
                "Amazon keys for security scheme '{scheme_name}': the variables start with the name \
                 in `key` and end in _ACCESS_KEY_ID, _SECRET_ACCESS_KEY and, for a key that \
                 expires, _SESSION_TOKEN"
            ),
            header: Some("Authorization".to_string()),
            query_param: None,
            prefix: None,
            scopes: Vec::new(),
        }
    }

    /// Whether the key signs the call and is not sent.
    pub(super) fn signs(&self) -> bool {
        self.auth_type == amazon::SIGNED
    }

    /// What the user has to set.
    pub(super) fn to_set(&self) -> String {
        if self.signs() {
            let [id, secret, _] = amazon::variables(self.variable());
            return format!("{id} and {secret}");
        }
        self.variable().to_string()
    }

    /// The key the user named, without a place of its own.
    pub(super) fn given(auth_type: String, given: &AuthTemplate) -> Self {
        Self {
            auth_type,
            key: given.key.clone(),
            description: given.description.clone(),
            header: None,
            query_param: None,
            prefix: None,
            scopes: Vec::new(),
        }
    }

    /// Whether the key goes into the header `Authorization`.
    pub(super) fn is_authorization(&self) -> bool {
        let header = self.header.as_deref().unwrap_or("Authorization");
        self.query_param.is_none() && header.eq_ignore_ascii_case("authorization")
    }

    /// The environment variable of the key; any other reference as written.
    pub(super) fn variable(&self) -> &str {
        self.key.strip_prefix("env:").unwrap_or(&self.key)
    }

    /// `HOST__SCHEME_TOKEN`: one name never serves two owners.
    ///
    /// Neither part can hold two underscores in a row, so the scheme part,
    /// which the document chooses, cannot pass for more of the host. An owner
    /// the name does not spell out in full gets a mark at the end.
    pub(crate) fn owned_by(mut self, server: &Url) -> Self {
        let (part, mark) = owner(server);
        if let Some(scheme) = self.key.strip_prefix("env:") {
            let name = format!("{part}__{scheme}{mark}").to_ascii_uppercase();
            self.key = format!("env:{name}");
        } else if let Some(scheme) = self.key.strip_prefix("oauth:") {
            self.key = format!("oauth:{part}__{scheme}{mark}");
        }
        self
    }
}

/// What a key name has of `server`: its start, and the mark at its end.
fn owner(server: &Url) -> (String, String) {
    let mut part = slug(server.host_str().unwrap_or_default());
    // An environment variable needs a name that starts with a letter.
    if !part.starts_with(|c: char| c.is_ascii_alphabetic()) {
        part = format!("api_{part}").trim_end_matches('_').to_string();
    }
    let mark = if is_spelled_out(server) {
        String::new()
    } else {
        let origin = server.origin().ascii_serialization();
        let digest = crate::hashing::sha256_hex(origin.as_bytes());
        format!("__{}", &digest[..16])
    };
    (part, mark)
}

/// Whether the variable `name` is one an import gives a key for `address`, so
/// that the key goes to the host it is named after.
pub(crate) fn is_own_name(name: &str, address: &str) -> bool {
    let Some(server) = fixed_address(address) else {
        return false;
    };
    let (part, mark) = owner(&server);
    name.strip_prefix(&format!("{part}__").to_ascii_uppercase())
        .and_then(|rest| rest.strip_suffix(&mark.to_ascii_uppercase()))
        .and_then(|own| Some((own, own.strip_suffix("_TOKEN")?)))
        .is_some_and(|(own, scheme)| env_var_from_scheme(scheme) == own)
}

/// Whether a key name can be read back to this address only: `https` on its
/// usual port, and a host of letters, digits and single dots, where the dots
/// are all that changes in the name.
fn is_spelled_out(url: &Url) -> bool {
    let host = url.host_str().unwrap_or_default();
    url.scheme() == "https"
        && url.port().is_none()
        && !host.starts_with(|c: char| c.is_ascii_digit())
        && host
            .split('.')
            .all(|label| !label.is_empty() && label.chars().all(|c| c.is_ascii_alphanumeric()))
}

/// Whether a `servers` entry, or the document the user names, is a whole web
/// address rather than a path.
pub(crate) fn is_absolute(raw: &str) -> bool {
    raw.starts_with("http://") || raw.starts_with("https://")
}

/// `address` as the HTTP client reads it; `None` when it names no host, or
/// leaves anything before its path to be filled in at call time.
pub(crate) fn fixed_address(address: &str) -> Option<Url> {
    let url = Url::parse(address).ok()?;
    let before_path = &url[..url::Position::BeforePath];
    // The parser writes a brace in the user part as `%7B`.
    let fixed = url.has_host() && !before_path.contains('{') && !before_path.contains("%7B");
    fixed.then_some(url)
}

/// Lowercase ASCII letters and digits of `s`, every run of anything else as
/// one `_`, and none at either end.
fn slug(s: &str) -> String {
    s.split(|c: char| !c.is_ascii_alphanumeric())
        .filter(|word| !word.is_empty())
        .collect::<Vec<_>>()
        .join("_")
        .to_ascii_lowercase()
}

/// Convert an `OpenAPI` security scheme name into a conventional environment
/// variable name. For example, `petstore_auth` → `PETSTORE_AUTH_TOKEN`.
pub(crate) fn env_var_from_scheme(scheme_name: &str) -> String {
    format!("{}_TOKEN", scheme_slug(scheme_name).to_ascii_uppercase())
}

/// Lowercase slug form of an `OpenAPI` security scheme name, used as the
/// OAuth provider key (e.g. `oauth:petstore_auth`).
/// `auth` when the name has no usable letter.
fn scheme_slug(scheme_name: &str) -> String {
    let slug = slug(scheme_name);
    if slug.is_empty() {
        "auth".to_string()
    } else {
        slug
    }
}
