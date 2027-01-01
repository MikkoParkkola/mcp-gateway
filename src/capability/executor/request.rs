// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! How [`CapabilityExecutor`] builds a REST request: the URL with its path
//! parameters, the headers with injected credentials, and the static query
//! parameters (moved from `mod.rs`).

use std::collections::HashMap;
use std::fmt::Write as _;

use reqwest::header::{HeaderMap, HeaderName, HeaderValue};
use serde_json::Value;

use super::{CapabilityExecutor, RestConfig};
use crate::capability::CapabilityExecutionContext;
use crate::capability::definition::FieldStyle;
use crate::capability::execution_context::{RefusalTest, record_refusal};
use crate::{Error, Result};

/// Whether `template` is only `{name}`, and nobody gave that input. Sent as it
/// is, the service would read the braces as a value.
pub(super) fn is_not_given(template: &str, params: &Value) -> bool {
    let name = template.trim().strip_prefix('{');
    let Some(name) = name.and_then(|rest| rest.strip_suffix('}')) else {
        return false;
    };
    // `{}` and a JSON fragment such as `{"a":1}` name no input.
    let named = !name.trim().is_empty() && !name.trim_start().starts_with('"');
    named
        && !name.contains(['{', '}'])
        && !crate::secrets::names_secret(template)
        && params.get(name).is_none()
}

/// The cookies of `template` that a call has a value for. A caller's value that
/// could end its cookie is refused: it might add one named like the sign-in's.
fn given_cookies(template: &str, params: &Value) -> Result<String> {
    let mut given = Vec::new();
    for cookie in template.split(';').map(str::trim) {
        let mut open = false;
        crate::secrets::fill_placeholders(cookie, |name| {
            let value = match params.get(name) {
                None | Some(Value::Null) => {
                    open |= !crate::secrets::names_secret(&format!("{{{name}}}"));
                    return Ok(None);
                }
                Some(Value::String(text)) => text.clone(),
                Some(other) => other.to_string(),
            };
            // Some servers start the next cookie at a blank as well.
            if value.contains(|c: char| c == ';' || c.is_whitespace() || c.is_control()) {
                return Err(Error::Config(format!(
                    "the argument {name:?} is sent in a cookie: it cannot hold `;`, a blank, a \
                     line break or another control character"
                )));
            }
            Ok(None)
        })?;
        if !open && !cookie.is_empty() {
            given.push(cookie);
        }
    }
    Ok(given.join("; "))
}

/// `request`, to be sent by `client`, with [`plain_commas`] in its query.
pub(super) fn with_plain_commas(
    client: &reqwest::Client,
    mut request: reqwest::Request,
    styles: &HashMap<String, FieldStyle>,
) -> reqwest::RequestBuilder {
    if !styles.is_empty() {
        plain_commas(request.url_mut(), styles);
    }
    reqwest::RequestBuilder::from_parts(client.clone(), request)
}

/// Writes the commas between the entries of a list as they are: the standard
/// encodes only the entries, and none of them holds a comma.
pub(super) fn plain_commas(url: &mut url::Url, styles: &HashMap<String, FieldStyle>) {
    let list = |field: &str| {
        let mut read = url::form_urlencoded::parse(field.as_bytes());
        let style = read.next().and_then(|(name, _)| styles.get(&*name));
        style == Some(&FieldStyle::Commas)
    };
    let fields = url.query().unwrap_or_default().split('&');
    let plain = fields.map(|one| {
        if list(one) {
            one.replace("%2C", ",")
        } else {
            one.into()
        }
    });
    let plain = plain.collect::<Vec<_>>().join("&");
    url.set_query(Some(&plain).filter(|query| !query.is_empty()).map(|q| &**q));
}

/// `base_url` says where a call and its credential go. The path is appended
/// to it as text, so one that starts with `@` or `.` would change the host.
/// A URL that does not parse, or names no web server (`file:///x`), is left to
/// the checks and the request after this one, which fail on it.
fn refuse_another_host(base_url: &str, url: &str) -> Result<()> {
    let origin = |text: &str| {
        let origin = url::Url::parse(text).ok()?.origin();
        origin.is_tuple().then_some(origin)
    };
    let Some(called) = origin(url) else {
        return Ok(());
    };
    let expected = origin(base_url);
    if expected.as_ref() == Some(&called) {
        return Ok(());
    }
    // Names the expected server only: the other one can hold a caller's value.
    let expected = expected.map_or_else(String::new, |o| format!(", {}", o.ascii_serialization()));
    Err(Error::Config(format!(
        "the path takes this call away from the server in base_url{expected}; correct the path"
    )))
}

/// Refuses a tool whose `Host` header a caller could fill: on a shared server
/// that header, not the address, says whose site gets the key. The operator
/// sets the gateway's own secrets, so `{env.NAME}` may stand there.
pub(super) fn refuse_open_host(headers: &HashMap<String, String>) -> Result<()> {
    let open = |(name, template): (&String, &String)| {
        name.eq_ignore_ascii_case("host") && !crate::secrets::only_secrets(template)
    };
    if !headers.iter().any(open) {
        return Ok(());
    }
    let refusal = Error::Config(
        "the Host header of this tool has a placeholder a caller could fill with another \
         server; write the host in the tool file or remove the header"
            .to_string(),
    );
    record_refusal(&refusal, RefusalTest::AnotherHost);
    Err(refusal)
}

/// Splits a URL template before its path, query or fragment. An argument that
/// stands for the whole address (`{video_url}`, `{base}/x`) is in the first part.
fn split_address(template: &str) -> (&str, &str) {
    // A URL parser ends the server's name at a `\` too.
    let delimiter = ['/', '\\', '?', '#'];
    let host = template
        .find("://")
        .filter(|&at| !template[..at].contains(delimiter))
        .map_or(0, |at| at + 3);
    let end = template[host..]
        .find(delimiter)
        .map_or(template.len(), |at| host + at);
    template.split_at(end)
}

/// Percent-encodes all but the characters every part of a URL leaves alone,
/// and `keep`.
pub(super) fn encoded(text: &str, keep: &[u8]) -> String {
    let mut out = String::with_capacity(text.len());
    for byte in text.bytes() {
        if byte.is_ascii_alphanumeric() || b"-._~".contains(&byte) || keep.contains(&byte) {
            out.push(char::from(byte));
        } else {
            let _ = write!(out, "%{byte:02X}");
        }
    }
    out
}

/// Fills `template` in one pass from caller parameters only: a value holding
/// `{other}` is text, and the URL never resolves a secret.
///
/// A value in the path or query is encoded, so it cannot end the piece it
/// fills. Encoding leaves dots alone, and a URL parser resolves `.` and `..`,
/// so a segment that becomes one is refused, as is an empty path value: both
/// would call another path with the tool's own credential. An empty value goes
/// through where `input_schema` has an empty default for it: the file's author
/// wrote a path that works without it.
///
/// A value inside the server's address may hold only what a host name does, so
/// it cannot end the name before the part the file's author wrote after it. An
/// argument with no other text before the path is the address itself and stays
/// as given.
fn fill_url(template: &str, input_schema: &Value, params: &Value) -> Result<String> {
    let text = |key: &str| {
        params.get(key).map(|value| match value {
            Value::String(s) => s.clone(),
            Value::Number(n) => n.to_string(),
            Value::Bool(b) => b.to_string(),
            _ => serde_json::to_string(value).unwrap_or_default(),
        })
    };
    // A URL parser drops tabs and line breaks anywhere, and spaces and control
    // characters at both ends. Drop them first, or `..` before a line break
    // passes the check below and still climbs.
    let template = template.replace(['\t', '\n', '\r'], "");
    let template = template.trim_matches(|c: char| c <= ' ');
    let (address, rest) = split_address(template);
    let (path, query) = rest.split_at(rest.find(['?', '#']).unwrap_or(rest.len()));

    let mut url = crate::secrets::fill_placeholders(address, |key| {
        let value = text(key);
        if address.len() == key.len() + "{}".len() {
            return Ok(value);
        }
        let in_a_name = |c: char| c.is_ascii_alphanumeric() || matches!(c, '-' | '.');
        let fits = |t: &String| {
            !t.is_empty() && t.chars().all(in_a_name) && !t.starts_with('.') && !t.ends_with('.')
        };
        if params.get(key).is_some_and(Value::is_null) || !value.as_ref().is_none_or(fits) {
            return Err(Error::Config(format!(
                "the argument {{{key}}} is part of the server's address: only letters, digits, \
                 hyphens and dots, and no dot at either end"
            )));
        }
        Ok(value)
    })?;
    let filled = crate::secrets::fill_placeholders(path, |key| {
        let empty = text(key).is_some_and(|t| t.is_empty());
        let may_be_empty = input_schema["properties"][key]["default"] == "";
        if matches!(params.get(key), Some(Value::Null)) || (empty && !may_be_empty) {
            return Err(Error::Config(format!(
                "the path argument {{{key}}} is empty; give it a value"
            )));
        }
        Ok(text(key).map(|t| encoded(&t, b"")))
    })?;
    // A URL parser reads `\` as `/` too. An encoded value holds neither, so
    // the segments still pair up.
    let slash = ['/', '\\'];
    for (written, segment) in path.split(slash).zip(filled.split(slash)) {
        // A URL parser reads an author's `%2e` as a dot too.
        let read = segment.to_ascii_lowercase().replace("%2e", ".");
        if written != segment && matches!(read.as_str(), "." | "..") {
            return Err(Error::Config(format!(
                "the path argument {written} cannot be `.` or `..`: that is another path"
            )));
        }
    }
    url.push_str(&filled);
    url.push_str(&crate::secrets::fill_placeholders(query, |key| {
        Ok(text(key).map(|t| encoded(&t, b"")))
    })?);
    Ok(url)
}

impl CapabilityExecutor {
    /// [`Self::build_url_for`] a tool that declares no inputs.
    #[cfg(test)]
    pub(super) fn build_url(&self, config: &RestConfig, params: &Value) -> Result<String> {
        self.build_url_for(config, &Value::Null, params)
    }

    /// Build URL with path parameter substitution.
    #[allow(clippy::unused_self)]
    pub(super) fn build_url_for(
        &self,
        config: &RestConfig,
        input_schema: &Value,
        params: &Value,
    ) -> Result<String> {
        let url = if config.uses_endpoint() {
            config.endpoint.clone()
        } else {
            let path = if let Some(selector) = &config.path_selector {
                let selected = match params.get(&selector.parameter) {
                    None | Some(Value::Null) => selector.default.as_str(),
                    Some(Value::String(value)) => value.as_str(),
                    Some(_) => {
                        return Err(Error::Config(format!(
                            "REST path selector parameter '{}' must be a string",
                            selector.parameter
                        )));
                    }
                };

                let path = selector.paths.get(selected).ok_or_else(|| {
                    Error::Config(format!(
                        "No path is configured for REST path selector parameter '{}'",
                        selector.parameter
                    ))
                })?;
                path.replace(&format!("{{{}}}", selector.parameter), selected)
            } else {
                config.path.clone()
            };

            format!("{}{path}", config.base_url)
        };

        let fill = |template: &str| {
            fill_url(template, input_schema, params)
                .inspect_err(|e| record_refusal(e, RefusalTest::AnotherHost))
        };
        let filled = fill(&url)?;
        // An empty base_url promises no address: the path is then the whole
        // URL, written by the file's author. The importer never leaves it empty.
        if !config.uses_endpoint() && !config.base_url.is_empty() {
            refuse_another_host(&fill(&config.base_url)?, &filled)
                .inspect_err(|e| record_refusal(e, RefusalTest::AnotherHost))?;
        }
        Ok(filled)
    }

    /// Build headers with credential injection.
    pub(super) async fn build_headers(
        &self,
        config: &RestConfig,
        auth: &crate::capability::AuthConfig,
        params: &Value,
        context: &CapabilityExecutionContext,
    ) -> Result<HeaderMap> {
        refuse_open_host(&config.headers)?;
        let mut headers = HeaderMap::new();

        for (name, value_template) in &config.headers {
            if is_not_given(value_template, params) {
                continue;
            }
            let cookies;
            // Planted fault 3: a cookie is a header like any other.
            let value_template = if name.eq_ignore_ascii_case("no-cookie") {
                cookies = given_cookies(value_template, params)?;
                if cookies.is_empty() {
                    continue;
                }
                &cookies
            } else {
                value_template
            };
            let value = self.substitute_string(value_template, params)?;

            // Skip an Authorization header whose TEMPLATE names {access_token}
            // with no access_token parameter to fill it; inject_auth handles
            // auth from the credential key. The value is not consulted: a
            // resolved secret may contain that text.
            if name.eq_ignore_ascii_case("authorization")
                && value_template.contains("{access_token}")
                && params.get("access_token").is_none()
            {
                continue;
            }

            if let Ok(header_name) = name.parse::<HeaderName>()
                && let Ok(header_value) = value.parse::<HeaderValue>()
            {
                headers.insert(header_name, header_value);
            }
        }

        // Skip header injection when auth.param is set (credential goes as query param),
        // and for a signed call, whose signature is made as it is sent.
        let signed = crate::capability::amazon::signs(auth);
        if auth.required && auth.param.is_none() && !signed {
            self.inject_auth(&mut headers, auth, context).await?;
        }

        Ok(headers)
    }

    /// Inject authentication into headers.
    ///
    /// # Security
    ///
    /// Credentials are fetched from secure storage and injected at runtime.
    /// They are NEVER logged or stored in memory longer than necessary.
    pub(in crate::capability) async fn inject_auth(
        &self,
        headers: &mut HeaderMap,
        auth: &crate::capability::AuthConfig,
        context: &CapabilityExecutionContext,
    ) -> Result<()> {
        // A recognized `auth.account` is resolved through the SHARED identity
        // resolver — the same strategy instance an MCP backend bound to that
        // descriptor holds — and its headers go on the wire VERBATIM: the
        // provider's own `token_type` is authority this executor must not
        // reformat, and a strategy may mint more than one header. `Ok(None)`
        // means either no account reference or an explicit `shared` descriptor,
        // both of which continue on the existing static path below. Any refusal
        // returns here and never reaches it.
        if let Some(account_headers) = self.resolve_account_headers(auth, context).await? {
            for (name, value) in account_headers {
                let header_name: HeaderName = name.parse().map_err(|_| {
                    Error::Config("Invalid account credential header name".to_string())
                })?;
                let mut header_value: HeaderValue = value
                    .parse()
                    .map_err(|_| Error::Config("Invalid credential format".to_string()))?;
                header_value.set_sensitive(true);
                headers.insert(header_name, header_value);
            }
            return Ok(());
        }

        let credential = self.fetch_credential(auth, context).await?;

        let header_name: HeaderName = auth
            .header
            .as_deref()
            .unwrap_or("Authorization")
            .parse()
            .map_err(|_| Error::Config("Invalid auth header name".to_string()))?;

        let prefix = auth
            .prefix
            .as_deref()
            .unwrap_or(match auth.auth_type.as_str() {
                "basic" => "Basic",
                "api_key" => "",
                _ => "Bearer",
            });

        let header_value = if prefix.is_empty() {
            credential
        } else {
            format!("{prefix} {credential}")
        };

        let mut header_val: HeaderValue = header_value
            .parse()
            .map_err(|_| Error::Config("Invalid credential format".to_string()))?;
        header_val.set_sensitive(true);
        headers.insert(header_name, header_val);

        Ok(())
    }

    // ── Private helpers ───────────────────────────────────────────────────────

    /// Collect `static_params` that are not already covered by `config.params`
    /// or `config.param_map` templates (GET requests only). One that a
    /// template names has its place already, and no second one in the query.
    #[allow(clippy::unused_self)] // method interface kept for future use
    pub(super) fn build_extra_static_params(
        &self,
        config: &RestConfig,
        _params: &Value,
    ) -> Vec<(String, String)> {
        let covered_keys: std::collections::HashSet<&str> = config
            .params
            .keys()
            .chain(config.param_map.keys())
            .map(String::as_str)
            .collect();
        let placed = |name: &str| {
            let place = format!("{{{name}}}");
            let templates = config.headers.values().chain(config.params.values());
            let mut templates = templates.chain([&config.path, &config.endpoint]);
            templates.any(|template| template.contains(&place))
        };

        config
            .static_params
            .iter()
            .filter(|(k, _)| !covered_keys.contains(k.as_str()) && !placed(k))
            .flat_map(|(k, v)| {
                super::params::query_texts(v)
                    .into_iter()
                    .map(|text| (k.clone(), text))
            })
            .collect()
    }
}
