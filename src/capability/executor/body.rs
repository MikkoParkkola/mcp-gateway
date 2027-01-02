// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! The body of a REST call: JSON, a form, an upload or plain text.

use reqwest::RequestBuilder;
use reqwest::header::{CONTENT_LENGTH, CONTENT_TYPE, HeaderMap, HeaderValue};
use serde_json::Value;

use super::params::{KeptNulls, with_nulls};
use super::request::is_not_given;
use super::{super::RestConfig, CapabilityExecutor, form, upload};
use crate::{Error, Result};

impl CapabilityExecutor {
    /// Attach the request body for POST/PUT/PATCH methods.
    ///
    /// `config.body_content_type` picks the form: JSON when it is empty or a
    /// JSON type (one that ends in `+json` goes out by its name), a form (see
    /// [`form`]), an upload (see [`upload`]), and for every other type the
    /// filled `body` template as raw text under that type, as `SurrealDB`'s
    /// `/sql` (`text/plain`) or a signed token need it. `none` sends no body; an
    /// empty `body` alone is the JSON text `""`, as it always was.
    pub(super) fn attach_request_body(
        &self,
        request: RequestBuilder,
        config: &RestConfig,
        params: &Value,
        body_nulls: &[String],
    ) -> Result<RequestBuilder> {
        let named = config.body_content_type.trim();
        let kind = named.split(';').next().unwrap_or_default().trim();
        let kind = kind.to_ascii_lowercase();
        // The file says that there is none, or it is one input that nobody gave.
        // Some servers refuse a request that does not say how long it is.
        let whole = config.body.as_ref().and_then(Value::as_str);
        if kind == "none" || whole.is_some_and(|whole| is_not_given(whole, params)) {
            return Ok(request.header(CONTENT_LENGTH, "0"));
        }

        if kind == form::FORM || kind == upload::UPLOAD {
            let filled = match &config.body {
                Some(template) => &self.substitute_value(template, params, KeptNulls::None)?,
                None => params,
            };
            let template = config.body.as_ref().unwrap_or(&Value::Null);
            if kind == form::FORM {
                let body = form::encode(filled, template, &config.styles)?;
                return Ok(typed(request, form::FORM)?.body(body));
            }
            let (content_type, body) = upload::encode(filled, template, &config.styles)?;
            return Ok(typed(request, &content_type)?.body(body));
        }

        // `json` keeps a type that is already set: a service that takes only
        // merge patches refuses one labelled `application/json`.
        let own_json = kind.ends_with("+json");
        let request = if own_json {
            typed(request, named)?
        } else {
            request
        };
        let json = own_json || kind.is_empty() || kind == "application/json";
        match &config.body {
            Some(template) if json => {
                let params = with_nulls(params, body_nulls);
                let kept = KeptNulls::Named(body_nulls);
                Ok(request.json(&self.substitute_value(template, &params, kept)?))
            }
            Some(template) => {
                // A string template is the text itself, not its JSON spelling.
                let text = match template {
                    Value::String(text) => self.substitute_string(text, params)?,
                    other => self
                        .substitute_value(other, params, KeptNulls::None)?
                        .to_string(),
                };
                Ok(typed(request, named)?.body(text))
            }
            // No template: the inputs are the body, as LLM APIs take it.
            None if params.as_object().is_some_and(|inputs| !inputs.is_empty()) => {
                Ok(request.json(params))
            }
            None => Ok(request),
        }
    }
}

/// `request` with this content type only: a tool file may name one in `headers`
/// too, and a second line would leave the choice to the service.
fn typed(request: RequestBuilder, content_type: &str) -> Result<RequestBuilder> {
    let value = HeaderValue::from_str(content_type)
        .map_err(|_| Error::Config("body_content_type is not a valid header value".to_string()))?;
    Ok(request.headers(HeaderMap::from_iter([(CONTENT_TYPE, value)])))
}
