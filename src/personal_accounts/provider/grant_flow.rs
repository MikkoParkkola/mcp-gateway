// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! The provider half of the hosted consent journey: the authorize URL, the
//! authorization-code exchange and RFC 7009 revocation.
//!
//! Every endpoint used here is one bootstrap PINNED; nothing is discovered and
//! nothing is taken from a request. Credentials still leave only through
//! `ProviderHttp::post_token`.

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
#[cfg(test)]
use rand::RngExt as _;
use sha2::{Digest as _, Sha256};
use url::Url;

use super::consent_identity::{ConsentIdentity, judge, nonce_for};
use super::{
    Clock, HttpError, HttpResponse, PersonalOAuthRefresh, ProviderHttp, SecretSource, required,
};
use crate::key_server::email_trust::GoogleDomains;
use crate::oauth::AuthorizationServerMetadata;
use crate::personal_accounts::config::{
    AccessType, AccountDescriptor, AuthorizeExtra, DescriptorMode, Prompt,
};
use crate::personal_accounts::scope::is_google;
use crate::personal_accounts::service::{ProviderRefreshError, TokenRefresh};
use crate::personal_accounts::storage::journey::{JourneyError, JourneyRefusal};

/// An authorization-code exchange: the tokens, and what the exchange proved
/// about the account that consented.
#[derive(Clone, Eq, PartialEq)]
pub(crate) struct Exchanged {
    pub(crate) tokens: TokenRefresh,
    pub(crate) identity: ConsentIdentity,
}

impl std::fmt::Debug for Exchanged {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Exchanged").finish_non_exhaustive()
    }
}

/// RFC 7009 §2.1 `token_type_hint`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum TokenTypeHint {
    RefreshToken,
    AccessToken,
}

/// What the provider said about a revocation. "Nothing to revoke" is not a
/// provider answer, so it is the caller's to report.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum ProviderRevocation {
    Confirmed,
    Failed,
    Unsupported,
}

impl TokenTypeHint {
    fn as_str(self) -> &'static str {
        match self {
            Self::RefreshToken => "refresh_token",
            Self::AccessToken => "access_token",
        }
    }
}

/// A fresh OAuth `state`: 256 bits, unpadded base64url (43 characters).
#[cfg(test)]
pub(crate) fn new_state() -> String {
    random_256()
}

/// A fresh PKCE `code_verifier`: 256 bits, unpadded base64url (43 characters,
/// inside RFC 7636's 43..=128 range).
#[cfg(test)]
pub(crate) fn new_code_verifier() -> String {
    random_256()
}

/// RFC 7636 §4.2 `S256`: `BASE64URL(SHA256(ASCII(code_verifier)))`.
pub(crate) fn code_challenge_s256(verifier: &str) -> String {
    URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes()))
}

/// The OAuth `error` code of a refusal body, for the operator log. Only the
/// standard RFC 6749 and RFC 7009 codes are echoed: any other value, and every
/// free-text `error_description`, could carry request material back.
fn oauth_error_code(body: &str) -> &'static str {
    const KNOWN: [&str; 7] = [
        "invalid_request",
        "invalid_client",
        "invalid_grant",
        "invalid_token",
        "unauthorized_client",
        "unsupported_token_type",
        "unsupported_grant_type",
    ];
    serde_json::from_str::<super::ErrorBody>(body)
        .ok()
        .and_then(|parsed| parsed.error)
        .and_then(|code| KNOWN.into_iter().find(|known| *known == code))
        .unwrap_or("unrecognized")
}

/// The `claims` parameter (OIDC Core §5.5) asking Google when the person signed
/// in. It asks for the time, not for a new sign-in; Google answers it only for
/// an app whose owner switched that on.
const SIGN_IN_TIME: &str = r#"{"id_token":{"auth_time":{"essential":true}}}"#;

/// The longest one revoke request may take, answer included.
const REVOKE_LIMIT: std::time::Duration = std::time::Duration::from_secs(10);

/// Ask a provider to end each of `tokens`, in order: one RFC 7009 request per
/// token, sent by `post` with `credentials` beside it. Accounts and servers
/// share it; each brings its own connection. Every token is tried even after
/// a failure: a dead refresh token says nothing about whether the access token
/// is still live (R3-3). `Confirmed` only if every request was. The log lines
/// carry `name`, the status and a known error code, never a token, form or
/// body.
pub(in crate::personal_accounts) async fn revoke_tokens<F, Fut>(
    name: &str,
    tokens: &[(&str, TokenTypeHint)],
    credentials: &[(String, String)],
    post: F,
) -> ProviderRevocation
where
    F: Fn(Vec<(String, String)>) -> Fut,
    Fut: Future<Output = Result<HttpResponse, HttpError>>,
{
    let mut outcome = ProviderRevocation::Confirmed;
    for (token, hint) in tokens {
        let mut form = vec![
            ("token".to_string(), (*token).to_string()),
            ("token_type_hint".to_string(), hint.as_str().to_string()),
        ];
        form.extend_from_slice(credentials);
        let response = match tokio::time::timeout(REVOKE_LIMIT, post(form)).await {
            Ok(Ok(response)) => response,
            Ok(Err(error)) => {
                tracing::warn!(name, ?error, "provider revocation request failed");
                outcome = ProviderRevocation::Failed;
                continue;
            }
            Err(_) => {
                tracing::warn!(
                    name,
                    "provider revocation request failed: no answer in time"
                );
                outcome = ProviderRevocation::Failed;
                continue;
            }
        };
        let status = response.status;
        if status == 200 {
            continue;
        }
        let provider_error = oauth_error_code(&response.body);
        // RFC 7009 §2.2 answers 200 for an invalid token; Google answers 400
        // `invalid_token` instead, e.g. for the access token its refresh
        // token's revocation already killed. Either way the token is unusable,
        // which is all revocation promises.
        if status == 400 && provider_error == "invalid_token" {
            tracing::info!(name, "token already invalid at the provider");
            continue;
        }
        tracing::warn!(
            name,
            status,
            provider_error,
            "provider refused the revocation"
        );
        outcome = ProviderRevocation::Failed;
    }
    outcome
}

#[cfg(test)]
fn random_256() -> String {
    #[allow(clippy::disallowed_methods, reason = "test code: random test values")]
    let bytes: [u8; 32] = rand::rng().random();
    URL_SAFE_NO_PAD.encode(bytes)
}

impl<H: ProviderHttp, C: Clock, S: SecretSource> PersonalOAuthRefresh<H, C, S> {
    /// The clock token lifetimes are read against, so journey deadlines and
    /// grant expiry share one time base. `Err` on a clock before 1970
    /// (MIK-8202): the journey it would judge is refused.
    pub(crate) fn now_unix(&self) -> Result<u64, crate::clock::ClockBeforeEpoch> {
        self.clock.now_unix()
    }

    /// The browser-facing authorize URL for one managed account. `verifier`
    /// is the journey's sealed PKCE verifier: its S256 challenge and, for
    /// Google, its derived nonce are computed here, so it never leaves custody.
    ///
    /// Built on the PINNED authorization endpoint. Reads no secret and sends
    /// nothing: the URL is handed to a browser, which is no place for a
    /// client secret. `domains` is what the callback will hold a Google account to.
    pub(crate) fn authorize_url_for_verifier(
        &self,
        account_id: &str,
        state: &str,
        verifier: &str,
        domains: &GoogleDomains,
    ) -> Result<Url, JourneyError> {
        let (descriptor, pinned) = self.managed(account_id)?;
        // The person sees who must fix it; only the log names the account and S256.
        pinned.require_s256(account_id).map_err(|error| {
            tracing::warn!(account_id, %error, "personal account sign-in refused");
            JourneyError::Refused(JourneyRefusal::SignInServerUnsupported)
        })?;
        let resource = resource_parameter(descriptor)?;
        let client_id = required(descriptor.client_id.as_deref())?;
        let redirect_uri = required(descriptor.redirect_uri.as_deref())?;
        let extra = authorize_extra(descriptor);
        let mut scopes = descriptor
            .scopes
            .clone()
            .filter(|scopes| !scopes.is_empty())
            .ok_or(ProviderRefreshError::Unavailable)?;
        // Google also names the consenting account: `openid` rides along, and
        // `email` when that account must be in a listed domain.
        let google = is_google(descriptor);
        for (scope, wanted) in [
            ("openid", google),
            ("email", google && domains.restricted()),
        ] {
            if wanted && !scopes.iter().any(|asked| asked == scope) {
                scopes.push(scope.to_owned());
            }
        }
        let scopes = scopes.join(" ");
        let mut url = Url::parse(pinned.authorization_endpoint.as_str())
            .map_err(|_| ProviderRefreshError::Unavailable)?;
        {
            let mut query = url.query_pairs_mut();
            query
                .append_pair("response_type", "code")
                .append_pair("client_id", client_id)
                .append_pair("redirect_uri", redirect_uri)
                .append_pair("scope", &scopes)
                .append_pair("state", state)
                .append_pair("code_challenge", &code_challenge_s256(verifier))
                .append_pair("code_challenge_method", "S256");
            if google {
                query
                    .append_pair("nonce", &nonce_for(verifier))
                    .append_pair("claims", SIGN_IN_TIME);
            }
            if let Some(resource) = resource {
                query.append_pair("resource", resource);
            }
            for (key, value) in extra {
                query.append_pair(key, value);
            }
        }
        Ok(url)
    }

    /// Redeem an authorization code at the PINNED token endpoint (RFC 6749
    /// §4.1.3 plus the PKCE verifier).
    ///
    /// `redirect_uri` is the descriptor's, never a caller's: it must be the
    /// value the authorize URL carried, and that URL was built from the same
    /// descriptor. The response maps exactly as a refresh response does.
    pub(crate) async fn exchange_code(
        &self,
        account_id: &str,
        code: &str,
        code_verifier: &str,
    ) -> Result<Exchanged, ProviderRefreshError> {
        let (descriptor, pinned) = self.managed(account_id)?;
        let resource = resource_parameter(descriptor)?;
        let redirect_uri = required(descriptor.redirect_uri.as_deref())?;
        let mut form = vec![
            ("grant_type".to_string(), "authorization_code".to_string()),
            ("code".to_string(), code.to_string()),
            ("redirect_uri".to_string(), redirect_uri.to_string()),
            ("code_verifier".to_string(), code_verifier.to_string()),
        ];
        form.extend(self.client_authentication(descriptor)?);
        if let Some(resource) = resource {
            form.push(("resource".to_string(), resource.to_string()));
        }
        // Read the clock before the provider issues anything (MIK-8202): on a
        // clock before 1970 no code is spent and no token exists to drop or
        // revoke. Only a clock stepping back during this call can still fail
        // `map_token_response` after tokens were issued.
        self.now_unix()
            .map_err(|_| ProviderRefreshError::Unavailable)?;
        let response = self
            .http
            .post_token(pinned.token_endpoint.as_str(), &form)
            .await
            .map_err(|_| ProviderRefreshError::Unavailable)?;
        let tokens = self.map_token_response(&response)?;
        // Judged here, before the callback re-reads its clock, so a slow key
        // fetch cannot commit a journey that lapsed meanwhile.
        let keys = self.consent_keys.get(account_id).map(String::as_str);
        let body = &response.body;
        let identity = judge(&self.http, descriptor, keys, body, code_verifier).await;
        Ok(Exchanged { tokens, identity })
    }

    /// [`revoke_each`](Self::revoke_each) for one token.
    #[cfg(test)]
    pub(crate) async fn revoke_token(
        &self,
        account_id: &str,
        token: &str,
        hint: TokenTypeHint,
    ) -> ProviderRevocation {
        self.revoke_each(account_id, &[(token, hint)]).await
    }

    /// RFC 7009 revocation at the PINNED revocation endpoint.
    ///
    /// The endpoint comes from the metadata pinned at startup, whose issuer is
    /// the configured one, whether or not the operator also configured it. A
    /// configured `revocation_endpoint` must equal the metadata's (checked at
    /// bootstrap), so setting it is how an operator confirms the address.
    pub(in crate::personal_accounts) async fn revoke_each(
        &self,
        account_id: &str,
        tokens: &[(&str, TokenTypeHint)],
    ) -> ProviderRevocation {
        let Ok((descriptor, pinned)) = self.managed(account_id) else {
            return ProviderRevocation::Failed;
        };
        let Some(endpoint) = pinned.revocation_endpoint.as_deref() else {
            tracing::info!(account_id, "the provider lists no revocation endpoint");
            return ProviderRevocation::Unsupported;
        };
        let Ok(credentials) = self.client_authentication(descriptor) else {
            tracing::warn!(
                account_id,
                "provider revocation skipped: client credentials unavailable"
            );
            return ProviderRevocation::Failed;
        };
        let http = &self.http;
        let post =
            |form: Vec<(String, String)>| async move { http.post_token(endpoint, &form).await };
        revoke_tokens(account_id, tokens, &credentials, post).await
    }

    /// The managed descriptor and its pinned metadata, or a refusal before any
    /// HTTP.
    fn managed(
        &self,
        account_id: &str,
    ) -> Result<(&AccountDescriptor, &AuthorizationServerMetadata), ProviderRefreshError> {
        let descriptor = self
            .descriptors
            .get(account_id)
            .filter(|descriptor| descriptor.mode == DescriptorMode::PersonalManaged)
            .ok_or(ProviderRefreshError::Unavailable)?;
        let pinned = self
            .pinned
            .get(account_id)
            .ok_or(ProviderRefreshError::Unavailable)?;
        Ok((descriptor, pinned))
    }
}

/// `Some(resource)` when the descriptor declares `true`, `None` when it
/// declares `false`; undeclared is refused, never defaulted.
fn resource_parameter(
    descriptor: &AccountDescriptor,
) -> Result<Option<&str>, ProviderRefreshError> {
    let send = descriptor
        .send_resource_parameter
        .ok_or(ProviderRefreshError::Unavailable)?;
    let resource = required(descriptor.resource.as_deref())?;
    Ok(send.then_some(resource))
}

/// Tells the operator at start that Google is not sent their `none`: see
/// [`authorize_extra`].
pub(super) fn warn_of_a_silent_google_prompt(account_id: &str, descriptor: &AccountDescriptor) {
    let configured = descriptor.authorize_extra.and_then(|extra| extra.prompt);
    if is_google(descriptor) && configured == Some(Prompt::Silent) {
        tracing::warn!(
            account_id,
            "authorize_extra.prompt: none is not used for Google; the gateway sends \
             select_account instead, so people choose which account they connect"
        );
    }
}

/// The descriptor's `authorize_extra` as query pairs. Every key and value is
/// a literal chosen by an exhaustive match on the closed config type, so no
/// pair can shadow a pinned parameter. Google always gets the account chooser,
/// so the person sees which account they connect; `none` cannot go with it.
fn authorize_extra(descriptor: &AccountDescriptor) -> Vec<(&'static str, &'static str)> {
    let AuthorizeExtra {
        access_type,
        prompt,
        include_granted_scopes,
    } = descriptor.authorize_extra.unwrap_or_default();
    let access_type = access_type.map(|value| match value {
        AccessType::Offline => ("access_type", "offline"),
        AccessType::Online => ("access_type", "online"),
    });
    let prompt = match (is_google(descriptor), prompt) {
        (true, Some(Prompt::Consent)) => Some("consent select_account"),
        (true, None | Some(Prompt::SelectAccount | Prompt::Silent))
        | (false, Some(Prompt::SelectAccount)) => Some("select_account"),
        (false, Some(Prompt::Consent)) => Some("consent"),
        (false, Some(Prompt::Silent)) => Some("none"),
        (false, None) => None,
    };
    let prompt = prompt.map(|value| ("prompt", value));
    let include = include_granted_scopes.map(|value| {
        (
            "include_granted_scopes",
            if value { "true" } else { "false" },
        )
    });
    [access_type, prompt, include]
        .into_iter()
        .flatten()
        .collect()
}
