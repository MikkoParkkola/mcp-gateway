// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! What a presented secret is worth, judged under the failed-login limit.

use axum::http::{HeaderMap, request::Parts};
use axum::response::Response;
use tracing::warn;

use super::failure_limit::{LoginAddress, Place, Verdict, limited_response};
use super::live::{KeyServerSubject, KsCredential, company_credential, temporary_credential};
use super::{
    AuthState, AuthenticatedClient, NamedApiKey, ResolvedAuthConfig, bearer_unauthorized_response,
    clients::presented_credential, refusal_kind,
};
use crate::config_reload::{Generation, LiveConfig};
use crate::gateway::oauth::{AgentRegistry, JwtError, ValidatedToken, validate_agent_token};
use crate::security::security_metrics::{AuthFailureKind, auth_failure};

/// An agent token [`judge_bearer`] accepted, handed to the agent layer so it
/// is not checked twice. Only this module can make one.
#[derive(Clone)]
pub(crate) struct JudgedAgent(Box<ValidatedToken>);

impl JudgedAgent {
    pub(crate) fn into_token(self) -> ValidatedToken {
        *self.0
    }
}

/// Whom a bearer authenticated.
pub(super) struct Login {
    pub(super) client: AuthenticatedClient,
    pub(super) api_key: Option<NamedApiKey>,
    pub(super) subject: Option<KeyServerSubject>,
    pub(super) agent: Option<JudgedAgent>,
    pub(super) via: &'static str,
}

/// What [`judge_bearer`] decided.
pub(super) enum Judged {
    Client(Box<Login>),
    /// An agent token on a public path, and no gateway credential.
    Agent(JudgedAgent),
    /// A bearer that is no agent token on a public path.
    AgentRefused(JwtError),
    Refused(AuthFailureKind),
    /// The address is blocked; the bearer was not checked.
    Limited,
}

/// What the checks that run in memory found.
enum InMemory {
    Key(Box<(AuthenticatedClient, Option<NamedApiKey>)>),
    Agent(JudgedAgent),
    AgentRefused(JwtError),
    Refused(AuthFailureKind),
}

/// The peer and headers a login is counted against, under `generation`.
fn login_address(
    extensions: &axum::http::Extensions,
    headers: &HeaderMap,
    generation: &Generation,
) -> LoginAddress {
    let peer = extensions
        .get::<axum::extract::ConnectInfo<std::net::SocketAddr>>()
        .map(|info| info.0);
    LoginAddress::of(peer, headers, &generation.config().security.caller_identity)
}

/// Judges `token`: a live temporary token, then the API keys and, on a public
/// path with agent authentication on, the agents, all in memory, then a
/// company token, whose check may fetch keys.
pub(super) async fn judge_bearer(
    state: &AuthState,
    generation: &Generation,
    request: (&axum::http::Extensions, &HeaderMap),
    token: &str,
    public_path: bool,
) -> Judged {
    let auth = generation.auth();
    let agents = (public_path && state.agent_auth.enabled).then_some(&*state.agent_auth.registry);
    // 256 random bits, found by one map read: not a guess, so never limited.
    match temporary_credential(state, generation, token).await {
        KsCredential::Credential(found) => {
            let (client, subject, via) = *found;
            return client_login(client, subject, via, None);
        }
        KsCredential::Refused => return Judged::Refused(AuthFailureKind::InvalidCredential),
        KsCredential::NotOurs | KsCredential::Stale => {}
    }
    let address = login_address(request.0, request.1, generation);
    let company = takes_company_token(state, token);
    let places: &[Place] = if agents.is_some() {
        &[Place::Gateway, Place::Agent]
    } else {
        &[Place::Gateway]
    };
    let failures = auth.failures();
    let Some((found, verdict)) = failures.judge(address, places, token, || {
        let (found, verdict) = check_in_memory(auth, agents, token);
        let open = company && verdict == Verdict::Refused;
        ((found, verdict), if open { Verdict::Open } else { verdict })
    }) else {
        return Judged::Limited;
    };
    let agent = match found {
        InMemory::Key(key) => {
            let (client, api_key) = *key;
            return Judged::Client(Box::new(Login {
                client,
                api_key,
                subject: None,
                agent: None,
                via: "static key",
            }));
        }
        InMemory::Refused(AuthFailureKind::ExpiredApiKey) => {
            return Judged::Refused(AuthFailureKind::ExpiredApiKey);
        }
        InMemory::Agent(agent) => Ok(agent),
        InMemory::AgentRefused(error) => Err(Some(error)),
        InMemory::Refused(_) => Err(None),
    };
    if company {
        match company_credential(state, generation, token).await {
            KsCredential::Credential(found) => {
                let (client, subject, via) = *found;
                failures.report(address, places, token, Verdict::Accepted(Place::Gateway));
                return client_login(client, subject, via, agent.ok());
            }
            // Signed by a trusted issuer, so not a guess.
            KsCredential::Refused => return Judged::Refused(AuthFailureKind::InvalidCredential),
            KsCredential::Stale => {
                failures.report(address, &[Place::Gateway], token, Verdict::Expired);
            }
            KsCredential::NotOurs => {
                if verdict == Verdict::Refused {
                    failures.report(address, places, token, Verdict::Refused);
                }
            }
        }
    }
    match agent {
        Ok(agent) => Judged::Agent(agent),
        Err(Some(error)) => Judged::AgentRefused(error),
        Err(None) => Judged::Refused(AuthFailureKind::InvalidCredential),
    }
}

fn client_login(
    client: AuthenticatedClient,
    subject: KeyServerSubject,
    via: &'static str,
    agent: Option<JudgedAgent>,
) -> Judged {
    Judged::Client(Box::new(Login {
        client,
        api_key: None,
        subject: Some(subject),
        agent,
        via,
    }))
}

/// The checks that need nothing but memory, so they run under the limit's lock.
fn check_in_memory(
    auth: &ResolvedAuthConfig,
    agents: Option<&AgentRegistry>,
    token: &str,
) -> (InMemory, Verdict) {
    if let Some(key) = auth.validate_token_with_origin(token) {
        return (
            InMemory::Key(Box::new(key)),
            Verdict::Accepted(Place::Gateway),
        );
    }
    let kind = refusal_kind(auth, token);
    if kind == AuthFailureKind::ExpiredApiKey {
        return (InMemory::Refused(kind), Verdict::Expired);
    }
    let Some(agents) = agents else {
        return (InMemory::Refused(kind), Verdict::Refused);
    };
    let (agent, verdict) = check_agent(agents, token);
    let found = match agent {
        Ok(agent) => InMemory::Agent(JudgedAgent(Box::new(agent))),
        Err(error) => InMemory::AgentRefused(error),
    };
    (found, verdict)
}

/// Checks `token` as an agent token.
fn check_agent(agents: &AgentRegistry, token: &str) -> (Result<ValidatedToken, JwtError>, Verdict) {
    match validate_agent_token(token, agents) {
        Ok(agent) => (Ok(agent), Verdict::Accepted(Place::Agent)),
        Err(error) => {
            // A clock before 1970 answers "expired" before the signature is
            // checked, so there it proves nothing.
            let expired = matches!(
                &error,
                JwtError::JwtVerification(cause)
                    if matches!(cause.kind(), jsonwebtoken::errors::ErrorKind::ExpiredSignature)
            ) && agents.now().is_ok();
            let verdict = if expired {
                Verdict::Expired
            } else {
                Verdict::Refused
            };
            (Err(error), verdict)
        }
    }
}

/// Judges `token` for the agent layer, when [`judge_bearer`] handed it no
/// agent. `Err` is the answer.
#[allow(clippy::result_large_err)]
pub(crate) fn judge_agent(
    request: &axum::http::Request<axum::body::Body>,
    agents: &AgentRegistry,
    token: &str,
) -> Result<ValidatedToken, Response> {
    let Some(generation) = crate::gateway::router::pinned_generation(request.extensions()) else {
        return Err(super::live::unpinned());
    };
    let auth = generation.auth();
    let address = login_address(request.extensions(), request.headers(), &generation);
    // With authentication on, the gateway accepted this bearer before: it is
    // no guess, whatever it is worth as an agent token.
    let places: &[Place] = if auth.enabled {
        &[Place::Gateway, Place::Agent]
    } else {
        &[Place::Agent]
    };
    let judged = auth.failures().judge(address, places, token, || {
        let (agent, verdict) = check_agent(agents, token);
        let open = auth.enabled && agent.is_err();
        (agent, if open { Verdict::Open } else { verdict })
    });
    match judged {
        Some(Ok(agent)) => Ok(agent),
        Some(Err(error)) => Err(agent_refusal(&error)),
        None => Err(limited_response()),
    }
}

/// Whether the key server may accept `token` as a company sign-in token: it is
/// configured to, and the header names an algorithm its check takes. Anything
/// else is decided without fetching a key.
fn takes_company_token(state: &AuthState, token: &str) -> bool {
    use jsonwebtoken::Algorithm::{ES256, ES384, RS256, RS384, RS512};
    state
        .key_server
        .as_ref()
        .is_some_and(|server| server.config.delegated_bearer)
        && super::looks_like_jwt(token)
        && jsonwebtoken::decode_header(token)
            .is_ok_and(|header| matches!(header.alg, RS256 | RS384 | RS512 | ES256 | ES384))
}

/// What the sign-in form's key is.
#[cfg(feature = "webui")]
pub(crate) enum FormLogin {
    Key(Box<(AuthenticatedClient, Option<NamedApiKey>)>),
    Refused,
    Limited,
}

/// The address a sign-in form was posted from.
#[cfg(feature = "webui")]
pub(crate) fn form_address(
    request: &axum::http::Request<axum::body::Body>,
    generation: &Generation,
) -> LoginAddress {
    login_address(request.extensions(), request.headers(), generation)
}

/// Judges the key a sign-in form posted from `address`.
#[cfg(feature = "webui")]
pub(crate) fn judge_form(
    generation: &Generation,
    address: LoginAddress,
    secret: &str,
) -> FormLogin {
    let auth = generation.auth();
    let found = auth
        .failures()
        .judge(address, &[Place::Gateway], secret, || {
            check_in_memory(auth, None, secret)
        });
    match found {
        Some(InMemory::Key(key)) => FormLogin::Key(key),
        Some(_) => FormLogin::Refused,
        None => FormLogin::Limited,
    }
}

/// Checks the key server's admin token on `parts`, limited and counted like
/// every other login. `Err` is the answer.
#[allow(clippy::result_large_err)]
pub(crate) fn judge_admin_token(
    live: &LiveConfig,
    parts: &Parts,
    accepts: impl Fn(&str) -> bool,
    refusal: impl Fn() -> Response,
) -> Result<(), Response> {
    let generation = live.generation();
    let Some(presented) = presented_credential(&parts.headers) else {
        auth_failure(AuthFailureKind::MissingCredential);
        return Err(refusal());
    };
    let address = login_address(&parts.extensions, &parts.headers, &generation);
    let place = Place::KeyServerAdmin;
    let accepted = generation
        .auth()
        .failures()
        .judge(address, &[place], &presented, || {
            if accepts(&presented) {
                (true, Verdict::Accepted(place))
            } else {
                (false, Verdict::Refused)
            }
        });
    match accepted {
        Some(true) => Ok(()),
        Some(false) => {
            auth_failure(AuthFailureKind::InvalidCredential);
            warn!("Key server admin token refused");
            Err(refusal())
        }
        None => Err(limited_response()),
    }
}

/// The answer to a bearer that is no valid agent token.
pub(super) fn agent_refusal(error: &JwtError) -> Response {
    if let JwtError::UnknownAgent(id) = error {
        warn!(agent = %id, "Agent auth: unknown agent");
        return bearer_unauthorized_response("Unknown agent");
    }
    warn!(error = %error, "Agent auth: JWT validation failed");
    bearer_unauthorized_response("Invalid or expired token")
}
