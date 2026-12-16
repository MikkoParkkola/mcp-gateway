// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! The HTTP arms of `events/list`, `events/subscribe` and
//! `events/unsubscribe` (MIK-7630). Never proxied to a backend: the gateway
//! answers these itself, from its own catalogue (design §7.8).

use serde_json::Value;

use crate::error::rpc_codes::INTERNAL_ERROR;
use crate::events::{Caller, EventsHub, LiveBinding, RpcError};
use crate::gateway::auth::live::CredentialFacts;
use crate::protocol::{JsonRpcResponse, RequestId};
use crate::security::audit::CredentialKind;

/// `events/stream`: the one method here that answers with a stream.
#[path = "events_stream.rs"]
pub(super) mod stream;

/// The events principal: the task owner key (`route_task_owner`), the one
/// stable caller identity both eras share, so a task-settled event can be
/// matched to its owner (I4). `None` when authentication is off or the
/// caller presented no credential: webhook mode needs a principal.
pub(in crate::gateway::router) fn principal(owner: &str, auth_enabled: bool) -> Option<String> {
    (auth_enabled && !owner.is_empty()).then(|| owner.to_owned())
}

/// What a request presented beyond its client, captured before the body is
/// read: the key-server facts, the verified identity and the dashboard
/// session's digest (MIK-7769). Never a secret.
pub(super) struct Presented {
    facts: Option<CredentialFacts>,
    identity: Option<crate::key_server::oidc::VerifiedIdentity>,
    session_sha256: Option<String>,
    /// The static bearer's full digest (MIK-7889); the principal is 48 bits.
    bearer_sha256: Option<String>,
    /// The fingerprint of the API key digest this request matched, from the
    /// one mint site: what a holder it opens is bound to.
    api_key_digest_tag: Option<String>,
}

impl Presented {
    pub(super) fn capture(request: &axum::http::Request<axum::body::Body>) -> Self {
        let extensions = request.extensions();
        Self {
            facts: extensions.get::<CredentialFacts>().cloned(),
            identity: extensions.get().cloned(),
            session_sha256: crate::gateway::auth::session_cookie_value(request.headers())
                .map(|handle| crate::hashing::sha256_hex(handle.as_bytes())),
            bearer_sha256: crate::gateway::auth::presented_bearer_sha256(request.headers()),
            api_key_digest_tag: extensions
                .get::<crate::gateway::auth::NamedApiKey>()
                .map(|key| key.digest_tag().to_owned()),
        }
    }

    /// The captured session and bearer digests, for the row that pins the
    /// capture happening before `intake` takes the headers off the request.
    #[cfg(test)]
    pub(super) fn digests_for_test(&self) -> (Option<&str>, Option<&str>) {
        (
            self.session_sha256.as_deref(),
            self.bearer_sha256.as_deref(),
        )
    }

    /// The static bearer's binding: its full digest. With no bearer header to
    /// hash there is no binding, and a bound kind without its binding is
    /// refused at the re-check (fail closed), never kept on the 12-hex
    /// fingerprint.
    fn static_bearer_binding(&self) -> Option<LiveBinding> {
        self.bearer_sha256
            .clone()
            .map(|bearer_sha256| LiveBinding::StaticBearerSha256 { bearer_sha256 })
    }

    /// The credential `client` presented, as events keep it. A key-server or
    /// delegated-bearer credential ends at its own expiry; a dashboard
    /// session at most one idle timeout from now, since activity alone
    /// extends it. Each kind but an API key carries the binding every
    /// delivery attempt re-checks (design F9). Refused when a dashboard
    /// idle timeout is too long for a timestamp to hold.
    pub(super) fn credential(
        &self,
        client: Option<&crate::gateway::auth::AuthenticatedClient>,
        state: &super::super::AppState,
    ) -> Result<crate::events::Credential, String> {
        let kind = CredentialKind::of(client);
        let facts = self.facts.clone().unwrap_or(CredentialFacts {
            issuance_row: None,
            expires_at: None,
            jti: None,
            issued_at: None,
            provider_sha256: None,
        });
        let expires_at = match kind {
            CredentialKind::DashboardSession => {
                // MIK-8207: an idle timeout no timestamp can hold refuses the
                // call; it never panics and never leaves the session unbounded.
                let idle = state
                    .live_config
                    .get()
                    .auth
                    .dashboard_session
                    .idle_timeout_secs;
                let ends = i64::try_from(idle)
                    .ok()
                    .and_then(chrono::TimeDelta::try_seconds);
                // A lease end cannot be computed on a clock before 1970: the
                // subscribe is refused and no row is stored (MIK-8202).
                let now = crate::clock::utc_now().map_err(|error| {
                    format!("cannot date the dashboard-session subscription: {error}")
                })?;
                let ends = ends.and_then(|idle| now.checked_add_signed(idle));
                Some(ends.ok_or_else(|| {
                    crate::duration_bound::too_long(&format!(
                        "auth.dashboard_session.idle_timeout_secs ({idle})"
                    ))
                })?)
            }
            _ => facts.expires_at,
        };
        let binding = match kind {
            CredentialKind::KeyServerToken => {
                facts.jti.map(|jti| LiveBinding::KeyServerToken { jti })
            }
            CredentialKind::OidcBearer => {
                self.identity.as_ref().map(|id| LiveBinding::OidcBearer {
                    issuer: id.issuer().to_owned(),
                    subject: id.subject().to_owned(),
                    email: id.email().to_owned(),
                    groups: id.groups().to_vec(),
                    issued_at: facts.issued_at,
                    provider_sha256: facts.provider_sha256.clone(),
                    trusted_email: crate::key_server::oidc::TrustedAddress::of(id),
                })
            }
            CredentialKind::StaticBearer => self.static_bearer_binding(),
            CredentialKind::DashboardSession => self
                .session_sha256
                .clone()
                .map(|session_sha256| LiveBinding::DashboardSession { session_sha256 }),
            CredentialKind::None | CredentialKind::LocalTransport | CredentialKind::ApiKey => None,
        };
        let api_key = api_key(client, self.api_key_digest_tag.as_deref());
        // A key's holder is bound to the secret that opened it; one with no
        // matched secret is refused here, never stored to fail later.
        if api_key.as_ref().is_some_and(|k| k.digest_tag.is_none()) {
            return Err("the API key's matched secret is not known for this request".to_owned());
        }
        Ok(crate::events::Credential {
            kind,
            principal: client
                .map(|c| c.principal.storage_form().to_owned())
                .unwrap_or_default(),
            api_key,
            expires_at,
            binding,
        })
    }
}

/// The API key `client` presented, if it presented one. Key-server tokens,
/// the static bearer and the other credentials have no `api_keys` entry for
/// the live re-check to read (design §3.7).
fn api_key(
    client: Option<&crate::gateway::auth::AuthenticatedClient>,
    digest_tag: Option<&str>,
) -> Option<crate::events::ApiKeyRef> {
    client.and_then(|c| {
        c.api_key_identity().map(|name| crate::events::ApiKeyRef {
            name: name.to_owned(),
            principal: c.principal.storage_form().to_owned(),
            digest_tag: digest_tag.map(str::to_owned),
        })
    })
}

/// The events caller of one request. The dispatch computes `principal` and
/// `visible_backends` from its own state and hands them in with the rest;
/// only the two fields that come from `client` are derived here: `admin`
/// and the request's previous-secret match.
pub(super) fn caller(
    client: Option<&crate::gateway::auth::AuthenticatedClient>,
    principal: Option<String>,
    identity: Option<crate::key_server::oidc::VerifiedIdentity>,
    read_key: Option<String>,
    credential: crate::events::Credential,
    visible_backends: std::collections::HashSet<String>,
) -> Caller {
    Caller {
        principal,
        identity,
        read_key,
        credential,
        visible_backends,
        admin: crate::gateway::auth::is_gateway_admin(client),
        previous_secret: client.is_some_and(|c| c.previous_secret),
    }
}

/// The dispatcher's `events/*` arm: the caller is built from this request's
/// intake, then `answer` serves it. The dispatcher's guard keeps a request
/// from here while events are off; one that got here anyway is answered an
/// internal error, never a panic.
pub(super) async fn serve(
    state: &super::super::AppState,
    intake: &super::dispatch_intake::Intake<'_>,
    id: RequestId,
    invoke_scope: crate::gateway::meta_mcp::InvokeScope<'_>,
    read_key: Option<String>,
) -> JsonRpcResponse {
    let method = intake.method.as_str();
    // SEP-3415: the client MAY declare the extension. What it
    // negotiated is recorded; the request is served either way.
    let negotiated = state
        .meta_mcp
        .events_negotiated(&intake.declared_extensions)
        .contains(crate::protocol::extensions::Extension::Events);
    tracing::debug!(method = %method, events_negotiated = negotiated, "events request");
    let hub = state.meta_mcp.events();
    let prepared = hub
        .ok_or_else(|| "events are off".to_owned())
        .and_then(|hub| {
            let caller = request_caller(state, hub, intake, invoke_scope, read_key)?;
            Ok((hub, caller))
        });
    let (hub, caller) = match prepared {
        Ok(prepared) => prepared,
        Err(why) => return JsonRpcResponse::error(Some(id), INTERNAL_ERROR, why),
    };
    answer(hub, id, method, intake.params(), &caller).await
}

/// The events caller of the request `intake` read: its credential as events
/// keep it, its principal, and the backends it is shown now.
///
/// # Errors
/// Why the credential cannot be kept (a dashboard timeout no timestamp holds,
/// an API key whose matched secret is unknown).
pub(super) fn request_caller(
    state: &super::super::AppState,
    hub: &std::sync::Arc<EventsHub>,
    intake: &super::dispatch_intake::Intake<'_>,
    invoke_scope: crate::gateway::meta_mcp::InvokeScope<'_>,
    read_key: Option<String>,
) -> Result<Caller, String> {
    let session = Some(intake.session_id.as_str());
    let client = intake.client.as_ref();
    let credential = intake.presented.credential(client, state)?;
    let auth_on = state.live_config.generation().auth().enabled;
    let principal = principal(&intake.events_owner, auth_on);
    let visible = hub
        .scope_backends()
        .into_iter()
        .filter(|b| state.meta_mcp.admits_backend(b, invoke_scope, session))
        .collect();
    Ok(caller(
        client,
        principal,
        intake.verified_identity.clone(),
        read_key,
        credential,
        visible,
    ))
}

/// Answer one `events/*` request.
pub(super) async fn answer(
    hub: &std::sync::Arc<EventsHub>,
    id: RequestId,
    method: &str,
    params: Option<&Value>,
    caller: &Caller,
) -> JsonRpcResponse {
    let result = match method {
        "events/list" => hub.list(caller, params),
        "events/subscribe" => hub.subscribe(caller, params).await,
        "events/unsubscribe" => hub.unsubscribe(caller, params).await,
        "events/poll" => hub.poll(caller, params).await,
        _ => Err(RpcError::method_not_found()),
    };
    match result {
        Ok(value) => JsonRpcResponse::success(id, value),
        Err(RpcError {
            code,
            message,
            data: Some(data),
        }) => JsonRpcResponse::error_with_data(Some(id), code, message, data),
        Err(RpcError { code, message, .. }) => JsonRpcResponse::error(Some(id), code, message),
    }
}

#[cfg(tp5)]
#[cfg(test)]
#[path = "events_cov_tests.rs"]
mod cov_tests;

#[cfg(tp5)]
#[cfg(test)]
#[path = "events_clock_tests.rs"]
mod clock_tests;

#[cfg(tp5)]
#[cfg(test)]
#[path = "events_serve_tests.rs"]
mod serve_tests;

#[cfg(tp5)]
#[cfg(test)]
mod tests {
    use super::*;
    use crate::gateway::auth::AuthenticatedClient;

    fn client(kind: CredentialKind, authenticated: bool) -> AuthenticatedClient {
        AuthenticatedClient {
            previous_secret: false,
            name: "alice".to_owned(),
            rate_limit: 0,
            backends: vec!["*".to_owned()],
            allowed_tools: None,
            denied_tools: None,
            admin: false,
            principal: crate::gateway::auth::principal_of("secret"),
            quota_principal: None,
            authenticated,
            credential_kind: kind,
        }
    }

    /// MIK-8207: a dashboard idle timeout too large for a timestamp refuses
    /// the call; it never panics and never leaves the session unbounded.
    #[tokio::test]
    async fn an_oversized_dashboard_idle_timeout_is_refused() {
        let (state, _dir) =
            crate::gateway::router::tests::test_router_app_state_with_auth_and_key_server(
                &crate::config::AuthConfig::default(),
                None,
            )
            .await;
        let mut config = (*state.live_config.get()).clone();
        config.auth.dashboard_session.idle_timeout_secs = u64::MAX;
        state.live_config.set(config);
        let presented = Presented {
            facts: None,
            identity: None,
            session_sha256: Some("s".to_owned()),
            bearer_sha256: None,
            api_key_digest_tag: None,
        };
        let session = client(CredentialKind::DashboardSession, true);
        let refused = presented.credential(Some(&session), &state);
        assert!(refused.is_err(), "{:?}", refused.map(|c| c.expires_at));
    }

    /// MIK-7889 (#2695): a subscription made with the static bearer binds the
    /// bearer's full digest, taken from the request's own header.
    #[test]
    fn a_static_bearer_subscription_binds_the_full_digest() {
        let mut headers = axum::http::HeaderMap::new();
        headers.insert(
            axum::http::header::AUTHORIZATION,
            "Bearer tok".parse().unwrap(),
        );
        let digest = crate::gateway::auth::presented_bearer_sha256(&headers);
        assert_eq!(digest, Some(crate::hashing::sha256_hex(b"tok")));
        let with = Presented {
            facts: None,
            identity: None,
            session_sha256: None,
            bearer_sha256: digest.clone(),
            api_key_digest_tag: None,
        };
        assert_eq!(
            with.static_bearer_binding(),
            Some(LiveBinding::StaticBearerSha256 {
                bearer_sha256: digest.unwrap()
            })
        );
        let without = Presented {
            bearer_sha256: None,
            ..with
        };
        assert_eq!(without.static_bearer_binding(), None, "fail closed");
        assert_eq!(
            crate::gateway::auth::presented_bearer_sha256(&axum::http::HeaderMap::new()),
            None
        );
    }

    /// Only a configured API key has an `api_keys` entry to re-check
    /// against; a key-server token or the static bearer carries none.
    #[test]
    fn only_an_authenticated_api_key_is_kept_for_the_live_re_check() {
        let key = api_key(
            Some(&client(CredentialKind::ApiKey, true)),
            Some("0a1b2c3d4e5f"),
        )
        .expect("an API key");
        assert_eq!(key.name, "alice");
        assert_eq!(
            key.principal,
            crate::gateway::auth::principal_of("secret").storage_form()
        );
        assert_eq!(
            key.digest_tag.as_deref(),
            Some("0a1b2c3d4e5f"),
            "the match's fingerprint is kept"
        );
        for kind in [
            CredentialKind::KeyServerToken,
            CredentialKind::OidcBearer,
            CredentialKind::StaticBearer,
        ] {
            assert_eq!(api_key(Some(&client(kind, true)), None), None, "{kind:?}");
        }
        assert_eq!(
            api_key(Some(&client(CredentialKind::ApiKey, false)), None),
            None
        );
        assert_eq!(api_key(None, None), None);
    }

    /// W3f (ROTATE.2, erratum 1): the events caller copies the client's
    /// previous-secret match, and every value the dispatch hands in arrives
    /// in its own field unchanged. The client is an admin, so a caller
    /// filled from nothing fails the `admin` assertion.
    #[test]
    fn w3f_the_events_caller_copies_the_clients_flag() {
        let identity = crate::key_server::oidc::VerifiedIdentity::checked(
            crate::key_server::oidc::Provenance::for_test(),
            "https://idp.w3f.test".to_owned(),
            "w3f-subject".to_owned(),
            String::new(),
            None,
            Vec::new(),
        )
        .expect("an identity");
        let credential = crate::events::Credential {
            kind: CredentialKind::ApiKey,
            principal: "w3f-credential".to_owned(),
            api_key: None,
            expires_at: None,
            binding: None,
        };
        let visible: std::collections::HashSet<String> = ["w3f-backend".to_owned()].into();
        for flag in [true, false] {
            // The helper returns a non-admin; the row makes it one. Its
            // backends stay unscoped: `admin` is `is_gateway_admin`, which a
            // backend-scoped admin does not satisfy, so narrowing them would
            // turn the admin assertion false for the wrong reason.
            let mut admin = client(CredentialKind::ApiKey, true);
            admin.admin = true;
            admin.previous_secret = flag;
            let made = caller(
                Some(&admin),
                Some("w3f-principal".to_owned()),
                Some(identity.clone()),
                Some("w3f-read-key".to_owned()),
                credential.clone(),
                visible.clone(),
            );
            assert_eq!(made.previous_secret, flag, "the flag is the client's");
            assert!(made.admin, "the caller was filled from that client");
            assert_eq!(made.principal.as_deref(), Some("w3f-principal"));
            let subject = made.identity.as_ref().map(|i| i.subject().to_owned());
            assert_eq!(subject.as_deref(), Some("w3f-subject"));
            assert_eq!(made.read_key.as_deref(), Some("w3f-read-key"));
            assert!(made.credential == credential, "the credential is unchanged");
            assert_eq!(made.visible_backends, visible);
        }
    }
}
