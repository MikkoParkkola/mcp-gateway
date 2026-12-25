// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! Forwarding one resource or prompt request to its backend for one caller.
//!
//! Shared by `resources/read`, `resources/subscribe`, `resources/unsubscribe`
//! and `prompts/get`. The resource methods get scope, isolation and the
//! caller's credential from the owner lookup
//! ([`MetaMcp::find_resource_owner`]), which reads catalogues on the same
//! terms `resources/list` does; `prompts/get` names its backend, so it asks
//! the same questions here. Either way the credential is resolved once and
//! the request is forwarded under it. Own file because `resources.rs` sits
//! near the 800-line ceiling.

use serde_json::Value;

use super::MetaMcp;
use crate::gateway::auth::AuthenticatedClient;
use crate::gateway::authz::authorize_backend;
use crate::identity_propagation::{CallerProof, CallerProvenance};
use crate::key_server::oidc::VerifiedIdentity;
use crate::protocol::{JsonRpcResponse, RequestId};

/// The caller's credential for one backend: minted headers and the cache
/// binding that selects its pool slot. Empty for an identity-free caller.
pub(super) type ForwardCredential = (crate::transport::LentCredential, Option<String>);

impl MetaMcp {
    /// What a protocol-level handler's caller proved: its verified identity,
    /// else the provenance of the credential its client presented (#2231).
    ///
    /// The router passes the client whose principal also fills the caller
    /// context, so a listing and `gateway_invoke` classify one caller alike;
    /// stdio passes its own client carrying `STDIO_CREDENTIAL_PRINCIPAL`.
    pub(super) fn handler_proof<'a>(
        client: Option<&'a AuthenticatedClient>,
        verified_identity: Option<&'a VerifiedIdentity>,
    ) -> CallerProof<'a> {
        let principal = client.map(|c| c.principal.storage_form());
        CallerProof::new(verified_identity, CallerProvenance::classify(principal))
    }

    /// The refusal `tools/call` gives when `backend` is outside `client`'s
    /// scope (`-32003`, answered 403), if it is.
    pub(super) fn scope_refusal(
        id: &RequestId,
        backend: &str,
        method: &str,
        client: Option<&AuthenticatedClient>,
    ) -> Option<JsonRpcResponse> {
        let e = authorize_backend(client, backend).err()?;
        crate::gateway::authz::audit_refusal(
            crate::gateway::authz::Transport::Http,
            client.map(|c| c.name.as_str()),
            backend,
            method,
            &e.message,
        );
        let refusal = crate::Error::Forbidden {
            code: e.code,
            status: e.status.as_u16(),
            message: e.message,
        };
        Some(super::error_response_preserving_status(
            id.clone(),
            &refusal,
        ))
    }

    /// The caller's credential for `prompts/get`, or the refusal.
    ///
    /// Resolved by the resolver `gateway_invoke` uses, for the caller `caller`
    /// proves, so a `required` backend is refused, never reached over the
    /// shared session, when no principal is found or the mint fails. Only a
    /// propagating backend is resolved: the resolver also refuses an
    /// account-bound backend with no strategy, which is `gateway_invoke`'s
    /// rule, and here that backend stays on the INV-2 terms below.
    ///
    /// INV-2 (ADR-008) is then judged on the bit the catalogue fill uses,
    /// whether this request's slot carries the caller's identity, so a
    /// backend `prompts/list` showed this caller is one it can fetch from.
    pub(super) async fn prompt_credential(
        &self,
        id: &RequestId,
        backend: &crate::backend::Backend,
        caller: CallerProof<'_>,
    ) -> Result<ForwardCredential, Box<JsonRpcResponse>> {
        let isolation = |binding: Option<&str>| {
            let carries_identity = backend.fetch_carries_caller_identity(binding);
            self.enforce_oauth_isolation_for(backend, &backend.name, carries_identity)
                .map_err(|e| {
                    // The isolation denial is the delivered refusal; the mint
                    // failure below is not a decision and raises nothing.
                    crate::gateway::delivery_facts::raise(
                        crate::gateway::delivery_facts::ResponseEffect::Refused,
                    );
                    Box::new(JsonRpcResponse::error(
                        Some(id.clone()),
                        e.to_rpc_code(),
                        e.to_string(),
                    ))
                })
        };
        // A caller no principal is found for needs no mint, so its verdict is
        // judged first: a request refused anyway writes no identity audit record.
        if self.principal_for(backend, caller).is_none() {
            isolation(None)?;
        }
        let credential = if backend.identity_propagation_config().is_some() {
            self.resolve_propagation_credential_held_for(&backend.name, Some(backend), caller)
                .await
                .map(|(headers, binding, _lease)| (headers, binding))
                .map_err(|e| {
                    Box::new(JsonRpcResponse::error(
                        Some(id.clone()),
                        e.to_rpc_code(),
                        e.to_string(),
                    ))
                })?
        } else {
            (crate::transport::LentCredential::default(), None)
        };
        isolation(credential.1.as_deref())?;
        Ok(credential)
    }

    /// Send `method` to `backend` under `credential`, already resolved for
    /// this request. `empty` answers a backend success that carried no result.
    pub(super) async fn forward_for_caller(
        id: RequestId,
        backend: &crate::backend::Backend,
        method: &str,
        params: Value,
        credential: ForwardCredential,
        empty: Value,
    ) -> JsonRpcResponse {
        let (headers, binding) = credential;
        match backend
            .request_with_headers_lent(
                gateway_access::permit::OtherMethod::new(method),
                Some(params),
                headers,
                binding.as_deref(),
            )
            .await
        {
            Ok(resp) => match resp.error {
                Some(error) => {
                    // Rebuilt for the caller; still the backend's error.
                    let mut frame = JsonRpcResponse::error(Some(id), error.code, error.message);
                    frame.wire_meta.origin = resp.wire_meta.origin;
                    frame
                }
                None => JsonRpcResponse::success(id, resp.result.unwrap_or(empty)),
            },
            Err(e) => {
                crate::gateway::delivery_facts::echo_refusal_delivered(&e);
                JsonRpcResponse::of_error(Some(id), &e)
            }
        }
    }
}
