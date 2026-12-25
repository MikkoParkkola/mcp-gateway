// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! Every send, request or notification, runs inside its backend's
//! notification scope.
//!
//! A notification raised anywhere in a send, a start's handshake included,
//! names this backend at the sink's ingress (`transport::notify_ingress`);
//! one raised outside any backend's scope is withheld there.

use serde_json::Value;

use super::Backend;
use super::door::{Method, Outgoing, vouch};
use super::ops::Attempts;
use crate::Result;
use crate::protocol::JsonRpcResponse;

impl Backend {
    pub(super) async fn send_in_scope(
        &self,
        method: Method<'_>,
        params: Option<Value>,
        extra_headers: crate::transport::LentCredential,
        identity_key: Option<&str>,
        attempts: Attempts,
    ) -> Result<JsonRpcResponse> {
        crate::transport::notify_ingress::in_backend(
            std::sync::Arc::clone(&self.notify_origin),
            self.request_attempted(method, params, extra_headers, identity_key, attempts),
        )
        .await
    }

    /// A notification sent to the backend, in the same scope: sending one
    /// can start the backend's slot, whose handshake then names it.
    pub(crate) async fn notify_in_scope<'a>(
        &self,
        method: impl Outgoing<'a>,
        params: Option<Value>,
        extra_headers: crate::transport::LentCredential,
        identity_key: Option<&str>,
    ) -> Result<()> {
        let method = vouch(method, &self.name, params.as_ref())?;
        crate::transport::notify_ingress::in_backend(
            std::sync::Arc::clone(&self.notify_origin),
            self.notify_with_headers_lent(method, params, extra_headers, identity_key),
        )
        .await
    }
}
