// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! `initialize` and `ping` of a client older than 2026-07-28, which a peer of
//! that revision does not have. Such a peer is asked `server/discover` instead,
//! in the same dispatch and on the connection whose era was judged; any other
//! peer gets the method as sent.

use serde_json::Value;

use super::Backend;
use super::era::{DISCOVER_METHOD, PING_METHOD};
use super::ops::Attempts;
use crate::Result;
use crate::protocol::JsonRpcResponse;
use crate::transport::LentCredential;

/// What a dispatch does when the started slot's peer speaks 2026-07-28 and the
/// method is none of that revision's.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum OnModern {
    /// Refuse a method the revision removed, and send any other: every
    /// dispatch but the one below.
    Refuse,
    /// Ask `server/discover` instead.
    Discover,
    /// `Discover`, once the slot's peer was found to be modern.
    Discovered,
}

impl OnModern {
    /// The method and params that go on the wire.
    pub(super) fn sent(self, method: &str, params: Option<Value>) -> (&str, Option<Value>) {
        match self {
            Self::Refuse | Self::Discover => (method, params),
            Self::Discovered => (DISCOVER_METHOD, None),
        }
    }
}

/// The two methods an old client sends that discovery can answer.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum OldClientMethod {
    Initialize,
    Ping,
}

impl OldClientMethod {
    pub(crate) fn of(method: &str) -> Option<Self> {
        match method {
            "initialize" => Some(Self::Initialize),
            PING_METHOD => Some(Self::Ping),
            _ => None,
        }
    }

    fn name(self) -> &'static str {
        match self {
            Self::Initialize => "initialize",
            Self::Ping => PING_METHOD,
        }
    }
}

/// Which question the peer answered.
pub(crate) enum OldClientAnswer {
    /// The client's own.
    AsSent(JsonRpcResponse),
    /// `server/discover`, asked in its place.
    Discovery(JsonRpcResponse),
}

impl Backend {
    /// Send an old client's `method`, as `server/discover` where the peer is
    /// modern.
    ///
    /// # Errors
    ///
    /// As [`Backend::request`]; a discovery that fails is such an error.
    #[tracing::instrument(
        skip(self, method, params, extra_headers, identity_key),
        fields(
            backend = %self.name,
            method = method.name(),
            request_id = %crate::ids::new_v4()
        )
    )]
    pub(crate) async fn request_for_old_client(
        &self,
        method: OldClientMethod,
        params: Option<Value>,
        extra_headers: LentCredential,
        identity_key: Option<&str>,
    ) -> Result<OldClientAnswer> {
        let mut on_modern = OnModern::Discover;
        let response = self
            .send_in_scope(
                method.name(),
                params,
                extra_headers,
                identity_key,
                (Attempts::WithRetry, &mut on_modern),
            )
            .await?;
        Ok(if on_modern == OnModern::Discovered {
            OldClientAnswer::Discovery(response)
        } else {
            OldClientAnswer::AsSent(response)
        })
    }
}
