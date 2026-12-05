// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! A stdio call's signing refusal, recorded under the generation its message
//! line was pinned to.

use crate::gateway::authz::StdioLine;
use crate::gateway::meta_mcp::{MetaMcp, MetaMcpCallerContext};
use crate::gateway::router::{AnswerId, SigningSite};

/// Record the signing check's refusal of a call by the writer `/mcp` uses,
/// naming the revision of `line`'s pinned generation, then answer it.
/// `request` is the call's arguments, tool name and session.
pub(super) async fn checked_refusal(
    meta: &MetaMcp,
    (line, caller): (&dyn StdioLine, &MetaMcpCallerContext<'_>),
    request: (&serde_json::Value, &str, &str),
    (id, error): (crate::protocol::RequestId, crate::Error),
) -> crate::protocol::JsonRpcResponse {
    let who = crate::security::audit::AuditWho::from_caller(caller);
    let site = (AnswerId::Present(id), SigningSite::Check);
    crate::gateway::router::answer_stdio_signing_refusal(
        meta,
        (who, line.generation()),
        request,
        site,
        error,
    )
    .await
}
