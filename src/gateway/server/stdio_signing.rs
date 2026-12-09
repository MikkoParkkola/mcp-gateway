// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! A stdio call's signing refusal, recorded under the generation its message
//! line was pinned to. Every stdio signing refusal is recorded here, so the
//! stdio source pin that bans live-config reads covers both.

use crate::gateway::authz::StdioLine;
use crate::gateway::meta_mcp::{MetaMcp, MetaMcpCallerContext};
use crate::gateway::router::{AnswerId, SigningSite};

/// Record the intake's early signing refusal (before the call is parsed) by
/// the writer `/mcp` uses, naming the revision of `line`'s pinned
/// generation, then answer it. `request` is the call's arguments, called
/// name and session.
pub(super) async fn early_refusal(
    meta: &MetaMcp,
    (line, who): (&dyn StdioLine, crate::security::audit::AuditWho),
    request: (&serde_json::Value, &str, &str),
    (id, error): (AnswerId, crate::Error),
) -> crate::protocol::JsonRpcResponse {
    let site = (id, SigningSite::Intake);
    crate::gateway::router::answer_stdio_signing_refusal(
        meta,
        (who, line.generation()),
        request,
        site,
        error,
    )
    .await
}

/// Record the signing check's refusal of a call by the writer `/mcp` uses,
/// naming the revision of the line's pinned `generation` (the one the caller
/// already read for the call, never a fresh read), then answer it. `request`
/// is the call's arguments, tool name and session.
pub(super) async fn checked_refusal(
    meta: &MetaMcp,
    (generation, caller): (&crate::config_reload::Generation, &MetaMcpCallerContext<'_>),
    request: (&serde_json::Value, &str, &str),
    (id, error): (crate::protocol::RequestId, crate::Error),
) -> crate::protocol::JsonRpcResponse {
    let who = crate::security::audit::AuditWho::from_caller(caller);
    let site = (AnswerId::Present(id), SigningSite::Check);
    crate::gateway::router::answer_stdio_signing_refusal(
        meta,
        (who, generation),
        request,
        site,
        error,
    )
    .await
}
