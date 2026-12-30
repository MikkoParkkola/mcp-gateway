// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! What a dispatch below the gate is given, and the shape its result takes.

use super::{MetaMcpCallerContext, RequestId, Value, visible};

/// The request `dispatch_below_gate_shaped` routes, common to both entry
/// points above it.
pub(super) struct DispatchTarget<'a> {
    pub(super) id: RequestId,
    pub(super) tool_name: &'a str,
    // Borrowed from the request where the caller still owns it.
    pub(super) arguments: std::borrow::Cow<'a, Value>,
    pub(super) session_id: Option<&'a str>,
    pub(super) caller: &'a MetaMcpCallerContext<'a>,
}

impl<'a> DispatchTarget<'a> {
    /// One call to route below the gate: the bundle
    /// every routing step takes, so no step re-spells its five parts.
    pub(super) fn new(
        id: RequestId,
        tool_name: &'a str,
        arguments: std::borrow::Cow<'a, Value>,
        session_id: Option<&'a str>,
        caller: &'a MetaMcpCallerContext<'a>,
    ) -> Self {
        Self {
            id,
            tool_name,
            arguments,
            session_id,
            caller,
        }
    }
}

/// How a dispatch's own result is presented, and the only thing the two
/// entry points above disagree about. The routing, the checks and the error
/// side are one code path.
#[derive(Clone, Copy)]
pub(super) enum ResultShape {
    /// The synchronous meta-tool reply: `wrap_tool_success`, unchanged.
    Wrapped,
    /// The tool's result as it came back, for a task to settle on.
    Native,
}

impl ResultShape {
    /// The shape a result takes for the name the caller presented, when no
    /// entry point fixed it (a repeated task call's failed fill): a surfaced
    /// backend tool is its own tool to the client and answers native;
    /// `gateway_invoke` and every other name answer as the meta reply.
    ///
    /// Not the rule for the routes themselves: a retry routed to its origin
    /// backend answers native whatever its name (`invoke_named_backend_tool`).
    pub(super) fn of_presented(tool_name: &str, surfaced: &visible::SurfacedMap) -> Self {
        if tool_name == "gateway_invoke" || surfaced.unscoped(tool_name).is_none() {
            Self::Wrapped
        } else {
            Self::Native
        }
    }
}
