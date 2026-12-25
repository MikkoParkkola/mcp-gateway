// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! `mcp-gateway undo`: the gateway's undo requests (ADR-033).

use mcp_gateway::cli::api::ApiMethod;
use mcp_gateway::cli::remote_admin::{UndoCommand, UndoWhat};
use serde_json::{Value, json};

use super::remote_admin::{Route, call, put};
use crate::gateway::routes;

/// `undo`: always the gateway, which alone keeps what an undo needs.
pub(super) fn undo_route(cmd: &UndoCommand) -> Route<'_> {
    let (call, remote) = match cmd {
        UndoCommand::List { remote } => {
            let mut call = call(ApiMethod::Get, routes::UI_UNDO.to_owned(), None);
            call.change = false;
            (call, remote)
        }
        UndoCommand::Plan { what, remote } => {
            let mut body = body_of(what);
            put(&mut body, "dry_run", Some(json!(true)));
            let mut call = call(ApiMethod::Post, routes::UI_UNDO.to_owned(), Some(body));
            // It reads the products and writes nothing.
            call.change = false;
            (call, remote)
        }
        UndoCommand::Run {
            what,
            leave_rest,
            yes,
            remote,
        } => {
            let mut body = body_of(what);
            put(&mut body, "leave_rest", leave_rest.then_some(json!(true)));
            let mut call = call(ApiMethod::Post, routes::UI_UNDO.to_owned(), Some(body));
            call.yes = *yes;
            (call, remote)
        }
    };
    Route::Remote(Box::new(call), remote)
}

fn body_of(what: &UndoWhat) -> Value {
    let mut body = json!({});
    put(&mut body, "call", what.call.clone().map(Value::from));
    put(&mut body, "session", what.session.clone().map(Value::from));
    put(&mut body, "agent", what.agent.clone().map(Value::from));
    put(&mut body, "mine", what.mine.then_some(json!(true)));
    put(
        &mut body,
        "try_unproven",
        what.try_unproven.then_some(json!(true)),
    );
    body
}
