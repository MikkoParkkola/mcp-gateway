// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! Undo (ADR-033): what the gateway adds around the planner in
//! `gateway-undo`.
//!
//! The send path marks each write and keeps what taking it back needs
//! (`hook`); a call made for the planner runs through the same checks as any
//! other call, inside a scope that keeps it out of the journal and out of
//! every cache (`scope`). The journal is in memory only.

mod hook;
mod keeper;
mod scope;

pub(crate) use hook::{Outgoing, annotate, reply_of, with_full};
pub(crate) use keeper::{UndoKeeper, owner_key, session_name};
pub(crate) use scope::{PlannedCall, in_scope, note_reply, note_sending, request_for};
