// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! The send path's half of undo: mark a write and read what its undo would
//! need, before it goes out; see what it did, after.

use std::sync::Arc;
use std::time::Duration;

use gateway_undo::{
    Door, Later, Mark, Owner, Prepared, Purpose, Reply, ToolCall, UndoBlock, Write,
};
use serde_json::{Value, json};

use super::keeper::{UndoKeeper, owner_key, session_name};
use super::scope::{self, PlannedCall};
use crate::gateway::meta_mcp::{MetaMcp, MetaMcpCallerContext};
use crate::security::decision_record::{DecisionKind, Effect};
use crate::{Error, Result};

/// Where a result carries the mark and the id to undo the call by.
const RESULT_META: &str = "com.mcp-gateway/undo";

/// The gateway directive that carries an acknowledgement code.
pub(crate) const ACK: &str = "_undo_ack";

/// The planner's way to make calls while a write waits to be sent: as that
/// write's own caller, through the whole call pipeline.
struct CallerDoor<'a, 'c> {
    meta: &'a MetaMcp,
    caller: &'a MetaMcpCallerContext<'c>,
    session: Option<&'a str>,
    within: Duration,
}

impl Door for CallerDoor<'_, '_> {
    fn call(&self, call: ToolCall, _: Purpose) -> Later<'_, Reply> {
        Box::pin(async move {
            let planned = PlannedCall::new(&call);
            let arguments = with_full(call.arguments);
            let ask = json!({"server": call.server, "tool": call.tool, "arguments": arguments});
            let mut caller = self.caller.with_retry(&crate::protocol::mrtr::NO_RETRY);
            // The read must not mark the waiting write's own key as used.
            caller.execution = None;
            let run = planned.scope(self.meta.invoke_for_undo(&ask, self.session, &caller));
            match tokio::time::timeout(self.within, run).await {
                Ok(Ok(_)) => planned.reply(|| "the gateway withheld the answer".to_owned()),
                Ok(Err(error)) => planned.reply(|| error.to_string()),
                Err(_) => planned.reply(|| "no answer in time".to_owned()),
            }
        })
    }

    fn may(&self, call: &ToolCall) -> std::result::Result<(), String> {
        let _ = call;
        Ok(())
    }

    fn wait(&self, time: Duration) -> Later<'_, ()> {
        Box::pin(tokio::time::sleep(time))
    }

    fn now_ms(&self) -> u64 {
        crate::clock::unix_millis().unwrap_or_default()
    }
}

/// `arguments` with the directive that asks for the answer unshaped.
pub(crate) fn with_full(mut arguments: Value) -> Value {
    if let Some(map) = arguments.as_object_mut() {
        map.insert("_full".to_owned(), Value::Bool(true));
    }
    arguments
}

/// A write on its way out.
pub(crate) struct Sending {
    keeper: Arc<UndoKeeper>,
    prepared: Option<Prepared>,
    seq: Option<u64>,
}

impl Drop for Sending {
    /// The caller went away before the answer came: the record must not
    /// stay "running", which no undo may touch.
    fn drop(&mut self) {
        if let Some(seq) = self.seq.take() {
            let now = crate::clock::unix_millis().unwrap_or_default();
            self.keeper.journal.abandoned(seq, now);
        }
    }
}

/// What the hook reads of a call about to be sent.
#[derive(Clone, Copy)]
pub(crate) struct Outgoing<'a, 'c> {
    pub(crate) caller: &'a MetaMcpCallerContext<'c>,
    pub(crate) session: Option<&'a str>,
    pub(crate) trace: &'a str,
    pub(crate) server: &'a str,
    pub(crate) tool: &'a str,
    /// The arguments as they will be sent.
    pub(crate) arguments: &'a Value,
    /// The caller's own request, directives included.
    pub(crate) asked: &'a Value,
    pub(crate) effect: Option<Effect>,
    /// The call goes out with this caller's own account.
    pub(crate) personal: bool,
}

impl Outgoing<'_, '_> {
    fn owner(&self) -> Owner {
        let caller = self.caller;
        let agent = caller
            .agent_id
            .map(|agent| agent.as_str().to_owned())
            .or_else(|| caller.agent_declared.map(|label| label.as_str().to_owned()));
        Owner {
            principal: owner_key(caller.credential_principal, caller.verified_identity),
            name: caller.api_key_name.unwrap_or("anonymous").to_owned(),
            agent,
            session: self.session.map(session_name),
            personal: self.personal,
        }
    }

    /// The call an acknowledgement stands for: who, which tool, which
    /// arguments.
    fn key(&self) -> String {
        crate::hashing::canonical_json_sha256(&json!([
            owner_key(
                self.caller.credential_principal,
                self.caller.verified_identity
            ),
            self.server,
            self.tool,
            self.arguments,
        ]))
    }

    fn ack(&self) -> Option<&str> {
        self.asked
            .get("arguments")
            .and_then(|arguments| arguments.get(ACK))
            .or_else(|| self.asked.get(ACK))
            .and_then(Value::as_str)
    }
}

impl MetaMcp {
    /// Turn undo on. Called once at startup; a second call is ignored.
    pub(crate) fn set_undo(&self, keeper: Arc<UndoKeeper>) {
        let _ = self.undo.set(keeper);
    }

    /// The undo state, while undo is on.
    pub(crate) fn undo_keeper(&self) -> Option<&Arc<UndoKeeper>> {
        self.undo.get()
    }

    /// The way back declared for a tool: the operator's rule first, then the
    /// capability's own.
    fn undo_block(&self, keeper: &UndoKeeper, server: &str, tool: &str) -> Option<UndoBlock> {
        if let Some(block) = keeper.rules(server, tool) {
            return Some(block.clone());
        }
        self.caller_capabilities()
            .filter(|capabilities| capabilities.name == server)
            .and_then(|capabilities| capabilities.get(tool))
            .and_then(|definition| definition.undo)
    }

    /// Before a send: mark the call and keep what its undo would need.
    /// `None` while undo is off, and for the planner's own calls.
    ///
    /// # Errors
    /// The call is final and its caller has not said that it knows.
    pub(crate) fn undo_before<'a>(
        &'a self,
        call: Outgoing<'a, 'a>,
    ) -> Later<'a, Result<Option<Sending>>> {
        // Erased, as every place the invocation path recurses: the planner's
        // reads are invocations too.
        Box::pin(self.mark_and_read(call))
    }

    async fn mark_and_read(&self, call: Outgoing<'_, '_>) -> Result<Option<Sending>> {
        let Some(keeper) = self.undo.get().filter(|_| !scope::in_scope()) else {
            return Ok(None);
        };
        let block = self.undo_block(keeper, call.server, call.tool);
        let door = self.door(keeper, &call);
        let prepared = gateway_undo::before(
            &keeper.journal,
            &door,
            Write {
                server: call.server,
                tool: call.tool,
                args: call.arguments,
                owner: call.owner(),
                trace: call.trace,
                block: block.as_ref(),
                read_only: call.effect == Some(Effect::ReadOnly),
            },
        )
        .await;
        let known_write = block.is_some() || call.effect == Some(Effect::MayWrite);
        let mark = prepared.mark.clone();
        let sending = Sending {
            keeper: Arc::clone(keeper),
            seq: prepared.seq,
            prepared: Some(prepared),
        };
        if keeper.asks(&mark, known_write) {
            let key = call.key();
            if !call.ack().is_some_and(|code| keeper.agreed(&key, code)) {
                let not_sent = Reply::NotSent(String::new());
                self.see_what_it_did(call, Some(sending), &not_sent).await;
                return Err(refused(&mark, &keeper.code_for(key)));
            }
        }
        Ok(Some(sending))
    }

    /// After a send: see what the write did. Answers what to tell the caller.
    pub(crate) fn undo_after<'a>(
        &'a self,
        call: Outgoing<'a, 'a>,
        sending: Option<Sending>,
        reply: &'a Reply,
    ) -> Later<'a, Option<Value>> {
        Box::pin(self.see_what_it_did(call, sending, reply))
    }

    async fn see_what_it_did(
        &self,
        call: Outgoing<'_, '_>,
        sending: Option<Sending>,
        reply: &Reply,
    ) -> Option<Value> {
        let mut sending = sending?;
        let prepared = sending.prepared.take()?;
        let keeper = Arc::clone(&sending.keeper);
        let door = self.door(&keeper, &call);
        let written = gateway_undo::after(&keeper.journal, &door, prepared, reply).await;
        // Settled: nothing is left for the drop to correct.
        sending.seq = None;
        let written = written?;
        Some(json!({
            "id": written.id,
            "can": written.mark.promise,
            "words": written.mark.words,
        }))
    }

    fn door<'a, 'c>(&'a self, keeper: &UndoKeeper, call: &Outgoing<'a, 'c>) -> CallerDoor<'a, 'c> {
        CallerDoor {
            meta: self,
            caller: call.caller,
            session: call.session,
            within: keeper.read_within,
        }
    }
}

/// How a dispatch ended, for [`MetaMcp::undo_after`]. A tool that stopped to
/// ask its caller something has not finished: what it did is not known yet.
pub(crate) fn reply_of(result: &Result<Value>) -> Reply {
    match result {
        Ok(value) if crate::protocol::mrtr::InputRequired::claims_input_required(value) => {
            Reply::Lost("the tool asked a question first".to_owned())
        }
        other => scope::reply_of(other),
    }
}

/// `result` with what undo knows of the call, beside whatever `_meta` the
/// tool gave.
pub(crate) fn annotate(result: &mut Value, note: Option<Value>) {
    let (Some(note), Some(map)) = (note, result.as_object_mut()) else {
        return;
    };
    let meta = map.entry("_meta").or_insert_with(|| json!({}));
    if let Some(meta) = meta.as_object_mut() {
        meta.insert(RESULT_META.to_owned(), note);
    }
}

fn refused(mark: &Mark, code: &str) -> Error {
    crate::gateway::meta_mcp::invoke::audit::note_refused_by(DecisionKind::ToolPolicy, None);
    crate::gateway::delivery_facts::refused_while_vouched();
    Error::gateway_refused(
        crate::error::rpc_codes::INVALID_REQUEST,
        format!(
            "Not sent. {} If that is what the user wants, repeat the same call with \"{ACK}\": \"{code}\" added to the tool's arguments. The code is for this call only and holds for 10 minutes.",
            mark.words
        ),
    )
}
