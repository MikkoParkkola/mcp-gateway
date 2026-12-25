// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! The question a data exit asks, over the channels the gateway already asks
//! through: an elicitation on a session, or a question in the call's own
//! answer. Unlike the destructive-action prompt this one is a control: when
//! nobody can be asked, or the answer is not a yes, the call does not run.
//!
//! A yes covers exactly the calls the question named, for the caller that got
//! it. It is only as good as the client: a client that lets the model answer
//! its user's questions gives the yes away.

use serde_json::{Value, json};

use super::confirmation::{confirmation_principal, confirmation_refusal_response, redeem_for};
use super::{JsonRpcResponse, MetaMcp, MetaMcpCallerContext, RequestId};
use crate::gateway::destructive_confirmation::{
    ConfirmationChannel, ConfirmationOutcome, ask_operator,
};
use crate::protocol::continuation::{ContinuationPurpose, ContinuationState};
use crate::protocol::mrtr::RetryFields;
use crate::security::data_exits::wording;

/// The key the question is asked under, and the only one its answer is read
/// from.
const INPUT_KEY: &str = "io.mcp-gateway.data-exit.v1";

/// The most destinations one question names. More than a person will read.
const MOST_AT_ONCE: usize = 10;

/// What the two in-band steps share.
struct InBand<'a> {
    continuation: &'a std::sync::Arc<ContinuationState>,
    principal: String,
    digest: String,
}

impl MetaMcp {
    /// Ask about a call that would carry private data out, before it runs.
    ///
    /// `Some` means a retry's question was opened, spent and answered yes here:
    /// these are the caller's retry fields without the used-up ones.
    ///
    /// # Errors
    /// The question, or the refusal after a no. Nothing was sent.
    pub(crate) async fn data_exit_gate(
        &self,
        id: &RequestId,
        tool_name: &str,
        arguments: &Value,
        session_id: Option<&str>,
        caller: &MetaMcpCallerContext<'_>,
    ) -> Result<Option<RetryFields>, Box<JsonRpcResponse>> {
        let Some(exits) = self.asking_exits() else {
            return Ok(None);
        };
        let calls = self.spelled_out(tool_name, arguments, caller.scope(), session_id);
        let (who, asks) = self.exits_to_ask(exits, caller.scope(), session_id, &calls);
        // A yes covers only what the user was shown, so nothing is cut short:
        // what does not fit one question is not asked, and the chokepoint
        // refuses it.
        let named: usize = asks.iter().map(|(_, ask)| ask.to.len().max(1)).sum();
        let too_many = named > MOST_AT_ONCE;
        let question = asks
            .iter()
            .map(|(call, ask)| wording((call.server, call.tool), ask))
            .collect::<Vec<_>>()
            .join(". ");
        let in_band = match (&caller.confirmation, confirmation_principal(caller)) {
            (ConfirmationChannel::InBand { continuation }, Some(principal))
                if caller.input_capabilities.has("elicitation") =>
            {
                Some(InBand {
                    continuation,
                    principal,
                    // The words are part of it: were more to ask about by the
                    // time of the answer, the answer would be to less.
                    digest: crate::protocol::mrtr::original_request_digest(
                        "data-exit",
                        tool_name,
                        &json!([question, arguments]),
                    ),
                })
            }
            _ => None,
        };
        // A retry carrying our question is settled even if the call would pass
        // by now: nothing further on knows that token.
        let mut spent = false;
        let ours = in_band
            .as_ref()
            .and_then(|ask| Some((ask, caller.retry.request_state.as_deref()?)))
            .filter(|(ask, token)| ask.minted(token));
        if let Some((ask, token)) = ours {
            if ask.redeem(token).await.is_err() {
                return refuse(id, "the question it answers is no longer open");
            }
            spent = true;
            let answers = caller.retry.input_responses.as_ref();
            let action = answers.and_then(|a| a.get(INPUT_KEY)?.get("action")?.as_str());
            if action != Some("accept") {
                return declined(id);
            }
        } else if asks.is_empty() || too_many {
            return Ok(None);
        } else if let ConfirmationChannel::Elicit { proxy, .. } = &caller.confirmation {
            let outcome = ask_operator(
                proxy,
                session_id.unwrap_or_default(),
                prompt(&question),
                "data exit",
            )
            .await;
            match outcome {
                ConfirmationOutcome::Confirmed => {}
                ConfirmationOutcome::Declined => return declined(id),
                // Nobody answered: the chokepoint refuses it in its own words.
                ConfirmationOutcome::Unsupported | ConfirmationOutcome::Undelivered => {
                    return Ok(None);
                }
            }
        } else if let Some(ask) = in_band {
            return match ask.question(id, tool_name, &question, caller).await {
                Some(asked) => Err(stopped(asked)),
                None => Ok(None),
            };
        } else {
            return Ok(None);
        }
        // The yes belongs to what was asked, and to nothing the caller could
        // have slipped in since: the token is bound to these very arguments
        // and to the words the user read.
        for (call, _) in &asks {
            exits.say_yes(&who, call);
        }
        Ok(spent.then(|| RetryFields {
            input_responses: None,
            request_state: None,
            ..caller.retry.clone()
        }))
    }
}

fn prompt(question: &str) -> String {
    format!("Let private data leave? {question}. Accept to send it, decline to stop it.")
}

/// The person said no: a decision about this call, so its delivery record
/// says refused.
fn declined(id: &RequestId) -> Result<Option<RetryFields>, Box<JsonRpcResponse>> {
    refuse(id, "the answer was no").map_err(crate::gateway::delivery_facts::refused)
}

fn refuse(id: &RequestId, why: &str) -> Result<Option<RetryFields>, Box<JsonRpcResponse>> {
    let why = format!("data exits: nothing was sent, because {why}");
    Err(stopped(confirmation_refusal_response(id, why)))
}

/// An answer given in the call's place, noted as a round that sent nothing.
fn stopped(answer: JsonRpcResponse) -> Box<JsonRpcResponse> {
    super::dispatch_log::note_round(super::dispatch_log::PreSend::Refused);
    Box::new(answer)
}

/// `caller` with `retry` for its retry fields, still the task it asked for.
pub(super) fn with_spent_answer<'a>(
    mut caller: MetaMcpCallerContext<'a>,
    retry: &'a RetryFields,
) -> MetaMcpCallerContext<'a> {
    let task = caller.task.take();
    let mut again = caller.with_retry(retry);
    again.task = task;
    again
}

impl InBand<'_> {
    /// Whether this gateway minted `token` for a data-exit question.
    fn minted(&self, token: &str) -> bool {
        self.continuation
            .keyring()
            .open_now(token)
            .is_ok_and(|payload| payload.purpose == ContinuationPurpose::DataExit)
    }

    async fn redeem(&self, token: &str) -> Result<(), ()> {
        redeem_for(
            ContinuationPurpose::DataExit,
            self.continuation,
            token,
            &self.principal,
            &self.digest,
        )
        .await
    }

    /// The call's answer that asks, or `None` when it cannot be asked now.
    async fn question(
        &self,
        id: &RequestId,
        tool_name: &str,
        question: &str,
        caller: &MetaMcpCallerContext<'_>,
    ) -> Option<JsonRpcResponse> {
        let now = crate::protocol::continuation::clock_now().ok()?;
        let payload = self
            .continuation
            .begin_confirmation_exchange(
                tool_name.to_owned(),
                None,
                self.principal.clone(),
                &caller.quota_key()?,
                self.digest.clone(),
                now,
            )
            .await?
            .with_purpose(ContinuationPurpose::DataExit);
        let Ok(envelope) = self.continuation.keyring().mint(&payload) else {
            let held = self.continuation.in_flight();
            held.complete(&payload.hold_key, now).await;
            return None;
        };
        super::sealed_hold::register(self.continuation, &payload.hold_key, &envelope);
        let mut asked = JsonRpcResponse::success(
            id.clone(),
            json!({
                "resultType": "input_required",
                "inputRequests": {
                    INPUT_KEY: {
                        "method": "elicitation/create",
                        "params": { "message": prompt(question) },
                    },
                },
                "requestState": envelope,
            }),
        );
        // The control at work, not a client failure or a finished call.
        asked.confirmation_refusal = true;
        Some(asked)
    }
}
