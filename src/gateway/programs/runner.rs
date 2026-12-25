// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! The program's side of a tool call: sends it through the front door,
//! repeats what a resumed program was already told, and stops at a question.

use std::collections::VecDeque;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use futures::StreamExt as _;
use gateway_program::{Host, Stop, ToolCall};
use serde_json::{Value, json};

use super::{Ask, InnerCall, Reenter, answer};
use crate::protocol::mrtr::IDEMPOTENCY_KEY_META;

/// Calls of one `call_all` in flight at once.
const MAX_PARALLEL: usize = 8;

/// One call and what the program was told about it.
#[derive(Debug, Clone)]
pub(super) struct Told {
    call: ToolCall,
    /// `None` for the call that asked the question.
    answer: Option<Result<Value, String>>,
}

impl Told {
    pub(super) fn bytes(&self) -> usize {
        let value = |v: &Value| v.to_string().len();
        value(&self.call.arguments)
            + match &self.answer {
                Some(Ok(v)) => value(v),
                Some(Err(e)) => e.len(),
                None => 0,
            }
    }
}

pub(super) struct Runner {
    reenter: Arc<dyn Reenter>,
    runtime: Option<tokio::runtime::Handle>,
    /// The `_meta` every inner call carries.
    meta: serde_json::Map<String, Value>,
    idempotency_key: Option<String>,
    /// Answers of the run before the pause, in call order.
    replay: VecDeque<Told>,
    /// The person's answer, for the first call that had none.
    reply: Option<(Option<Value>, String)>,
    /// Everything this run was told, for the next pause.
    told: Vec<Told>,
    question: Option<Value>,
    stop: Arc<AtomicBool>,
}

/// Stops the program when dropped.
pub(super) struct StopOnDrop(Arc<AtomicBool>);

impl Drop for StopOnDrop {
    fn drop(&mut self) {
        self.0.store(true, Ordering::Relaxed);
    }
}

impl Runner {
    pub(super) fn new(reenter: Arc<dyn Reenter>, ask: &Ask<'_>, told: Vec<Told>) -> Self {
        let mut meta = ask
            .meta
            .and_then(Value::as_object)
            .cloned()
            .unwrap_or_default();
        // These name the outer call alone.
        meta.remove("progressToken");
        meta.remove(IDEMPOTENCY_KEY_META);
        meta.remove(crate::protocol::mrtr::ATTESTATION_META);
        Self {
            reenter,
            runtime: None,
            meta,
            idempotency_key: ask.idempotency_key.map(str::to_owned),
            replay: told.into(),
            reply: ask
                .request_state
                .map(|state| (ask.input_responses.clone(), state.to_owned())),
            told: Vec::new(),
            question: None,
            stop: Arc::default(),
        }
    }

    pub(super) fn on(mut self, runtime: tokio::runtime::Handle) -> Self {
        self.runtime = Some(runtime);
        self
    }

    pub(super) fn stop_on_drop(&self) -> StopOnDrop {
        StopOnDrop(Arc::clone(&self.stop))
    }

    /// The tools whose calls ran, or may have, in order.
    pub(super) fn finished_calls(&self) -> Vec<String> {
        self.told
            .iter()
            .filter_map(|told| match told.answer {
                Some(Ok(_)) => Some(told.call.tool.clone()),
                Some(Err(_)) => None,
                None => Some(format!("{} (no answer yet)", told.call.tool)),
            })
            .collect()
    }

    /// The question the program stopped at, and what it had been told.
    pub(super) fn into_question(self) -> Option<(Value, Vec<Told>)> {
        self.question.map(|question| (question, self.told))
    }

    /// The front door's parameters for the `n`th call of the program.
    fn request(&mut self, n: usize, call: &ToolCall, answers: bool) -> InnerCall {
        let mut meta = self.meta.clone();
        if let Some(key) = &self.idempotency_key {
            // The same call of the same keyed program is the same call.
            meta.insert(IDEMPOTENCY_KEY_META.to_owned(), format!("{key}/{n}").into());
        }
        let mut params = json!({
            "name": "gateway_execute",
            "arguments": { "tool": call.tool, "arguments": call.arguments },
        });
        if !meta.is_empty() {
            params["_meta"] = Value::Object(meta);
        }
        if answers && let Some((responses, state)) = self.reply.take() {
            params["requestState"] = state.into();
            if let Some(responses) = responses {
                params["inputResponses"] = responses;
            }
        }
        InnerCall { params }
    }
}

impl Host for Runner {
    fn call(
        &mut self,
        calls: Vec<ToolCall>,
        time_left: Duration,
    ) -> Result<Vec<Result<Value, String>>, Stop> {
        let first = self.told.len();
        let mut fresh = Vec::new();
        for (i, call) in calls.into_iter().enumerate() {
            let before = self.replay.pop_front();
            if before.as_ref().is_some_and(|told| told.call != call) {
                // The same program over the same answers makes the same calls.
                return Err(Stop(
                    "the paused program did not repeat itself; run it again".to_owned(),
                ));
            }
            let answers = before.as_ref().is_some_and(|told| told.answer.is_none());
            let answer = before.and_then(|told| told.answer);
            if answer.is_none() {
                let request = self.request(first + i, &call, answers);
                fresh.push((first + i, self.reenter.call(request)));
            }
            self.told.push(Told { call, answer });
        }
        let Some(runtime) = &self.runtime else {
            return Err(Stop("no runtime".to_owned()));
        };
        let sent = futures::stream::iter(fresh)
            .map(|(at, answer)| async move { (at, answer.await) })
            .buffer_unordered(MAX_PARALLEL)
            .collect::<Vec<_>>();
        let responses = runtime.block_on(async { tokio::time::timeout(time_left, sent).await });
        let Ok(mut responses) = responses else {
            return Err(Stop(
                "time limit reached while waiting for a tool; that call may still finish"
                    .to_owned(),
            ));
        };
        responses.sort_by_key(|(at, _)| *at);
        for (at, response) in responses {
            if answer::is_question(&response) {
                // The first question is asked; another waits for its turn.
                self.question
                    .get_or_insert_with(|| response["result"].clone());
            } else {
                self.told[at].answer = Some(answer::of_response(&response));
            }
        }
        if self.question.is_some() {
            return Err(Stop("a call needs a person's answer".to_owned()));
        }
        Ok(self.told[first..]
            .iter()
            .filter_map(|told| told.answer.clone())
            .collect())
    }

    fn stopped(&self) -> bool {
        self.stop.load(Ordering::Relaxed)
    }
}
